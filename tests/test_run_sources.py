# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run sources (Git and file repositories): the SDK helpers and the steps that read them."""

from __future__ import annotations

import asyncio
import dataclasses
import io
import json
import os
import stat
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import pytest

from hegemony_step_sdk import (
    LINKS_FILE,
    GitSource,
    HandlerResult,
    SourceError,
    open_source_links,
    parse_sources,
    remove_staging,
    resolve_under_sources,
    stage_sources,
)
from hegemony_steps_ansible.playbook import AnsiblePlaybookHandler
from hegemony_steps_container.build import BuildImageHandler
from hegemony_steps_container.run import RunContainerHandler
from hegemony_steps_container.runner import ContainerJob, StagedFile
from hegemony_steps_tf.plan import TfPlanConfig, TfPlanHandler, build_plan_script
from tests.test_container_build import (
    _builds,
    _ctx as _build_ctx,
    _Services,
    _target,
    fake_docker,  # noqa: F401 - pytest fixture
)
from tests.test_container_runner import _ctx as _run_ctx, _FakeServices, _install_docker

RUN_ID = "run-12345678"
_CONTAINER = "hegemony-run-1234-step-123-a1"


def _tar(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, text in files.items():
            if text.startswith("-> "):
                link = tarfile.TarInfo(name)
                link.type = tarfile.SYMTYPE
                link.linkname = text[3:]
                tar.addfile(link)
                continue
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class _SourceServices:
    """What a platform with Git run sources serves: records and their archives."""

    def __init__(self, archives: dict[tuple[str, str, str], dict[str, str]]) -> None:
        self.records: list[dict[str, Any]] = [
            {
                "id": f"src-{index}",
                "kind": "git",
                "repository": repository,
                "ref": ref,
                "path": path,
                "resolved_ref": ref or "main",
                "commit_sha": f"{index:040d}",
                "file_count": len(files),
                "size_bytes": 10,
            }
            for index, ((repository, ref, path), files) in enumerate(archives.items())
        ]
        self.archives = {
            f"src-{index}": _tar(files) for index, files in enumerate(archives.values())
        }
        self.downloads: list[str] = []

    async def fetch_run_sources(self, run_id: str) -> list[dict]:
        return list(self.records)

    async def download_run_source(self, run_id: str, source_id: str, dest: Path) -> str:
        self.downloads.append(source_id)
        Path(dest).write_bytes(self.archives[source_id])
        return "sha"


# ── parse_sources ────────────────────────────────────────────────────────────


def test_no_sources_is_an_empty_list() -> None:
    assert parse_sources(None) == []
    assert parse_sources([]) == []


def test_a_source_mounts_under_sources_by_default() -> None:
    (source,) = parse_sources(
        [{"kind": "git", "repository": "playbooks", "ref": "v1", "path": "./site//"}]
    )
    assert source == GitSource("playbooks", "v1", "site", "/sources/playbooks")


@pytest.mark.parametrize(
    ("value", "fragment"),
    [
        ("x", "must be a list"),
        (["x"], "must be an object"),
        ([{"kind": "s3", "repository": "a"}], "unsupported source kind"),
        ([{"kind": "git"}], "needs a repository"),
        ([{"kind": "git", "repository": "a", "ref": "{{ params.ref }}"}], "templates"),
        ([{"kind": "git", "repository": "a", "path": "../x"}], "'..'"),
        ([{"kind": "git", "repository": "a", "mount": "rel"}], "absolute path"),
        ([{"kind": "git", "repository": "a", "mount": "/"}], "mounted at /"),
        ([{"kind": "git", "repository": "org/a"}], "mount"),
        (
            [
                {"kind": "git", "repository": "a", "mount": "/src"},
                {"kind": "git", "repository": "b", "mount": "/src/b"},
            ],
            "overlap",
        ),
    ],
)
def test_unusable_sources_are_refused(value: Any, fragment: str) -> None:
    with pytest.raises(SourceError, match=fragment):
        parse_sources(value)


def test_paths_resolve_only_inside_a_mount() -> None:
    sources = parse_sources([{"kind": "git", "repository": "pb"}])
    assert resolve_under_sources("/sources/pb/./site.yml", sources) == "/sources/pb/site.yml"
    assert resolve_under_sources("/sources/pb", sources) == "/sources/pb"
    assert resolve_under_sources("/sources/pbx/site.yml", sources) is None
    assert resolve_under_sources("/sources/pb/../other/x", sources) is None
    assert resolve_under_sources("site.yml", sources) is None


# ── stage_sources ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_sources_are_staged_read_only_at_their_mounts(tmp_path: Path) -> None:
    services = _SourceServices({("pb", "", "site"): {"site.yml": "- hosts: all\n"}})
    staging = tmp_path / "staging"
    staged = await stage_sources(
        services,
        RUN_ID,
        parse_sources([{"kind": "git", "repository": "pb", "path": "site"}]),
        staging,
    )

    playbook = staging / "sources" / "pb" / "site.yml"
    assert playbook.read_text() == "- hosts: all\n"
    assert playbook.stat().st_mode & 0o222 == 0
    assert (staging / "sources" / "pb").stat().st_mode & 0o222 == 0
    assert staged[0].as_output() == {
        "repository": "pb",
        "ref": "main",
        "path": "site",
        "mount": "/sources/pb",
        "commit_sha": "0" * 40,
        "file_count": 1,
        "size_bytes": 10,
    }

    remove_staging(staging)
    assert not staging.exists()


@pytest.mark.asyncio
async def test_a_dangling_link_in_a_source_is_kept(tmp_path: Path) -> None:
    services = _SourceServices(
        {("pb", "", ""): {"site.yml": "x\n", "later.cfg": "-> generated/later.cfg"}}
    )
    staging = tmp_path / "staging"
    await stage_sources(
        services, RUN_ID, parse_sources([{"kind": "git", "repository": "pb"}]), staging
    )

    link = staging / "sources" / "pb" / "later.cfg"
    assert link.is_symlink() and not link.exists()
    assert (staging / "sources" / "pb" / "site.yml").stat().st_mode & 0o222 == 0
    remove_staging(staging)
    assert not staging.exists()


@pytest.mark.asyncio
async def test_a_source_the_run_did_not_pin_is_refused(tmp_path: Path) -> None:
    services = _SourceServices({("pb", "", ""): {"a": "1"}})
    with pytest.raises(SourceError, match="not pinned"):
        await stage_sources(
            services, RUN_ID, parse_sources([{"kind": "git", "repository": "other"}]), tmp_path
        )
    assert services.downloads == []


@pytest.mark.asyncio
async def test_an_older_platform_is_named_as_the_cause(tmp_path: Path) -> None:
    with pytest.raises(SourceError, match="upgrade the platform"):
        await stage_sources(
            object(), RUN_ID, parse_sources([{"kind": "git", "repository": "pb"}]), tmp_path
        )


# ── container.run ────────────────────────────────────────────────────────────


class _RunServices(_FakeServices, _SourceServices):
    def __init__(self, archives: dict[tuple[str, str, str], dict[str, str]]) -> None:
        _FakeServices.__init__(self)
        _SourceServices.__init__(self, archives)


@pytest.mark.asyncio
async def test_container_run_copies_sources_in_and_reports_the_commit(monkeypatch) -> None:
    state = _install_docker(monkeypatch)
    staged_dirs: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        staged_dirs.append(path)
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    services = _RunServices({("pb", "", ""): {"site.yml": "x\n"}})
    config = {
        "image": "alpine:3.20",
        "sources": [
            {"kind": "git", "repository": "pb"},
            {"kind": "git", "repository": "pb", "mount": "/opt/playbooks"},
        ],
    }

    result = await RunContainerHandler().execute(_run_ctx(config, services))

    assert result.success is True, result.error
    (entries,) = state["stdin_tars"]
    # Only each mount's own tree: no "opt", "sources" or "." entry, so docker
    # leaves the image's folders above a mount, and /, as they are.
    assert set(entries) == {
        (f"{_CONTAINER}:/", name)
        for name in (
            "sources/pb",
            "sources/pb/site.yml",
            "opt/playbooks",
            "opt/playbooks/site.yml",
        )
    }
    assert all(mode & 0o222 == 0 for mode in entries.values())
    # The staging folders are gone, read-only files and all.
    assert not any(os.path.exists(path) for path in staged_dirs if "hegemony-sources-" in path)
    assert result.output["sources"][0]["commit_sha"] == "0" * 40


@pytest.mark.asyncio
@pytest.mark.parametrize("mount", ["/workspace/pb", "/hegemony/out", "/hegemony", "/run"])
async def test_container_run_refuses_a_source_over_a_step_folder(monkeypatch, mount) -> None:
    _install_docker(monkeypatch)
    services = _RunServices({("pb", "", ""): {"a": "1"}})
    config = {
        "image": "alpine:3.20",
        "sources": [{"kind": "git", "repository": "pb", "mount": mount}],
    }

    result = await RunContainerHandler().execute(_run_ctx(config, services))

    assert result.success is False
    assert "overlaps the step's own path" in (result.error or "")
    assert services.downloads == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mount", ["/opt/tool", "/results"])
async def test_a_source_cannot_cover_what_the_job_stages_or_collects(monkeypatch, mount) -> None:
    """A tool step's generated scripts and the folders it reads back stay its own."""
    _install_docker(monkeypatch)
    services = _RunServices({("pb", "", ""): {"a": "1"}})
    job = ContainerJob(
        config={
            "image": "alpine:3.20",
            "sources": [{"kind": "git", "repository": "pb", "mount": mount}],
        },
        files=[StagedFile(path="/opt/tool/run.sh", content="true\n")],
        collect=["/results/out"],
    )

    result = await RunContainerHandler().run_job(_run_ctx({}, services), job)

    assert isinstance(result, HandlerResult) and result.success is False
    assert "overlaps the step's own path" in (result.error or "")


def test_container_run_validates_sources() -> None:
    errors = RunContainerHandler().validate_config(
        {"image": "alpine:3.20", "sources": [{"kind": "git"}]}
    )
    assert any("'sources'" in error for error in errors), errors


# ── container.build ──────────────────────────────────────────────────────────


class _BuildServices(_Services, _SourceServices):
    def __init__(self, docker_bin: str, config_dir: str, archives) -> None:
        _Services.__init__(self, docker_bin, config_dir, build=_target(), attachments=[])
        _SourceServices.__init__(self, archives)


@pytest.mark.asyncio
async def test_a_build_takes_its_context_from_a_git_source(fake_docker) -> None:  # noqa: F811
    services = _BuildServices(
        fake_docker["bin"],
        fake_docker["config_dir"],
        {
            ("images", "", ""): {
                "tool/Dockerfile": "FROM alpine\n",
                "tool/app/main.py": "print(1)\n",
                "other/Dockerfile": "FROM busybox\n",
            }
        },
    )
    config = {
        "image": "tools/x",
        "context_dir": "tool",
        "sources": [{"kind": "git", "repository": "images"}],
    }

    result = await BuildImageHandler().execute(_build_ctx(config, services, []))

    assert result.success, result.error
    assert set(_builds(fake_docker)[0]["files"]) == {"Dockerfile", os.path.join("app", "main.py")}


@pytest.mark.asyncio
async def test_a_build_names_a_dockerfile_missing_from_the_source(fake_docker) -> None:  # noqa: F811
    services = _BuildServices(
        fake_docker["bin"], fake_docker["config_dir"], {("images", "", ""): {"README": "x"}}
    )
    config = {"image": "tools/x", "sources": [{"kind": "git", "repository": "images"}]}

    result = await BuildImageHandler().execute(_build_ctx(config, services, []))

    assert not result.success
    assert "not in Git source images" in (result.error or "")


def test_a_build_takes_one_source() -> None:
    sources = [
        {"kind": "git", "repository": "a"},
        {"kind": "git", "repository": "b"},
    ]
    errors = BuildImageHandler().validate_config({"image": "tools/x", "sources": sources})
    assert any("one source" in error for error in errors), errors


# ── tool steps ───────────────────────────────────────────────────────────────

_PB = [{"kind": "git", "repository": "pb"}]


def test_a_playbook_may_live_in_a_source() -> None:
    handler = AnsiblePlaybookHandler()
    assert handler.validate_config({"playbook": "/sources/pb/site.yml", "sources": _PB}) == []
    errors = handler.validate_config({"playbook": "/sources/pb/site.yml"})
    assert any("relative path" in error for error in errors), errors
    errors = handler.validate_config({"playbook": "/etc/site.yml", "sources": _PB})
    assert any("relative path" in error for error in errors), errors


def test_a_tf_configuration_may_live_in_a_source() -> None:
    handler = TfPlanHandler()
    config = {
        "state_name": "core",
        "source_dir": "/sources/pb/core",
        "var_files": ["/sources/pb/prod.tfvars"],
    }
    assert handler.validate_config({**config, "sources": _PB}) == []
    assert handler.validate_config(config) != []


def test_the_tf_working_copy_is_writable() -> None:
    script = build_plan_script(
        TfPlanConfig.model_validate({"source_dir": "/sources/pb/core"}),
        workdir="/shared/tf/plan",
        has_vars=False,
        has_secret_vars=False,
    )
    assert "cp -R /sources/pb/core/. /shared/tf/plan/" in script
    assert script.index("chmod -R u+w /shared/tf/plan") > script.index("cp -R")


def test_read_only_staging_strips_write_bits(tmp_path: Path) -> None:
    # remove_staging copes with folders a test or a crash left read-only.
    folder = tmp_path / "s" / "a"
    folder.mkdir(parents=True)
    (folder / "f").write_text("x")
    os.chmod(folder / "f", stat.S_IRUSR)
    os.chmod(folder, stat.S_IRUSR | stat.S_IXUSR)
    remove_staging(tmp_path / "s")
    assert not (tmp_path / "s").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("folder", "mount"),
    [("/srv/./pb", "/srv/pb"), ("//srv/pb", "/srv/pb"), ("/", "/srv/pb")],
)
async def test_the_steps_own_paths_are_compared_in_canonical_form(
    monkeypatch, folder, mount
) -> None:
    _install_docker(monkeypatch)
    services = _RunServices({("pb", "", ""): {"a": "1"}})
    config = {
        "image": "alpine:3.20",
        "sources": [{"kind": "git", "repository": "pb", "mount": mount}],
    }
    job = ContainerJob(config=config, collect=[folder])

    result = await RunContainerHandler().run_job(_run_ctx({}, services), job)

    assert isinstance(result, HandlerResult) and result.success is False
    assert "overlaps the step's own path" in (result.error or "")


@pytest.mark.asyncio
async def test_a_build_context_keeps_a_link_that_points_nowhere(
    fake_docker,  # noqa: F811
    tmp_path: Path,
) -> None:
    services = _BuildServices(
        fake_docker["bin"],
        fake_docker["config_dir"],
        {("images", "", ""): {"Dockerfile": "FROM alpine\n", "cache": "-> missing"}},
    )
    context = tmp_path / "context"
    context.mkdir()

    staged = await BuildImageHandler()._stage_source_context(
        _build_ctx({}, services, []),
        str(context),
        "",
        "Dockerfile",
        [{"kind": "git", "repository": "images"}],
    )

    assert staged == 2
    assert os.readlink(context / "cache") == "missing"


def test_a_repository_named_dot_needs_its_own_mount() -> None:
    with pytest.raises(SourceError, match="explicit mount"):
        parse_sources([{"kind": "git", "repository": "."}])


@pytest.mark.asyncio
async def test_a_pinned_path_matches_however_it_was_spelled(tmp_path: Path) -> None:
    services = _SourceServices({("pb", "", "/ansible/./site/"): {"a": "1"}})
    sources = parse_sources([{"kind": "git", "repository": "pb", "path": "ansible/site"}])

    staged = await stage_sources(services, RUN_ID, sources, tmp_path / "s")

    assert staged[0].path == "ansible/site"
    remove_staging(tmp_path / "s")


@pytest.mark.asyncio
async def test_a_python_without_extraction_filters_refuses_to_unpack(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delattr(tarfile, "data_filter")
    services = _SourceServices({("pb", "", ""): {"a": "1"}})
    with pytest.raises(SourceError, match="3.11.4"):
        await stage_sources(services, RUN_ID, parse_sources(_PB), tmp_path)
    assert services.downloads == []


@pytest.mark.asyncio
async def test_folders_above_a_mount_stay_writable(tmp_path: Path) -> None:
    services = _SourceServices({("pb", "", ""): {"a": "1"}})
    sources = parse_sources([{"kind": "git", "repository": "pb", "mount": "/opt/pb"}])

    await stage_sources(services, RUN_ID, sources, tmp_path / "s")

    assert (tmp_path / "s" / "opt").stat().st_mode & stat.S_IWUSR
    assert (tmp_path / "s" / "opt" / "pb").stat().st_mode & 0o222 == 0
    remove_staging(tmp_path / "s")


def test_a_git_build_names_its_source_in_the_log_and_evidence() -> None:
    from hegemony_steps_container.build import _context_description

    sources = [{"kind": "git", "repository": "images", "ref": "v2", "path": "docker"}]
    assert _context_description(sources, "tool") == "Git source images@v2:docker/tool"
    assert _context_description(None, "tool") == "attachments/tool"


@pytest.mark.asyncio
async def test_a_build_refuses_a_dockerfile_linking_out_of_the_context(
    fake_docker,  # noqa: F811
    tmp_path: Path,
) -> None:
    services = _BuildServices(
        fake_docker["bin"],
        fake_docker["config_dir"],
        {("images", "", ""): {"tool/Dockerfile": "-> ../secrets", "secrets": "x"}},
    )
    context = tmp_path / "context"
    context.mkdir()
    # What the link reaches once the context is copied: a worker file.
    (tmp_path / "secrets").write_text("token")

    with pytest.raises(Exception, match="links outside the build context"):
        await BuildImageHandler()._stage_source_context(
            _build_ctx({}, services, []),
            str(context),
            "tool",
            "Dockerfile",
            [{"kind": "git", "repository": "images"}],
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("config", "shared", "mount"),
    [
        ({}, True, "/shared/pb"),
        ({"shared_path": "/state"}, True, "/state"),
        ({"extra_mounts": ["/srv/host:/data:ro"]}, False, "/data/pb"),
        ({"attach_docker_socket": True}, False, "/var/run"),
    ],
)
async def test_a_source_cannot_cover_a_mounted_folder(monkeypatch, config, shared, mount) -> None:
    _install_docker(monkeypatch)
    services = _RunServices({("pb", "", ""): {"a": "1"}})
    ctx = _run_ctx({}, services)
    ctx = dataclasses.replace(ctx, shared_workspace=shared)
    job = ContainerJob(
        config={
            "image": "alpine:3.20",
            "sources": [{"kind": "git", "repository": "pb", "mount": mount}],
            **config,
        }
    )

    result = await RunContainerHandler().run_job(ctx, job)

    assert isinstance(result, HandlerResult) and result.success is False
    assert "overlaps the step's own path" in (result.error or "")


@pytest.mark.parametrize(
    "config",
    [
        "hegemony_steps_container.run:RunContainerConfig",
        "hegemony_steps_container.build:BuildImageConfig",
        "hegemony_steps_ansible.playbook:AnsiblePlaybookConfig",
        "hegemony_steps_tf.plan:TfPlanConfig",
        "hegemony_steps_tf.apply:TfApplyConfig",
    ],
)
def test_sources_field_asks_for_the_git_sources_picker(config: str) -> None:
    # The flow editor renders a list of objects as a text box unless the field
    # names its widget; the platform's picker answers to "git-sources".
    import importlib

    module, name = config.split(":")
    model = getattr(importlib.import_module(module), name)
    prop = model.model_json_schema()["properties"]["sources"]
    assert prop["x_widget"] == "git-sources"


# ── File-repository sources ──────────────────────────────────────────────────


@dataclasses.dataclass
class _Link:
    path: str
    url: str
    sha256: str
    size_bytes: int
    expires_at: str


@dataclasses.dataclass
class _Links:
    links: list[_Link]
    extra_hosts: dict[str, str]


class _FileSourceServices(_SourceServices):
    """A platform that also pins file-repository sources and issues links for them."""

    def __init__(self) -> None:
        super().__init__({("pb", "", ""): {"site.yml": "x\n"}})
        self.records += [
            {
                "id": "src-copy",
                "kind": "file",
                "repository": "fw",
                "ref": "",
                "path": "ios",
                "resolved_ref": "",
                "commit_sha": "",
                "file_count": 1,
                "size_bytes": 10,
                "archived": True,
                "files": [{"id": "f-1", "path": "a.bin", "size_bytes": 3, "sha256": "aa"}],
            },
            {
                "id": "src-link",
                "kind": "file",
                "repository": "fw",
                "ref": "",
                "path": "big",
                "resolved_ref": "",
                "commit_sha": "",
                "file_count": 1,
                "size_bytes": 4_000_000_000,
                "archived": False,
                "files": [
                    {"id": "f-2", "path": "c9k.bin", "size_bytes": 4_000_000_000, "sha256": "bb"}
                ],
            },
        ]
        self.archives["src-copy"] = _tar({"a.bin": "aaa"})
        self.link_events: list[str] = []
        self.on_revoke = lambda: None

    def open_source_links(self, files: list[dict], *, ttl_seconds: int = 3600):
        services = self

        class _Context:
            async def __aenter__(self):
                services.link_events.append(f"open {[f['id'] for f in files]} {ttl_seconds}")
                return _Links(
                    links=[
                        _Link(
                            path=f["path"],
                            url=f"http://10.0.0.5:8000/dl/tok-{f['id']}/{f['path']}",
                            sha256=f["sha256"],
                            size_bytes=f["size_bytes"],
                            expires_at="2026-12-13T13:00:00+00:00",
                        )
                        for f in files
                    ],
                    extra_hosts={"api": "10.0.0.5"},
                )

            async def __aexit__(self, *exc):
                services.on_revoke()
                services.link_events.append("revoke")

        return _Context()


def test_a_file_source_has_no_ref_and_is_copied_unless_linked() -> None:
    copied, linked = parse_sources(
        [
            {"kind": "file", "repository": "fw", "path": "ios"},
            {"kind": "file", "repository": "fw", "path": "big", "delivery": "link", "mount": "/fw"},
        ]
    )

    assert copied == GitSource("fw", "", "ios", "/sources/fw", kind="file", delivery="copy")
    assert (linked.mount, linked.linked, copied.linked) == ("/fw", True, False)


@pytest.mark.parametrize(
    ("value", "fragment"),
    [
        ([{"kind": "file", "repository": "fw", "ref": "main"}], "has no ref"),
        ([{"kind": "file", "repository": "fw", "delivery": "push"}], "copy' or 'link"),
        ([{"kind": "git", "repository": "pb", "delivery": "link"}], "only a file source"),
        ([{"kind": "file"}], "file source needs a repository"),
    ],
)
def test_unusable_file_sources_are_refused(value: Any, fragment: str) -> None:
    with pytest.raises(SourceError, match=fragment):
        parse_sources(value)


@pytest.mark.asyncio
async def test_a_copied_file_source_is_staged_like_a_git_one(tmp_path: Path) -> None:
    services = _FileSourceServices()
    sources = parse_sources(
        [
            {"kind": "file", "repository": "fw", "path": "ios"},
            # A Git repository of the same name is another source.
            {"kind": "git", "repository": "pb"},
            {"kind": "file", "repository": "fw", "path": "big", "delivery": "link", "mount": "/x"},
        ]
    )

    staged = await stage_sources(services, RUN_ID, sources, tmp_path)

    # The linked source is not downloaded: it has no archive.
    assert services.downloads == ["src-copy", "src-0"]
    assert (tmp_path / "sources/fw/a.bin").read_text() == "aaa"
    assert staged[0].as_output() == {
        "repository": "fw",
        "ref": "",
        "path": "ios",
        "mount": "/sources/fw",
        "commit_sha": "",
        "file_count": 1,
        "size_bytes": 10,
        "kind": "file",
        "delivery": "copy",
    }


@pytest.mark.asyncio
async def test_a_linked_source_lists_its_links_while_the_context_is_open(tmp_path: Path) -> None:
    services = _FileSourceServices()
    sources = parse_sources(
        [{"kind": "file", "repository": "fw", "path": "big", "delivery": "link"}]
    )

    async with open_source_links(services, RUN_ID, sources, tmp_path, ttl_seconds=900) as linked:
        listing = json.loads((tmp_path / "sources/fw" / LINKS_FILE).read_text())
        assert listing == {
            "files": [
                {
                    "path": "c9k.bin",
                    "url": "http://10.0.0.5:8000/dl/tok-f-2/c9k.bin",
                    "sha256": "bb",
                    "size_bytes": 4_000_000_000,
                    "expires_at": "2026-12-13T13:00:00+00:00",
                }
            ]
        }
        assert os.stat(tmp_path / "sources/fw" / LINKS_FILE).st_mode & 0o222 == 0
        assert linked.extra_hosts == {"api": "10.0.0.5"}
        assert linked.sources[0].delivery == "link"
        assert services.link_events == ["open ['f-2'] 900"]

    assert services.link_events[-1] == "revoke"
    remove_staging(tmp_path)


@pytest.mark.asyncio
async def test_links_need_a_platform_that_can_issue_them(tmp_path: Path) -> None:
    sources = parse_sources([{"kind": "file", "repository": "fw", "delivery": "link"}])

    with pytest.raises(SourceError, match="upgrade the platform"):
        async with open_source_links(_SourceServices({}), RUN_ID, sources, tmp_path):
            pass


class _RunFileServices(_FakeServices, _FileSourceServices):
    def __init__(self) -> None:
        _FakeServices.__init__(self)
        _FileSourceServices.__init__(self)


@pytest.mark.asyncio
async def test_container_run_gets_its_links_and_they_end_after_the_container(monkeypatch) -> None:
    state = _install_docker(monkeypatch)
    services = _RunFileServices()
    removals_before_revoke: list[int] = []
    services.on_revoke = lambda: removals_before_revoke.append(
        sum(1 for call in state["calls"] if "rm" in call and "-f" in call)
    )
    config = {
        "image": "alpine:3.20",
        "sources": [
            {"kind": "file", "repository": "fw", "path": "ios"},
            {"kind": "file", "repository": "fw", "path": "big", "delivery": "link", "mount": "/fw"},
        ],
    }

    result = await RunContainerHandler().execute(_run_ctx(config, services))

    assert result.success is True, result.error
    (entries,) = state["stdin_tars"]
    assert {name for _dest, name in entries} == {
        "sources/fw",
        "sources/fw/a.bin",
        "fw",
        "fw/links.json",
    }
    create = next(call for call in state["calls"] if "create" in call)
    assert "--add-host" in create and "api:10.0.0.5" in create
    # Revoked once the container is removed, not before.
    assert services.link_events[-1] == "revoke"
    assert removals_before_revoke and removals_before_revoke[0] >= 1
    assert [s.get("delivery") for s in result.output["sources"]] == ["copy", "link"]


@pytest.mark.asyncio
async def test_a_step_cancelled_while_its_container_is_removed_still_revokes_its_links(
    monkeypatch,
) -> None:
    _install_docker(monkeypatch)

    async def _cancelled_removal(self, *args, **kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(RunContainerHandler, "_force_remove_container", _cancelled_removal)
    services = _RunFileServices()
    config = {
        "image": "alpine:3.20",
        "sources": [
            {"kind": "file", "repository": "fw", "path": "big", "delivery": "link", "mount": "/fw"},
        ],
    }

    with pytest.raises(asyncio.CancelledError):
        await RunContainerHandler().execute(_run_ctx(config, services))

    assert services.link_events[-1] == "revoke"


def test_a_build_context_cannot_be_linked() -> None:
    errors = BuildImageHandler().validate_config(
        {
            "image": "tools/x",
            "sources": [{"kind": "file", "repository": "fw", "delivery": "link"}],
        }
    )
    assert any("copied, not linked" in error for error in errors)
