# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The public container runner and the step I/O contract.

Tool handlers reuse container.run's execution through
``hegemony_steps_container.runner``: a job's files are staged in the same
``docker cp`` as the container roots, its collect paths are copied back out
after exit, and the Docker label names the handler that launched it.
container.run itself gains the step I/O contract (context.json in,
out/output.json → ``output.data``) and secrets staged as files.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest

from hegemony_step_sdk import ContainerRuntime, HandlerContext, HandlerResult, HandlerServices
from hegemony_step_sdk.docs import load_docs_bundle
from hegemony_steps_container.pull_progress import EnginePullUnsupported
from hegemony_steps_container.run import (
    MAX_OUTPUT_DATA_BYTES,
    RunContainerHandler,
    _stage_writable_container_dir,
)
from hegemony_steps_container.runner import (
    COLLECT_GRACE_SECONDS,
    CONTEXT_PATH,
    OUTPUT_DIR,
    ContainerJob,
    ContainerJobResult,
    StagedFile,
    container_config_from,
    deadline_shell_lines,
    is_bare_secret_ref,
    resolve_secret_values,
    run_container_job,
    secret_map_errors,
)


class _FakeServices:
    def __init__(self, secrets: dict[str, str] | None = None) -> None:
        self.secrets = secrets or {}
        self.resolved: list[str] = []
        self.step_output_fetches = 0

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=False,
            shared_workspace_root="",
            shared_workspace_volume="",
            docker_host="tcp://dind:2375",
        )

    async def fetch_run_attachments(self, run_id: str) -> list[dict]:
        return []

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, dict[str, Any]]:
        # Counted rather than raised: run_job treats step outputs as best-effort
        # context and would swallow an exception.
        self.step_output_fetches += 1
        return {"upstream": {"success": True, "output": {"k": "v"}}}

    async def fetch_run_artifacts(self, run_id: str) -> list[dict]:
        return []

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        assert ref is not None
        self.resolved.append(ref)
        for key, value in self.secrets.items():
            if key in ref:
                return value
        return None


def _ctx(config: dict[str, Any], services: _FakeServices | None = None) -> HandlerContext:
    return HandlerContext(
        run_id="run-12345678",
        flow_id="flow-1",
        step_run_id="step-12345678",
        step_id="step-1",
        flow_name="Flow",
        run_name="Run",
        config=config,
        params={"service": "telemetry"},
        tags={"phase": "VERIFY"},
        services=cast(HandlerServices, services or _FakeServices()),
    )


def _install_docker(
    monkeypatch,
    *,
    out_files: dict[str, bytes] | None = None,
    out_links: dict[str, str] | None = None,
    collect_returncode: int = 0,
    exit_code: int = 0,
    repo_digests: list[str] | None = None,
) -> dict[str, Any]:
    """Fake the docker CLI: record staged roots, serve collected files.

    ``state["roots"]`` maps each staged file to ``(content, mode)`` and
    ``state["dirs"]`` each staged directory to its mode. ``out_links`` adds
    symlinks (name -> target) to the collected copy, as ``docker cp`` would
    preserve them; ``collect_returncode`` makes the copy-out fail.
    ``repo_digests`` is the pulled image's RepoDigests (none by default).
    """
    state: dict[str, Any] = {"roots": {}, "dirs": {}, "calls": [], "collect_sources": []}
    monkeypatch.setattr(
        "hegemony_steps_container.run.stream_pull",
        AsyncMock(side_effect=EnginePullUnsupported("disabled in tests")),
    )

    def fake_run(cmd, *args, **kwargs):
        state["calls"].append(list(cmd))
        if cmd[1:2] == ["info"]:
            # A classic-store daemon: its image ID is the configuration digest.
            return SimpleNamespace(returncode=0, stdout="overlay2|[]\n", stderr="")
        if cmd[1:3] == ["image", "inspect"] and "{{json .RepoDigests}}" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps(repo_digests or []), stderr="")
        if len(cmd) >= 4 and cmd[1] == "cp":
            src, dest = cmd[2], cmd[3]
            if src == "-":
                # A tar stream on stdin: record its entries and their modes.
                with tarfile.open(fileobj=kwargs["stdin"]) as tar:
                    state.setdefault("stdin_tars", []).append(
                        {(dest, m.name): m.mode for m in tar.getmembers()}
                    )
            elif dest.endswith(":/"):
                root = src[: -len("/.")]
                state["roots_staging"] = root
                state["roots_staging_parent_mode"] = os.stat(os.path.dirname(root)).st_mode & 0o777
                state["roots_staging_mode"] = os.stat(root).st_mode & 0o777
                for walk_root, dirs, files in os.walk(root):
                    for name in dirs:
                        path = os.path.join(walk_root, name)
                        rel = "/" + os.path.relpath(path, root).replace(os.sep, "/")
                        state["dirs"][rel] = os.stat(path).st_mode & 0o777
                    for name in files:
                        path = os.path.join(walk_root, name)
                        rel = "/" + os.path.relpath(path, root).replace(os.sep, "/")
                        with open(path, "rb") as fh:
                            state["roots"][rel] = (fh.read(), os.stat(path).st_mode & 0o777)
            elif src.endswith(f":{OUTPUT_DIR}/."):
                state["collect_sources"].append(src)
                state["collect_timeout"] = kwargs.get("timeout")
                if collect_returncode:
                    return SimpleNamespace(
                        returncode=collect_returncode, stdout="", stderr="daemon hiccup"
                    )
                for rel, data in (out_files or {}).items():
                    target = os.path.join(dest, rel)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as fh:
                        fh.write(data)
                for rel, link_target in (out_links or {}).items():
                    os.symlink(link_target, os.path.join(dest, rel))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)

    async def fake_exec(*argv, **kwargs):
        proc = AsyncMock()
        proc.stdout = AsyncMock()
        proc.stdout.read = AsyncMock(side_effect=[b"hello\n", b""])
        proc.stderr = AsyncMock()
        proc.stderr.read = AsyncMock(return_value=b"")
        proc.wait = AsyncMock(return_value=exit_code)
        proc.returncode = exit_code
        proc.kill = AsyncMock()
        return proc

    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
    return state


def _create_args(state: dict[str, Any]) -> list[str]:
    return next(call for call in state["calls"] if call[1] == "create")


@pytest.mark.asyncio
async def test_container_run_stages_the_context_file(monkeypatch):
    state = _install_docker(monkeypatch)
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20"}))

    assert result.success is True
    content, _mode = state["roots"][CONTEXT_PATH]
    context = json.loads(content)
    assert context["run_id"] == "run-12345678"
    assert context["step_id"] == "step-1"
    # Flow inputs stay out: the run's params carry every input (secret
    # templates resolved to plaintext) and none of the defaults.
    assert "inputs" not in context
    assert "telemetry" not in content.decode()
    assert context["tags"] == {"phase": "VERIFY"}
    # The output directory exists even when the step writes nothing into it.
    assert state["collect_sources"] == ["hegemony-run-1234-step-123-a1:/hegemony/out/."]


@pytest.mark.asyncio
@pytest.mark.parametrize("working_dir", ["", "   ", None])
async def test_a_blank_working_dir_is_the_default_one(monkeypatch, working_dir):
    """The editor sends "" for an unset working directory: the container starts in
    /workspace, and that directory is created like any other root."""
    state = _install_docker(monkeypatch)
    result = await RunContainerHandler().execute(
        _ctx({"image": "alpine:3.20", "working_dir": working_dir})
    )

    assert result.success is True, result.error
    create = _create_args(state)
    assert create[create.index("-w") + 1] == "/workspace"
    assert "/workspace" in state["dirs"]


class _SharedServices(_FakeServices):
    def __init__(self, root: str) -> None:
        super().__init__()
        self.root = root

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=True,
            shared_workspace_root=self.root,
            shared_workspace_volume="hegemony-shared",
            docker_host="tcp://dind:2375",
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("read_only", "shared", "staged"),
    [(True, True, False), ("false", True, True), (True, False, True)],
)
async def test_a_read_only_shared_working_dir_is_not_staged(
    monkeypatch, tmp_path, read_only, shared, staged
):
    """docker cp cannot write under a read-only shared workspace: a working
    directory there (the plan's folder, say) is left to the mount. Without a
    shared mount the folder is staged as usual."""
    state = _install_docker(monkeypatch)
    config = {
        "image": "alpine:3.20",
        "working_dir": "/shared/tf/plan",
        "shared_read_only": read_only,
    }
    ctx = _ctx(config, _SharedServices(str(tmp_path)))
    ctx.shared_workspace = shared
    result = await RunContainerHandler().execute(ctx)

    assert result.success is True, result.error
    assert ("/shared/tf/plan" in state["dirs"]) is staged
    assert "/workspace" not in state["dirs"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("config", "harvest_dir", "parent"),
    [
        ({}, "/artifacts/new", "/artifacts"),
        ({"artifacts_path": "/in"}, "/in/new", "/in"),
        ({"new_artifacts_path": "/out/files"}, "/out/files", "/out"),
    ],
)
async def test_the_harvest_dir_is_writable_by_the_images_user(
    monkeypatch, config, harvest_dir, parent
):
    """docker cp replaces the owner and mode of the directories the image has (root,
    or the worker's own user, owns them then): an image that runs as its own user
    must still be able to write the files to harvest."""
    state = _install_docker(monkeypatch)
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20", **config}))

    assert result.success is True, result.error
    assert state["dirs"][harvest_dir] == 0o777
    # Only the folders the step writes into are opened up; the others keep the
    # worker's umask (0755 at 022, 0775 at 002), never writable by others.
    assert state["roots_staging_mode"] == 0o755
    assert state["dirs"][parent] & 0o002 == 0
    assert state["dirs"]["/workspace"] & 0o002 == 0


def test_a_writable_dir_never_opens_up_the_container_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    for container_path in ("/", "  ", ""):
        _stage_writable_container_dir(str(root), container_path)
    assert os.stat(root).st_mode & 0o777 == 0o755
    assert not any(root.iterdir())


@pytest.mark.asyncio
async def test_container_run_output_json_becomes_output_data(monkeypatch):
    _install_docker(monkeypatch, out_files={"output.json": b'{"vpc_id": "vpc-1", "n": 3}'})
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20"}))

    assert result.output["data"] == {"vpc_id": "vpc-1", "n": 3}
    assert result.output["stdout"] == "hello\n"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "problem"),
    [
        (b"[1, 2]", "must contain a JSON object"),
        (b"{not json", "not valid UTF-8 JSON"),
        (b'{"x": "' + b"a" * MAX_OUTPUT_DATA_BYTES + b'"}', "over the"),
    ],
)
async def test_container_run_rejected_output_json_is_reported(monkeypatch, payload, problem):
    _install_docker(monkeypatch, out_files={"output.json": payload})
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20"}))

    assert result.success is True
    assert "data" not in result.output
    notes = [e for e in result.evidence if e["name"] == "output_data_rejected_step-1"]
    assert len(notes) == 1
    assert problem in notes[0]["content_text"]


@pytest.mark.asyncio
async def test_container_run_secrets_are_files_not_environment(monkeypatch):
    services = _FakeServices(
        secrets={"db/password": "s3cr3t-value", "db/url": "postgres://app:pw@db/app"}
    )
    state = _install_docker(monkeypatch)
    config = {
        "image": "alpine:3.20",
        "secrets": {
            "db_password": "vault://orgs/acme/secrets/db/password",
            "db_url": "{{ secret('vault://orgs/acme/secrets/db/url') }}",
            "api_token": "literal-token",
        },
    }
    result = await RunContainerHandler().execute(_ctx(config, services))

    assert result.success is True
    assert state["roots"]["/run/secrets/db_password"][0] == b"s3cr3t-value"
    # A secret whose value looks like a reference is not resolved a second time.
    assert state["roots"]["/run/secrets/db_url"][0] == b"postgres://app:pw@db/app"
    assert state["roots"]["/run/secrets/api_token"][0] == b"literal-token"
    # Readable by an image that runs as another user than root (docker cp
    # stages files root-owned); tighten only deliberately.
    assert state["roots"]["/run/secrets/db_password"][1] == 0o644
    # On the worker they sit under a directory only the worker's user can
    # enter, while the tree's root (the container's /) stays 0755.
    assert state["roots_staging_parent_mode"] == 0o700
    assert state["roots_staging_mode"] == 0o755
    # Removed after the run.
    assert not os.path.exists(os.path.dirname(state["roots_staging"]))
    # Both reference forms go through the host (which registers the value for
    # redaction), each exactly once; a literal is used as written.
    assert services.resolved == [
        "{{ secret('vault://orgs/acme/secrets/db/password') }}",
        "{{ secret('vault://orgs/acme/secrets/db/url') }}",
    ]
    create = " ".join(_create_args(state))
    assert "s3cr3t-value" not in create
    assert "literal-token" not in create


def test_container_run_receives_its_secrets_unrendered():
    """The host leaves the field alone, so the handler sees what the author wrote."""
    assert RunContainerHandler.raw_config_keys == {"secrets"}


@pytest.mark.asyncio
async def test_container_run_unresolvable_secret_fails_before_docker(monkeypatch):
    state = _install_docker(monkeypatch)
    config = {"image": "alpine:3.20", "secrets": {"x": "vault://missing/key"}}
    result = await RunContainerHandler().execute(_ctx(config))

    assert result.success is False
    assert "resolved to an empty value" in (result.error or "")
    assert "scheme 'vault'" in (result.error or "")
    assert state["calls"] == []


@pytest.mark.asyncio
async def test_a_literal_url_secret_is_read_as_a_reference_and_says_so(monkeypatch):
    state = _install_docker(monkeypatch)
    config = {"image": "alpine:3.20", "secrets": {"hook": "https://hooks.example.com/T1/x"}}
    result = await RunContainerHandler().execute(_ctx(config))

    assert result.success is False
    error = result.error or ""
    assert "written as a secret reference (scheme 'https')" in error
    assert "store it in a secret backend" in error
    assert state["calls"] == []


@pytest.mark.asyncio
async def test_an_empty_template_secret_keeps_the_plain_error(monkeypatch):
    _install_docker(monkeypatch)
    config = {"image": "alpine:3.20", "secrets": {"x": "{{ secret('vault://missing/key') }}"}}
    result = await RunContainerHandler().execute(_ctx(config))

    assert result.success is False
    assert (result.error or "").endswith("secret 'x' resolved to an empty value")


def test_secret_map_validation():
    assert secret_map_errors("secrets", None) == []
    assert secret_map_errors("secrets", {"ok_name": "v"}) == []
    assert secret_map_errors("secrets", ["x"])
    assert secret_map_errors("secrets", {"../etc": "v"})
    assert secret_map_errors("secrets", {"name": ""})
    handler = RunContainerHandler()
    assert handler.validate_config({"image": "alpine:3.20", "secrets": {"a b": "v"}})


def test_bare_secret_ref_detection():
    assert is_bare_secret_ref("vault://orgs/acme/secrets/db/password")
    assert not is_bare_secret_ref("{{ secret('vault://x/y') }}")
    assert not is_bare_secret_ref("plain value")
    assert not is_bare_secret_ref("vault://x/y') }}{{ env('X')")


@pytest.mark.asyncio
async def test_resolve_secret_values_rejects_bad_names():
    with pytest.raises(ValueError, match="invalid secret name"):
        await resolve_secret_values(_ctx({}), {"bad name": "x"}, source="t")


@pytest.mark.asyncio
async def test_run_container_job_stages_files_and_collects(monkeypatch):
    state = _install_docker(
        monkeypatch,
        out_files={"results.json": b'{"ok": true}', "nested/more.txt": b"x"},
        exit_code=2,
    )
    job = ContainerJob(
        config=container_config_from(
            {"memory": "", "egress_mode": "deny-all", "env": {"A": "1"}},
            image="tool:1",
            command=["sh /hegemony/run.sh"],
            env={"TOOL": "yes"},
        ),
        files=[
            StagedFile(path="/hegemony/run.sh", content="echo run\n", mode=0o755),
            StagedFile(path="/hegemony/in/data.bin", content=b"\x00\x01"),
        ],
        collect=[OUTPUT_DIR],
        handler_id="tool.run",
    )
    services = _FakeServices()
    outcome = await run_container_job(_ctx({}, services), job)

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.exit_code == 2
    # A tool job mounts no upstream step outputs, so it does not fetch them.
    assert services.step_output_fetches == 0
    assert not any(path.startswith("/step_outputs") for path in state["roots"])
    assert outcome.collected == {
        "/hegemony/out/results.json": b'{"ok": true}',
        "/hegemony/out/nested/more.txt": b"x",
    }
    assert state["roots"]["/hegemony/run.sh"] == (b"echo run\n", 0o755)
    assert state["roots"]["/hegemony/in/data.bin"][0] == b"\x00\x01"
    # docker cp creates the collect root owned by root; results are written by
    # whatever user the image runs as (the ansible image runs as `runner`).
    assert state["dirs"][OUTPUT_DIR] == 0o777
    create = _create_args(state)
    assert "hegemony.handler_id=tool.run" in create
    assert create[create.index("--memory") + 1] == "1g"
    assert "A=1" in create and "TOOL=yes" in create
    assert outcome.evidence[0]["kind"] == "container_output"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("image", "repo_digests", "pinned"),
    [
        (
            "ghcr.io/x/tool:1",
            ["registry.example.com/x/tool@sha256:aaa", "ghcr.io/x/tool@sha256:bbb"],
            "ghcr.io/x/tool@sha256:bbb",
        ),
        # The daemon writes Docker Hub names short; the image keeps its spelling.
        (
            "docker.io/library/python:3.12",
            ["python@sha256:ccc"],
            "docker.io/library/python@sha256:ccc",
        ),
        ("python", ["python@sha256:ccc"], "python@sha256:ccc"),
        # The daemon lists no digest for the repository: none to report.
        ("tool:local", [], ""),
        # Already pinned: nothing to look up.
        ("ghcr.io/x/tool@sha256:ddd", [], "ghcr.io/x/tool@sha256:ddd"),
    ],
)
# ``pin_image`` is deprecated and changes nothing: every job runs by digest.
@pytest.mark.parametrize("pin_image", [False, True])
async def test_a_job_runs_and_reports_the_image_digest(
    monkeypatch, image, repo_digests, pinned, pin_image
):
    state = _install_docker(monkeypatch, repo_digests=repo_digests)
    job = ContainerJob(
        config=container_config_from({}, image=image, command=["true"]), pin_image=pin_image
    )
    outcome = await run_container_job(_ctx({}), job)

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.image_digest == pinned
    assert outcome.image == image
    # The container is created from the digest, which a later pull cannot move.
    assert (pinned or image) in _create_args(state)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        SimpleNamespace(returncode=0, stdout="120000000\n", stderr=""),
        SimpleNamespace(returncode=0, stdout="not json", stderr=""),
        SimpleNamespace(returncode=1, stdout="", stderr="No such image"),
    ],
)
async def test_a_digest_the_daemon_cannot_give_leaves_the_job_on_its_tag(monkeypatch, answer):
    state = _install_docker(monkeypatch)
    fake_run = subprocess.run

    def run(cmd, *args, **kwargs):
        if cmd[1:3] == ["image", "inspect"] and "{{json .RepoDigests}}" in cmd:
            return answer
        return fake_run(cmd, *args, **kwargs)

    monkeypatch.setattr("subprocess.run", run)
    events: list[tuple[str, dict[str, Any]]] = []

    async def record(message: str, device_id: str | None, attrs: dict[str, Any] | None) -> bool:
        events.append((message, dict(attrs or {})))
        return True

    ctx = _ctx({})
    ctx._emit_progress = record
    job = ContainerJob(config=container_config_from({}, image="ghcr.io/x/tool:1", command=["true"]))
    outcome = await run_container_job(ctx, job)

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.image_digest == ""
    assert "ghcr.io/x/tool:1" in _create_args(state)
    # The step's log says it runs by tag, and why that can be.
    [(message, attrs)] = [e for e in events if e[1].get("milestone") == "image_digest"]
    assert message.startswith("No registry digest for ghcr.io/x/tool:1: the container runs by tag")
    assert attrs["digest"] == ""


@pytest.mark.asyncio
async def test_without_a_digest_the_job_runs_by_the_image_id_it_checked(monkeypatch):
    """A tag can be pulled or retagged between the check and `docker create`.

    With no registry digest, the container is created from the image ID read
    after the pull, so the image that runs is the one checked and recorded.
    """
    state = _install_docker(monkeypatch)
    fake_run = subprocess.run
    image_id = "sha256:" + "7" * 64

    def run(cmd, *args, **kwargs):
        if cmd[1:3] == ["image", "inspect"] and any("{{.Id}}" in a for a in cmd):
            return SimpleNamespace(returncode=0, stdout=f"{image_id} linux/amd64\n", stderr="")
        return fake_run(cmd, *args, **kwargs)

    monkeypatch.setattr("subprocess.run", run)
    events: list[tuple[str, dict[str, Any]]] = []

    async def record(message: str, device_id: str | None, attrs: dict[str, Any] | None) -> bool:
        events.append((message, dict(attrs or {})))
        return True

    ctx = _ctx({})
    ctx._emit_progress = record
    job = ContainerJob(
        config=container_config_from({}, image="ghcr.io/x/tool:1", command=["true"]),
        expected_image_id=image_id,
    )
    outcome = await run_container_job(ctx, job)

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.image_digest == "" and outcome.image_id == image_id
    create = _create_args(state)
    assert image_id in create
    assert "ghcr.io/x/tool:1" not in create
    [(message, _attrs)] = [e for e in events if e[1].get("milestone") == "image_digest"]
    assert message.startswith(
        f"No registry digest for ghcr.io/x/tool:1: the container runs by its image ID {image_id}"
    )


@pytest.mark.asyncio
async def test_a_digest_reference_is_reported_without_a_lookup(monkeypatch):
    """`image@sha256:…` already names exact content: it is the digest, no inspect needed."""
    state = _install_docker(monkeypatch, repo_digests=["ghcr.io/x/tool@sha256:bbb"])
    pinned = "ghcr.io/x/tool@sha256:" + "d" * 64
    job = ContainerJob(config=container_config_from({}, image=pinned, command=["true"]))
    outcome = await run_container_job(_ctx({}), job)

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.image_digest == pinned
    assert outcome.image == pinned
    assert not any("{{json .RepoDigests}}" in call for call in state["calls"])
    assert pinned in _create_args(state)


@pytest.mark.asyncio
async def test_run_container_job_validates_the_job_config(monkeypatch):
    state = _install_docker(monkeypatch)
    outcome = await run_container_job(
        _ctx({}), ContainerJob(config={"image": "/etc/passwd"}, handler_id="tool.run")
    )
    assert isinstance(outcome, HandlerResult)
    assert outcome.success is False
    assert "Invalid image reference" in (outcome.error or "")
    assert state["calls"] == []


@pytest.mark.asyncio
async def test_run_container_job_rejects_relative_job_file(monkeypatch):
    _install_docker(monkeypatch)
    job = ContainerJob(
        config={"image": "alpine:3.20"},
        files=[StagedFile(path="relative/file", content="x")],
    )
    outcome = await run_container_job(_ctx({}), job)
    assert isinstance(outcome, HandlerResult)
    assert outcome.success is False
    assert "must be absolute" in (outcome.error or "")


def test_container_config_from_keeps_tool_wiring_over_user_env():
    config = container_config_from(
        {"env": {"TOOL": "user", "OTHER": "1"}, "cpus": "2", "privileged": True},
        image="tool:1",
        command=["x"],
        env={"TOOL": "tool"},
    )
    assert config["env"] == {"TOOL": "tool", "OTHER": "1"}
    assert config["cpus"] == "2"
    # Host-access options never pass through from a tool config.
    assert "privileged" not in config
    # Tool steps mount no upstream step outputs or artifacts.
    assert config["mounted_step_outputs"] == []
    assert config["mounted_artifacts"] == []


def _tool_job(*, files: list[StagedFile] | None = None) -> ContainerJob:
    return ContainerJob(
        config=container_config_from({}, image="tool:1", command=["true"]),
        files=files or [],
        collect=[OUTPUT_DIR],
        handler_id="tool.run",
    )


@pytest.mark.asyncio
async def test_collect_root_is_staged_writable_without_job_files(monkeypatch):
    state = _install_docker(monkeypatch)
    outcome = await run_container_job(_ctx({}), _tool_job())

    assert isinstance(outcome, ContainerJobResult)
    assert state["dirs"][OUTPUT_DIR] == 0o777


@pytest.mark.asyncio
async def test_collect_skips_symlinks_out_of_the_copy(monkeypatch, tmp_path):
    worker_secret = tmp_path / "worker_secret"
    worker_secret.write_text("worker-only")
    _install_docker(
        monkeypatch,
        out_files={"ok.json": b"{}"},
        out_links={"leak.json": str(worker_secret), "inner.json": "ok.json"},
    )
    outcome = await run_container_job(_ctx({}), _tool_job())

    assert isinstance(outcome, ContainerJobResult)
    # Neither a link out of the copy nor one inside it is followed.
    assert outcome.collected == {"/hegemony/out/ok.json": b"{}"}


@pytest.mark.asyncio
async def test_collect_survives_a_failed_docker_cp(monkeypatch):
    _install_docker(monkeypatch, out_files={"ok.json": b"{}"}, collect_returncode=1)
    outcome = await run_container_job(_ctx({}), _tool_job())

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.exit_code == 0
    assert outcome.collected == {}
    # The handler can tell "not copied" from "not written".
    assert outcome.collect_errors == {OUTPUT_DIR: "docker cp failed: daemon hiccup"}


@pytest.mark.asyncio
async def test_container_run_notes_results_it_could_not_collect(monkeypatch):
    _install_docker(monkeypatch, out_files={"output.json": b"{}"}, collect_returncode=1)
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20"}))

    assert result.success is True
    assert "data" not in result.output
    [note] = [e for e in result.evidence if e["name"] == "output_not_collected_step-1"]
    assert f"{OUTPUT_DIR}: docker cp failed: daemon hiccup" in note["content_text"]


@pytest.mark.asyncio
async def test_collect_gets_a_grace_period_past_the_step_deadline(monkeypatch):
    state = _install_docker(monkeypatch)
    # The container exits with (almost) no time left of a 1 s step timeout.
    job = _tool_job()
    job.config["timeout_seconds"] = 1
    outcome = await run_container_job(_ctx({}), job)

    assert isinstance(outcome, ContainerJobResult)
    assert state["collect_timeout"] >= COLLECT_GRACE_SECONDS


@pytest.mark.asyncio
async def test_collect_enforces_the_byte_budget(monkeypatch):
    monkeypatch.setattr("hegemony_steps_container.run.MAX_COLLECTED_BYTES", 100)
    _install_docker(monkeypatch, out_files={"big.bin": b"x" * 101, "small.json": b"{}"})
    outcome = await run_container_job(_ctx({}), _tool_job())

    assert isinstance(outcome, ContainerJobResult)
    assert outcome.collected == {"/hegemony/out/small.json": b"{}"}
    assert list(outcome.collect_errors) == ["/hegemony/out/big.bin"]
    assert "over the 100-byte collection budget" in outcome.collect_errors["/hegemony/out/big.bin"]


def _run_bounded(command: str, deadline: int, path: str | None = None) -> tuple[int, float]:
    script = "\n".join([*deadline_shell_lines(deadline), command]) + "\n"
    env = {**os.environ, "PATH": path} if path is not None else None
    started = time.monotonic()
    done = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True)
    return done.returncode, time.monotonic() - started


def test_bounded_stops_a_command_at_the_deadline():
    """A worker that died stops nothing: the step's own script stops the tool."""
    code, took = _run_bounded("bounded sleep 30", int(time.time()) + 1)
    # SIGTERM ended the command: 143 from GNU coreutils with --preserve-status
    # and from BusyBox, which runs it in its own process; 15 from uutils
    # coreutils 0.12.0, which gives the bare number after -k; 124 only from a
    # timeout without --preserve-status (GNU coreutils before 8.21).
    assert code in (143, 15, 124)
    assert took < 10


def test_bounded_returns_the_commands_own_status():
    code, _ = _run_bounded("bounded sh -c 'exit 3'", int(time.time()) + 60)
    assert code == 3


def test_bounded_runs_a_command_past_the_deadline_for_a_second_at_least():
    code, _ = _run_bounded("bounded true", int(time.time()) - 60)
    assert code == 0


def test_bounded_runs_the_command_unbounded_without_timeout(tmp_path):
    for tool in ("sh", "date", "true"):
        found = shutil.which(tool)
        assert found is not None
        (tmp_path / tool).symlink_to(found)
    code, _ = _run_bounded("bounded sh -c 'exit 5'", int(time.time()) + 60, str(tmp_path))
    assert code == 5


def _mark_ready(ready: Path) -> str:
    """Shell lines (for a single-quoted ``sh -c``) that write ``ready`` once the
    command's parent sleeps.

    GNU timeout loses a SIGTERM that lands after its fork() but before it has
    noted the command's process id: it exits with 143 and the command runs on,
    never signalled. That window is timeout's, not ``bounded``'s, so the test's
    stop request waits until the parent sleeps in its wait (where BusyBox's
    timeout, which runs the command in its own process, leaves the script).
    """
    return (
        'while read -r _ _ state _ < /proc/$PPID/stat && [ "$state" != S ]; do sleep 0.01; done; '
        f": > {ready}"
    )


def _stop_a_saving_tool(tmp_path: Path, path: str | None = None) -> tuple[int, str]:
    """Stop the script while ``bounded`` runs a tool that saves and exits 7 on SIGTERM.

    The script then asks ``bounded`` to start another command, and exits with
    the tool's status: returns that status and the script's output.
    """
    ready = tmp_path / "ready"
    tool = (
        'sh -c \'trap "echo tool: saved; exit 7" TERM; '
        f"{_mark_ready(ready)}; i=0; while [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; exit 0'"
    )
    script = "\n".join(
        [
            "set -eu",
            *deadline_shell_lines(int(time.time()) + 600),
            "set +e",
            f"bounded {tool}",
            "code=$?",
            "bounded echo 'started after the stop request'",
            'echo "second: $?"',
            'exit "$code"',
        ]
    )
    env = {**os.environ, "PATH": path} if path is not None else None
    proc = subprocess.Popen(["sh", "-c", script], stdout=subprocess.PIPE, text=True, env=env)
    started = time.monotonic()
    while not ready.exists():
        assert time.monotonic() - started < 10, "the tool never started"
        time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=10)
    assert time.monotonic() - started < 10
    return proc.returncode, out


def test_bounded_passes_a_stop_request_on_to_the_command(tmp_path):
    """``docker stop`` signals the script (PID 1); the tool must get it, not wait for SIGKILL.

    A shell waiting for a foreground command would run its trap only after the
    command ends. The tool here saves and exits 7 on SIGTERM; after the stop
    request the script starts nothing new and keeps the tool's status.
    """
    code, out = _stop_a_saving_tool(tmp_path)

    assert code == 7
    assert "tool: saved" in out
    assert "started after the stop request" not in out
    assert "second: 143" in out


def test_bounded_starts_nothing_when_stopped_while_it_prepares(tmp_path):
    """A stop request that comes while ``bounded`` works out the time left
    (the trap runs only after ``date`` returns) must still keep the command
    from starting."""
    started = tmp_path / "started"
    script = "\n".join(
        [
            "set -eu",
            # Stand-in for a SIGTERM that lands while bounded runs date.
            'date() { kill -TERM "$$"; command date "$@"; }',
            *deadline_shell_lines(int(time.time()) + 600),
            "set +e",
            f"bounded touch {started}",
            'echo "status: $?"',
        ]
    )
    done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=10)

    assert "status: 143" in done.stdout
    assert not started.exists()


def test_bounded_passes_on_a_stop_request_that_came_as_the_command_started(tmp_path):
    """The command asks for the stop itself, right as it starts, before or
    after ``bounded`` has noted its process id: it must get one SIGTERM."""
    for tool in ("sh", "date", "true", "sleep"):
        found = shutil.which(tool)
        assert found is not None
        (tmp_path / tool).symlink_to(found)
    terms = tmp_path / "terms"
    # Without a timeout command, the command is the script's own child.
    tool = (
        f'sh -c \'trap "echo TERM >> {terms}; exit 7" TERM; kill -TERM "$PPID"; '
        "i=0; while [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; exit 0'"
    )
    code, took = _run_bounded(f"bounded {tool}", int(time.time()) + 600, str(tmp_path))

    assert code == 7
    assert terms.read_text().splitlines() == ["TERM"]
    assert took < 8


def test_bounded_passes_on_only_the_first_stop_request(tmp_path):
    """A second interrupt makes OpenTofu and Terraform exit without saving.

    The step's worker and the platform's container sweep may both stop the
    same container: the tool must see one SIGTERM, whatever the script gets.
    """
    ready = tmp_path / "ready"
    terms = tmp_path / "terms"
    tool = (
        f'sh -c \'trap "echo TERM >> {terms}" TERM; {_mark_ready(ready)}; '
        "i=0; while [ $i -lt 20 ]; do sleep 0.1; i=$((i+1)); done; exit 9'"
    )
    script = "\n".join(
        ["set -eu", *deadline_shell_lines(int(time.time()) + 600), f"bounded {tool}"]
    )
    proc = subprocess.Popen(["sh", "-c", script])
    started = time.monotonic()
    while not ready.exists():
        assert time.monotonic() - started < 10, "the tool never started"
        time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=10)

    assert proc.returncode == 9
    assert terms.read_text().splitlines() == ["TERM"]


def _timeout_stub(tmp_path: Path, script: str) -> tuple[str, Path]:
    """Put ``script`` first on PATH as ``timeout``.

    Returns that PATH and the file the stub logs its calls to, one line of
    arguments per call.
    """
    calls = tmp_path / "calls"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "timeout"
    stub.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(calls))}\n{script}')
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    return f"{bin_dir}{os.pathsep}{os.environ['PATH']}", calls


#: How uutils coreutils' ``timeout -k`` (0.12.0) answers a SIGTERM sent to
#: ``timeout`` itself: it passes the signal on to the command and, once the
#: command has exited, exits 124 whatever the command's status, unless it was
#: given --preserve-status. It never stops the command at the deadline. Python
#: rather than sh: its wait never loses the command's status to the signal.
_UUTILS_LIKE_TIMEOUT = """\
import signal
import subprocess
import sys

args = sys.argv[1:]
preserve = args[0] == "--preserve-status"
if preserve:
    args = args[1:]
while args[0] in ("-s", "-k"):
    args = args[2:]
forwarded = False


def forward(signum, frame):
    global forwarded
    forwarded = True
    child.send_signal(signal.SIGTERM)


child = subprocess.Popen(args[1:])
signal.signal(signal.SIGTERM, forward)
status = child.wait()
if forwarded and not preserve:
    sys.exit(124)
sys.exit(128 - status if status < 0 else status)
"""


def _timeout_without_preserve_status() -> str:
    """A ``timeout`` that rejects --preserve-status, as GNU coreutils before 8.21
    does, and is otherwise the host's own."""
    real = shutil.which("timeout")
    assert real is not None
    return (
        'case "$1" in\n'
        "  --preserve-status)\n"
        "    echo \"timeout: unrecognized option '--preserve-status'\" >&2\n"
        "    echo \"Try 'timeout --help' for more information.\" >&2\n"
        "    exit 125 ;;\n"
        "esac\n"
        f'exec {shlex.quote(real)} "$@"\n'
    )


def _host_timeout_is_uutils() -> bool:
    real = shutil.which("timeout")
    assert real is not None
    done = subprocess.run([real, "--version"], capture_output=True, text=True)
    return "uutils" in done.stdout


def test_bounded_keeps_the_status_of_a_command_stopped_through_timeout(tmp_path):
    """The stop request reaches the command through ``timeout``, and uutils
    coreutils' ``timeout -k`` (the default on newer Ubuntu releases) then gives
    124 for a tool that saved and exited 7: a stopped step would read as one
    that ran out of time. With --preserve-status it gives the tool's 7. A stub
    that answers as uutils does stands in for the host's ``timeout``.
    """
    program = tmp_path / "uutils_like_timeout.py"
    program.write_text(_UUTILS_LIKE_TIMEOUT)
    run = f'exec {shlex.quote(sys.executable)} {shlex.quote(str(program))} "$@"\n'
    path, calls = _timeout_stub(tmp_path, run)
    code, out = _stop_a_saving_tool(tmp_path, path)

    assert code == 7
    assert "tool: saved" in out
    assert "second: 143" in out
    [probe, launch] = calls.read_text().splitlines()
    assert probe == "--preserve-status -s TERM -k 300 5 true"
    assert launch.startswith("--preserve-status -s TERM -k 300 ")


def test_bounded_stops_a_command_at_the_deadline_without_preserve_status(tmp_path):
    """A ``timeout`` without --preserve-status still bounds the command, with -k."""
    path, calls = _timeout_stub(tmp_path, _timeout_without_preserve_status())
    code, took = _run_bounded("bounded sleep 30", int(time.time()) + 1, path)

    assert code in (124, 143)  # coreutils, BusyBox
    assert took < 10
    assert calls.read_text().splitlines() == [
        "--preserve-status -s TERM -k 300 5 true",
        "-s TERM -k 300 5 true",
        "-s TERM -k 300 1 sleep 30",
    ]


def test_bounded_passes_a_stop_request_on_without_preserve_status(tmp_path):
    """A ``timeout`` without --preserve-status still gets the stop request to the command."""
    path, calls = _timeout_stub(tmp_path, _timeout_without_preserve_status())
    code, out = _stop_a_saving_tool(tmp_path, path)

    # uutils' timeout -k gives 124 here, which is why bounded prefers
    # --preserve-status wherever timeout has it.
    assert code == (124 if _host_timeout_is_uutils() else 7)
    assert "tool: saved" in out
    assert "second: 143" in out
    [*probes, launch] = calls.read_text().splitlines()
    assert probes == ["--preserve-status -s TERM -k 300 5 true", "-s TERM -k 300 5 true"]
    assert launch.startswith("-s TERM -k 300 ")


def _docker_daemon() -> str | None:
    """The docker CLI when a daemon answers it, for tests that need a real one."""
    docker = shutil.which("docker")
    if docker is None:
        return None
    try:
        info = subprocess.run([docker, "info"], capture_output=True, timeout=10)
    except (subprocess.SubprocessError, OSError):
        return None
    return docker if info.returncode == 0 else None


@pytest.mark.asyncio
async def test_the_identity_inspect_reads_an_image_without_a_variant(tmp_path):
    """The ID-and-platform inspect works on a real daemon for an image with no variant.

    Docker 29 leaves ``Variant`` out of the inspect data when it is empty (any
    amd64 image), and a template reading ``.Variant`` then fails for every
    image: tf.plan recorded no image ID, and every tf.apply refused its plan.
    """
    docker = _docker_daemon()
    if docker is None:
        pytest.skip("needs a docker daemon")
    tag = f"hegemony-test/identity:{os.getpid()}"
    (tmp_path / "f").write_text("hi\n")
    layer = tmp_path / "layer.tar"
    subprocess.run(["tar", "-cf", str(layer), "-C", str(tmp_path), "f"], check=True)
    # `docker import` needs no registry. The platform is named: the daemon's
    # own one has a variant on ARM hosts (linux/arm64/v8).
    subprocess.run(
        [docker, "import", "--platform", "linux/amd64", str(layer), tag],
        check=True,
        capture_output=True,
    )
    try:
        image_id, platform = await RunContainerHandler()._image_id_and_platform(
            docker_bin=docker, image=tag, docker_env=dict(os.environ), timeout=30
        )
    finally:
        subprocess.run([docker, "image", "rm", "-f", tag], capture_output=True)
    assert image_id.startswith("sha256:")
    assert platform.count("/") == 1


@pytest.mark.asyncio
async def test_a_failed_identity_inspect_is_logged(monkeypatch, caplog):
    """The step carries on without the ID, but the daemon's reason is logged."""

    def run(cmd, *args, **kwargs):
        return SimpleNamespace(
            returncode=1, stdout="", stderr='template parsing error: no entry for key "X"\n'
        )

    monkeypatch.setattr("subprocess.run", run)
    with caplog.at_level("WARNING", logger="hegemony_steps_container.run"):
        result = await RunContainerHandler()._image_id_and_platform(
            docker_bin="docker", image="x/tool:1", docker_env={}, timeout=5
        )
    assert result == ("", "")
    assert "x/tool:1" in caplog.text
    assert "template parsing error" in caplog.text


@pytest.mark.asyncio
async def test_the_declared_output_fields_are_the_keys_the_step_outputs(monkeypatch):
    # The editor's variable picker lists output_fields; they must match.
    _install_docker(monkeypatch, out_files={"output.json": b'{"k": 1}'})
    result = await RunContainerHandler().execute(_ctx({"image": "alpine:3.20"}))

    declared = [field.name for field in RunContainerHandler.output_fields]
    assert len(declared) == len(set(declared))
    assert set(result.output) == set(declared)


def test_the_docs_page_names_every_declared_output_field():
    text = load_docs_bundle("hegemony_steps_container")["container.run"]
    for field in RunContainerHandler.output_fields:
        assert f"output.{field.name}`" in text, field.name
        assert field.description and field.type, field.name
