# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Sibling wheels pin each other exactly: set_version pins them, the verifier insists.

A release publishes only some packages (tests/test_release_scope.py), so a pin
names its sibling's own version. The SDK has its own version
(tests/test_sdk_version.py).
"""

from __future__ import annotations

import fnmatch
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _script(name: str):
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


PYPROJECT = """\
[project]
name = "hegemony-steps-tf"
version = "0.5.0"
dependencies = [
    "hegemony-step-sdk==0.5.0",
    "hegemony-steps-container==0.5.0",
    "hegemony-steps-probes>=0.4.0,<0.6",
    "hegemony-transport-netmiko >= 0.2 ; python_version >= '3.11'",
    "hegemony-steps-extra[docker]>=0.4",
    "Hegemony_Steps_Legacy>=0.1",
    "pydantic>=2",
]

[tool.uv.sources]
hegemony-steps-container = { workspace = true }
"""


def test_set_version_pins_every_sibling_constraint_exactly():
    pinned = _script("set_version").set_sibling_pins(PYPROJECT, "0.6.0")

    assert '"hegemony-steps-container==0.6.0"' in pinned
    assert '"hegemony-steps-probes==0.6.0"' in pinned
    # A marker after the constraint is kept.
    assert "\"hegemony-transport-netmiko==0.6.0; python_version >= '3.11'\"" in pinned
    assert '"hegemony-steps-extra[docker]==0.6.0"' in pinned
    assert '"Hegemony_Steps_Legacy==0.6.0"' in pinned
    # The package's own name, the SDK pin (set elsewhere), other packages and
    # the uv source key are left alone.
    assert 'name = "hegemony-steps-tf"' in pinned
    assert '"hegemony-step-sdk==0.5.0"' in pinned
    assert '"pydantic>=2"' in pinned
    assert "hegemony-steps-container = { workspace = true }" in pinned


def test_set_version_pins_each_sibling_to_its_own_version():
    text = '[project]\ndependencies = ["hegemony-steps-container>=0.5", "hegemony-steps-http==0.4.0"]\n'
    versions = {"hegemony-steps-container": "0.6.0", "hegemony-steps-http": "0.5.2"}
    pinned = _script("set_version").set_sibling_pins(text, versions)

    assert '"hegemony-steps-container==0.6.0"' in pinned
    assert '"hegemony-steps-http==0.5.2"' in pinned
    with pytest.raises(SystemExit, match="hegemony-steps-gone is not a package"):
        _script("set_version").set_sibling_pins('"hegemony-steps-gone==1"', versions)


@pytest.mark.parametrize(
    ("dependency", "ok"),
    [
        ("hegemony-steps-container==0.6.0", True),
        ("hegemony-steps-container == 0.6.0", True),
        ("hegemony-steps-container==0.6.0 ; python_version >= '3.11'", True),
        ("hegemony-steps-container==0.5.0", False),
        ("hegemony-steps-container>=0.2.0", False),
        ("hegemony-steps-container>=0.6.0,<0.7", False),
        ("hegemony-steps-container", False),
        ("hegemony-steps-container[docker]==0.6.0", True),
        ("hegemony-steps-container[docker]>=0.1", False),
        ("Hegemony_Steps_Container>=0.1", False),
        ("hegemony.steps.container==0.6.0", True),
        ("hegemony-step-sdk>=0.1", True),  # the SDK pin is checked on its own
        ("pydantic>=2", True),
    ],
)
def test_the_verifier_insists_on_an_exact_sibling_pin(dependency, ok):
    failure = _script("verify_release_version").sibling_pin_failure(
        "hegemony-steps-tf", dependency, "0.6.0"
    )
    assert (failure is None) is ok, failure


@pytest.mark.parametrize("name", ["ansible-runner", "opentofu-runner"])
def test_set_version_moves_a_runner_image_to_the_release_minor(name):
    image = f"ghcr.io/hegemony-sh/{name}"
    text = (
        f'DEFAULT_IMAGE = "{image}:0.6"\n'
        f"docker pull {image}:0.6 # and again\n"
        f"registry.example.com/{name}:0.6 stays\n"
        f"The default is {image}:0.6.\n"
        f"Exact {image}:0.6.2 is not the default's form.\n"
    )
    moved = _script("set_version").set_runner_image_tag(text, "0.7.1", image)

    assert f'DEFAULT_IMAGE = "{image}:0.7"' in moved
    assert f"docker pull {image}:0.7 # and again" in moved
    # Only the first-party image moves.
    assert f"registry.example.com/{name}:0.6 stays" in moved
    # A tag ending a sentence moves; a full version does not.
    assert f"The default is {image}:0.7.\n" in moved
    assert f"{image}:0.6.2 is not" in moved


def test_set_version_moves_only_the_image_it_is_given():
    text = "ghcr.io/hegemony-sh/ansible-runner:0.6 ghcr.io/hegemony-sh/opentofu-runner:0.6"
    moved = _script("set_version").set_runner_image_tag(
        text, "0.7.0", "ghcr.io/hegemony-sh/opentofu-runner"
    )
    assert moved == "ghcr.io/hegemony-sh/ansible-runner:0.6 ghcr.io/hegemony-sh/opentofu-runner:0.7"


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("ghcr.io/hegemony-sh/ansible-runner:0.7 and ghcr.io/hegemony-sh/ansible-runner:0.7", True),
        ("no image named at all", True),
        ("ghcr.io/hegemony-sh/ansible-runner:0.6", False),
        ("ghcr.io/hegemony-sh/ansible-runner:0.7.1", False),
    ],
)
def test_the_verifier_insists_on_the_release_minor_image_tag(text, ok):
    failures = _script("verify_release_version").runner_image_failures(
        "f", text, "0.7.1", "ghcr.io/hegemony-sh/ansible-runner"
    )

    assert (failures == []) is ok


def test_every_runner_image_is_a_step_default_named_by_its_steps_minor_version():
    """Between releases too: the release commit moves both together, for the
    step package it releases."""
    import tomllib

    verifier = _script("verify_release_version")
    paths = _script("package_paths")

    assert [image.repository for image in paths.RUNNER_IMAGES] == [
        "ghcr.io/hegemony-sh/ansible-runner",
        "ghcr.io/hegemony-sh/opentofu-runner",
        "ghcr.io/hegemony-sh/git-runner",
    ]
    assert [image.owner.name for image in paths.RUNNER_IMAGES] == [
        "steps_ansible",
        "steps_tf",
        "steps_git",
    ]
    assert all(image.directory.is_dir() for image in paths.RUNNER_IMAGES)

    def version(image) -> str:
        text = (image.owner / "pyproject.toml").read_text(encoding="utf-8")
        return tomllib.loads(text)["project"]["version"]

    failures = [
        failure
        for image in paths.RUNNER_IMAGES
        for path in image.files
        for failure in verifier.runner_image_failures(
            path, path.read_text(encoding="utf-8"), version(image), image.repository
        )
    ]
    failures += [
        failure
        for image in paths.RUNNER_IMAGES
        if (failure := verifier.default_image_failure(image))
    ]
    assert failures == []


def _asset_matches(path: str, pattern: str) -> bool:
    """A simple glob as @semantic-release/git reads it: ``*`` stays in one segment."""
    parts, globs = path.split("/"), pattern.split("/")
    return len(parts) == len(globs) and all(map(fnmatch.fnmatchcase, parts, globs))


def test_every_file_that_names_a_default_tool_states_the_series_its_source_sets():
    # The image tags name plugin releases, so the docs, the READMEs and the
    # Image fields' help say which tool series the default runs.
    verifier = _script("verify_release_version")
    paths = _script("package_paths")

    assert [tool.name for tool in paths.BUNDLED_TOOLS] == ["ansible-core", "OpenTofu", "Terraform"]
    for tool in paths.BUNDLED_TOOLS:
        series = verifier.tool_series(tool, (paths.ROOT / tool.source).read_text(encoding="utf-8"))
        assert series is not None, tool.source
        assert verifier.tool_docs_failures(tool, series) == []
        # And the check does fail for a series nothing states, also one the
        # stated series merely starts with (1.1 in a file stating 1.12).
        assert len(verifier.tool_docs_failures(tool, "0.0")) == len(tool.files)
        assert len(verifier.tool_docs_failures(tool, series[:-1])) == len(tool.files)


def test_the_series_a_step_can_choose_are_the_ones_the_images_are_built_for():
    # variants.json is what the Images workflow builds; the step's Literal, its
    # docs and the Dockerfile's defaults must say the same.
    verifier = _script("verify_release_version")
    paths = _script("package_paths")

    chosen = [tool for tool in paths.BUNDLED_TOOLS if tool.variants]
    assert [tool.name for tool in chosen] == ["ansible-core", "OpenTofu"]
    for tool in chosen:
        assert verifier.variant_failures(tool) == []
        data = json.loads((paths.ROOT / tool.variants).read_text(encoding="utf-8"))
        assert len(data["variants"]) >= 2, "a choice needs two series"
        # A plain build of the Dockerfile is the default series' image.
        dockerfile = (paths.ROOT / tool.source).read_text(encoding="utf-8")
        for key, value in data["variants"][data["default"]].items():
            assert re.search(rf'^ARG {key}="?{re.escape(value)}"?$', dockerfile, re.MULTILINE), (
                f"{tool.source}: ARG {key} is not the default series' {value!r}"
            )
        # Each entry's own version is of its series.
        for series, args in data["variants"].items():
            assert args[data["version_arg"]].startswith(f"{series}."), series


def test_the_images_workflow_builds_every_series_and_only_the_default_gets_the_plain_tags():
    paths = _script("package_paths")
    workflow = yaml.safe_load(
        (paths.ROOT / ".github" / "workflows" / "images.yml").read_text(encoding="utf-8")
    )
    entries = workflow["jobs"]["image"]["strategy"]["matrix"]["include"]
    for tool in paths.BUNDLED_TOOLS:
        if not tool.variants:
            continue
        image = Path(tool.variants).parent.name
        data = json.loads((paths.ROOT / tool.variants).read_text(encoding="utf-8"))
        built = [entry for entry in entries if entry["image"] == image]
        assert sorted(entry["variant"] for entry in built) == sorted(data["variants"])
        for entry in built:
            # The entry with the step's default line is the default series; the
            # workflow gives the plain tags to that one only. It keeps the job
            # name a branch protection rule may require.
            is_default = entry["variant"] == data["default"]
            assert bool(entry.get("default_file")) == is_default, entry["variant"]
            assert ("name" not in entry) == is_default, entry["variant"]
            if not is_default:
                assert f"{tool.name} {entry['variant']}" in entry["name"]
    # An image without variants has none in the matrix either.
    assert all("variant" not in entry for entry in entries if entry["image"] == "git-runner")


def test_each_image_entry_names_the_step_that_defaults_to_it():
    """The Images workflow publishes an image only when the release publishes
    its owner, the step package whose version it compares with the tag."""
    paths = _script("package_paths")
    workflow = yaml.safe_load(
        (paths.ROOT / ".github" / "workflows" / "images.yml").read_text(encoding="utf-8")
    )
    entries = workflow["jobs"]["image"]["strategy"]["matrix"]["include"]
    owners = {image.directory.name: image.owner for image in paths.RUNNER_IMAGES}
    assert {entry["image"] for entry in entries} == set(owners)
    for entry in entries:
        assert paths.ROOT / entry["owner"] == owners[entry["image"]], entry


def test_a_patch_release_may_not_drop_a_series_a_step_can_choose():
    verifier = _script("verify_release_version")
    paths = _script("package_paths")
    current = {
        tool.variants: (paths.ROOT / tool.variants).read_text(encoding="utf-8")
        for tool in paths.BUNDLED_TOOLS
        if tool.variants
    }

    def with_another(tag: str, path: str) -> str | None:
        data = json.loads(current[path])
        data["variants"]["0.9"] = {}
        return json.dumps(data)

    def with_fewer(tag: str, path: str) -> str | None:
        data = json.loads(current[path])
        del data["variants"][max(data["variants"])]
        return json.dumps(data)

    same = verifier.dropped_variant_failures("0.50.1", "v0.50.0", lambda tag, path: current[path])
    assert same == []
    # Adding a series is fine; so is a release before there was a choice.
    assert verifier.dropped_variant_failures("0.50.1", "v0.50.0", with_fewer) == []
    assert verifier.dropped_variant_failures("0.50.1", "v0.50.0", lambda tag, path: None) == []
    assert verifier.dropped_variant_failures("0.51.0", None, with_another) == []

    failures = verifier.dropped_variant_failures("0.50.1", "v0.50.0", with_another)
    assert len(failures) == 2
    assert "no longer publishes ansible-core 0.9 (v0.50.0 did)" in failures[0]
    assert "0.50.1 is a patch release" in failures[0]


def test_a_file_missing_at_a_tag_is_told_from_a_tag_that_cannot_be_read(monkeypatch):
    verifier = _script("verify_release_version")
    answers: dict[str, tuple[int, str, str]] = {}

    def fake_git(*args: str):
        code, out, err = answers[args[0]]
        return subprocess.CompletedProcess(args, code, stdout=out, stderr=err)

    monkeypatch.setattr(verifier, "_git", fake_git)

    answers.update({"ls-tree": (0, "images/x/Dockerfile\n", ""), "show": (0, "ARG X=1\n", "")})
    assert verifier._read_at("v0.48.0", "images/x/Dockerfile") == "ARG X=1\n"
    # The tag has no such file: the tool is new.
    answers["ls-tree"] = (0, "", "")
    assert verifier._read_at("v0.48.0", "images/x/Dockerfile") is None
    # The tag or its objects cannot be read: never taken for a missing file.
    answers["ls-tree"] = (128, "", "fatal: Not a valid object name v0.48.0")
    with pytest.raises(SystemExit, match="Could not read v0.48.0"):
        verifier._read_at("v0.48.0", "images/x/Dockerfile")
    answers.update({"ls-tree": (0, "images/x/Dockerfile\n", ""), "show": (128, "", "fatal: bad")})
    with pytest.raises(SystemExit, match="Could not read images/x/Dockerfile at v0.48.0"):
        verifier._read_at("v0.48.0", "images/x/Dockerfile")


@pytest.mark.parametrize(
    ("version", "tags", "previous"),
    [
        ("0.48.2", ["v0.48.0", "v0.48.1", "v0.47.9", "v0.48.3"], "v0.48.1"),
        # semantic-release never skips, but a deleted tag must not hide a move.
        ("0.48.5", ["v0.48.0", "v0.48.2"], "v0.48.2"),
        ("0.48.10", ["v0.48.9", "v0.48.1"], "v0.48.9"),
        ("0.49.0", ["v0.48.0", "v0.48.1"], None),
        ("0.48.1", ["v0.4.0", "v0.480.0", "v0.48.0-rc1"], None),
        ("not-a-version", ["v0.48.0"], None),
    ],
)
def test_a_patch_release_is_compared_with_the_release_before_it(version, tags, previous):
    assert _script("verify_release_version").previous_patch_tag(version, tags) == previous


def test_a_patch_release_may_not_move_a_default_tool_to_another_series():
    verifier = _script("verify_release_version")
    paths = _script("package_paths")
    current = {
        tool.source: (paths.ROOT / tool.source).read_text(encoding="utf-8")
        for tool in paths.BUNDLED_TOOLS
    }

    def same(tag: str, path: str) -> str | None:
        return current[path]

    def older_tofu(tag: str, path: str) -> str | None:
        text = current[path]
        return re.sub(r"(ARG OPENTOFU_VERSION=)\d+\.\d+\.", r"\g<1>1.0.", text)

    def newer_patches(tag: str, path: str) -> str | None:
        # 2.19.13 to 2.19.99: a patch release of the tool is no new series.
        return re.sub(r"(_VERSION=\d+\.\d+\.)\d+", r"\g<1>99", current[path])

    assert verifier.tool_series_failures("0.48.1", "v0.48.0", same) == []
    assert verifier.tool_series_failures("0.48.1", "v0.48.0", newer_patches) == []
    # A tool the previous release did not have yet is new, not moved.
    assert verifier.tool_series_failures("0.48.1", "v0.48.0", lambda tag, path: None) == []
    # A minor release has no release to keep to.
    assert verifier.tool_series_failures("0.49.0", None, older_tofu) == []

    failures = verifier.tool_series_failures("0.48.1", "v0.48.0", older_tofu)
    assert len(failures) == 1
    assert "moves OpenTofu from 1.0 (v0.48.0) to " in failures[0]
    assert "0.48.1 is a patch release" in failures[0]
    assert "feat" in failures[0]


def test_the_release_commit_carries_every_file_set_version_writes():
    """A file left out keeps the previous version at the tag, while the wheels built
    from the working tree carry the new one: v0.7.0's tag named the 0.6 runner
    images, which the Images workflow refuses to publish."""
    paths = _script("package_paths")
    releaserc = json.loads((paths.ROOT / ".releaserc.json").read_text(encoding="utf-8"))
    (assets,) = [
        plugin[1]["assets"]
        for plugin in releaserc["plugins"]
        if isinstance(plugin, list) and plugin[0] == "@semantic-release/git"
    ]
    # Not the SDK's files: its version is set in the pull request that changes
    # it, and the release leaves it alone.
    written = [package_dir / "pyproject.toml" for package_dir in paths.RELEASE_DIRS]
    written += [path for image in paths.RUNNER_IMAGES for path in image.files]
    # And every package's own changelog (scripts/package_changelog.py), the SDK's too.
    written += [package_dir / "CHANGELOG.md" for package_dir in paths.PACKAGE_DIRS]
    relative = [path.relative_to(paths.ROOT).as_posix() for path in written]

    missing = [path for path in relative if not any(_asset_matches(path, a) for a in assets)]
    assert missing == []


def test_the_images_are_published_when_the_release_is_published():
    """Not on the tag push: the tagged release commit carries the skip-CI marker,
    which stops every push-triggered run, so the v0.7.0 tag published no images."""
    paths = _script("package_paths")
    workflow = yaml.safe_load(
        (paths.ROOT / ".github" / "workflows" / "images.yml").read_text(encoding="utf-8")
    )
    # YAML 1.1 reads a bare ``on`` key as true.
    triggers = workflow.get("on", workflow.get(True))

    assert triggers["release"] == {"types": ["published"]}
    assert "push" not in triggers


def test_set_version_leaves_the_sdk_version_alone(tmp_path, monkeypatch):
    """The release stamps its version on every other wheel and the SDK pins on
    all of them in their kind's form, but never touches the SDK itself."""
    set_version = _script("set_version")
    plugin = tmp_path / "plugins" / "steps_x"
    http = tmp_path / "plugins" / "steps_http"
    for package_dir, dependencies in (
        (plugin, '"hegemony-step-sdk==0.55.0", "hegemony-steps-http==0.55.0"'),
        (http, '"hegemony-step-sdk==0.55.0"'),
    ):
        package_dir.mkdir(parents=True)
        (package_dir / "pyproject.toml").write_text(
            f'[project]\nname = "hegemony-{package_dir.name.replace("_", "-")}"\n'
            f'version = "0.55.0"\ndependencies = [{dependencies}]\n',
            encoding="utf-8",
        )
    written: list[str] = []
    monkeypatch.setattr(set_version, "RELEASE_DIRS", (plugin, http))
    monkeypatch.setattr(set_version, "PLUGIN_DIRS", (plugin, http))
    monkeypatch.setattr(set_version, "read_sdk_version", lambda: "1.2.3")
    monkeypatch.setattr(set_version, "write_pins", written.append)
    monkeypatch.setattr(set_version, "_set_runner_image_tags", lambda bumped, version: None)
    monkeypatch.setattr(sys, "argv", ["set_version.py", "0.56.0"])

    set_version.main()

    text = (plugin / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.56.0"' in text
    assert '"hegemony-steps-http==0.56.0"' in text
    assert written == ["1.2.3"]
    paths = _script("package_paths")
    assert paths.SDK_DIR not in paths.RELEASE_DIRS


def test_a_breaking_change_of_any_type_releases():
    """The commit analyzer keeps the largest release of every matching rule, but a
    matching ``"release": false`` rule overrides them all: the breaking
    ``refactor(evidence)!:`` merged after v0.41.1 released nothing while a
    ``refactor`` rule said false. Types no rule names release nothing anyway."""
    paths = _script("package_paths")
    releaserc = json.loads((paths.ROOT / ".releaserc.json").read_text(encoding="utf-8"))
    (rules,) = [
        plugin[1]["releaseRules"]
        for plugin in releaserc["plugins"]
        if isinstance(plugin, list) and plugin[0] == "@semantic-release/commit-analyzer"
    ]

    assert {"breaking": True, "release": "minor"} in rules
    assert [rule for rule in rules if rule.get("release") is False] == []


def test_semantic_release_asks_the_scope_for_a_release_too():
    """The commit analyzer alone would release nothing for a package the scope
    releases without a releasable commit (an SDK version moved by a refactor, a
    package added by a chore); the exec plugin's analyzer asks for a patch."""
    paths = _script("package_paths")
    releaserc = json.loads((paths.ROOT / ".releaserc.json").read_text(encoding="utf-8"))
    names = [plugin[0] if isinstance(plugin, list) else plugin for plugin in releaserc["plugins"]]
    (command,) = [
        plugin[1]["analyzeCommitsCmd"]
        for plugin in releaserc["plugins"]
        if isinstance(plugin, list) and plugin[0] == "@semantic-release/exec"
    ]

    assert names.index("@semantic-release/commit-analyzer") < names.index("@semantic-release/exec")
    assert command.startswith("python3 scripts/release_scope.py --since ")
    assert command.endswith(" --release-type")
