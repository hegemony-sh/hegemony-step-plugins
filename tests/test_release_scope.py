# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A release publishes only the packages a releasable change reached.

The scope runs against a throwaway git repository with the same layout as
this one: the SDK on its own version, the transport support package and a
transport that pin it exactly, a container step that another step pins
exactly, and a step that accepts a range of SDK versions.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _script(name: str):
    # The scripts import each other by bare name, as they do when run.
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


release_scope = _script("release_scope")
package_changelog = _script("package_changelog")
prune_dist = _script("prune_dist")
set_version = _script("set_version")
Commit = release_scope.Commit
is_releasable = release_scope.is_releasable

SDK = "packages/step_sdk"
SUPPORT = "packages/transport_support"
CONTAINER = "plugins/steps_container"
ANSIBLE = "plugins/steps_ansible"
GENERAL = "plugins/steps_general"
NETMIKO = "transports/transport_netmiko"
LAYOUT = {
    SDK: ("hegemony-step-sdk", "1.1.0", []),
    SUPPORT: ("hegemony-transport-support", "0.1.0", ["hegemony-step-sdk==1.1.0"]),
    GENERAL: ("hegemony-steps-general", "0.1.0", ["hegemony-step-sdk>=1.1,<2"]),
    CONTAINER: ("hegemony-steps-container", "0.1.0", ["hegemony-step-sdk>=1.1,<2"]),
    ANSIBLE: (
        "hegemony-steps-ansible",
        "0.1.0",
        ["hegemony-step-sdk>=1.1,<2", "hegemony-steps-container==0.1.0"],
    ),
    NETMIKO: (
        "hegemony-transport-netmiko",
        "0.1.0",
        ["hegemony-step-sdk==1.1.0", "hegemony-transport-support==0.1.0", "netmiko>=4"],
    ),
}


def _pyproject(name: str, version: str, dependencies: list[str]) -> str:
    listed = "".join(f'    "{dependency}",\n' for dependency in dependencies)
    return f'[project]\nname = "{name}"\nversion = "{version}"\ndependencies = [\n{listed}]\n'


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _commit(root: Path, path: str, message: str, text: str | None = None) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    if text is None:
        text = file.read_text() + "x\n" if file.exists() else "x\n"
    file.write_text(text)
    _git(root, "add", path)
    _git(root, "commit", "-q", "-m", message)


def _bump_sdk(root: Path, version: str, range_pin: str, message: str = "feat(sdk): add") -> None:
    """What scripts/sdk_version.py bump does: the SDK's version and every SDK pin."""
    for path, (name, package_version, dependencies) in LAYOUT.items():
        if path == SDK:
            package_version = version
        pins = [
            (f"hegemony-step-sdk=={version}" if "==" in dep else range_pin)
            if dep.startswith("hegemony-step-sdk")
            else dep
            for dep in dependencies
        ]
        (root / path / "pyproject.toml").write_text(_pyproject(name, package_version, pins))
    _commit(root, f"{SDK}/src.py", message)
    _git(root, "commit", "-q", "-a", "--amend", "--no-edit")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """The layout above, released once as v0.1.0."""
    _git(tmp_path, "init", "-q")
    for path, (name, version, dependencies) in LAYOUT.items():
        (tmp_path / path).mkdir(parents=True)
        (tmp_path / path / "pyproject.toml").write_text(_pyproject(name, version, dependencies))
        _git(tmp_path, "add", path)
        _commit(tmp_path, f"{path}/src.py", "feat: start")
    _commit(tmp_path, "images/ansible-runner/Dockerfile", "feat: start")
    _git(tmp_path, "tag", "v0.1.0")
    package_dirs = tuple(tmp_path / path for path in LAYOUT)
    image = SimpleNamespace(
        directory=tmp_path / "images" / "ansible-runner", owner=tmp_path / ANSIBLE
    )
    monkeypatch.setattr(release_scope, "ROOT", tmp_path)
    monkeypatch.setattr(release_scope, "PACKAGE_DIRS", package_dirs)
    monkeypatch.setattr(release_scope, "SDK_DIR", tmp_path / SDK)
    monkeypatch.setattr(release_scope, "RUNNER_IMAGES", (image,))
    return tmp_path


def _names(root: Path, released) -> list[str]:
    return [package_dir.relative_to(root).as_posix() for package_dir in released]


@pytest.mark.parametrize(
    "message",
    [
        "feat: add",
        "fix(netcli): mend",
        "perf: speed up",
        'Revert "feat: add"\n\nThis reverts commit 0123abc.',
        'revert: "feat: add"\n\nThis reverts commit 0123abc.',
        "refactor!: drop an option",
        "chore(deps): bump\n\nBREAKING CHANGE: needs Python 3.13",
    ],
)
def test_releasable_messages(message):
    assert is_releasable(message)


@pytest.mark.parametrize(
    "message",
    [
        "ci: run less",
        "docs: explain",
        "test: cover",
        "chore: tidy",
        "featx: no",
        # semantic-release releases neither without the reverted commit's hash.
        "revert: undo",
        'Revert "feat: add"',
    ],
)
def test_other_messages_release_nothing(message):
    assert not is_releasable(message)


def test_only_the_touched_package_is_released(repo):
    _commit(repo, f"{GENERAL}/src.py", "fix(general): mend")
    _commit(repo, f"{NETMIKO}/src.py", "docs(netmiko): explain")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == [GENERAL]
    assert [commit.subject for commit in released[repo / GENERAL]] == ["fix(general): mend"]


def test_a_fix_outside_the_packages_releases_nothing(repo):
    _commit(repo, ".github/workflows/ci.yml", "fix(ci): count both sides of a move")
    _commit(repo, "tests/test_general.py", "fix(tests): steady a test")
    assert release_scope.scope("v0.1.0") == {}


def test_a_released_step_releases_the_steps_that_pin_it(repo):
    # steps_ansible pins hegemony-steps-container exactly, so its pin moves.
    _commit(repo, f"{CONTAINER}/src.py", "fix(container): mend")
    planned = release_scope.plan("v0.1.0")
    assert _names(repo, planned.released) == [CONTAINER, ANSIBLE]
    assert planned.released[repo / ANSIBLE] == []
    assert planned.dependencies[repo / ANSIBLE] == [repo / CONTAINER]


def test_a_range_on_a_released_sibling_releases_the_step_too(repo):
    # scripts/set_version.py pins it exactly, so the step must be released
    # with it, or the release check would then expect a version it lacks.
    name, version, _ = LAYOUT[ANSIBLE]
    ranged = _pyproject(
        name, version, ["hegemony-step-sdk>=1.1,<2", "hegemony-steps-container>=0.1"]
    )
    _commit(repo, f"{ANSIBLE}/pyproject.toml", "chore: range pin", ranged)
    _git(repo, "tag", "-f", "v0.1.0")
    _commit(repo, f"{CONTAINER}/src.py", "fix(container): mend")
    planned = release_scope.plan("v0.1.0")
    assert _names(repo, planned.released) == [CONTAINER, ANSIBLE]
    assert planned.dependencies[repo / ANSIBLE] == [repo / CONTAINER]


def test_released_transport_support_releases_the_transports(repo):
    _commit(repo, f"{SUPPORT}/src.py", "fix(ssh): mend")
    assert _names(repo, release_scope.scope("v0.1.0")) == [SUPPORT, NETMIKO]


def test_an_image_change_releases_the_step_that_defaults_to_it(repo):
    _commit(repo, "images/ansible-runner/Dockerfile", "fix(ansible): patch the runner image")
    assert _names(repo, release_scope.scope("v0.1.0")) == [ANSIBLE]


def test_an_sdk_patch_releases_only_what_pins_it_exactly(repo):
    # A step's range (>=1.1,<2) still holds 1.1.1, so the steps stay.
    _bump_sdk(repo, "1.1.1", "hegemony-step-sdk>=1.1,<2", "fix(sdk): mend")
    planned = release_scope.plan("v0.1.0")
    assert _names(repo, planned.released) == [SDK, SUPPORT, NETMIKO]
    assert planned.dependencies[repo / NETMIKO] == [repo / SDK, repo / SUPPORT]


def test_an_sdk_minor_releases_every_package_whose_range_moved(repo):
    _bump_sdk(repo, "1.2.0", "hegemony-step-sdk>=1.2,<2")
    assert _names(repo, release_scope.scope("v0.1.0")) == list(LAYOUT)


def test_the_sdk_is_released_by_its_version_whatever_the_commit_type(repo):
    # The SDK check makes any change bump the SDK, so its version decides.
    _bump_sdk(repo, "1.1.1", "hegemony-step-sdk>=1.1,<2", "refactor(sdk): tidy")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == [SDK, SUPPORT, NETMIKO]
    assert [commit.subject for commit in released[repo / SDK]] == ["refactor(sdk): tidy"]


def test_an_sdk_commit_without_a_new_sdk_version_releases_nothing(repo):
    _commit(repo, f"{SDK}/src.py", "fix(sdk): mend")
    assert release_scope.scope("v0.1.0") == {}


def test_a_package_new_since_the_tag_is_released(repo, monkeypatch):
    _commit(
        repo,
        "plugins/steps_new/pyproject.toml",
        "chore: add a package",
        _pyproject("hegemony-steps-new", "0.1.0", ["hegemony-step-sdk>=1.1,<2"]),
    )
    new = repo / "plugins" / "steps_new"
    monkeypatch.setattr(release_scope, "PACKAGE_DIRS", (*release_scope.PACKAGE_DIRS, new))
    assert _names(repo, release_scope.scope("v0.1.0")) == ["plugins/steps_new"]


def test_a_branch_commit_behind_an_identical_merge_is_found(repo):
    # The branch's feat and a main commit with the same content: the merge
    # equals its first parent, and plain history simplification would drop
    # the branch, hiding the feat.
    _git(repo, "checkout", "-q", "-b", "topic")
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add", "same\n")
    _git(repo, "checkout", "-q", "-")
    _commit(repo, f"{GENERAL}/src.py", "chore: sync tree", "same\n")
    _git(repo, "merge", "-q", "--no-ff", "-m", "Merge branch topic", "topic")
    released = release_scope.scope("v0.1.0")
    assert [commit.subject for commit in released[repo / GENERAL]] == ["feat(general): add"]


def _revert_last(repo: Path) -> None:
    _git(repo, "revert", "--no-edit", "HEAD")


def _revert_the_revert(root: Path) -> None:
    """Revert HEAD with the message git before 2.43 wrote ("Reapply" since)."""
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
    _git(root, "revert", "--no-commit", "HEAD")
    subject = 'Revert "Revert "feat(general): add""'
    _git(root, "commit", "-m", f"{subject}\n\nThis reverts commit {head}.")


def test_a_commit_and_its_revert_since_the_tag_release_nothing(repo):
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add")
    _revert_last(repo)
    assert release_scope.scope("v0.1.0") == {}


def test_a_revert_of_a_commit_before_the_tag_releases(repo):
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add")
    _git(repo, "tag", "v0.2.0")
    _revert_last(repo)
    released = release_scope.scope("v0.2.0")
    assert _names(repo, released) == [GENERAL]
    assert released[repo / GENERAL][0].subject == 'Revert "feat(general): add"'


def test_a_reverted_revert_since_the_tag_restores_the_commit(repo):
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add")
    _revert_last(repo)
    _revert_the_revert(repo)
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == [GENERAL]
    assert [c.subject for c in released[repo / GENERAL]] == ["feat(general): add"]


def test_an_edited_revert_message_cancels_nothing(repo):
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    _git(repo, "revert", "--no-commit", "HEAD")
    _git(repo, "commit", "-m", f"revert: disable it\n\nThis reverts commit {head}.")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == [GENERAL]
    assert len(released[repo / GENERAL]) == 2


def test_a_revert_of_a_subject_with_trailing_spaces_still_cancels(repo):
    (repo / GENERAL / "src.py").write_text("trailing spaces\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "--cleanup=verbatim", "-m", "feat(general): add  \n\nBody.\n")
    _revert_last(repo)
    assert release_scope.scope("v0.1.0") == {}


def test_the_first_release_releases_everything(repo):
    assert len(release_scope.scope(None)) == len(LAYOUT)


def test_github_output(repo, capsys):
    _commit(repo, f"{GENERAL}/src.py", "feat(general): add")
    assert release_scope.main(["--since", "v0.1.0", "--github-output"]) == 0
    assert capsys.readouterr().out.splitlines() == ["any=true", f"packages={GENERAL}"]


def test_github_output_when_nothing_changed(repo, capsys):
    assert release_scope.main(["--since", "v0.1.0", "--github-output"]) == 0
    assert capsys.readouterr().out.splitlines() == ["any=false", "packages="]


_TABLE_HEAD = [
    "### Package versions at this tag",
    "",
    "| Package | Version | Published by this release |",
    "| --- | --- | --- |",
]


def test_notes_list_every_package_and_say_why_each_is_published(repo, capsys):
    _commit(repo, f"{CONTAINER}/src.py", "fix(container): mend")
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.2.0"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        *_TABLE_HEAD,
        "| `hegemony-step-sdk` | 1.1.0 |  |",
        "| `hegemony-transport-support` | 0.1.0 |  |",
        "| `hegemony-steps-general` | 0.1.0 |  |",
        "| `hegemony-steps-container` | 0.2.0 | yes |",
        "| `hegemony-steps-ansible` | 0.2.0 | yes, for the new `hegemony-steps-container` version |",
        "| `hegemony-transport-netmiko` | 0.1.0 |  |",
    ]


def test_notes_give_the_sdk_its_own_version(repo, capsys):
    # A refactor: the bump's pin rewrite is no releasable commit of the transports.
    _bump_sdk(repo, "1.1.1", "hegemony-step-sdk>=1.1,<2", "refactor(sdk): tidy")
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.1.1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[4:6] == [
        "| `hegemony-step-sdk` | 1.1.1 | yes |",
        "| `hegemony-transport-support` | 0.1.1 | yes, for the new `hegemony-step-sdk` version |",
    ]
    assert lines[-1] == (
        "| `hegemony-transport-netmiko` | 0.1.1 | yes, for the new `hegemony-step-sdk` and "
        "`hegemony-transport-support` versions |"
    )


def _add_new_package(repo, monkeypatch):
    """A package added since v0.1.0 by a commit that releases nothing."""
    _commit(
        repo,
        "plugins/steps_new/pyproject.toml",
        "chore: add a package",
        _pyproject("hegemony-steps-new", "0.1.0", ["hegemony-step-sdk>=1.1,<2"]),
    )
    new = repo / "plugins" / "steps_new"
    monkeypatch.setattr(release_scope, "PACKAGE_DIRS", (*release_scope.PACKAGE_DIRS, new))


def test_notes_publish_a_new_package_without_commits_of_its_own(repo, monkeypatch, capsys):
    _add_new_package(repo, monkeypatch)
    _commit(repo, f"{GENERAL}/src.py", "fix(general): mend")
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.1.1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "| `hegemony-steps-general` | 0.1.1 | yes |" in lines
    assert lines[-1] == "| `hegemony-steps-new` | 0.1.1 | yes |"


def test_the_listing_says_a_package_is_new(repo, monkeypatch, capsys):
    _add_new_package(repo, monkeypatch)
    assert release_scope.main(["--since", "v0.1.0"]) == 0
    assert capsys.readouterr().out.splitlines()[-2:] == [
        "  plugins/steps_new",
        "    - new since v0.1.0",
    ]


def test_release_type_asks_for_a_patch_when_only_a_new_package_is_released(
    repo, monkeypatch, capsys
):
    # The commit analyzer finds no releasable commit here; this keeps the release.
    _add_new_package(repo, monkeypatch)
    assert release_scope.main(["--since", "v0.1.0", "--release-type"]) == 0
    assert capsys.readouterr().out == "patch\n"


def test_release_type_asks_for_a_patch_for_an_sdk_version_moved_by_a_refactor(repo, capsys):
    _bump_sdk(repo, "1.1.1", "hegemony-step-sdk>=1.1,<2", "refactor(sdk): tidy")
    assert release_scope.main(["--since", "v0.1.0", "--release-type"]) == 0
    assert capsys.readouterr().out == "patch\n"


def test_release_type_is_empty_when_nothing_is_released(repo, capsys):
    assert release_scope.main(["--since", "v0.1.0", "--release-type"]) == 0
    assert capsys.readouterr().out == ""


def test_notes_are_empty_when_nothing_is_released(repo, capsys):
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.2.0"]) == 0
    assert capsys.readouterr().out == ""


def test_set_version_bumps_only_the_released_packages_and_pins_the_kept_versions(repo, monkeypatch):
    _commit(repo, f"{SUPPORT}/src.py", "fix(ssh): mend")
    release_dirs = tuple(repo / path for path in LAYOUT if path != SDK)
    monkeypatch.setattr(set_version, "RELEASE_DIRS", release_dirs)
    monkeypatch.setattr(set_version, "PLUGIN_DIRS", release_dirs)
    monkeypatch.setattr(set_version, "SDK_DIR", repo / SDK)
    monkeypatch.setattr(set_version, "RUNNER_IMAGES", ())
    monkeypatch.setattr(set_version, "read_sdk_version", lambda: "1.1.0")
    monkeypatch.setattr(set_version, "write_pins", lambda version: None)
    monkeypatch.setattr(sys, "argv", ["set_version.py", "0.1.1", "--since", "v0.1.0"])

    set_version.main()

    def project(path: str) -> str:
        return (repo / path / "pyproject.toml").read_text()

    assert 'version = "0.1.1"' in project(SUPPORT)
    assert 'version = "0.1.1"' in project(NETMIKO)
    assert '"hegemony-transport-support==0.1.1"' in project(NETMIKO)
    for kept in (GENERAL, CONTAINER, ANSIBLE):
        assert 'version = "0.1.0"' in project(kept), kept
    # A pin on a package the release keeps names its kept version.
    assert '"hegemony-steps-container==0.1.0"' in project(ANSIBLE)
    assert 'version = "1.1.0"' in project(SDK)


def test_set_version_refuses_a_release_of_nothing(repo, monkeypatch):
    monkeypatch.setattr(set_version, "SDK_DIR", repo / SDK)
    monkeypatch.setattr(sys, "argv", ["set_version.py", "0.1.1", "--since", "v0.1.0"])
    with pytest.raises(SystemExit, match="No package to release since v0.1.0"):
        set_version.main()


def test_changelog_section_groups_commits():
    commits = [
        Commit("aaa1111", "feat(netcli): add a field"),
        Commit("bbb2222", "fix(netcli): mend a path"),
        Commit("ccc3333", "feat(netcli)!: drop an option"),
        Commit("ddd4444", "refactor(sdk): tidy"),
    ]
    text = package_changelog.section("0.2.0", "2026-01-02", commits, [])
    assert text.startswith("## 0.2.0 (2026-01-02)\n")
    assert "### Breaking changes\n\n- drop an option (ccc3333)" in text
    assert "### Features\n\n- add a field (aaa1111)" in text
    assert "### Bug fixes\n\n- mend a path (bbb2222)" in text
    assert "### Other changes\n\n- tidy (ddd4444)" in text
    assert "Dependencies" not in text
    assert text.index("Breaking") < text.index("Features") < text.index("Bug fixes")


def test_changelog_files_a_breaking_footer_with_its_note():
    commits = [
        Commit(
            "aaa1111",
            "chore(deps): bump\n\nBREAKING CHANGE: needs Python 3.13\nand a new uv.\n"
            "Signed-off-by: A Person <a@example.invalid>",
        ),
        Commit("bbb2222", "fix(netcli): mend\n\nBREAKING-CHANGE: drops the old flag"),
    ]
    text = package_changelog.section("0.2.0", "2026-01-02", commits, [])
    assert (
        "### Breaking changes\n\n- bump: needs Python 3.13 and a new uv. (aaa1111)\n"
        "- mend: drops the old flag (bbb2222)\n" in text
    )


def test_changelog_reads_a_breaking_note_that_starts_on_the_next_line():
    message = (
        "chore(deps)!: bump\n\nBREAKING CHANGE:\nneeds Python 3.13.\n\nRun uv sync.\n\n"
        "Signed-off-by: Test <test@example.invalid>"
    )
    text = package_changelog.section("0.2.0", "2026-12-10", [Commit("bbb2222", message)], [])
    assert "- bump: needs Python 3.13. Run uv sync. (bbb2222)\n" in text


def test_changelog_keeps_trailers_and_issue_references_out_of_the_note():
    message = (
        "chore(deps)!: bump\n\nBREAKING CHANGE: needs Python 3.13.\n\n"
        "Closes #34\nRefs: #12\nSigned-off-by: Test <test@example.invalid>"
    )
    text = package_changelog.section("0.2.0", "2026-12-10", [Commit("bbb2222", message)], [])
    assert "- bump: needs Python 3.13. (bbb2222)\n" in text


def test_changelog_keeps_a_fix_that_only_mentions_breaking_change_a_fix():
    commits = [Commit("aaa1111", "fix: handle the literal BREAKING CHANGE: token")]
    text = package_changelog.section("0.2.0", "2026-01-02", commits, [])
    assert "### Bug fixes\n\n- handle the literal BREAKING CHANGE: token (aaa1111)" in text
    assert "Breaking changes" not in text


def test_changelog_files_a_breaking_footer_on_a_plain_revert():
    commits = [
        Commit(
            "aaa1111",
            'Revert "feat: add"\n\nThis reverts commit 0123abc.\n\nBREAKING CHANGE: drops add',
        ),
        Commit("bbb2222", 'Revert "fix: mend"\n\nThis reverts commit 4567def.'),
    ]
    text = package_changelog.section("0.2.0", "2026-01-02", commits, [])
    assert '### Breaking changes\n\n- Revert "feat: add": drops add (aaa1111)\n' in text
    assert '### Reverts\n\n- Revert "fix: mend" (bbb2222)\n' in text


def test_changelog_names_the_dependencies_that_moved():
    text = package_changelog.section(
        "0.2.0",
        "2026-01-02",
        [],
        [("hegemony-step-sdk", "1.2.0"), ("hegemony-transport-support", "0.2.0")],
    )
    assert (
        "### Dependencies\n\n- hegemony-step-sdk 1.2.0\n- hegemony-transport-support 0.2.0\n"
        in text
    )


def test_the_sdk_changelog_names_the_release_that_publishes_it():
    text = package_changelog.section("1.2.0", "2026-01-02", [], [], "0.60.0")
    assert text.startswith("## 1.2.0 (2026-01-02, Release v0.60.0)\n")
    # A package at the release version needs no such note.
    assert package_changelog.section("0.60.0", "2026-01-02", [], [], "0.60.0").startswith(
        "## 0.60.0 (2026-01-02)\n"
    )


def test_changelog_prepends_after_the_title(tmp_path):
    changelog = tmp_path / "CHANGELOG.md"
    package_changelog.prepend(changelog, "## 0.1.0 (2026-01-01)\n\n- old\n")
    package_changelog.prepend(changelog, "## 0.2.0 (2026-01-02)\n\n- new\n")
    text = changelog.read_text()
    assert text.startswith("# Changelog\n\n## 0.2.0")
    assert text.index("0.2.0") < text.index("0.1.0")


def test_prune_keeps_only_the_released_files(tmp_path):
    for name in (
        "hegemony_steps_netcli-0.60.0-py3-none-any.whl",
        "hegemony_steps_netcli-0.60.0.tar.gz",
        "hegemony_steps_general-0.59.2-py3-none-any.whl",
        "hegemony_steps_general-0.59.2.tar.gz",
        "hegemony_step_sdk-1.2.0-py3-none-any.whl",
        "hegemony_step_sdk-1.2.0.tar.gz",
    ):
        (tmp_path / name).write_text("x")
    keep = prune_dist.distribution_files("hegemony-steps-netcli", "0.60.0")
    keep |= prune_dist.distribution_files("hegemony-step-sdk", "1.2.0")
    kept = prune_dist.prune(tmp_path, keep)
    assert [path.name for path in kept] == [
        "hegemony_step_sdk-1.2.0-py3-none-any.whl",
        "hegemony_step_sdk-1.2.0.tar.gz",
        "hegemony_steps_netcli-0.60.0-py3-none-any.whl",
        "hegemony_steps_netcli-0.60.0.tar.gz",
    ]
    assert sorted(path.name for path in tmp_path.iterdir()) == [path.name for path in kept]


def test_prune_fails_when_a_released_file_is_missing(tmp_path):
    (tmp_path / "hegemony_steps_netcli-0.60.0.tar.gz").write_text("x")
    keep = prune_dist.distribution_files("hegemony-steps-netcli", "0.60.0")
    with pytest.raises(SystemExit, match="hegemony_steps_netcli-0.60.0-py3-none-any.whl"):
        prune_dist.prune(tmp_path, keep)
