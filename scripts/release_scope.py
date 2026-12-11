# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide which packages the next release publishes.

Since the last release tag:

- The SDK (``hegemony-step-sdk``) is released when its version moved. A pull
  request sets that version by hand (scripts/sdk_version.py), and the SDK
  check makes it move whenever anything in ``packages/step_sdk`` changed, so
  the commit types do not decide for the SDK.
- Any other package is released when a releasable commit touches its
  directory (or ``images/<name>`` of the runner image its step defaults to):
  ``feat``, ``fix``, ``perf``, a revert that names the reverted commit (as
  ``git revert`` writes it) or a breaking change, as ``.releaserc.json``
  releases. A ``ci``, ``test`` or ``docs`` commit, or a ``fix`` that touches
  no package directory, releases nothing. A package the last tag did not
  have yet is released whatever its commits. A commit and its ``git revert``
  both since the tag cancel out, as they do for semantic-release.
- A package that depends on a released package of this repository is
  released too when its requirement on it moves: always for an exact pin
  (``==``: the transports and ``hegemony-transport-support`` on the SDK, a
  step on a sibling step wheel such as ``hegemony-steps-container``) and for
  any requirement on a sibling wheel (scripts/set_version.py pins those
  exactly, whatever they say), and for a range on the SDK (a step's
  ``>=X.Y,<X+1``) when the range differs from the last tag's. This repeats until nothing more is added.

Every package but the SDK that is released takes the release version, so a
release always publishes at least one package at the tag's version: an SDK
release also releases ``hegemony-transport-support``, which pins it exactly.

Usage:
    python scripts/release_scope.py                    # since the last v* tag
    python scripts/release_scope.py --since v0.59.2
    python scripts/release_scope.py --github-output    # any=… and packages=… lines
    python scripts/release_scope.py --notes 0.60.0     # the release notes' package table
    python scripts/release_scope.py --release-type     # patch when anything is released

``--release-type`` is semantic-release's second commit analyzer. The first
reads only the commit types, so an SDK version moved by a ``refactor`` or a
package added by a ``chore`` would release nothing; this one asks for at
least a patch whenever a package is released, and the larger of the two wins.

The default output lists one package directory per line with the commit
subjects that release it, for a person to read.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

from package_paths import PACKAGE_DIRS, ROOT, RUNNER_IMAGES, SDK_DIR


class Commit(NamedTuple):
    sha: str  # abbreviated
    message: str

    @property
    def subject(self) -> str:
        return self.message.split("\n", 1)[0]


# The types .releaserc.json releases, with an optional scope; "!" before the
# colon marks a breaking change of any type.
_RELEASABLE_HEADER = re.compile(r"^(?:feat|fix|perf)(?:\([^)]*\))?!?:\s")
_BREAKING_HEADER = re.compile(r"^[a-z]+(?:\([^)]*\))?!:\s")
_BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE:\s", re.MULTILINE)
# The conventionalcommits preset's revertPattern: semantic-release's
# `revert: true` rule matches only a message that names the reverted commit
# ("This reverts commit <sha>."), as `git revert` writes it. A bare
# "revert: ..." header has the type "revert", which no rule releases.
_REVERT = re.compile(
    r'^(?:Revert|revert:)\s"?([\s\S]+?)"?\s*This reverts commit (\w*)\.', re.IGNORECASE
)
# A git trailer line (Signed-off-by:, Refs:) or an issue reference (Closes #12).
_TRAILER = re.compile(r"^[A-Za-z][A-Za-z0-9-]*(?::\s| #\d)")
#: A requirement's distribution name; the rest is its extras, constraint and marker.
_REQUIREMENT_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def is_breaking(message: str) -> bool:
    """Whether a commit message marks a breaking change: ``!`` before the
    header's colon, or a ``BREAKING CHANGE:`` footer."""
    header = message.split("\n", 1)[0]
    return bool(_BREAKING_HEADER.match(header) or _BREAKING_FOOTER.search(message))


def breaking_note(message: str) -> str | None:
    """The text of a ``BREAKING CHANGE:`` footer on one line, or None.

    The text may start on the next line and run over several paragraphs; it
    ends at a trailer such as ``Signed-off-by:``.
    """
    match = _BREAKING_FOOTER.search(message)
    if match is None:
        return None
    lines = []
    for line in message[match.end() :].splitlines():
        if lines and _TRAILER.match(line):
            break
        if line.strip():
            lines.append(line.strip())
    return " ".join(lines) or None


def is_releasable(message: str) -> bool:
    """Whether a commit message releases under the repository's release rules."""
    header = message.split("\n", 1)[0]
    return bool(
        _RELEASABLE_HEADER.match(header)
        or _BREAKING_HEADER.match(header)
        or _REVERT.match(message)
        or _BREAKING_FOOTER.search(message)
    )


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def last_tag() -> str | None:
    """The newest v* tag reachable from HEAD, or None before the first release."""
    result = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() or None


def source_paths(package_dir: Path) -> list[Path]:
    """The paths whose commits release ``package_dir``: its directory, and the
    ``images/<name>`` of every runner image its steps default to."""
    return [
        package_dir,
        *(image.directory for image in RUNNER_IMAGES if image.owner == package_dir),
    ]


def commits_since(
    since: str | None, package_dir: Path, *, releasable_only: bool = True
) -> list[Commit]:
    """Non-merge commits since ``since`` touching ``package_dir``'s sources, newest first.

    Only the releasable ones unless ``releasable_only`` is false. A commit and
    its ``git revert`` both in the range cancel out and are left out, as
    semantic-release's commit analyzer leaves them out. ``--full-history``
    keeps a branch's commit that a merge identical to its first parent would
    otherwise hide from a path-limited log.
    """
    revisions = f"{since}..HEAD" if since else "HEAD"
    paths = [_rel(path) for path in source_paths(package_dir)]
    log = _git(
        "log",
        "--no-merges",
        "--full-history",
        "--format=%H%x1f%h%x1f%B%x1e",
        revisions,
        "--",
        *paths,
    )
    entries = []
    for entry in log.split("\x1e"):
        full, _, rest = entry.strip().partition("\x1f")
        sha, _, message = rest.partition("\x1f")
        if full:
            entries.append((full, Commit(sha, message.strip())))
    headers = {full: commit.message.split("\n", 1)[0].strip() for full, commit in entries}
    cancelled: set[str] = set()
    # Newest first, as semantic-release reads them. A revert cancels the commit
    # whose full hash and header it names, once: a revert already cancelled by a
    # later revert of it cancels nothing, so a reverted revert restores the
    # original commit, and an edited revert message cancels nothing.
    for full, commit in entries:
        if full in cancelled:
            continue
        revert = _REVERT.match(commit.message)
        if revert is None:
            continue
        reverted = revert.group(2)
        if (
            reverted != full
            and reverted not in cancelled
            and headers.get(reverted) == revert.group(1).strip()
        ):
            cancelled.update((full, reverted))
    return [
        commit
        for full, commit in entries
        if full not in cancelled and (not releasable_only or is_releasable(commit.message))
    ]


def releasable_commits(since: str | None, package_dir: Path) -> list[Commit]:
    """Releasable non-merge commits since ``since`` touching ``package_dir``, newest first."""
    return commits_since(since, package_dir)


def _project(package_dir: Path) -> dict:
    with (package_dir / "pyproject.toml").open("rb") as file:
        return tomllib.load(file)["project"]


def _project_at(tag: str, package_dir: Path) -> dict | None:
    """``package_dir``'s project table at ``tag``; None when the tag has no such package."""
    path = f"{_rel(package_dir)}/pyproject.toml"
    if not _git("ls-tree", "--name-only", tag, "--", path).strip():
        return None
    return tomllib.loads(_git("show", f"{tag}:{path}"))["project"]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirements(project: dict | None) -> dict[str, str]:
    """Normalized distribution name -> its requirement, whitespace removed."""
    found: dict[str, str] = {}
    for dependency in (project or {}).get("dependencies", []):
        match = _REQUIREMENT_NAME.match(dependency)
        if match:
            found[normalize(match.group(1))] = "".join(dependency.split())
    return found


def _is_exact(requirement: str) -> bool:
    return "==" in requirement.split(";", 1)[0]


class Scope(NamedTuple):
    #: Package directory -> the commits that release it, for released packages
    #: only, in PACKAGE_DIRS order. A package released only for a dependency
    #: gets an empty list (the SDK: every commit that touched it).
    released: dict[Path, list[Commit]]
    #: Package directory -> the released packages of this repository whose new
    #: version moves its requirement (the reason it is released, or one more).
    dependencies: dict[Path, list[Path]]


def plan(since: str | None) -> Scope:
    """The packages released since ``since`` and the dependencies that pull them in.

    Before the first release (``since`` is None) every package is released.
    """
    released: dict[Path, list[Commit]] = {}
    if since is None:
        released = {
            package_dir: releasable_commits(None, package_dir) for package_dir in PACKAGE_DIRS
        }
        return Scope(released, {package_dir: [] for package_dir in PACKAGE_DIRS})

    before = {package_dir: _project_at(since, package_dir) for package_dir in PACKAGE_DIRS}
    now = {package_dir: _project(package_dir) for package_dir in PACKAGE_DIRS}
    for package_dir in PACKAGE_DIRS:
        old = before[package_dir]
        if package_dir == SDK_DIR:
            if old is None or old["version"] != now[package_dir]["version"]:
                released[package_dir] = commits_since(since, package_dir, releasable_only=False)
            continue
        commits = releasable_commits(since, package_dir)
        if commits or old is None:
            released[package_dir] = commits

    by_name = {normalize(now[package_dir]["name"]): package_dir for package_dir in PACKAGE_DIRS}
    dependencies: dict[Path, list[Path]] = {}
    added = True
    while added:
        added = False
        for package_dir in PACKAGE_DIRS:
            requirements = _requirements(now[package_dir])
            old_requirements = _requirements(before[package_dir])
            moved = [
                by_name[name]
                for name, requirement in requirements.items()
                if by_name.get(name) in released
                and (
                    # set_version pins every sibling wheel exactly, whatever
                    # the requirement says; only the SDK keeps a range.
                    by_name[name] != SDK_DIR
                    or _is_exact(requirement)
                    or requirement != old_requirements.get(name)
                )
            ]
            if moved and dependencies.get(package_dir) != moved:
                dependencies[package_dir] = moved
                if package_dir not in released:
                    released[package_dir] = []
                    added = True
    ordered = [package_dir for package_dir in PACKAGE_DIRS if package_dir in released]
    return Scope(
        {package_dir: released[package_dir] for package_dir in ordered},
        {package_dir: dependencies.get(package_dir, []) for package_dir in ordered},
    )


def scope(since: str | None) -> dict[Path, list[Commit]]:
    """Package directory -> the commits that release it, for released packages only."""
    return plan(since).released


def release_version(package_dir: Path, version: str) -> str:
    """The version ``package_dir`` takes when released as ``version``: the SDK keeps its own."""
    return _project(package_dir)["version"] if package_dir == SDK_DIR else version


def _dependency_names(dependencies: list[Path]) -> str:
    names = [f"`{_project(package_dir)['name']}`" for package_dir in dependencies]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def notes(planned: Scope, version: str) -> str:
    """The release notes' table of every package and its version after the release.

    semantic-release appends it to the notes of the commits. The release tag
    names a snapshot of the whole repository, which the platform pins; each
    package keeps its own version, the tag of the release that last published
    it (the SDK: its own version). The table shows both: a released package
    gets ``version``, any other keeps the version its ``pyproject.toml``
    holds, and the last column marks what this release publishes.
    """
    lines = [
        "### Package versions at this tag",
        "",
        "| Package | Version | Published by this release |",
        "| --- | --- | --- |",
    ]
    for package_dir in PACKAGE_DIRS:
        project = _project(package_dir)
        if package_dir not in planned.released:
            mark, package_version = "", project["version"]
        else:
            package_version = release_version(package_dir, version)
            dependencies = planned.dependencies[package_dir]
            # A package with no commit of its own and no moved dependency is
            # new since the last release (or this is the first one).
            if planned.released[package_dir] or package_dir == SDK_DIR or not dependencies:
                mark = "yes"
            else:
                plural = "s" if len(dependencies) > 1 else ""
                mark = f"yes, for the new {_dependency_names(dependencies)} version{plural}"
        lines.append(f"| `{project['name']}` | {package_version} | {mark} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decide which packages the next release bumps.")
    parser.add_argument("--since", help="Last release tag (default: the newest v* tag)")
    parser.add_argument(
        "--github-output",
        action="store_true",
        help="Print any=true|false and packages=<space-separated directories>",
    )
    parser.add_argument(
        "--release-type",
        action="store_true",
        help="Print patch when a package is released, else nothing (for semantic-release)",
    )
    parser.add_argument(
        "--notes",
        metavar="VERSION",
        help="Print the release notes' table of every package, the released ones at VERSION",
    )
    args = parser.parse_args(argv)
    since = args.since or last_tag()
    planned = plan(since)
    released = planned.released
    names = [_rel(package_dir) for package_dir in released]
    if args.release_type:
        if released:
            print("patch")
        return 0
    if args.notes:
        if released:
            print(notes(planned, args.notes.removeprefix("v")))
        return 0
    if args.github_output:
        print(f"any={'true' if released else 'false'}")
        print(f"packages={' '.join(names)}")
        return 0
    if not released:
        print(f"Nothing to release since {since}.")
        return 0
    print(f"Released since {since or 'the start'}:")
    for name, package_dir in zip(names, released, strict=True):
        reasons = [commit.subject for commit in released[package_dir]]
        if package_dir == SDK_DIR:
            reasons = [f"SDK version {_project(SDK_DIR)['version']}", *reasons]
        dependencies = planned.dependencies[package_dir]
        if dependencies:
            reasons.append(f"new version of {_dependency_names(dependencies)}")
        if not reasons:
            reasons = ["first release" if since is None else f"new since {since}"]
        print(f"  {name}")
        for reason in reasons:
            print(f"    - {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
