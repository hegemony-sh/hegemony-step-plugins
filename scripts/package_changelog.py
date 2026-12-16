# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Prepend this release's section to the CHANGELOG.md of each released package.

The repository's CHANGELOG.md lists every release; a package's own changelog
lists only the commits that touched that package, so someone upgrading one
plugin reads only what concerns it. A package released because a package of
this repository it depends on was (a transport for a new SDK, a tool step for
a new ``hegemony-steps-container``) gets a "Dependencies" line for each.

The SDK's section carries the SDK's own version, the release that publishes
it and every commit that changed it, since its version moves for any change
(scripts/sdk_version.py). Run it
after scripts/set_version.py, so each dependency's version is the new one.

Usage:
    python scripts/package_changelog.py 0.60.0 --since v0.59.2
"""

from __future__ import annotations

import argparse
import datetime
import re
import tomllib
from pathlib import Path

from package_paths import ROOT
from release_scope import Commit, breaking_note, is_breaking, plan, release_version

HEADER = "# Changelog\n"

_TYPE = re.compile(r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]*)\))?(?P<bang>!)?:\s*(?P<text>.*)$")
_SECTIONS = (
    ("breaking", "Breaking changes"),
    ("feat", "Features"),
    ("fix", "Bug fixes"),
    ("perf", "Performance"),
    ("revert", "Reverts"),
    ("other", "Other changes"),
)
_KEYS = {key for key, _ in _SECTIONS}


def _section_of(commit: Commit) -> tuple[str, str]:
    """(section key, entry text) of a commit."""
    match = _TYPE.match(commit.subject)
    if match is None and is_breaking(commit.message):
        note = breaking_note(commit.message)
        return ("breaking", f"{commit.subject}: {note}" if note else commit.subject)
    if match is None:
        # A plain git revert (Revert "..."), or a subject with no type.
        key = "revert" if commit.subject.startswith("Revert ") else "other"
        return (key, commit.subject)
    if is_breaking(commit.message):
        note = breaking_note(commit.message)
        return ("breaking", f"{match['text']}: {note}" if note else match["text"])
    key = match["type"] if match["type"] in _KEYS else "other"
    return (key, match["text"])


def section(
    version: str,
    date: str,
    commits: list[Commit],
    dependencies: list[tuple[str, str]],
    release: str | None = None,
) -> str:
    """The Markdown section for one package and release.

    ``dependencies`` lists (distribution, new version) of the released packages
    of this repository whose new version moves this one's requirement.
    ``release`` names the release for a package whose version is not the
    release's (the SDK).
    """
    published = f", Release v{release}" if release and release != version else ""
    lines = [f"## {version} ({date}{published})", ""]
    grouped: dict[str, list[str]] = {}
    for commit in commits:
        key, text = _section_of(commit)
        grouped.setdefault(key, []).append(f"- {text} ({commit.sha})")
    for key, title in _SECTIONS:
        if key in grouped:
            lines += [f"### {title}", "", *grouped[key], ""]
    if dependencies:
        lines += ["### Dependencies", ""]
        lines += [f"- {name} {dependency_version}" for name, dependency_version in dependencies]
        lines.append("")
    return "\n".join(lines) + "\n"


def prepend(changelog: Path, text: str) -> None:
    """Insert ``text`` after the changelog's title, creating the file if needed."""
    body = changelog.read_text(encoding="utf-8") if changelog.exists() else HEADER
    body = body.removeprefix(HEADER).lstrip("\n")
    changelog.write_text(f"{HEADER}\n{text}\n{body}".rstrip("\n") + "\n", encoding="utf-8")


def _project(package_dir: Path) -> dict:
    with (package_dir / "pyproject.toml").open("rb") as file:
        return tomllib.load(file)["project"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v")
    parser.add_argument("--since", default="", help="Last release tag (empty: none)")
    args = parser.parse_args(argv)
    version = args.version.removeprefix("v")
    date = datetime.datetime.now(datetime.UTC).date().isoformat()
    planned = plan(args.since or None)
    for package_dir, commits in planned.released.items():
        dependencies = [
            (_project(dependency)["name"], _project(dependency)["version"])
            for dependency in planned.dependencies[package_dir]
        ]
        package_version = release_version(package_dir, version)
        changelog = package_dir / "CHANGELOG.md"
        prepend(changelog, section(package_version, date, commits, dependencies, version))
        print(f"{changelog.relative_to(ROOT)}: {package_version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
