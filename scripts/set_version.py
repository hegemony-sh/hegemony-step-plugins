# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Set the release version on the packages a release bumps, and every pin on them.

With ``--since TAG`` only the packages ``release_scope.py`` picks get the new
version; the others keep theirs. Without it every package but the SDK does
(the first release, or a deliberate bump of the whole repository).

The SDK keeps its own version, which a pull request sets by hand
(scripts/sdk_version.py); each wheel's SDK requirement follows that version,
in the form its kind takes (CONVENTIONS.md, "Plugin kinds"). Each pin on a
sibling wheel names that wheel's version, new or kept, and each runner image
tag moves to the minor version of the released step package that defaults
to it.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path

from package_paths import PLUGIN_DIRS, RELEASE_DIRS, RUNNER_IMAGES, SDK_DIR
from release_scope import normalize, scope
from sdk_version import read_sdk_version, write_pins

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.+-]+)?$")


def _replace(pattern: str, replacement: str, text: str, *, path: str) -> str:
    next_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"Could not update {path}: pattern not found")
    return next_text


def _set_project_version(pyproject, version: str) -> None:
    text = pyproject.read_text(encoding="utf-8")
    text = _replace(
        r'^version = "[^"]+"$',
        f'version = "{version}"',
        text,
        path=str(pyproject),
    )
    pyproject.write_text(text, encoding="utf-8")


#: A dependency on another wheel of this monorepo other than the SDK (a tool
#: handler built on hegemony-steps-container, say), in a quoted dependency
#: string. Every such constraint (``==``, ``>=``, a range) becomes an exact pin
#: on that wheel's version, and a release of the wheel releases the packages
#: that pin it (release_scope.py); an environment marker after it is kept, and
#: a pyproject without one is left alone. The constraint is required, so a bare
#: name (``name = "hegemony-steps-tf"``) and a ``[tool.uv.sources]`` key never
#: match.
SIBLING_PIN = re.compile(
    r'"(hegemony[-_.](?:steps|probe|transport)[-_.][a-z0-9._-]+\s*(?:\[[^\]"]*\])?)\s*'
    r'(?:===|==|>=|<=|~=|!=|>|<)[^";]*',
    re.IGNORECASE,
)


def set_sibling_pins(text: str, versions: str | Mapping[str, str]) -> str:
    """``text`` (a pyproject) with every sibling-wheel constraint pinned exactly.

    ``versions`` is one version for every sibling, or each sibling's version by
    normalized name; a sibling missing from it is not a wheel of this repository.
    """

    def pin(match: re.Match[str]) -> str:
        requirement = match.group(1).rstrip()
        if isinstance(versions, str):
            return f'"{requirement}=={versions}'
        name = normalize(re.split(r"\s*\[", requirement, maxsplit=1)[0])
        if name not in versions:
            raise SystemExit(f"{requirement} is not a package of this repository")
        return f'"{requirement}=={versions[name]}'

    return SIBLING_PIN.sub(pin, text)


def _set_sibling_pins(pyproject, versions: Mapping[str, str]) -> None:
    text = pyproject.read_text(encoding="utf-8")
    pyproject.write_text(set_sibling_pins(text, versions), encoding="utf-8")


def _name_and_version(package_dir: Path) -> tuple[str, str]:
    with (package_dir / "pyproject.toml").open("rb") as file:
        project = tomllib.load(file)["project"]
    return normalize(project["name"]), project["version"]


def _runner_image_tag(repository: str) -> re.Pattern[str]:
    """``repository:X.Y``, the tag that names a minor version.

    A sentence may end right after it, but a patch version (``:0.6.0``) is not it.
    """
    return re.compile(re.escape(repository) + r":\d+\.\d+(?!\.?\d)")


def set_runner_image_tag(text: str, version: str, repository: str) -> str:
    """``text`` with every ``repository:X.Y`` naming the minor version of ``version``."""
    minor = ".".join(version.split(".")[:2])
    return _runner_image_tag(repository).sub(f"{repository}:{minor}", text)


def _set_runner_image_tags(bumped: list[Path], version: str) -> None:
    """Move the images of the released step packages to ``version``'s minor."""
    for image in RUNNER_IMAGES:
        if image.owner not in bumped:
            continue
        for index, path in enumerate(image.files):
            text = path.read_text(encoding="utf-8")
            # The first file holds the step's default: losing it must not pass silently.
            if index == 0 and not _runner_image_tag(image.repository).search(text):
                raise SystemExit(f"Could not update {path}: {image.repository}:X.Y not found")
            path.write_text(set_runner_image_tag(text, version, image.repository), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v, e.g. 0.2.0")
    parser.add_argument(
        "--since",
        help="Last release tag: bump only the packages released since it (empty: all)",
    )
    args = parser.parse_args()

    version = args.version.removeprefix("v")
    if not SEMVER.fullmatch(version):
        raise SystemExit(f"Invalid semver release version: {args.version}")

    if args.since is None:
        bumped = list(RELEASE_DIRS)
    else:
        # The SDK may be released too, at the version its pull request set.
        bumped = [path for path in scope(args.since or None) if path != SDK_DIR]
        if not bumped:
            raise SystemExit(f"No package to release since {args.since}")
    for package_dir in bumped:
        _set_project_version(package_dir / "pyproject.toml", version)
        print(f"{package_dir.name}: {version}")
    versions = dict(_name_and_version(package_dir) for package_dir in PLUGIN_DIRS)
    for plugin_dir in PLUGIN_DIRS:
        _set_sibling_pins(plugin_dir / "pyproject.toml", versions)
    write_pins(read_sdk_version())

    _set_runner_image_tags(bumped, version)


if __name__ == "__main__":
    main()
