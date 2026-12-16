# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Keep in dist/ only the wheels and sdists of the packages being released.

The release builds and smoke-installs every package together, then publishes
only the packages it releases (scripts/release_scope.py): those carry the
release version, or for the SDK its own new version. The others keep an older
version that is already on PyPI and in an earlier Release.

Run it after scripts/set_version.py and scripts/build_wheels.py.

Usage:
    python scripts/prune_dist.py 0.60.0 --since v0.59.2
"""

from __future__ import annotations

import argparse
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path

from package_paths import ROOT
from release_scope import plan, release_version


def distribution_files(name: str, version: str) -> set[str]:
    """The wheel and sdist file names of distribution ``name`` at ``version``."""
    stem = f"{re.sub(r'[-_.]+', '_', name).lower()}-{version}"
    return {f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"}


def prune(dist: Path, keep: Iterable[str]) -> list[Path]:
    """Delete every wheel and sdist not named in ``keep`` and return the kept ones, sorted.

    Fails when a file to keep is missing, so a release never publishes part of
    a package.
    """
    wanted = set(keep)
    kept = []
    for path in sorted([*dist.glob("*.whl"), *dist.glob("*.tar.gz")]):
        if path.name in wanted:
            kept.append(path)
        else:
            path.unlink()
    missing = sorted(wanted - {path.name for path in kept})
    if missing:
        raise SystemExit("Missing from dist/: " + ", ".join(missing))
    return kept


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v")
    parser.add_argument("--since", default="", help="Last release tag (empty: none)")
    args = parser.parse_args(argv)
    version = args.version.removeprefix("v")
    keep: set[str] = set()
    for package_dir in plan(args.since or None).released:
        with (package_dir / "pyproject.toml").open("rb") as file:
            name = tomllib.load(file)["project"]["name"]
        keep |= distribution_files(name, release_version(package_dir, version))
    if not keep:
        raise SystemExit(f"No package to release since {args.since}")
    for path in prune(ROOT / "dist", keep):
        print(path.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
