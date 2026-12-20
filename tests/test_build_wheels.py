# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The build fails on an sdist PyPI will refuse for its tar format.

PyPI will require new sdists to use the pax tar format; uv_build before 0.13
writes GNU headers. The tarballs here are written by the standard library in
each format, so the check is tested against the real header layouts.
"""

from __future__ import annotations

import importlib.util
import io
import sys
import tarfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
# Over 100 characters, so it needs a long-name entry: an extra GNU header, or
# a pax extended header.
LONG_NAME = "pkg-1.0/" + "a" * 120 + ".py"


def _build_wheels():
    # The scripts import each other by bare name, as they do when run.
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("build_wheels", SCRIPTS / "build_wheels.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sdist(path: Path, tar_format: int, names: tuple[str, ...]) -> Path:
    with tarfile.open(path, "w:gz", format=tar_format) as archive:
        for name in names:
            data = b"x" * 700  # spans two blocks, so skipping file data is exercised
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def test_a_gnu_sdist_is_reported_entry_by_entry(tmp_path: Path) -> None:
    build_wheels = _build_wheels()
    sdist = _sdist(tmp_path / "pkg-1.0.tar.gz", tarfile.GNU_FORMAT, ("pkg-1.0/PKG-INFO", LONG_NAME))

    entries = build_wheels.non_pax_entries(sdist)

    assert entries[0] == "pkg-1.0/PKG-INFO"
    assert len(entries) == 3  # the long name adds a GNU ././@LongLink header


def test_pax_and_plain_ustar_sdists_pass(tmp_path: Path) -> None:
    build_wheels = _build_wheels()
    pax = _sdist(tmp_path / "pax-1.0.tar.gz", tarfile.PAX_FORMAT, ("pkg-1.0/PKG-INFO", LONG_NAME))
    ustar = _sdist(tmp_path / "ustar-1.0.tar.gz", tarfile.USTAR_FORMAT, ("pkg-1.0/PKG-INFO",))

    assert build_wheels.non_pax_entries(pax) == []
    assert build_wheels.non_pax_entries(ustar) == []


def test_the_failures_name_only_the_sdists_in_gnu_format(tmp_path: Path) -> None:
    build_wheels = _build_wheels()
    _sdist(tmp_path / "good-1.0.tar.gz", tarfile.PAX_FORMAT, ("good-1.0/PKG-INFO",))
    _sdist(tmp_path / "bad-1.0.tar.gz", tarfile.GNU_FORMAT, ("bad-1.0/PKG-INFO",))
    (tmp_path / "good-1.0-py3-none-any.whl").write_bytes(b"not a tar")

    failures = build_wheels.sdist_format_failures(tmp_path)

    assert len(failures) == 1
    assert failures[0].startswith("bad-1.0.tar.gz: 1 entries")
    assert "'bad-1.0/PKG-INFO'" in failures[0]
