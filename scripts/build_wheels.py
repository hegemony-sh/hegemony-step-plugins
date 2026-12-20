# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Build every package's wheel and sdist into the repository-level dist directory.

Wheels and sdists from an earlier build are removed first, so dist/ holds
exactly one wheel and one sdist per package: the files a release publishes
on PyPI and attaches to its GitHub Release.

It then fails if any sdist is not in the pax tar format, which PyPI will
require for new uploads.
"""

from __future__ import annotations

import gzip
import subprocess
from pathlib import Path

from package_paths import PACKAGE_DIRS, ROOT

BLOCK = 512
#: The magic and version a POSIX ustar or pax header carries. A GNU header has
#: b"ustar  \0" here and a V7 header nothing, and PyPI will refuse both.
POSIX_MAGIC = b"ustar\x0000"


def non_pax_entries(sdist: Path) -> list[str]:
    """Name every entry of a gzipped tar whose header is not POSIX ustar or pax."""
    found: list[str] = []
    pax_size: int | None = None
    with gzip.open(sdist, "rb") as stream:
        while len(header := stream.read(BLOCK)) == BLOCK and header.strip(b"\0"):
            name = header[:100].rstrip(b"\0").decode("utf-8", "replace") or "<unnamed>"
            if header[257:265] != POSIX_MAGIC:
                found.append(name)
            if header[124] & 0x80:
                # A base-256 size is a GNU extension; the entry is already
                # listed and its data cannot be skipped reliably.
                break
            size = int(header[124:136].strip(b"\0 ") or b"0", 8)
            padded = -(-size // BLOCK) * BLOCK
            if header[156:157] == b"x":
                # A pax extended header: its records apply to the next entry,
                # and a size record there overrides that entry's header size.
                pax_size = _pax_size(stream.read(size))
                stream.seek(stream.tell() + padded - size)
                continue
            if pax_size is not None:
                size, pax_size = pax_size, None
                padded = -(-size // BLOCK) * BLOCK
            stream.seek(stream.tell() + padded)
    return found


def _pax_size(records: bytes) -> int | None:
    """Return the size record of a pax extended header, if it has one.

    Each record is "<length> <key>=<value>\\n", where length counts the whole record.
    """
    pos = 0
    while pos < len(records):
        length_field, _, rest = records[pos:].partition(b" ")
        length = int(length_field)
        if length <= len(length_field):
            raise ValueError(f"malformed pax record at byte {pos}")
        key, _, value = rest[: length - len(length_field) - 1].rstrip(b"\n").partition(b"=")
        if key == b"size":
            return int(value)
        pos += length
    return None


def sdist_format_failures(dist: Path) -> list[str]:
    """Explain every sdist in dist that PyPI will refuse for its tar format."""
    failures = []
    for sdist in sorted(dist.glob("*.tar.gz")):
        if entries := non_pax_entries(sdist):
            failures.append(
                f"{sdist.name}: {len(entries)} entries without a POSIX (pax) tar header, "
                f"first {entries[0]!r}"
            )
    return failures


def main() -> None:
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    for pattern in ("*.whl", "*.tar.gz"):
        for old in dist.glob(pattern):
            old.unlink()

    for package_dir in PACKAGE_DIRS:
        subprocess.run(
            ["uv", "build", "--wheel", "--sdist", "--out-dir", str(dist), str(package_dir)],
            cwd=ROOT,
            check=True,
        )

    # PyPI will require new sdists to use the pax tar format. uv_build writes
    # pax from 0.13; an older backend, through a loosened build-system pin,
    # writes GNU headers and must fail here, before a release is tagged.
    if failures := sdist_format_failures(dist):
        raise SystemExit(
            "sdists not in the pax tar format; require uv_build>=0.13 in [build-system]:\n"
            + "\n".join(failures)
        )


if __name__ == "__main__":
    main()
