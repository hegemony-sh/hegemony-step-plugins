# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run sources: folders of a registered Git repository, pinned when the run starts.

A step names them in its ``sources`` setting, one entry per folder::

    sources:
      - kind: git
        repository: network-playbooks   # the repository's name on the platform
        ref: main                       # branch, tag or commit; "" = default branch
        path: ansible/site              # folder in the repository; "" = whole tree
        mount: /sources/site            # where the step sees it; optional

The platform reads the same entries when the run starts. It resolves every
branch or tag to one commit for the whole run, stores each folder as a tar
archive and records it. A step never talks to Git: :func:`stage_sources`
downloads the pinned archives through the host's services and unpacks them
under a staging folder, laid out as the container will see them, with write
permission removed. Other keys in an entry are the step's own (``mount``); the
platform ignores them.

:func:`parse_sources` reads and checks the setting; the platform makes the same
checks on ``repository``, ``ref`` and ``path``, so the two always agree on
which archive an entry means.
"""

from __future__ import annotations

import os
import posixpath
import shutil
import stat
import tarfile
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

__all__ = [
    "GIT_SOURCE_KIND",
    "SOURCES_ROOT",
    "GitSource",
    "SourceError",
    "StagedSource",
    "parse_sources",
    "remove_staging",
    "resolve_under_sources",
    "stage_sources",
]

#: The ``kind`` of a Git folder source.
GIT_SOURCE_KIND = "git"

#: Where a source is placed when its entry names no ``mount``.
SOURCES_ROOT = "/sources"

# The platform stores repository and ref in 255 characters, path in 1024.
_MAX_NAME_LENGTH = 255
_MAX_PATH_LENGTH = 1024
_TEMPLATE_MARKERS = ("{{", "{%", "{#")
_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH


class SourceError(ValueError):
    """A ``sources`` setting that cannot be used, or a source that cannot be staged."""


@dataclass(frozen=True, slots=True)
class GitSource:
    """One Git folder a step reads, and the absolute container path it appears at."""

    repository: str
    ref: str
    path: str
    mount: str

    @property
    def key(self) -> tuple[str, str, str]:
        """What the platform pinned the folder under: repository, ref as named, path."""
        return (self.repository, self.ref, self.path)


@dataclass(frozen=True, slots=True)
class StagedSource:
    """A source unpacked for the container, with the commit the run pinned it to."""

    repository: str
    ref: str
    path: str
    mount: str
    resolved_ref: str
    commit_sha: str
    file_count: int
    size_bytes: int

    def as_output(self) -> dict[str, Any]:
        """The source as a step reports it in its output."""
        return {
            "repository": self.repository,
            "ref": self.resolved_ref,
            "path": self.path,
            "mount": self.mount,
            "commit_sha": self.commit_sha,
            "file_count": self.file_count,
            "size_bytes": self.size_bytes,
        }


def _clean_relative(value: str, what: str, *, limit: int) -> str:
    if "\\" in value or "\x00" in value:
        raise SourceError(f"invalid source {what} {value!r}")
    parts = [p for p in PurePosixPath(value.strip("/")).parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise SourceError(f"a source {what} may not contain '..'")
    cleaned = "/".join(parts)
    if len(cleaned) > limit:
        raise SourceError(f"a source {what} may be at most {limit} characters")
    return cleaned


def _text(entry: dict[str, Any], key: str) -> str:
    value = entry.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SourceError(f"a source's {key} must be text")
    if any(marker in value for marker in _TEMPLATE_MARKERS):
        raise SourceError(f"a source's {key} cannot use templates")
    return value.strip()


def _mount(raw: str, repository: str) -> str:
    if not raw:
        # The repository name becomes a folder: "." or "" must not collapse
        # onto /sources itself.
        name = _clean_relative(repository, "repository", limit=_MAX_NAME_LENGTH)
        if not name:
            raise SourceError(f"repository {repository!r} needs an explicit mount")
        return f"{SOURCES_ROOT}/{name}"
    if not raw.startswith("/"):
        raise SourceError(f"a source's mount must be an absolute path, got {raw!r}")
    cleaned = "/" + _clean_relative(raw, "mount", limit=_MAX_PATH_LENGTH)
    if cleaned == "/":
        raise SourceError("a source cannot be mounted at /")
    return cleaned


def _record_path(value: str) -> str:
    """A pinned record's path in the form :func:`parse_sources` gives it."""
    try:
        return _clean_relative(value, "path", limit=_MAX_PATH_LENGTH)
    except SourceError:
        return value


def _overlaps(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def parse_sources(value: Any) -> list[GitSource]:
    """Read a step's ``sources`` setting; raise :class:`SourceError` if it is unusable.

    ``None`` or an empty list is no sources. Each entry needs ``kind: git`` and
    a ``repository``; ``ref`` and ``path`` default to the repository's branch
    and its whole tree, ``mount`` to ``/sources/<repository>``. Two sources may
    not share a mount or sit one inside the other.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise SourceError("'sources' must be a list")
    sources: list[GitSource] = []
    for entry in value:
        if not isinstance(entry, dict):
            raise SourceError("each source must be an object")
        kind = entry.get("kind")
        if kind != GIT_SOURCE_KIND:
            raise SourceError(f"unsupported source kind {kind!r}; supported: 'git'")
        repository = _text(entry, "repository")
        if not repository:
            raise SourceError("a Git source needs a repository name")
        ref = _text(entry, "ref")
        if len(repository) > _MAX_NAME_LENGTH or len(ref) > _MAX_NAME_LENGTH:
            raise SourceError("a source's repository and ref may be at most 255 characters")
        if "/" in repository and not entry.get("mount"):
            raise SourceError(
                f"source {repository!r}: a repository name with '/' needs an explicit mount"
            )
        path = _clean_relative(_text(entry, "path"), "path", limit=_MAX_PATH_LENGTH)
        mount = _mount(_text(entry, "mount"), repository)
        for other in sources:
            if _overlaps(mount, other.mount):
                raise SourceError(
                    f"sources {other.repository!r} and {repository!r} overlap at {mount}; "
                    "give each its own mount"
                )
        sources.append(GitSource(repository=repository, ref=ref, path=path, mount=mount))
    return sources


def _make_read_only(root: Path) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath, name)
            # A link has no mode of its own, and may point nowhere yet.
            if not p.is_symlink():
                p.chmod(p.stat().st_mode & ~_WRITE_BITS)
    # Folders last, deepest first, so the walk above could still list them.
    for dirpath, _dirnames, _filenames in sorted(os.walk(root), key=lambda w: -len(w[0])):
        p = Path(dirpath)
        p.chmod(p.stat().st_mode & ~_WRITE_BITS)


def remove_staging(staging_dir: str | os.PathLike[str]) -> None:
    """Delete a staging folder :func:`stage_sources` made read-only."""
    root = Path(staging_dir)
    if not root.exists():
        return
    # A folder without write permission keeps its entries: give it back first.
    root.chmod(root.stat().st_mode | stat.S_IWUSR | stat.S_IXUSR)
    for dirpath, dirnames, _filenames in os.walk(root):
        for name in dirnames:
            p = Path(dirpath, name)
            if p.is_symlink():
                continue
            with suppress(OSError):
                p.chmod(p.stat().st_mode | stat.S_IWUSR | stat.S_IXUSR)
    shutil.rmtree(root, ignore_errors=True)


async def stage_sources(
    services: Any,
    run_id: str,
    sources: list[GitSource],
    staging_dir: str | os.PathLike[str],
    *,
    read_only: bool = True,
) -> list[StagedSource]:
    """Download the run's pinned archive for each source and unpack it under ``staging_dir``.

    A source mounted at ``/sources/x`` lands in ``<staging_dir>/sources/x``, so
    copying ``staging_dir`` to the container's ``/`` places every source. Files
    and folders lose their write permission unless ``read_only`` is false (a
    step that only reads the files itself, such as a build context). Raises :class:`SourceError` when
    the host cannot serve run sources or the run did not pin a source.
    """
    if not sources:
        return []
    fetch = getattr(services, "fetch_run_sources", None)
    download = getattr(services, "download_run_source", None)
    if fetch is None or download is None:
        raise SourceError(
            "this platform version does not serve Git run sources; upgrade the platform"
        )
    if not hasattr(tarfile, "data_filter"):
        # Python 3.11.0-3.11.3 lack extraction filters; never unpack unfiltered.
        raise SourceError("this worker's Python cannot unpack sources safely; use 3.11.4 or later")
    pinned = {
        (
            str(r.get("repository", "")),
            str(r.get("ref", "")),
            _record_path(str(r.get("path", ""))),
        ): r
        for r in await fetch(run_id)
    }
    root = Path(staging_dir)
    staged: list[StagedSource] = []
    with tempfile.TemporaryDirectory(prefix="hegemony-source-") as downloads:
        for source in sources:
            record = pinned.get(source.key)
            if record is None:
                raise SourceError(
                    f"source {source.repository}@{source.ref or '(default branch)'}:"
                    f"{source.path or '/'} was not pinned when the run started"
                )
            archive = Path(downloads, f"{record['id']}.tar")
            await download(run_id, str(record["id"]), archive)
            target = root / source.mount.lstrip("/")
            target.mkdir(parents=True, exist_ok=True)
            with tarfile.open(archive) as tar:
                tar.extractall(target, filter="data")
            archive.unlink(missing_ok=True)
            staged.append(
                StagedSource(
                    repository=source.repository,
                    ref=source.ref,
                    path=source.path,
                    mount=source.mount,
                    resolved_ref=str(record.get("resolved_ref", "")),
                    commit_sha=str(record.get("commit_sha", "")),
                    file_count=int(record.get("file_count") or 0),
                    size_bytes=int(record.get("size_bytes") or 0),
                )
            )
    if read_only:
        # Only the sources themselves: folders above a mount stay as they are.
        for source in sources:
            _make_read_only(root / source.mount.lstrip("/"))
    return staged


def resolve_under_sources(path: str, sources: list[GitSource]) -> str | None:
    """``path`` normalized if it is absolute and inside a source's mount, else ``None``.

    Tool steps take their files from ``/attachments`` by relative path; an
    absolute path inside a source's mount reads from that source instead.
    """
    if not path.startswith("/"):
        return None
    normalized = posixpath.normpath(path)
    for source in sources:
        if normalized == source.mount or normalized.startswith(source.mount + "/"):
            return normalized
    return None
