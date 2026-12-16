# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run sources: folders of a Git repository or a file repository, pinned when the run starts.

A step names them in its ``sources`` setting, one entry per folder::

    sources:
      - kind: git
        repository: network-playbooks   # the repository's name on the platform
        ref: main                       # branch, tag or commit; "" = default branch
        path: ansible/site              # folder in the repository; "" = whole tree
        mount: /sources/site            # where the step sees it; optional
      - kind: file
        repository: firmware            # a file repository's name
        path: ios-xe/17.9               # a folder (with subfolders) or one file
        delivery: link                  # copy (default) or link

The platform reads the same entries when the run starts. It resolves every
branch or tag to one commit for the whole run and every file-repository file
to its id and SHA-256, stores each copied folder as a tar archive and records
it. A step never talks to Git or a store: :func:`stage_sources` downloads the
pinned archives through the host's services and unpacks them under a staging
folder, laid out as the container will see them, with write permission
removed. A file-repository source with ``delivery: link`` has no archive:
:func:`open_source_links` asks the host for one short-lived download link per
pinned file and writes them, as ``links.json``, at the source's mount; the
container fetches what it needs itself, and the links end when the context
does. Other keys in an entry are the step's own (``mount``); the platform
ignores them.

:func:`parse_sources` reads and checks the setting; the platform makes the same
checks on ``repository``, ``ref``, ``path`` and ``delivery``, so the two always
agree on which source an entry means.
"""

from __future__ import annotations

import json
import os
import posixpath
import shutil
import stat
import tarfile
import tempfile
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

__all__ = [
    "DELIVERY_COPY",
    "DELIVERY_LINK",
    "FILE_SOURCE_KIND",
    "GIT_SOURCE_KIND",
    "LINKS_FILE",
    "SOURCES_ROOT",
    "GitSource",
    "LinkedSources",
    "SourceError",
    "StagedSource",
    "open_source_links",
    "parse_sources",
    "remove_staging",
    "resolve_under_sources",
    "stage_sources",
]

#: The ``kind`` of a Git folder source.
GIT_SOURCE_KIND = "git"
#: The ``kind`` of a file-repository source (a folder or one file).
FILE_SOURCE_KIND = "file"
#: How a step takes a file-repository source: the files themselves...
DELIVERY_COPY = "copy"
#: ...or one download link per file, listed in :data:`LINKS_FILE`.
DELIVERY_LINK = "link"
_DELIVERIES = (DELIVERY_COPY, DELIVERY_LINK)
#: The file at a linked source's mount that lists its links.
LINKS_FILE = "links.json"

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
    """One source a step reads, and the absolute container path it appears at.

    Named for its first kind: ``kind`` is ``git`` (a Git folder) or ``file``
    (a file-repository folder or file, whose ``ref`` is always ""), and
    ``delivery`` says how a file source reaches the container.
    """

    repository: str
    ref: str
    path: str
    mount: str
    kind: str = GIT_SOURCE_KIND
    delivery: str = DELIVERY_COPY

    @property
    def key(self) -> tuple[str, str, str]:
        """What the platform pinned the folder under: repository, ref as named, path."""
        return (self.repository, self.ref, self.path)

    @property
    def linked(self) -> bool:
        """Whether the container gets download links rather than the files."""
        return self.kind == FILE_SOURCE_KIND and self.delivery == DELIVERY_LINK


@dataclass(frozen=True, slots=True)
class StagedSource:
    """A source staged for the container, with the version the run pinned it to.

    ``commit_sha`` and ``resolved_ref`` are "" for a file-repository source.
    """

    repository: str
    ref: str
    path: str
    mount: str
    resolved_ref: str
    commit_sha: str
    file_count: int
    size_bytes: int
    kind: str = GIT_SOURCE_KIND
    delivery: str = DELIVERY_COPY

    def as_output(self) -> dict[str, Any]:
        """The source as a step reports it in its output."""
        output: dict[str, Any] = {
            "repository": self.repository,
            "ref": self.resolved_ref,
            "path": self.path,
            "mount": self.mount,
            "commit_sha": self.commit_sha,
            "file_count": self.file_count,
            "size_bytes": self.size_bytes,
        }
        if self.kind != GIT_SOURCE_KIND:
            output["kind"] = self.kind
            output["delivery"] = self.delivery
        return output


@dataclass(frozen=True, slots=True)
class LinkedSources:
    """What :func:`open_source_links` staged: the sources, and hosts the container must resolve.

    Pass ``extra_hosts`` to the container (``--add-host``): the links name the
    platform API, whose host name a sandbox container may not resolve.
    """

    sources: list[StagedSource]
    extra_hosts: dict[str, str]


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

    ``None`` or an empty list is no sources. Each entry needs ``kind`` (``git``
    or ``file``) and a ``repository``; ``ref`` and ``path`` default to the
    repository's branch and its whole tree, ``mount`` to
    ``/sources/<repository>``, and a file source's ``delivery`` to ``copy``. A
    file source takes no ``ref``. Two sources may not share a mount or sit one
    inside the other.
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
        if kind not in (GIT_SOURCE_KIND, FILE_SOURCE_KIND):
            raise SourceError(f"unsupported source kind {kind!r}; supported: 'git', 'file'")
        repository = _text(entry, "repository")
        if not repository:
            what = "a Git source" if kind == GIT_SOURCE_KIND else "a file source"
            raise SourceError(f"{what} needs a repository name")
        ref = _text(entry, "ref")
        delivery = _text(entry, "delivery") or DELIVERY_COPY
        if kind == FILE_SOURCE_KIND:
            if ref:
                raise SourceError(f"file source {repository!r}: a file repository has no ref")
            if delivery not in _DELIVERIES:
                raise SourceError(
                    f"file source {repository!r}: delivery must be 'copy' or 'link', "
                    f"got {delivery!r}"
                )
        elif entry.get("delivery") not in (None, "", DELIVERY_COPY):
            raise SourceError(f"source {repository!r}: only a file source can be linked")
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
        sources.append(
            GitSource(
                repository=repository,
                ref=ref,
                path=path,
                mount=mount,
                kind=str(kind),
                delivery=delivery if kind == FILE_SOURCE_KIND else DELIVERY_COPY,
            )
        )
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


def _record_key(record: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(record.get("kind") or GIT_SOURCE_KIND),
        str(record.get("repository", "")),
        str(record.get("ref", "")),
        _record_path(str(record.get("path", ""))),
    )


def _pinned_record(
    pinned: dict[tuple[str, str, str, str], dict[str, Any]], source: GitSource
) -> dict[str, Any]:
    record = pinned.get((source.kind, *source.key))
    if record is None:
        where = (
            f"{source.repository}@{source.ref or '(default branch)'}"
            if source.kind == GIT_SOURCE_KIND
            else f"file {source.repository}"
        )
        raise SourceError(
            f"source {where}:{source.path or '/'} was not pinned when the run started"
        )
    return record


def _staged(source: GitSource, record: dict[str, Any]) -> StagedSource:
    return StagedSource(
        repository=source.repository,
        ref=source.ref,
        path=source.path,
        mount=source.mount,
        resolved_ref=str(record.get("resolved_ref", "")),
        commit_sha=str(record.get("commit_sha", "")),
        file_count=int(record.get("file_count") or 0),
        size_bytes=int(record.get("size_bytes") or 0),
        kind=source.kind,
        delivery=source.delivery,
    )


async def _fetch_pinned(
    services: Any, run_id: str
) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    fetch = getattr(services, "fetch_run_sources", None)
    if fetch is None:
        raise SourceError("this platform version does not serve run sources; upgrade the platform")
    return {_record_key(r): r for r in await fetch(run_id)}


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
    step that only reads the files itself, such as a build context). Sources
    taken by link are left to :func:`open_source_links` and not returned.
    Raises :class:`SourceError` when the host cannot serve run sources or the
    run did not pin a source.
    """
    copied = [source for source in sources if not source.linked]
    if not copied:
        return []
    download = getattr(services, "download_run_source", None)
    if download is None:
        raise SourceError("this platform version does not serve run sources; upgrade the platform")
    if not hasattr(tarfile, "data_filter"):
        # Python 3.11.0-3.11.3 lack extraction filters; never unpack unfiltered.
        raise SourceError("this worker's Python cannot unpack sources safely; use 3.11.4 or later")
    pinned = await _fetch_pinned(services, run_id)
    root = Path(staging_dir)
    staged: list[StagedSource] = []
    with tempfile.TemporaryDirectory(prefix="hegemony-source-") as downloads:
        for source in copied:
            record = _pinned_record(pinned, source)
            if record.get("archived") is False:
                raise SourceError(
                    f"source {source.repository}:{source.path or '/'} was pinned for links only"
                )
            archive = Path(downloads, f"{record['id']}.tar")
            await download(run_id, str(record["id"]), archive)
            target = root / source.mount.lstrip("/")
            target.mkdir(parents=True, exist_ok=True)
            with tarfile.open(archive) as tar:
                tar.extractall(target, filter="data")
            archive.unlink(missing_ok=True)
            staged.append(_staged(source, record))
    if read_only:
        # Only the sources themselves: folders above a mount stay as they are.
        for source in copied:
            _make_read_only(root / source.mount.lstrip("/"))
    return staged


@asynccontextmanager
async def open_source_links(
    services: Any,
    run_id: str,
    sources: list[GitSource],
    staging_dir: str | os.PathLike[str],
    *,
    ttl_seconds: int = 3600,
) -> AsyncIterator[LinkedSources]:
    """Download links for the sources taken by link, written to ``<mount>/links.json``.

    For each source with ``delivery: link`` the host issues one short-lived
    link per file the run pinned, on the address the step's container reaches
    the platform at, and checks that the file has not changed since the run
    started. ``links.json`` (read-only, under ``staging_dir`` as
    :func:`stage_sources` lays sources out) lists them::

        {"files": [{"path": "17.9/cat9k.bin", "url": "http://...",
                    "sha256": "...", "size_bytes": 123, "expires_at": "..."}]}

    ``path`` is relative to the source's folder. A link opens one file and a
    download must start before ``expires_at`` (an hour at most); the links are
    revoked when the context exits, so keep it open while the container runs.
    The URLs carry a credential: the host redacts them from the step's output,
    and a step keeps them out of container environment variables and
    command lines. Raises :class:`SourceError` when the host cannot issue such
    links or the run did not pin a source.
    """
    linked = [source for source in sources if source.linked]
    if not linked:
        yield LinkedSources(sources=[], extra_hosts={})
        return
    issue = getattr(services, "open_source_links", None)
    if issue is None:
        raise SourceError(
            "this platform version cannot issue download links for run sources; "
            "upgrade the platform"
        )
    pinned = await _fetch_pinned(services, run_id)
    root = Path(staging_dir)
    staged: list[StagedSource] = []
    extra_hosts: dict[str, str] = {}
    async with AsyncExitStack() as stack:
        for source in linked:
            record = _pinned_record(pinned, source)
            links = await stack.enter_async_context(
                issue(list(record.get("files") or []), ttl_seconds=ttl_seconds)
            )
            extra_hosts.update(links.extra_hosts)
            target = root / source.mount.lstrip("/")
            target.mkdir(parents=True, exist_ok=True)
            listing = {
                "files": [
                    {
                        "path": link.path,
                        "url": link.url,
                        "sha256": link.sha256,
                        "size_bytes": link.size_bytes,
                        "expires_at": link.expires_at,
                    }
                    for link in links.links
                ]
            }
            (target / LINKS_FILE).write_text(json.dumps(listing, indent=2) + "\n")
            _make_read_only(target)
            staged.append(_staged(source, record))
        yield LinkedSources(sources=staged, extra_hosts=extra_hosts)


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
