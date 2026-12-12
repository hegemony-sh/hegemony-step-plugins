# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The live line check of the ``watch`` steps: lines as they arrive, with patterns.

``netcli.watch`` and ``shell.watch`` share this module. A step plugin may
not import another one (``tests/test_package_architecture.py``), and the SDK
holds the contract only, so each wheel carries its own copy:
``hegemony_steps_netcli.linewatch`` and ``hegemony_steps_shell.linewatch``.
The two files are identical, and a test keeps them so; change both together.

The transport hands over output in pieces as it arrives. :class:`LiveLines`
cuts them into lines, stamps each line with the time its first piece
arrived (UTC), and checks it against the step's patterns at once, so the
step can stop as soon as a line asks for it.
"""

from __future__ import annotations

import re
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

#: Lines that matched Fail Pattern, kept per device in the output and evidence.
MAX_REPORTED_MATCHES = 20
#: Each reported line is cut to this many characters.
MAX_REPORTED_LINE_CHARS = 500
#: The timestamped lines a device's evidence keeps, at most this many characters.
MAX_TIMELINE_CHARS = 1_000_000
#: Output without a line break is checked as a line once it is this long, so a
#: command that never ends its line cannot fill the worker's memory.
MAX_LINE_CHARS = 100_000


def utc_now() -> str:
    """The current time in UTC, ISO 8601 with milliseconds (``2026-11-28T10:00:01.123Z``)."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compile_pattern(pattern: str, name: str) -> re.Pattern[str] | None:
    """``pattern`` compiled, or None when it is empty; ValueError names the setting."""
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except (re.error, OverflowError) as exc:
        # A repeat count too large for the engine raises OverflowError.
        raise ValueError(f"{name} is not a valid regular expression: {exc}") from exc


def _cut(text: str) -> list[str]:
    """``text`` in pieces of at most ``MAX_LINE_CHARS`` characters (none for empty text)."""
    return [text[start : start + MAX_LINE_CHARS] for start in range(0, len(text), MAX_LINE_CHARS)]


def _match(at: str, line: str) -> dict[str, str]:
    return {"at": at, "line": line[:MAX_REPORTED_LINE_CHARS]}


class LiveLines:
    """One device's output, checked line by line as it arrives.

    :meth:`feed` takes each piece of output and returns True when the watch
    should stop: a line matched ``stop``, or matched ``fail`` while
    ``stop_on_fail`` is set. :meth:`close` checks a last line that did not
    end with a line break. Blank lines are not counted or kept.
    """

    def __init__(
        self,
        *,
        fail: re.Pattern[str] | None = None,
        expect: re.Pattern[str] | None = None,
        stop: re.Pattern[str] | None = None,
        stop_on_fail: bool = False,
        now: Callable[[], str] = utc_now,
    ) -> None:
        self._fail = fail
        self._expect = expect
        self._stop = stop
        self._stop_on_fail = stop_on_fail
        self._now = now
        # The transport may call feed from its reading thread.
        self._lock = threading.Lock()
        self._partial: dict[str, tuple[str, str]] = {}
        self._timeline: deque[str] = deque()
        self._timeline_chars = 0
        self.truncated = False
        self.lines = 0
        self.fail_count = 0
        self.fail_matches: list[dict[str, str]] = []
        self.expect_match: dict[str, str] | None = None
        self.stop_match: dict[str, str] | None = None
        self.stopped_on_fail = False

    @property
    def expect_matched(self) -> bool | None:
        """Whether a line matched ``expect``; None without the pattern."""
        if self._expect is None:
            return None
        return self.expect_match is not None

    @property
    def should_stop(self) -> bool:
        return self.stop_match is not None or self.stopped_on_fail

    def feed(self, text: str, stream: str = "stdout", *, at: str | None = None) -> bool:
        """Take one piece of ``stream``'s output; True when the watch should stop.

        ``at`` stamps lines that start in this piece; the current time by default.
        """
        with self._lock:
            if self.should_stop or not text:
                return self.should_stop
            stamp = at or self._now()
            started_at, partial = self._partial.pop(stream, (stamp, ""))
            pieces = (partial + text.replace("\r", "")).split("\n")
            rest = pieces.pop()
            for index, line in enumerate(pieces):
                for chunk in _cut(line) or [line]:
                    self._line(started_at if index == 0 else stamp, chunk, stream)
                    if self.should_stop:
                        return True
            if rest:
                rest_at = started_at if not pieces else stamp
                chunks = _cut(rest)
                # Full pieces are checked now, each as a line of its own; a
                # shorter tail waits for the rest of its line. A pattern that
                # spans a cut is not seen.
                if len(chunks[-1]) < MAX_LINE_CHARS:
                    self._partial[stream] = (rest_at, chunks.pop())
                for chunk in chunks:
                    self._line(rest_at, chunk, stream)
                    if self.should_stop:
                        return True
            return self.should_stop

    def close(self) -> None:
        """Check the last line of each stream that did not end with a line break.

        The output is over by then, so a Fail Pattern match here does not
        count as having stopped the watch (``stopped_on_fail`` stays as it
        was); a Stop Pattern match is still recorded in ``stop_match``.
        """
        with self._lock:
            partials, self._partial = self._partial, {}
            if self.should_stop:
                # The watch already stopped: nothing after that line counts.
                return
            # Every stream's last line is checked, even after one matched.
            for stream, (at, line) in partials.items():
                self._line(at, line, stream)
            self.stopped_on_fail = False

    def mark(self, note: str, *, at: str | None = None) -> None:
        """Put a note of the step's own in the timeline, such as a reconnect.

        Ends a line left open first, as a line break would. The note is not
        counted as a line and is not checked against the patterns.
        """
        self.feed("\n")
        with self._lock:
            entry = f"{at or self._now()}  -- {note}\n"
            self._timeline.append(entry)
            self._timeline_chars += len(entry)
            while self._timeline_chars > MAX_TIMELINE_CHARS and len(self._timeline) > 1:
                self._timeline_chars -= len(self._timeline.popleft())
                self.truncated = True

    def _line(self, at: str, line: str, stream: str) -> None:
        if not line.strip():
            return
        self.lines += 1
        entry = f"{at}  {'[stderr] ' if stream == 'stderr' else ''}{line}\n"
        self._timeline.append(entry)
        self._timeline_chars += len(entry)
        while self._timeline_chars > MAX_TIMELINE_CHARS and len(self._timeline) > 1:
            self._timeline_chars -= len(self._timeline.popleft())
            self.truncated = True
        if self._timeline_chars > MAX_TIMELINE_CHARS:
            # One line longer than the whole limit: keep its start. The
            # patterns below still read the line in full.
            kept = self._timeline.pop()[: MAX_TIMELINE_CHARS - 2] + "…\n"
            self._timeline.append(kept)
            self._timeline_chars = len(kept)
            self.truncated = True
        if self._fail is not None and self._fail.search(line):
            self.fail_count += 1
            if len(self.fail_matches) < MAX_REPORTED_MATCHES:
                self.fail_matches.append(_match(at, line))
            if self._stop_on_fail:
                self.stopped_on_fail = True
        if self._expect is not None and self.expect_match is None and self._expect.search(line):
            self.expect_match = _match(at, line)
        if self._stop is not None and self.stop_match is None and self._stop.search(line):
            self.stop_match = _match(at, line)

    def timeline(self) -> str:
        """The kept lines, each after the UTC time it arrived."""
        with self._lock:
            return "".join(self._timeline)


def combined(parts: list[LiveLines]) -> tuple[dict[str, Any], str | None]:
    """The report and the problem of several checks of one device, in order.

    ``netcli.watch`` checks what its setup commands printed apart from the
    watch itself: a log message that arrives while a command runs lands in
    that command's output, which the transport returns only at the end.
    """
    fail_count = sum(part.fail_count for part in parts)
    fail_matches = [match for part in parts for match in part.fail_matches]
    expects = [part for part in parts if part.expect_matched is not None]
    expect_match = next((part.expect_match for part in parts if part.expect_match), None)
    stopped_on_fail = any(part.stopped_on_fail for part in parts)
    report = {
        "lines": sum(part.lines for part in parts),
        "fail_matches": fail_matches[:MAX_REPORTED_MATCHES],
        "expect_matched": None if not expects else expect_match is not None,
        "expect_match": expect_match,
        "stop_match": next((part.stop_match for part in parts if part.stop_match), None),
    }
    problem = None
    if fail_count:
        problem = f"{fail_count} line(s) matched fail_pattern" + (
            " (stopped at the first)" if stopped_on_fail else ""
        )
    elif report["expect_matched"] is False:
        problem = "no line matched expect_pattern"
    return report, problem
