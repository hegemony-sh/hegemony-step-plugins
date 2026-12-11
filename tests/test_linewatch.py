# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The live line check the ``watch`` steps share (``linewatch``, one copy per wheel)."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import re

import pytest

#: The wheels that carry a copy; both copies must stay identical.
COPIES = ("hegemony_steps_netcli.linewatch", "hegemony_steps_shell.linewatch")
PRESENT = [name for name in COPIES if importlib.util.find_spec(name) is not None]


@pytest.fixture(params=PRESENT)
def linewatch(request):
    return importlib.import_module(request.param)


class Clock:
    def __init__(self) -> None:
        self.tick = 0

    def __call__(self) -> str:
        self.tick += 1
        return f"T{self.tick}"


@pytest.mark.skipif(len(PRESENT) < 2, reason="only one wheel carries the module on this branch")
def test_the_copies_are_identical():
    sources = {inspect.getsource(importlib.import_module(name)) for name in PRESENT}
    assert len(sources) == 1


def test_lines_are_cut_and_stamped_when_they_start(linewatch):
    lines = linewatch.LiveLines(now=Clock())

    lines.feed("first li")
    lines.feed("ne\nsecond\n\nthi")
    lines.feed("rd\r\n")

    # "first line" started in the first piece (T1), "second" in the second (T2).
    assert lines.timeline() == "T1  first line\nT2  second\nT2  third\n"
    assert lines.lines == 3


def test_a_last_line_without_a_break_is_checked_on_close(linewatch):
    lines = linewatch.LiveLines(fail=re.compile("boom"), now=Clock())

    lines.feed("all fine\nboom")
    assert lines.fail_count == 0
    lines.close()

    assert lines.fail_count == 1
    assert lines.fail_matches == [{"at": "T1", "line": "boom"}]


def test_stop_pattern_stops_and_nothing_after_it_counts(linewatch):
    lines = linewatch.LiveLines(stop=re.compile("ready"), fail=re.compile("err"), now=Clock())

    assert lines.feed("booting\n") is False
    assert lines.feed("system ready\nerr after\n") is True

    assert lines.stop_match == {"at": "T2", "line": "system ready"}
    assert lines.fail_count == 0
    assert lines.feed("more\n") is True


def test_stop_on_fail(linewatch):
    lines = linewatch.LiveLines(fail=re.compile("down"), stop_on_fail=True, now=Clock())

    assert lines.feed("link down\nlink up\n") is True

    assert lines.stopped_on_fail is True
    assert lines.timeline() == "T1  link down\n"


def test_stderr_lines_are_marked_and_kept_apart_until_their_break(linewatch):
    lines = linewatch.LiveLines(now=Clock())

    lines.feed("out ", "stdout")
    lines.feed("warning\n", "stderr")
    lines.feed("line\n", "stdout")

    assert lines.timeline() == "T2  [stderr] warning\nT1  out line\n"


def test_the_timeline_keeps_the_newest_lines(linewatch, monkeypatch):
    monkeypatch.setattr(linewatch, "MAX_TIMELINE_CHARS", 30)
    lines = linewatch.LiveLines(now=lambda: "T")

    for number in range(10):
        lines.feed(f"line {number}\n")

    assert lines.truncated is True
    assert lines.timeline().endswith("T  line 9\n")
    assert len(lines.timeline()) <= 30
    assert lines.lines == 10


def test_one_line_longer_than_the_limit_is_cut_but_still_checked(linewatch, monkeypatch):
    monkeypatch.setattr(linewatch, "MAX_TIMELINE_CHARS", 20)
    lines = linewatch.LiveLines(fail=re.compile("needle$"), now=lambda: "T")

    lines.feed("x" * 50 + "needle\n")

    assert len(lines.timeline()) <= 20
    assert lines.timeline().endswith("…\n")
    assert lines.truncated is True
    assert lines.fail_count == 1


def test_output_without_line_breaks_is_checked_in_bounded_pieces(linewatch, monkeypatch):
    monkeypatch.setattr(linewatch, "MAX_LINE_CHARS", 10)
    lines = linewatch.LiveLines(fail=re.compile("bad"), now=lambda: "T")

    for _ in range(5):
        lines.feed("....bad...")

    # Each 10 characters became a checked line; nothing waits unbounded.
    assert lines.lines == 5
    assert lines.fail_count == 5
    assert lines._partial == {}


def test_uneven_and_oversized_pieces_are_cut_at_the_limit(linewatch, monkeypatch):
    monkeypatch.setattr(linewatch, "MAX_LINE_CHARS", 10)
    seen: list[str] = []
    lines = linewatch.LiveLines(fail=re.compile("."), now=lambda: "T")
    monkeypatch.setattr(lines, "_line", lambda at, line, stream: seen.append(line))

    lines.feed("a" * 25)  # no line break: two full pieces now, five characters wait
    assert seen == ["a" * 10, "a" * 10]
    lines.feed("b" * 3 + "\n" + "c" * 35 + "\n")  # a line longer than the limit

    assert seen == ["a" * 10, "a" * 10, "a" * 5 + "b" * 3, "c" * 10, "c" * 10, "c" * 10, "c" * 5]
    assert all(len(line) <= 10 for line in seen)
    assert lines._partial == {}


def test_a_fail_line_found_on_close_does_not_count_as_a_stop(linewatch):
    lines = linewatch.LiveLines(
        fail=re.compile("bad"), stop=re.compile("done"), stop_on_fail=True, now=lambda: "T"
    )

    assert lines.feed("ok\nbad at the end") is False
    lines.close()

    assert lines.fail_count == 1
    assert lines.stopped_on_fail is False


def test_every_streams_last_line_is_checked_on_close(linewatch):
    lines = linewatch.LiveLines(
        fail=re.compile("bad"), expect=re.compile("ready"), stop_on_fail=True, now=lambda: "T"
    )

    lines.feed("ok\nbad out", "stdout")
    lines.feed("bad err", "stderr")
    lines.close()

    assert lines.fail_count == 2
    assert lines.stopped_on_fail is False
    assert lines.lines == 3


def test_a_stop_line_on_close_does_not_hide_the_other_streams_last_line(linewatch):
    lines = linewatch.LiveLines(
        stop=re.compile("done"), expect=re.compile("ready"), now=lambda: "T"
    )

    lines.feed("all done", "stdout")
    lines.feed("ready", "stderr")
    lines.close()

    assert lines.stop_match == {"at": "T", "line": "all done"}
    assert lines.expect_match == {"at": "T", "line": "ready"}


def test_nothing_held_counts_after_the_watch_stopped(linewatch):
    lines = linewatch.LiveLines(fail=re.compile("bad"), stop=re.compile("done"), now=lambda: "T")

    lines.feed("bad tail", "stderr")
    assert lines.feed("done\n", "stdout") is True
    lines.close()

    assert lines.fail_count == 0


def test_combined_reports_in_order(linewatch):
    first = linewatch.LiveLines(fail=re.compile("x"), expect=re.compile("ok"), now=lambda: "A")
    second = linewatch.LiveLines(fail=re.compile("x"), expect=re.compile("ok"), now=lambda: "B")
    first.feed("x1\n")
    second.feed("x2\nok\n")

    report, problem = linewatch.combined([first, second])

    assert [match["line"] for match in report["fail_matches"]] == ["x1", "x2"]
    assert report["expect_match"] == {"at": "B", "line": "ok"}
    assert report["lines"] == 3
    assert problem == "2 line(s) matched fail_pattern"


def test_compile_pattern_names_the_setting(linewatch):
    assert linewatch.compile_pattern("", "stop_pattern") is None
    with pytest.raises(ValueError, match="stop_pattern is not a valid regular expression"):
        linewatch.compile_pattern("(", "stop_pattern")


def test_utc_now_has_milliseconds_and_z(linewatch):
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", linewatch.utc_now())


def test_a_mark_ends_an_open_line_and_is_not_checked(linewatch):
    live = linewatch.LiveLines(fail=re.compile("reconnect|down"), now=Clock())
    live.feed("%LINK-3-UPDOWN: Gi1 down")  # no line break yet

    live.mark("the device closed the session; reconnecting")

    assert live.lines == 1
    assert live.fail_count == 1
    timeline = live.timeline().splitlines()
    assert timeline[0].endswith("%LINK-3-UPDOWN: Gi1 down")
    assert timeline[1].endswith("-- the device closed the session; reconnecting")
