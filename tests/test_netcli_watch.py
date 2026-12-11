# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``netcli.watch``: follow what network devices print for a set time."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field, replace
from typing import Any, cast

import asyncssh
import pytest

from hegemony_step_sdk import DeviceConnectionSpec, HandlerContext, HandlerServices
from hegemony_steps_netcli.watch import WatchCliHandler
from hegemony_transport_netmiko.transport import SSHTransport
from tests.ssh_fakes import MONITOR_MESSAGES, PASSWORD, USERNAME, Servers, checks_off, ssh_servers

R1 = {"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1", "platform": "ios-xe"}
R2 = {"id": "d2", "name": "r2", "mgmt_host": "192.0.2.2", "platform": "ios-xe"}

LOG = (
    "\r\n%LINK-3-UPDOWN: Interface Gi1, changed state to down\r\n"
    "\r\n%LINK-3-UPDOWN: Interface Gi1, changed state to up\r\n"
)


@dataclass
class Result:
    command: str
    output: str
    exit_code: int = 0
    error: str | None = None
    latency_ms: float = 0.0


@dataclass
class Watched:
    setup: list[Result] = field(default_factory=list)
    output: str = ""
    disconnected: bool = False
    cancelled: bool = False
    stopped: bool = False
    error: str | None = None
    elapsed_seconds: float = 0.0


class FakeTransport:
    supports_cli_watch = True

    def __init__(self, watched: Watched | Exception, streams: bool = False) -> None:
        self.watched = watched
        self.calls: list[tuple[list[str], float, float]] = []
        self.streams_watch_output = streams
        self.legacy: bool | None = None

    def configure_ssh_security(self, *, allow_legacy: bool = False) -> None:
        self.legacy = allow_legacy

    async def watch_output(
        self, commands, *, duration_seconds, keepalive_seconds=0, on_output=None
    ):
        self.calls.append((list(commands), duration_seconds, keepalive_seconds))
        await asyncio.sleep(0)
        if isinstance(self.watched, Exception):
            raise self.watched
        # Hand the output over line by line, as a transport does as it reads.
        read: list[str] = []
        stopped = False
        for chunk in self.watched.output.splitlines(keepends=True):
            read.append(chunk)
            if on_output is not None and on_output(chunk):
                stopped = True
                break
        return replace(self.watched, output="".join(read), stopped=stopped)


class NoWatchTransport:
    def configure_ssh_security(self, *, allow_legacy: bool = False) -> None:
        return None


class Services:
    """``transports`` maps a device's name to its transport, or an exception ``connect`` raises."""

    def __init__(self, transports: dict[str, Any]) -> None:
        self.transports = transports
        self.connected: list[dict[str, Any]] = []

    def connect(self, device, **kwargs):
        self.connected.append(kwargs)
        item = self.transports[device["name"]]
        if isinstance(item, Exception):
            raise item
        return item


def _ctx(config, services, events, devices=None, timeout=None) -> HandlerContext:
    async def _record(message, device_id, attrs):
        events.append((message, attrs))
        return True

    duration = config.get("duration_seconds", 300)
    return HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config=config,
        target_roles=["primary"],
        target_devices_by_role={"primary": devices or [R1]},
        services=cast(HandlerServices, services),
        timeout_seconds=timeout or duration + WatchCliHandler.run_timeout_margin_seconds,
        _emit_progress=_record,
    )


def _log(events: list) -> str:
    return "".join(message for message, _ in events)


def _watched(output: str = LOG, **kwargs: Any) -> Watched:
    kwargs.setdefault("setup", [Result("terminal monitor", "")])
    kwargs.setdefault("elapsed_seconds", 60.2)
    return Watched(output=output, **kwargs)


async def _run(transports, events=None, devices=None, timeout=None, **config):
    events = [] if events is None else events
    services = Services(transports)
    base: dict[str, Any] = {"duration_seconds": 60}
    base.update(config)
    result = await WatchCliHandler().execute(
        _ctx(base, services, events, devices=devices, timeout=timeout)
    )
    return result, services, events


async def test_a_watch_that_runs_to_the_end_passes():
    transport = FakeTransport(_watched())

    result, services, events = await _run({"r1": transport})

    assert result.success is True
    assert transport.calls == [(["terminal monitor"], 60.0, 300.0)]
    assert services.connected[0]["connect_timeout"] == 10.0
    assert services.connected[0]["command_timeout"] == 30.0
    assert services.connected[0]["step_run_id"] == "sr"
    assert transport.legacy is False
    assert result.output["devices"]["r1"] == {
        "ended": "duration",
        "elapsed_seconds": 60,
        "reconnects": 0,
        "disconnected_seconds": 0,
        "lines": 2,
        "fail_matches": [],
        "expect_matched": None,
        "expect_match": None,
        "stop_match": None,
        "error": None,
    }
    assert result.output["passed"] is True
    assert "changed state to up" in result.output["stdout"]
    [evidence] = result.evidence
    assert evidence["name"] == "Watch"
    assert evidence["content_text"].startswith("$ terminal monitor\n")
    assert evidence["content_json"]["ended"] == "duration"
    log = _log(events)
    assert "watching for 60 s\n" in log
    assert "$ terminal monitor\n" in log
    assert LOG in log


async def test_streamed_output_is_not_written_twice():
    result, _, events = await _run({"r1": FakeTransport(_watched(), streams=True)})

    assert result.success is True
    assert LOG not in _log(events)


async def test_a_line_that_matches_fail_pattern_fails_the_device():
    result, _, _ = await _run(
        {"r1": FakeTransport(_watched())}, fail_pattern=r"%LINK-3-UPDOWN: .*down"
    )

    assert result.success is False
    device = result.output["devices"]["r1"]
    [match] = device["fail_matches"]
    assert match["line"] == "%LINK-3-UPDOWN: Interface Gi1, changed state to down"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", match["at"])
    assert device["error"] == "1 line(s) matched fail_pattern"


async def test_patterns_also_read_what_the_setup_commands_printed():
    watched = _watched(
        output="",
        setup=[Result("terminal monitor", "%OSPF-5-ADJCHG: Nbr 10.0.0.2 from FULL to DOWN")],
    )

    result, _, _ = await _run({"r1": FakeTransport(watched)}, fail_pattern="FULL to DOWN")

    assert result.success is False
    [match] = result.output["devices"]["r1"]["fail_matches"]
    assert match["line"] == "%OSPF-5-ADJCHG: Nbr 10.0.0.2 from FULL to DOWN"


async def test_stop_pattern_ends_the_watch_early_and_passes():
    transport = FakeTransport(_watched(LOG + "%SYS-5-CONFIG_I: Configured\n"))

    result, _, _ = await _run({"r1": transport}, stop_pattern="changed state to up")

    assert result.success is True
    device = result.output["devices"]["r1"]
    assert device["ended"] == "stop_pattern"
    assert device["stop_match"]["line"] == "%LINK-3-UPDOWN: Interface Gi1, changed state to up"
    # Nothing after the stop line was read.
    assert "CONFIG_I" not in result.output["stdout"]


async def test_a_stop_line_seen_only_after_the_watch_is_not_an_early_stop():
    # The last line has no line break, so it is checked only once the watch is over.
    watched = _watched(LOG + "%LINK-3-UPDOWN: Interface Gi2, changed state to up")

    result, _, _ = await _run({"r1": FakeTransport(watched)}, stop_pattern="Gi2, changed")

    device = result.output["devices"]["r1"]
    assert device["ended"] == "duration"
    assert device["stop_match"]["line"].endswith("Gi2, changed state to up")


async def test_stop_pattern_still_applies_the_other_patterns():
    result, _, _ = await _run(
        {"r1": FakeTransport(_watched())},
        stop_pattern="state to up",
        fail_pattern="state to down",
    )

    assert result.success is False
    assert result.output["devices"]["r1"]["ended"] == "stop_pattern"
    assert result.output["devices"]["r1"]["error"] == "1 line(s) matched fail_pattern"


async def test_stop_on_fail_ends_the_watch_at_the_first_fail_line():
    result, _, _ = await _run(
        {"r1": FakeTransport(_watched())}, fail_pattern="state to down", stop_on_fail=True
    )

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["ended"] == "fail_pattern"
    assert device["error"] == "1 line(s) matched fail_pattern (stopped at the first)"
    assert "state to up" not in result.output["stdout"]


async def test_every_fail_line_is_counted_and_twenty_are_reported():
    text = "".join(f"%LINK-3-UPDOWN: flap {n}\n" for n in range(30))

    result, _, _ = await _run({"r1": FakeTransport(_watched(text))}, fail_pattern="flap")

    device = result.output["devices"]["r1"]
    assert len(device["fail_matches"]) == 20
    assert device["error"] == "30 line(s) matched fail_pattern"


async def test_the_evidence_stamps_each_line_with_its_time():
    result, _, _ = await _run({"r1": FakeTransport(_watched())})

    [evidence] = result.evidence
    lines = [line for line in evidence["content_text"].splitlines() if "%LINK" in line]
    assert len(lines) == 2
    for line in lines:
        assert re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z  %LINK-3-UPDOWN", line)
    assert evidence["content_json"]["started_at"].endswith("Z")


async def test_expect_pattern_must_match_a_line():
    seen, _, _ = await _run({"r1": FakeTransport(_watched())}, expect_pattern="state to up$")
    missing, _, _ = await _run({"r1": FakeTransport(_watched())}, expect_pattern="BGP.*Up")

    assert seen.success is True
    assert seen.output["devices"]["r1"]["expect_matched"] is True
    assert missing.success is False
    assert missing.output["devices"]["r1"]["error"] == "no line matched expect_pattern"


async def test_a_device_that_closes_the_session_fails():
    watched = _watched(disconnected=True, elapsed_seconds=12.4)

    result, _, _ = await _run({"r1": FakeTransport(watched)})

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["ended"] == "disconnected"
    assert device["error"] == "the device closed the session after 12 s"


class ReconnectingTransport(FakeTransport):
    """Each watch call takes the next of ``sessions``; each login, the next of ``logins``.

    A login item is None (it works) or the exception it raises. Without held
    sessions (``held=False``) the step logs in through ``watch_output`` alone.
    """

    def __init__(self, sessions: list[Watched], logins=(), *, held: bool = True) -> None:
        super().__init__(sessions[0])
        self.sessions = list(sessions)
        self.logins = list(logins)
        self.supports_held_session = held
        self.opened = 0
        self.closed = 0

    async def open_session(self) -> None:
        item = self.logins.pop(0) if self.logins else None
        if item is not None:
            raise item
        self.opened += 1

    async def close_session(self) -> None:
        self.closed += 1

    async def watch_output(self, commands, **kwargs):
        self.watched = self.sessions.pop(0)
        return await super().watch_output(commands, **kwargs)


@pytest.fixture
def no_pause(monkeypatch):
    pauses: list[float] = []

    async def pause(seconds: float) -> None:
        pauses.append(seconds)

    monkeypatch.setattr("hegemony_steps_netcli.watch._pause", pause)
    return pauses


async def test_reconnect_logs_in_again_and_watches_to_the_end(no_pause):
    first = _watched("%SYS-5-RELOAD: Reload requested\r\n", disconnected=True, elapsed_seconds=12)
    second = _watched("%BGP-5-ADJCHANGE: neighbor 10.0.0.1 Up\r\n", elapsed_seconds=40)
    transport = ReconnectingTransport([first, second], [ConnectionRefusedError()])
    events: list = []

    result, _, _ = await _run(
        {"r1": transport},
        events,
        reconnect=True,
        reconnect_interval_seconds=5,
        expect_pattern="ADJCHANGE.*Up",
    )

    assert result.success is True, result.error
    device = result.output["devices"]["r1"]
    assert device["ended"] == "duration"
    assert device["reconnects"] == 1
    assert device["elapsed_seconds"] == 52
    # The expected line came only after the reconnect; the check spans both sessions.
    assert device["expect_matched"] is True
    assert device["lines"] == 2
    # The setup commands run again on the new session, for the time that is left.
    assert [call[0] for call in transport.calls] == [["terminal monitor"]] * 2
    assert transport.calls[0][1] == 60.0
    assert transport.calls[1][1] < 60.0
    assert no_pause == [5, 5]  # the first login attempt was refused
    assert transport.opened == 1
    assert transport.closed == 1
    log = _log(events)
    assert "the device closed the session after 12 s; reconnecting every 5 s" in log
    assert "still not reachable (ConnectionRefusedError); trying again in 5 s" in log
    assert "reconnected; watching for the remaining" in log
    [evidence] = result.evidence
    assert "-- the device closed the session; reconnecting" in evidence["content_text"]
    assert "-- reconnected (reconnect 1)" in evidence["content_text"]
    assert evidence["content_json"]["reconnects"] == 1
    assert "Reload requested" in result.output["stdout"]
    assert "neighbor 10.0.0.1 Up" in result.output["stdout"]


async def test_reconnect_stops_at_a_refused_login(no_pause):
    first = _watched(disconnected=True, elapsed_seconds=12)
    transport = ReconnectingTransport([first], [PermissionError("no credentials for r1")])

    result, _, _ = await _run({"r1": transport}, reconnect=True)

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["ended"] == "failed"
    assert device["error"] == "cannot log in again: no credentials for r1"
    assert device["reconnects"] == 0
    assert len(transport.calls) == 1


async def test_reconnect_fails_a_device_that_is_not_back_in_time():
    first = _watched(disconnected=True, elapsed_seconds=0.2)
    down = [ConnectionRefusedError()] * 10
    transport = ReconnectingTransport([first], down)

    result, _, _ = await _run(
        {"r1": transport}, duration_seconds=1, reconnect=True, reconnect_interval_seconds=1
    )

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["ended"] == "disconnected"
    assert device["error"] == (
        "the device closed the session after 0 s and was not back before Duration was up"
    )
    assert device["disconnected_seconds"] >= 0


async def test_a_failed_line_before_the_reconnect_still_fails_the_device(no_pause):
    first = _watched(LOG, disconnected=True, elapsed_seconds=12)
    second = _watched("", elapsed_seconds=40)
    transport = ReconnectingTransport([first, second])

    result, _, _ = await _run({"r1": transport}, reconnect=True, fail_pattern="UPDOWN.*down")

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["reconnects"] == 1
    assert device["error"] == "1 line(s) matched fail_pattern"


async def test_reconnect_without_held_sessions_retries_through_the_watch(no_pause):
    first = _watched(disconnected=True, elapsed_seconds=12)
    refused = Watched(error="SSH connection failed: [Errno 111] Connection refused")
    second = _watched(elapsed_seconds=40)
    transport = ReconnectingTransport([first, refused, second], held=False)

    result, _, events = await _run({"r1": transport}, reconnect=True)

    assert result.success is True, result.error
    assert result.output["devices"]["r1"]["reconnects"] == 1
    assert len(transport.calls) == 3
    assert "still not reachable; trying again in 15 s" in _log(events)


async def test_reconnect_without_held_sessions_stops_at_a_refused_login(no_pause):
    first = _watched(disconnected=True, elapsed_seconds=12)
    refused = Watched(error="Authentication failed: bad password")
    transport = ReconnectingTransport([first, refused], held=False)

    result, _, _ = await _run({"r1": transport}, reconnect=True)

    device = result.output["devices"]["r1"]
    assert device["ended"] == "failed"
    assert device["error"] == "cannot log in again: the device refused the login"


async def test_a_failed_setup_command_fails_the_device():
    watched = Watched(
        setup=[Result("terminal monitr", "% Invalid input", 1, "% Invalid input detected")]
    )

    result, _, events = await _run({"r1": FakeTransport(watched)}, commands=["terminal monitr"])

    assert result.success is False
    device = result.output["devices"]["r1"]
    assert device["ended"] == "failed"
    assert device["error"] == "setup command 'terminal monitr' failed: % Invalid input detected"
    assert "$ terminal monitr\n% Invalid input\n" in _log(events)


async def test_a_refused_login_fails_the_device():
    watched = Watched(error="Authentication failed: bad password")

    result, _, _ = await _run({"r1": FakeTransport(watched)})

    assert result.success is False
    assert result.error == "r1: Authentication failed: bad password"


async def test_a_cancelled_watch_says_so():
    result, _, _ = await _run({"r1": FakeTransport(_watched(cancelled=True))})

    assert result.success is False
    assert result.output["devices"]["r1"]["ended"] == "cancelled"


async def test_a_cancel_that_failed_a_setup_command_is_reported_as_cancelled():
    watched = Watched(setup=[Result("terminal monitor", "", -1, "SSH connection failed")])
    watched.cancelled = True

    result, _, _ = await _run({"r1": FakeTransport(watched)})

    device = result.output["devices"]["r1"]
    assert device["ended"] == "cancelled"
    assert device["error"] == "the run was cancelled"


async def test_a_transport_that_cannot_watch_fails_plainly():
    result, _, _ = await _run({"r1": NoWatchTransport()})

    assert result.success is False
    assert "needs the netmiko or scrapli transport" in result.error
    assert result.output["devices"]["r1"]["ended"] == "failed"


async def test_a_device_without_a_management_address_fails_as_ended():
    result, services, _ = await _run({}, devices=[{"id": "d9", "name": "bare"}])

    assert result.success is False
    assert result.output["devices"]["bare"]["ended"] == "failed"
    assert result.output["devices"]["bare"]["error"] == "no mgmt_host configured"
    assert services.connected == []


async def test_devices_that_share_a_name_keep_their_own_results():
    class ById(Services):
        def connect(self, device, **kwargs):
            self.connected.append(kwargs)
            return self.transports[device["id"]]

    twin = {**R2, "name": "r1"}
    services = ById({"d1": FakeTransport(_watched()), "d2": FakeTransport(_watched("x\n"))})
    result = await WatchCliHandler().execute(
        _ctx({"duration_seconds": 60, "fail_pattern": "x"}, services, [], devices=[R1, twin])
    )

    devices = result.output["devices"]
    assert set(devices) == {"r1 (d1)", "r1 (d2)"}
    assert devices["r1 (d1)"]["error"] is None
    assert devices["r1 (d2)"]["fail_matches"][0]["line"] == "x"


async def test_one_failing_device_keeps_the_others_results():
    transports = {"r1": FakeTransport(_watched()), "r2": ValueError("Device has no password")}

    result, _, _ = await _run(transports, devices=[R1, R2])

    assert result.success is False
    assert result.output["devices"]["r1"]["error"] is None
    assert result.output["devices"]["r2"]["error"] == "Device has no password"
    assert result.output["devices"]["r2"]["ended"] == "failed"
    assert [item["name"] for item in result.evidence] == ["Watch (r1)"]


async def test_a_watch_that_raises_fails_the_device():
    result, _, events = await _run({"r1": FakeTransport(OSError("socket closed"))})

    assert result.success is False
    assert result.output["devices"]["r1"]["error"] == "the watch failed (OSError)"
    assert "socket closed" in _log(events)


async def test_more_devices_than_can_be_watched_at_once_are_refused():
    devices = [{"id": f"d{n}", "name": f"r{n}", "mgmt_host": f"192.0.2.{n}"} for n in range(33)]

    result, services, _ = await _run({}, devices=devices)

    assert result.success is False
    assert "at most 32 devices" in result.error
    assert services.connected == []


async def test_a_short_step_timeout_shortens_the_watch():
    transport = FakeTransport(_watched())
    margin = WatchCliHandler.run_timeout_margin_seconds

    result, _, _ = await _run({"r1": transport}, duration_seconds=600, timeout=margin + 90)

    assert result.success is True
    assert transport.calls[0][1] == 90.0
    assert result.metrics["duration_seconds"] == 90


async def test_settings_reach_the_transport():
    transport = FakeTransport(_watched())

    await _run(
        {"r1": transport},
        commands=["terminal monitor", "", "terminal length 0"],
        keepalive_seconds=0,
        allow_legacy_ssh=True,
    )

    assert transport.calls == [(["terminal monitor", "terminal length 0"], 60.0, 0.0)]
    assert transport.legacy is True


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"fail_pattern": "("}, "fail_pattern is not a valid regular expression"),
        ({"expect_pattern": "[a-"}, "expect_pattern is not a valid regular expression"),
        ({"stop_pattern": "(?P<"}, "stop_pattern is not a valid regular expression"),
        ({"commands": [f"terminal x{n}" for n in range(11)]}, "at most 10 setup commands"),
        ({"duration_seconds": 0}, "duration_seconds"),
        ({"keepalive_seconds": -1}, "keepalive_seconds"),
    ],
)
async def test_invalid_settings_are_refused(overrides, message):
    result, services, _ = await _run({"r1": FakeTransport(_watched())}, **overrides)

    assert result.success is False
    assert message in (result.error or "")
    assert services.connected == []


def test_run_timeout_covers_the_duration():
    assert WatchCliHandler.run_timeout_field == "duration_seconds"


# --- against the in-process SSH device, through the netmiko transport ------------------------


@pytest.fixture
async def servers() -> AsyncIterator[Servers]:
    async with ssh_servers() as started:
        yield started


class RealServices:
    def __init__(self, port: int) -> None:
        self.port = port

    def connect(self, device, **kwargs):
        spec = DeviceConnectionSpec(
            host="127.0.0.1",
            port=self.port,
            username=USERNAME,
            password=PASSWORD,
            platform="ios-xe",
            connect_timeout=5.0,
            command_timeout=5.0,
        )
        return SSHTransport(spec, host_key_verifier=checks_off())


async def test_the_step_watches_a_real_session(servers):
    port = await servers.device(asyncssh.generate_private_key("ssh-ed25519"))
    events: list = []
    config = {"duration_seconds": 1, "expect_pattern": "changed state to up"}

    result = await WatchCliHandler().execute(_ctx(config, RealServices(port), events))

    assert result.success is True, result.error
    device = result.output["devices"]["r1"]
    assert device["ended"] == "duration"
    assert device["expect_matched"] is True
    for message in MONITOR_MESSAGES:
        assert message in _log(events)


async def test_the_step_reconnects_to_a_real_device_that_reloads(servers):
    port = await servers.device(asyncssh.generate_private_key("ssh-ed25519"))
    events: list = []
    config = {
        "commands": ["terminal monitor", "reload once"],
        "duration_seconds": 3,
        "reconnect": True,
        "reconnect_interval_seconds": 1,
        "fail_pattern": "%SYS-5-RELOAD",
    }

    result = await WatchCliHandler().execute(_ctx(config, RealServices(port), events))

    device = result.output["devices"]["r1"]
    assert device["reconnects"] == 1
    assert device["ended"] == "duration"
    # The reload line came before the session closed; Fail Pattern still sees it.
    assert device["error"] == "1 line(s) matched fail_pattern"
    assert "reconnected; watching for the remaining" in _log(events)
