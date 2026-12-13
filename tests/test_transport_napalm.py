# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``napalm`` transport's NAPALM sessions.

Its CLI side runs the shared host-key and SSH-algorithm suites
(``test_transport_host_keys``, ``test_ssh_algorithms``). These tests open
NAPALM driver sessions against the real SSH servers of ``ssh_fakes``, so the
key exchange and paramiko's own host-key check are what is under test: a
NAPALM session must log in through the netmiko transport's hardened login and
never on its own.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from typing import Any

import asyncssh
import pytest

from hegemony_step_sdk import (
    NAPALM_GETTERS,
    DeviceConnectionSpec,
    HostKeyRejectedError,
    JumpHostSpec,
    NapalmSession,
)
from hegemony_transport_napalm import (
    ALL_TRANSPORTS,
    PLATFORM_TO_DRIVER,
    NapalmSessionClosedError,
    NapalmTransport,
    driver_for,
    register,
    transport as napalm_transport,
)
from tests.ssh_fakes import (
    JUMP_PASSWORD,
    JUMP_USERNAME,
    PASSWORD,
    USERNAME,
    FakeVerifier,
    Servers,
    key_line,
    ssh_servers,
)

HOST = "127.0.0.1"


@pytest.fixture
async def servers() -> AsyncIterator[Servers]:
    async with ssh_servers() as started:
        yield started


def _key() -> asyncssh.SSHKey:
    return asyncssh.generate_private_key("ssh-ed25519")


def _transport(
    port: int,
    verifier: FakeVerifier | None,
    *,
    platform: str = "ios-xe",
    jump_port: int | None = None,
    registry: Any = None,
) -> NapalmTransport:
    jump = (
        JumpHostSpec(host=HOST, port=jump_port, username=JUMP_USERNAME, password=JUMP_PASSWORD)
        if jump_port is not None
        else None
    )
    spec = DeviceConnectionSpec(
        host=HOST,
        port=port,
        username=USERNAME,
        password=PASSWORD,
        platform=platform,
        connect_timeout=5.0,
        command_timeout=5.0,
        jump_host=jump,
    )
    kwargs: dict[str, Any] = {"host_key_verifier": verifier}
    if registry is not None:
        kwargs.update(cancellation_registry=registry, step_run_id="sr-1")
    return NapalmTransport(spec, **kwargs)


# --- registration and platforms ----------------------------------------------------------


def test_it_registers_the_napalm_transport():
    registered: list[type] = []

    class _Registry:
        def register_transport(self, transport_class: type) -> None:
            registered.append(transport_class)

    register(_Registry())
    assert registered == list(ALL_TRANSPORTS) == [NapalmTransport]
    assert NapalmTransport.transport_id == "napalm"
    assert NapalmTransport.supports_host_key_verifier is True
    assert NapalmTransport.supports_napalm_sessions is True


@pytest.mark.parametrize(
    ("platform", "driver", "device_type"),
    [
        ("ios-xe", "ios", "cisco_ios"),
        ("ios", "ios", "cisco_ios"),
        ("eos", "eos", "arista_eos"),
        ("nxos", "nxos_ssh", "cisco_nxos"),
    ],
)
def test_each_platform_has_its_driver_and_netmiko_device_type(platform, driver, device_type):
    assert driver_for(platform) == driver
    assert _transport(22, FakeVerifier(), platform=platform).device_type == device_type


@pytest.mark.parametrize("platform", ["junos", "ios-xr", "linux"])
def test_a_platform_without_a_secured_driver_is_refused(platform):
    with pytest.raises(NotImplementedError, match=f"platform '{platform}'"):
        driver_for(platform)
    assert platform not in PLATFORM_TO_DRIVER


async def test_an_unsupported_platform_is_refused_before_anything_is_dialled(servers):
    port = await servers.device(_key())
    transport = _transport(port, FakeVerifier(), platform="junos")

    with pytest.raises(NotImplementedError, match="junos"):
        await transport.open_napalm()

    assert servers.seen.connections == []
    assert servers.seen.passwords == []


def test_eos_and_ios_drivers_are_kept_on_ssh():
    transport = _transport(22, FakeVerifier(), platform="eos")
    for name in ("eos", "ios"):
        driver_class = napalm_transport._driver_class(name, transport)
        driver = driver_class(
            hostname=HOST,
            username=USERNAME,
            password="",
            optional_args=dict(napalm_transport._DRIVER_OPTIONS[name]),
        )
        # EOS defaults to eAPI over HTTPS and IOS can use telnet: neither is
        # covered by the SSH host-key trust.
        assert driver.transport == "ssh"


def test_ios_sends_candidates_through_the_session_not_scp():
    # netmiko's SCP opens a second SSH client with no trusted keys (their file
    # is removed after the login) and no way through the jump host.
    transport = _transport(22, FakeVerifier())
    driver = napalm_transport._driver_class("ios", transport)(
        hostname=HOST,
        username=USERNAME,
        password="",
        optional_args=dict(napalm_transport._DRIVER_OPTIONS["ios"]),
    )
    assert driver.inline_transfer is True


# --- sessions over the hardened login ------------------------------------------------------


class _Registry:
    def __init__(self) -> None:
        self.live: list[Any] = []

    def register(self, key: str | None, connection: Any) -> None:
        self.live.append(connection)

    def unregister(self, key: str | None, connection: Any) -> None:
        self.live.remove(connection)

    def is_cancelled(self, key: str | None) -> bool:
        return False


async def test_first_contact_learns_the_key_then_the_driver_logs_in_through_the_transport(
    servers,
):
    key = _key()
    port = await servers.device(key)
    verifier = FakeVerifier()
    registry = _Registry()
    transport = _transport(port, verifier, registry=registry)

    session: NapalmSession = await transport.open_napalm()
    try:
        assert session.driver == "ios"
        assert verifier.keys[(HOST, port)] == [key_line(key)]
        assert verifier.operations() == ["trusted_keys", "learn"]
        assert servers.seen.passwords == [PASSWORD]
        # The driver holds the transport's connection, registered for
        # cancellation, and never a password of its own.
        driver = session._driver  # type: ignore[attr-defined]
        assert driver.password == ""
        assert registry.live == [driver.device]
        # NAPALM's getters pass no read timeout; the step's Command Timeout
        # (5 s here) replaces netmiko's 10 s default.
        assert driver.device.read_timeout_override == 5.0
    finally:
        await session.close()
    assert registry.live == []


async def test_a_changed_host_key_refuses_the_session_before_the_password_is_sent(servers):
    trusted, presented = _key(), _key()
    port = await servers.device(presented)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, trusted)

    with pytest.raises(HostKeyRejectedError, match="does not match"):
        await _transport(port, verifier).open_napalm()

    assert servers.seen.passwords == []
    assert verifier.calls[-1] == ("rejected", HOST, port, key_line(presented))


async def test_without_a_verifier_no_session_is_opened(servers):
    port = await servers.device(_key())

    with pytest.raises(HostKeyRejectedError, match="no SSH host-key verifier"):
        await _transport(port, None).open_napalm()

    assert servers.seen.passwords == []


async def test_the_session_rides_the_jump_host_with_both_hops_checked(servers):
    device_key, bastion_key = _key(), _key()
    device_port = await servers.device(device_key)
    jump_port = await servers.bastion(bastion_key)
    verifier = FakeVerifier()
    verifier.trust(HOST, jump_port, bastion_key)
    verifier.trust(HOST, device_port, device_key)

    session = await _transport(device_port, verifier, jump_port=jump_port).open_napalm()
    await session.close()

    assert servers.seen.forwards == [(HOST, device_port)]
    assert servers.seen.passwords == [JUMP_PASSWORD, PASSWORD]


# --- the session surface -------------------------------------------------------------------


async def test_a_cancelled_open_closes_the_login_that_finishes_after_it(monkeypatch):
    import threading
    import types

    transport = _transport(22, FakeVerifier())
    release = threading.Event()
    started = threading.Event()
    connection = types.SimpleNamespace()
    logged_out: list[Any] = []

    def slow_login() -> Any:
        started.set()
        release.wait(5)
        return connection

    monkeypatch.setattr(transport, "_login", slow_login)
    monkeypatch.setattr(transport, "_logout", logged_out.append)

    task = asyncio.create_task(transport.open_napalm())
    await asyncio.to_thread(started.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Any clean-up started at cancellation has run by now, before the login
    # finishes: it must not be the only chance to close the connection.
    await asyncio.sleep(0.3)
    assert logged_out == []
    # The login finishes after the caller gave up: the thread closes it.
    release.set()
    for _ in range(100):
        if logged_out:
            break
        await asyncio.sleep(0.02)
    assert logged_out == [connection]


class _FakeDriver:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.closed = 0

    def get_config(self, sanitized: bool = False) -> dict[str, Any]:
        self.calls.append(("get_config", sanitized))
        return {"running": "snmp-server community <removed>" if sanitized else "secret"}

    def get_bgp_config(self) -> dict[str, Any]:
        self.calls.append(("get_bgp_config", None))
        return {
            "core": {
                "authentication_key": "group-pw",
                "neighbors": {"192.0.2.2": {"authentication_key": "peer-pw", "remote_as": 65001}},
            }
        }

    def get_facts(self) -> dict[str, Any]:
        self.calls.append(("get_facts", None))
        return {"hostname": "r1"}

    def get_users(self) -> dict[str, Any]:  # pragma: no cover - must never be called
        raise AssertionError("get_users returns credentials and must not be reachable")

    def load_merge_candidate(self, config: str) -> None:
        self.calls.append(("merge", config))

    def load_replace_candidate(self, config: str) -> None:
        self.calls.append(("replace", config))

    def compare_config(self) -> str:
        return ""

    def commit_config(self, message: str = "", revert_in: int | None = None) -> None:
        self.calls.append(("commit", revert_in))

    def close(self) -> None:
        self.closed += 1


def _session(driver: _FakeDriver) -> Any:
    transport = _transport(22, FakeVerifier())
    return napalm_transport.NapalmDriverSession(transport, "ios", driver)


async def test_only_listed_getters_can_be_read():
    driver = _FakeDriver()
    session = _session(driver)

    assert await session.get("facts") == {"hostname": "r1"}
    for getter in ("users", "snmp_information", "route_to", "__class__"):
        assert getter not in NAPALM_GETTERS
        with pytest.raises(ValueError, match="not a NAPALM getter"):
            await session.get(getter)
    assert driver.calls == [("get_facts", None)]


async def test_the_session_maps_its_calls_onto_the_driver():
    driver = _FakeDriver()
    session = _session(driver)

    await session.load_config("hostname r2")
    await session.load_config("hostname r3", replace=True)
    assert await session.compare_config() == ""
    await session.commit_config(revert_in=120)

    assert driver.calls == [("merge", "hostname r2"), ("replace", "hostname r3"), ("commit", 120)]


async def test_close_is_idempotent_and_ends_the_session():
    driver = _FakeDriver()
    session = _session(driver)

    await session.close()
    await session.close()

    assert driver.closed == 1
    with pytest.raises(NapalmSessionClosedError):
        await session.get("facts")


async def test_getters_never_return_credentials():
    driver = _FakeDriver()
    session = _session(driver)

    config = await session.get("config")
    bgp = await session.get("bgp_config")

    assert ("get_config", True) in driver.calls
    assert config == {"running": "snmp-server community <removed>"}
    assert bgp == {"core": {"neighbors": {"192.0.2.2": {"remote_as": 65001}}}}
    assert "pw" not in repr(bgp)


async def test_a_cleartext_enable_password_napalm_leaves_is_masked():
    # IOS prints a cleartext enable password without a type number, which
    # NAPALM's own Cisco filter does not match.
    running = "\n".join(
        [
            "enable password cleartext-pw",
            "enable secret level 5 other-pw",
            "enable secret 9 <removed>",
            "enable password 7 <removed>",
            "hostname r1",
        ]
    )

    class _Driver(_FakeDriver):
        def get_config(self, sanitized: bool = False) -> dict[str, Any]:
            return {"running": running, "startup": ""}

    session = _session(_Driver())

    config = await session.get("config")

    assert config["running"].splitlines() == [
        "enable password <removed>",
        "enable secret level 5 <removed>",
        "enable secret 9 <removed>",
        "enable password 7 <removed>",
        "hostname r1",
    ]
    assert "-pw" not in repr(config)


@pytest.mark.parametrize(
    ("name", "template"),
    [("ios", "show_lldp_neighbors"), ("eos", "bgp_detail"), ("nxos_ssh", "system_resources")],
)
def test_the_driver_finds_napalms_textfsm_templates_without_logging_errors(name, template, caplog):
    from napalm.base.helpers import textfsm_extractor

    driver_class = napalm_transport._driver_class(name, _transport(22, FakeVerifier()))
    driver = driver_class(hostname=HOST, username=USERNAME, password="")

    with caplog.at_level("ERROR", logger="napalm"):
        assert textfsm_extractor(driver, template, "") == []

    assert driver_class.__module__ == driver_class.__mro__[1].__module__
    assert not caplog.records


async def test_nxos_replace_is_refused_before_anything_is_sent():
    driver = _FakeDriver()
    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="nxos"), "nxos_ssh", driver
    )

    with pytest.raises(NotImplementedError, match="SCP"):
        await session.load_config("hostname n1", replace=True)
    await session.load_config("hostname n1")

    assert driver.calls == [("merge", "hostname n1")]


async def test_a_failure_after_the_login_still_closes_the_connection(monkeypatch):
    transport = _transport(22, FakeVerifier())
    connection = object()  # takes no attributes: the step after the login fails
    logged_out: list[Any] = []
    monkeypatch.setattr(transport, "_login", lambda: connection)
    monkeypatch.setattr(transport, "_logout", logged_out.append)

    with pytest.raises(AttributeError):
        await transport.open_napalm()

    assert logged_out == [connection]


async def test_close_waits_for_a_driver_call_its_caller_gave_up_on():
    import threading

    release, started = threading.Event(), threading.Event()
    events: list[str] = []

    class SlowDriver(_FakeDriver):
        def commit_config(self, message: str = "", revert_in: int | None = None) -> None:
            started.set()
            release.wait(5)
            events.append("commit done")

        def close(self) -> None:
            events.append("close")

    session = _session(SlowDriver())
    call = asyncio.create_task(session.commit_config())
    await asyncio.to_thread(started.wait, 5)
    call.cancel()
    closing = asyncio.create_task(session.close())
    await asyncio.sleep(0.2)
    # The commit still runs in its thread: the driver is not closed under it.
    assert events == []
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await call
    await closing
    assert events == ["commit done", "close"]


class _IosCli:
    """The IOS CLI as NAPALM's driver reaches it: one canned reply."""

    def __init__(self, reply: str) -> None:
        self.reply = reply

    def send_command(self, command: str) -> str:
        assert command == "show archive config rollback timer"
        return self.reply


async def test_cancelling_a_pending_commit_uses_each_platforms_own_command():
    class EosDriver(_FakeDriver):
        config_session = "napalm_42"

        def _run_commands(self, commands: list[str], encoding: str = "json") -> list:
            self.calls.append(("run", commands))
            return [{"output": ""}]

        def has_pending_commit(self) -> bool:
            return False

    class IosDriver(_FakeDriver):
        device = _IosCli("No Rollback Confirmed Change pending")

        def _commit_handler(self, cmd: str) -> str:
            self.calls.append(("commit_handler", cmd))
            return "r1#"

    eos, ios = EosDriver(), IosDriver()
    await napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="eos"), "eos", eos
    ).cancel_pending_commit()
    await napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier()), "ios", ios
    ).cancel_pending_commit()

    assert eos.calls == [("run", ["configure session napalm_42 abort"])]
    assert eos.config_session is None
    assert ios.calls == [("commit_handler", "configure revert now")]
    with pytest.raises(NotImplementedError, match="no confirmed commit"):
        await napalm_transport.NapalmDriverSession(
            _transport(22, FakeVerifier(), platform="nxos"), "nxos_ssh", _FakeDriver()
        ).cancel_pending_commit()


async def test_a_cancelled_call_reports_the_cancellation_even_if_the_driver_then_fails():
    import threading

    release, started = threading.Event(), threading.Event()

    class FailingDriver(_FakeDriver):
        def commit_config(self, message: str = "", revert_in: int | None = None) -> None:
            started.set()
            release.wait(5)
            raise RuntimeError("CommitError: the device refused the commit")

    session = _session(FailingDriver())
    call = asyncio.create_task(session.commit_config())
    await asyncio.to_thread(started.wait, 5)
    call.cancel()
    await asyncio.sleep(0.1)
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await call
    # The lock is free again: the session can still be closed.
    await session.close()


async def test_a_refused_cancel_is_reported_not_taken_for_a_rollback():
    # NAPALM returns the device's reply instead of raising on a refused
    # command; the commit still pending afterwards is what tells.
    class RefusingIos(_FakeDriver):
        device = _IosCli("Timer value: 2 min\nUser: admin")

        def _commit_handler(self, cmd: str) -> str:
            return "% Rollback Confirmed Change: not permitted for this user\nr1#"

    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier()), "ios", RefusingIos()
    )

    with pytest.raises(RuntimeError, match="did not cancel the pending commit: % Rollback"):
        await session.cancel_pending_commit()


@pytest.mark.parametrize(
    ("reply", "pending"),
    [
        ("No Rollback Confirmed Change pending", False),
        ("Archive feature not enabled", False),
        (
            "Time configured: 10:02:11 UTC\nTimer type: Rollback\nTimer value: 2 min\nUser: admin",
            True,
        ),
    ],
)
async def test_ios_pending_state_counts_only_explicit_answers(reply, pending):
    class Ios(_FakeDriver):
        device = _IosCli(reply)

    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", Ios())
    assert await session.has_pending_commit() is pending


@pytest.mark.parametrize("reply", ["% Invalid input detected at '^' marker.", "", "garbled"])
async def test_an_ios_pending_state_it_cannot_read_is_unknown_not_none(reply):
    # NAPALM's own has_pending_commit() would answer False here.
    class Ios(_FakeDriver):
        device = _IosCli(reply)

        def _commit_handler(self, cmd: str) -> str:
            return "r1#"

    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", Ios())
    with pytest.raises(RuntimeError, match="cannot tell whether a commit is pending"):
        await session.has_pending_commit()
    # A cancel it cannot confirm is not reported as done.
    with pytest.raises(RuntimeError, match="cannot tell"):
        await session.cancel_pending_commit()


# --- review findings: file prompt, secrets in errors, refused commands ---------------------


class _Cli:
    """A netmiko connection as NAPALM's SSH drivers use it: canned replies, every command kept."""

    def __init__(self, replies: dict[str, str] | None = None) -> None:
        self.replies = replies or {}
        self.sent: list[str] = []

    def send_command(self, command_string: str, *args: Any, **kwargs: Any) -> str:
        self.sent.append(command_string)
        return self.replies.get(command_string, "")

    def send_command_expect(self, command_string: str, *args: Any, **kwargs: Any) -> str:
        return self.send_command(command_string)

    def send_config_set(self, commands: list[str], *args: Any, **kwargs: Any) -> str:
        # netmiko's own behaviour: with an error pattern, a matching reply raises.
        from netmiko import ConfigInvalidException

        pattern = kwargs.get("error_pattern")
        for command in commands:
            self.sent.append(command)
            reply = self.replies.get(command, "")
            if pattern and re.search(pattern, reply, flags=re.MULTILINE):
                raise ConfigInvalidException(f"Invalid input: {reply}")
        return ""

    def find_prompt(self) -> str:
        return "r1#"

    def set_base_prompt(self) -> str:
        return "r1"

    def save_config(self) -> str:
        self.sent.append("<save>")
        return ""

    def disconnect(self) -> None:
        self.sent.append("<disconnect>")


def _real_driver(name: str, cli: _Cli) -> Any:
    """NAPALM's own driver ``name``, wired to ``cli`` as the transport wires it."""
    from napalm import get_network_driver

    driver: Any = get_network_driver(name)(
        hostname="r1",
        username="admin",
        password="",
        optional_args=dict(napalm_transport._DRIVER_OPTIONS[name]),
    )
    napalm_transport._guard_replies(cli, name)
    driver.device = driver._netmiko_device = cli
    return driver


@pytest.mark.parametrize("configured", [True, False])
def test_ios_file_prompt_quiet_is_left_as_the_session_found_it(configured):
    cli = _Cli(
        {
            "show running-config | include ^file prompt": (
                "file prompt quiet" if configured else ""
            ),
            "show running-config | inc file prompt quiet": (
                "file prompt quiet" if configured else ""
            ),
        }
    )
    driver = _real_driver("ios", cli)
    driver._dest_file_system = "flash:"

    napalm_transport._keep_file_prompt(driver)
    driver._discard_config()  # a file operation, as a dry run makes
    driver.close()

    if configured:
        # NAPALM turned it on and off again without looking, so a device that
        # had it lost it, even after a dry run.
        assert "file prompt quiet" not in cli.sent
        assert "no file prompt quiet" not in cli.sent
    else:
        assert cli.sent.count("file prompt quiet") == 1
        assert cli.sent.count("no file prompt quiet") == 1


@pytest.mark.parametrize("candidate_sets_it", [False, True])
async def test_ios_commit_never_saves_the_sessions_own_file_prompt_quiet(candidate_sets_it):
    cli = _Cli()
    driver = _real_driver("ios", cli)
    driver._dest_file_system = "flash:"
    napalm_transport._keep_file_prompt(driver)  # the device does not have it

    def load_merge_candidate(config: str) -> None:
        # Loading itself writes the candidate to flash; only its result matters here.
        driver.config_replace = False
        driver.merge_cfg = "merge_config.txt"

    driver.load_merge_candidate = load_merge_candidate
    driver._check_file_exists = lambda cfg_file: True
    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", driver)
    candidate = "file prompt quiet\nhostname r1\n" if candidate_sets_it else "hostname r1\n"

    await session.load_config(candidate)
    await session.commit_config()
    await session.close()

    turned_on = cli.sent.index("file prompt quiet")
    saved = cli.sent.index("<save>")
    assert turned_on < saved
    if candidate_sets_it:
        # The change sets it: it is saved, and close() leaves it.
        assert "no file prompt quiet" not in cli.sent
    else:
        # Turned off before the save, so the startup configuration never has it.
        assert cli.sent.index("no file prompt quiet") < saved
        assert cli.sent.count("no file prompt quiet") == 1


def _ios_session(cli: _Cli, *, had_prompt: bool = False) -> tuple[Any, Any]:
    """A session on NAPALM's IOS driver whose file operations and commits are stubbed."""
    if had_prompt:
        cli.replies["show running-config | include ^file prompt"] = "file prompt quiet"
    cli.replies["show archive config rollback timer"] = "No Rollback Confirmed Change pending"
    driver = _real_driver("ios", cli)
    napalm_transport._keep_file_prompt(driver)

    def load_merge_candidate(config: str) -> None:
        # Loading is a file operation: NAPALM turns the prompt off for it.
        if driver.auto_file_prompt and not driver.prompt_quiet_configured:
            cli.send_config_set(["file prompt quiet"])
            driver.prompt_quiet_changed = driver.prompt_quiet_configured = True

    driver.load_merge_candidate = load_merge_candidate
    driver.compare_config = lambda: ""  # NAPALM drops every "file prompt quiet" line
    driver.commit_config = lambda message="", revert_in=None: None
    driver.confirm_commit = lambda: cli.save_config()
    driver._commit_handler = lambda command: cli.send_command(command)
    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", driver)
    return session, driver


@pytest.mark.parametrize(
    ("candidate", "had_prompt", "diff"),
    [
        ("file prompt quiet\n", False, "+file prompt quiet"),
        ("file prompt quiet\n", True, ""),
        ("hostname r1\n", False, ""),
    ],
)
async def test_an_ios_candidate_that_sets_file_prompt_quiet_shows_in_the_diff(
    candidate, had_prompt, diff
):
    session, _ = _ios_session(_Cli(), had_prompt=had_prompt)

    await session.load_config(candidate)

    assert await session.compare_config() == diff


@pytest.mark.parametrize("confirmed", [True, False])
async def test_an_unconfirmed_ios_commit_leaves_the_prompt_the_sessions_own(confirmed):
    cli = _Cli()
    session, _ = _ios_session(cli)

    await session.load_config("file prompt quiet\nhostname r2\n")
    await session.commit_config(revert_in=60)
    if confirmed:
        await session.confirm_commit()
    else:
        await session.cancel_pending_commit()
    await session.close()

    if confirmed:
        # The confirmed change sets it: saved, and close() leaves it.
        assert "<save>" in cli.sent
        assert "no file prompt quiet" not in cli.sent
    else:
        # Rolled back: what the session turned on goes again.
        assert "configure revert now" in cli.sent
        assert cli.sent.count("no file prompt quiet") == 1


def test_a_failed_prompt_removal_leaves_it_for_close_to_try_again():
    class _RefusingCli(_Cli):
        def send_config_set(self, commands: list[str], *args: Any, **kwargs: Any) -> str:
            raise TimeoutError("no prompt")

    driver = _real_driver("ios", _RefusingCli())
    driver.prompt_quiet_changed = True

    with pytest.raises(TimeoutError):
        napalm_transport._settle_file_prompt(driver)

    assert driver.prompt_quiet_changed is True


async def test_a_cancelled_close_still_closes_the_connection():
    release = asyncio.Event()
    closed: list[bool] = []

    class Closing(_FakeDriver):
        def close(self) -> None:
            closed.append(True)

    async def queued(func: Any) -> Any:
        # The teardown waits for a free executor thread.
        await release.wait()
        return func()

    session = _session(Closing())
    session._transport._run_in_thread = queued
    task = asyncio.ensure_future(session.close())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    for _ in range(10):
        await asyncio.sleep(0)
    assert closed == [True]


async def test_a_read_timeout_never_carries_the_regex_escaped_command():
    from napalm.base.exceptions import MergeConfigException
    from netmiko.exceptions import ReadTimeout

    escaped = r"Pattern not detected: 'username\ admin\ secret\ s3cr\.t' in output."

    class TimingOut(_FakeDriver):
        def load_merge_candidate(self, config: str) -> None:
            raise ReadTimeout(escaped)

    class Wrapping(_FakeDriver):
        def load_merge_candidate(self, config: str) -> None:
            # NAPALM copies the text into its own exception, unchained.
            raise MergeConfigException(escaped)

    for driver in (TimingOut(), Wrapping()):
        with pytest.raises(TimeoutError) as caught:
            await _session(driver).load_config("username admin secret s3cr.t")
        assert "s3cr" not in str(caught.value)
        assert caught.value.__cause__ is None and caught.value.__suppress_context__

    class Refusing(_FakeDriver):
        def load_merge_candidate(self, config: str) -> None:
            raise MergeConfigException("% Invalid input detected")

    with pytest.raises(MergeConfigException, match="Invalid input"):
        await _session(Refusing()).load_config("bogus")


async def test_a_refused_eos_line_fails_the_load_and_discards_the_candidate():
    cli = _Cli({"bogus line": "% Invalid input (at token 0: 'bogus')"})
    driver = _real_driver("eos", cli)
    driver.lock_disable = True
    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="eos"), "eos", driver
    )

    from napalm.base.exceptions import MergeConfigException

    # NAPALM's EOS SSH load gave no error pattern: the good line stayed loaded
    # and the step went on to commit it.
    with pytest.raises(MergeConfigException, match="Invalid input"):
        await session.load_config("hostname r1\nbogus line")

    assert cli.sent[-1].endswith(" abort")
    assert driver.config_session is None


async def test_a_refused_eos_commit_is_an_error_and_nothing_is_saved():
    cli = _Cli({"configure session napalm_1 commit": "% Commit failed: lock held"})
    driver = _real_driver("eos", cli)
    driver.config_session = "napalm_1"
    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="eos"), "eos", driver
    )

    with pytest.raises(napalm_transport.DeviceRefusedError, match="Commit failed"):
        await session.commit_config()

    assert "write memory" not in cli.sent
    # A getter's reply is not checked: NAPALM's getters read "% ..." themselves.
    assert not getattr(cli, napalm_transport._CHECK_REPLIES)


async def test_a_refused_eos_diff_is_an_error_not_an_empty_diff():
    # NAPALM drops the reply's first two lines, so the refusal alone would
    # come back as "" and the step would report no changes.
    cli = _Cli(
        {"show session-config named napalm_1 diffs": "% Invalid input (privileged mode required)"}
    )
    driver = _real_driver("eos", cli)
    driver.config_session = "napalm_1"
    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="eos"), "eos", driver
    )

    with pytest.raises(napalm_transport.DeviceRefusedError, match="privileged mode required"):
        await session.compare_config()

    assert not getattr(cli, napalm_transport._CHECK_REPLIES)


async def test_an_eos_diff_still_reads_through_the_check():
    diff = "--- system:/running-config\n+++ session:/napalm_1-session-config\n+hostname r2"
    cli = _Cli({"show session-config named napalm_1 diffs": diff})
    driver = _real_driver("eos", cli)
    driver.config_session = "napalm_1"
    session = napalm_transport.NapalmDriverSession(
        _transport(22, FakeVerifier(), platform="eos"), "eos", driver
    )

    assert await session.compare_config() == "+hostname r2"


async def test_a_confirmation_the_device_ignored_is_an_error():
    class Ios(_FakeDriver):
        device = _IosCli("Time configured: 10:02:11 UTC\nTimer value: 2 min\nUser: admin")

        def confirm_commit(self) -> None:
            self.calls.append(("confirm", None))  # NAPALM does not read the reply

    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", Ios())

    with pytest.raises(napalm_transport.DeviceRefusedError, match="still pending"):
        await session.confirm_commit()


async def test_a_refused_ios_rollback_is_an_error():
    cli = _Cli({"configure revert now": "% Rollback not permitted for this user"})

    class Ios(_FakeDriver):
        _netmiko_device = cli

        def rollback(self) -> None:
            cli.send_command("configure revert now")  # NAPALM ignores the reply

    napalm_transport._guard_replies(cli, "ios")
    session = napalm_transport.NapalmDriverSession(_transport(22, FakeVerifier()), "ios", Ios())

    with pytest.raises(napalm_transport.DeviceRefusedError, match="not permitted"):
        await session.rollback()
