# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The device transports check SSH host keys through the host's verifier.

Each test dials real SSH servers in this process (``tests/ssh_fakes.py``), so
the key exchange and the SSH library's own check (asyncssh for the asyncssh
and scrapli transports, paramiko for netmiko) are what is under test. Both
hops are covered: a device dialled directly, and a device behind a jump host.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Callable
from typing import Any

import asyncssh
import paramiko
import pytest

from hegemony_step_sdk import DeviceConnectionSpec, HostKeyRejectedError, JumpHostSpec
from hegemony_transport_asyncssh.transport import AsyncSSHTransport
from hegemony_transport_napalm import NapalmTransport
from hegemony_transport_netmiko import transport as netmiko_transport
from hegemony_transport_scrapli.transport import ScrapliTransport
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

TRANSPORTS: dict[str, tuple[type, str]] = {
    "asyncssh": (AsyncSSHTransport, "linux"),
    "scrapli": (ScrapliTransport, "ios-xe"),
    "netmiko": (netmiko_transport.SSHTransport, "ios-xe"),
    # The netmiko transport plus NAPALM sessions: its CLI must hold the same line.
    "napalm": (NapalmTransport, "ios-xe"),
}


@pytest.fixture(params=sorted(TRANSPORTS))
def transport_id(request) -> str:
    return request.param


@pytest.fixture
async def servers() -> AsyncIterator[Servers]:
    async with ssh_servers() as started:
        yield started


@pytest.fixture
def make(transport_id: str) -> Callable[..., Any]:
    """Build the transport under test for a device on ``port``."""
    transport_class, platform = TRANSPORTS[transport_id]

    def build(port: int, verifier: FakeVerifier | None, *, jump_port: int | None = None) -> Any:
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
        return transport_class(spec, host_key_verifier=verifier)

    return build


def _ed25519() -> asyncssh.SSHKey:
    return asyncssh.generate_private_key("ssh-ed25519")


async def _run(transport: Any) -> Any:
    [result] = await transport.execute_commands(["show version"])
    return result


def test_every_transport_advertises_the_verifier():
    for transport_class, _ in TRANSPORTS.values():
        assert getattr(transport_class, "supports_host_key_verifier", False) is True


# --- one hop -----------------------------------------------------------------------------


async def test_first_contact_records_the_key_before_logging_in(servers, make):
    key = _ed25519()
    port = await servers.device(key)
    verifier = FakeVerifier()

    result = await _run(make(port, verifier))

    assert result.exit_code == 0, result.error
    assert "show version" in result.output
    assert verifier.keys[(HOST, port)] == [key_line(key)]
    assert verifier.operations() == ["trusted_keys", "learn"]
    assert servers.seen.passwords == [PASSWORD]


async def test_a_changed_host_key_fails_the_step_before_the_password_is_sent(servers, make):
    trusted, presented = _ed25519(), _ed25519()
    port = await servers.device(presented)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, trusted)

    result = await _run(make(port, verifier))

    assert result.exit_code != 0
    assert f"The SSH host key of {HOST}:{port} does not match" in (result.error or "")
    assert servers.seen.passwords == []
    assert verifier.calls[-1] == ("rejected", HOST, port, key_line(presented))
    assert verifier.keys[(HOST, port)] == [key_line(trusted)]


async def test_the_login_after_first_contact_accepts_only_the_key_just_recorded(servers, make):
    # The host answers the key fetch with one key, then the login with another
    # (a machine in the path that steps in between): the login is refused.
    recorded, swapped = _ed25519(), _ed25519()
    port = await servers.device(recorded)
    verifier = FakeVerifier()

    async def swap() -> None:
        await servers.restart(port, swapped)

    verifier.after_learn = swap

    result = await _run(make(port, verifier))

    assert "does not match" in (result.error or "")
    assert servers.seen.passwords == []
    assert verifier.keys[(HOST, port)] == [key_line(recorded)]
    assert verifier.calls[-1] == ("rejected", HOST, port, key_line(swapped))


async def test_a_host_that_now_offers_only_another_key_type_is_refused(servers, make):
    trusted = _ed25519()
    presented = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    port = await servers.device(presented)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, trusted)

    result = await _run(make(port, verifier))

    assert "does not match" in (result.error or "")
    assert servers.seen.passwords == []
    assert verifier.calls[-1] == ("rejected", HOST, port, key_line(presented))


async def test_a_trusted_key_logs_in_without_learning(servers, make):
    key = _ed25519()
    port = await servers.device(key)
    verifier = FakeVerifier(mode="strict")
    verifier.trust(HOST, port, key)

    result = await _run(make(port, verifier))

    assert result.exit_code == 0, result.error
    assert verifier.operations() == ["trusted_keys"]


async def test_a_host_with_several_trusted_keys_may_present_any_of_them(servers, make):
    key = _ed25519()
    port = await servers.device(key)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, asyncssh.generate_private_key("ecdsa-sha2-nistp256"), key)

    result = await _run(make(port, verifier))

    assert result.exit_code == 0, result.error


async def test_strict_without_a_trusted_key_does_not_dial(servers, make):
    port = await servers.device(_ed25519())
    verifier = FakeVerifier(mode="strict")

    result = await _run(make(port, verifier))

    assert "is trusted (strict)" in (result.error or "")
    assert servers.seen.connections == []


async def test_checks_switched_off_connect_unchecked(servers, make):
    port = await servers.device(_ed25519())
    verifier = FakeVerifier(mode="off")

    result = await _run(make(port, verifier))

    assert result.exit_code == 0, result.error
    assert verifier.operations() == ["trusted_keys"]
    assert verifier.keys == {}


async def test_without_a_verifier_the_transport_refuses_to_connect(servers, make):
    port = await servers.device(_ed25519())

    result = await _run(make(port, None))

    assert result.exit_code != 0
    assert f"refusing to connect to {HOST}:{port}: no SSH host-key verifier" in (result.error or "")
    assert servers.seen.connections == []


async def test_without_a_verifier_the_jump_host_is_not_dialled_either(servers, make):
    jump_port = await servers.bastion(_ed25519())
    port = await servers.device(_ed25519())

    result = await _run(make(port, None, jump_port=jump_port))

    assert f"refusing to connect to {HOST}:{jump_port}" in (result.error or "")
    assert servers.seen.connections == []


# --- a device behind a jump host ---------------------------------------------------------


async def test_both_hops_learn_their_keys_on_first_contact(servers, make):
    bastion_key, device_key = _ed25519(), _ed25519()
    jump_port = await servers.bastion(bastion_key)
    port = await servers.device(device_key)
    verifier = FakeVerifier()

    result = await _run(make(port, verifier, jump_port=jump_port))

    assert result.exit_code == 0, result.error
    assert verifier.keys == {
        (HOST, jump_port): [key_line(bastion_key)],
        (HOST, port): [key_line(device_key)],
    }
    # The jump host first; the device's key was fetched through it.
    assert [call[:3] for call in verifier.calls] == [
        ("trusted_keys", HOST, jump_port),
        ("learn", HOST, jump_port),
        ("trusted_keys", HOST, port),
        ("learn", HOST, port),
    ]
    assert servers.seen.passwords == [JUMP_PASSWORD, PASSWORD]
    assert (HOST, port) in servers.seen.forwards


async def test_a_changed_jump_host_key_fails_before_the_jump_password_is_sent(servers, make):
    trusted, presented = _ed25519(), _ed25519()
    jump_port = await servers.bastion(presented)
    port = await servers.device(_ed25519())
    verifier = FakeVerifier()
    verifier.trust(HOST, jump_port, trusted)

    result = await _run(make(port, verifier, jump_port=jump_port))

    assert f"The SSH host key of {HOST}:{jump_port} does not match" in (result.error or "")
    assert servers.seen.passwords == []
    assert servers.seen.forwards == []
    assert verifier.calls[-1] == ("rejected", HOST, jump_port, key_line(presented))


async def test_a_changed_device_key_behind_the_jump_host_fails_before_the_device_password(
    servers, make
):
    bastion_key, trusted, presented = _ed25519(), _ed25519(), _ed25519()
    jump_port = await servers.bastion(bastion_key)
    port = await servers.device(presented)
    verifier = FakeVerifier()
    verifier.trust(HOST, jump_port, bastion_key)
    verifier.trust(HOST, port, trusted)

    result = await _run(make(port, verifier, jump_port=jump_port))

    assert f"The SSH host key of {HOST}:{port} does not match" in (result.error or "")
    # The jump host was trusted and logged in to; the device saw no password.
    assert servers.seen.passwords == [JUMP_PASSWORD]
    assert verifier.calls[-1] == ("rejected", HOST, port, key_line(presented))


# --- netmiko specifics -------------------------------------------------------------------


async def test_netmiko_removes_its_known_hosts_file(servers, monkeypatch):
    written: list[str] = []
    write = netmiko_transport._write_known_hosts

    def recording_write(host: str, port: int, keys: tuple[str, ...]) -> str:
        path = write(host, port, keys)
        with open(path, encoding="ascii") as handle:
            assert handle.read() == f"[{host}]:{port} {keys[0]}\n"
        written.append(path)
        return path

    monkeypatch.setattr(netmiko_transport, "_write_known_hosts", recording_write)
    key = _ed25519()
    port = await servers.device(key)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, key)
    transport_class, platform = TRANSPORTS["netmiko"]
    spec = DeviceConnectionSpec(
        host=HOST, port=port, username=USERNAME, password=PASSWORD, platform=platform
    )

    result = await _run(transport_class(spec, host_key_verifier=verifier))

    assert result.exit_code == 0, result.error
    assert len(written) == 1
    assert not os.path.exists(written[0])


def _netmiko_with(verifier: FakeVerifier) -> Any:
    transport_class, platform = TRANSPORTS["netmiko"]
    spec = DeviceConnectionSpec(host=HOST, port=22, username=USERNAME, platform=platform)
    return transport_class(spec, host_key_verifier=verifier)


def test_netmiko_runs_the_verifier_on_a_loop_of_its_own_outside_its_async_methods():
    # Called directly (no async method recorded a loop), the blocking side
    # still asks the verifier.
    verifier = FakeVerifier()
    verifier.trust(HOST, 22, _ed25519())

    keys = _netmiko_with(verifier)._from_loop(verifier.trusted_keys(HOST, 22))

    assert keys == tuple(verifier.keys[(HOST, 22)])


async def test_netmiko_refuses_to_wait_for_the_verifier_on_its_own_loop():
    # Waiting in the loop's own thread would block the loop the verifier needs.
    verifier = FakeVerifier()
    transport = _netmiko_with(verifier)
    transport._loop = asyncio.get_running_loop()

    with pytest.raises(RuntimeError, match="cannot wait for the verifier"):
        transport._from_loop(verifier.trusted_keys(HOST, 22))


# --- netmiko's second SSH connection (SCP) ---------------------------------------------------


def _netmiko_for(port: int, verifier: FakeVerifier, *, jump_port: int | None = None) -> Any:
    transport_class, platform = TRANSPORTS["netmiko"]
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
    return transport_class(spec, host_key_verifier=verifier)


async def _scp_connect(transport: Any) -> Any:
    """Log in, then open netmiko's SCP connection as ``file_transfer`` does."""
    from netmiko.scp_handler import SCPConn

    connection = await transport._run_in_thread(transport._login)
    try:
        scp = await transport._run_in_thread(lambda: SCPConn(connection, socket_timeout=5.0))
        await transport._run_in_thread(scp.close)
    finally:
        await transport._run_in_thread(lambda: transport._logout(connection))


async def test_netmiko_scp_connection_trusts_the_keys_the_login_trusted(servers):
    key = _ed25519()
    port = await servers.device(key)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, key)

    # Before the fix, its known_hosts file was gone and RejectPolicy refused
    # the device's own, trusted key.
    await _scp_connect(_netmiko_for(port, verifier))

    assert servers.seen.passwords == [PASSWORD, PASSWORD]


async def test_netmiko_scp_connection_refuses_a_key_the_login_did_not_trust(servers, monkeypatch):
    trusted, other = _ed25519(), _ed25519()
    port = await servers.device(trusted)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, trusted)
    transport = _netmiko_for(port, verifier)
    closed: list[paramiko.SSHClient] = []
    close = paramiko.SSHClient.close

    def record_close(client: paramiko.SSHClient) -> None:
        closed.append(client)
        close(client)

    monkeypatch.setattr(paramiko.SSHClient, "close", record_close)
    connection = await transport._run_in_thread(transport._login)
    try:
        # The device answers the second connection with another key.
        await servers.restart(port, other)
        servers.seen.passwords.clear()
        from netmiko.scp_handler import SCPConn

        with pytest.raises(HostKeyRejectedError, match="does not match"):
            await transport._run_in_thread(lambda: SCPConn(connection, socket_timeout=5.0))
        assert servers.seen.passwords == []
        # Reported to the verifier, and the failed client is closed.
        assert verifier.calls[-1] == ("rejected", HOST, port, key_line(other))
        assert closed
    finally:
        await transport._run_in_thread(lambda: transport._logout(connection))


async def test_netmiko_scp_connection_rides_a_fresh_channel_of_the_jump_host(servers):
    device_key, bastion_key = _ed25519(), _ed25519()
    port = await servers.device(device_key)
    jump_port = await servers.bastion(bastion_key)
    verifier = FakeVerifier()
    verifier.trust(HOST, jump_port, bastion_key)
    verifier.trust(HOST, port, device_key)

    await _scp_connect(_netmiko_for(port, verifier, jump_port=jump_port))

    # One forward for the login, one for SCP; both through the bastion.
    assert servers.seen.forwards == [(HOST, port), (HOST, port)]
    assert servers.seen.passwords == [JUMP_PASSWORD, PASSWORD, PASSWORD]


async def test_netmiko_scp_connection_keeps_the_login_key_among_two_of_one_type(servers):
    presented, also_trusted = _ed25519(), _ed25519()
    port = await servers.device(presented)
    verifier = FakeVerifier()
    # Two trusted keys of one type; the device presents the first, which the
    # login accepts. The SCP connection checks against every trusted key
    # (HostKeys.add kept only the last, so it refused this one).
    verifier.trust(HOST, port, presented, also_trusted)

    await _scp_connect(_netmiko_for(port, verifier))

    assert servers.seen.passwords == [PASSWORD, PASSWORD]


@pytest.mark.parametrize("presented_first", [True, False])
async def test_netmiko_jump_host_accepts_either_key_among_two_of_one_type(servers, presented_first):
    device_key, bastion_key, also_trusted = _ed25519(), _ed25519(), _ed25519()
    port = await servers.device(device_key)
    jump_port = await servers.bastion(bastion_key)
    verifier = FakeVerifier()
    keys = (bastion_key, also_trusted) if presented_first else (also_trusted, bastion_key)
    verifier.trust(HOST, jump_port, *keys)
    verifier.trust(HOST, port, device_key)

    await _scp_connect(_netmiko_for(port, verifier, jump_port=jump_port))

    assert servers.seen.forwards == [(HOST, port), (HOST, port)]


@pytest.mark.parametrize("through_jump_host", [False, True])
async def test_netmiko_scp_connection_gets_a_connect_timeout_of_its_own(servers, through_jump_host):
    device_key, bastion_key = _ed25519(), _ed25519()
    port = await servers.device(device_key)
    verifier = FakeVerifier()
    verifier.trust(HOST, port, device_key)
    jump_port = None
    if through_jump_host:
        jump_port = await servers.bastion(bastion_key)
        verifier.trust(HOST, jump_port, bastion_key)
    transport = _netmiko_for(port, verifier, jump_port=jump_port)
    connection = await transport._run_in_thread(transport._login)
    try:
        # A slow login left little of its budget; SCP starts a new one.
        connection.conn_timeout = 1.0
        params = await transport._run_in_thread(connection._connect_params_dict)
        assert params["timeout"] > 4.0
        if params.get("sock") is not None:
            params["sock"].close()
    finally:
        await transport._run_in_thread(lambda: transport._logout(connection))


async def test_netmiko_jump_host_offering_two_key_types_is_asked_for_the_trusted_one(servers):
    device_key = _ed25519()
    bastion_ed25519, bastion_ecdsa = (
        _ed25519(),
        asyncssh.generate_private_key("ecdsa-sha2-nistp256"),
    )
    port = await servers.device(device_key)
    jump_port = await servers.bastion(bastion_ed25519, bastion_ecdsa)
    verifier = FakeVerifier()
    # Only the bastion's ECDSA key is trusted. paramiko asks for a stored
    # key's type first; with no stored keys it would agree on Ed25519 and
    # refuse that key.
    verifier.trust(HOST, jump_port, bastion_ecdsa)
    verifier.trust(HOST, port, device_key)

    await _scp_connect(_netmiko_for(port, verifier, jump_port=jump_port))

    assert servers.seen.forwards == [(HOST, port), (HOST, port)]


async def test_netmiko_scp_connection_asks_for_the_trusted_key_type_as_the_login_does(servers):
    device_ed25519 = _ed25519()
    device_ecdsa = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    port = await servers.device(device_ed25519, device_ecdsa)
    verifier = FakeVerifier()
    # The login (known_hosts file) asks for ECDSA first; the SCP connection
    # must as well, or it agrees on Ed25519 and refuses the device.
    verifier.trust(HOST, port, device_ecdsa)

    await _scp_connect(_netmiko_for(port, verifier))

    assert servers.seen.passwords == [PASSWORD, PASSWORD]


@pytest.mark.parametrize("given", ["partial", "keyword"])
def test_trusted_key_type_preference_keeps_the_ssh_policy_transport(given):
    from functools import partial

    built: list[Any] = []
    trusted = asyncssh.generate_private_key("ecdsa-sha2-nistp256")

    class PolicyTransport:
        def __init__(self) -> None:
            self.options = type(
                "Options", (), {"key_types": ("ssh-ed25519", "ecdsa-sha2-nistp256")}
            )()
            built.append(self)

        def get_security_options(self) -> Any:
            return self.options

    def connect(*args: Any, transport_factory: Any = None, **kwargs: Any) -> None:
        transport_factory()

    client: Any = paramiko.SSHClient()
    client.connect = (
        partial(connect, transport_factory=PolicyTransport) if given == "partial" else connect
    )
    netmiko_transport._set_host_keys(client, HOST, 22, (key_line(trusted),))
    if given == "partial":
        client.connect(HOST)
    else:
        client.connect(HOST, transport_factory=PolicyTransport)

    # The policy's own transport, asked for the trusted type first.
    assert len(built) == 1
    assert built[0].options.key_types == ["ecdsa-sha2-nistp256", "ssh-ed25519"]
