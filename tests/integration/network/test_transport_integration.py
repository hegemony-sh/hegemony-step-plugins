# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The device transports' host-key policy and the asyncssh transport, against OpenSSH.

Each transport dials the netlab container's OpenSSH server through the host's
verifier (the in-memory one of ``tests/ssh_fakes.py``): on first contact it
must record the key the server really serves, refuse a host it has no key for
in strict mode, and refuse a server whose key does not match before it logs
in. The asyncssh transport, for server-like devices, also runs commands on
exec channels as the shell user, through ``netcli.execute``.

``scripts/run_device_integration.py network`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

import asyncssh
import pytest

from hegemony_steps_netcli.execute import ExecuteCLIActionHandler
from hegemony_transport_asyncssh.transport import AsyncSSHTransport
from hegemony_transport_napalm.transport import NapalmTransport
from hegemony_transport_netmiko.transport import SSHTransport
from hegemony_transport_scrapli.transport import ScrapliTransport
from tests.integration.network.harness import CliServices, Netlab, context, device, marker
from tests.ssh_fakes import FakeVerifier, key_line

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]

#: Each transport with the login and a command its device answers.
LOGINS = {
    "napalm": (NapalmTransport, "cli", "show version", "FRRouting"),
    "netmiko": (SSHTransport, "cli", "show version", "FRRouting"),
    "scrapli": (ScrapliTransport, "cli", "show version", "FRRouting"),
    "asyncssh": (AsyncSSHTransport, "shell", "uname -s", "Linux"),
}


def _services(name: str, verifier: FakeVerifier) -> CliServices:
    transport, login, _, _ = LOGINS[name]
    user, password = (
        (LAB.cli_user, LAB.cli_password) if login == "cli" else (LAB.shell_user, LAB.shell_password)
    )
    return CliServices(
        transport, port=LAB.ssh_port, username=user, password=password, verifier=verifier
    )


async def _run(name: str, verifier: FakeVerifier):
    _, _, command, _ = LOGINS[name]
    platform = "linux" if name == "asyncssh" else "ios-xe"
    return await ExecuteCLIActionHandler().execute(
        context(
            {"commands": [command]},
            _services(name, verifier),
            devices=[device(platform=platform)],
        )
    )


@pytest.mark.parametrize("name", sorted(LOGINS))
async def test_first_contact_records_the_key_the_server_serves(name):
    verifier = FakeVerifier(mode="accept_new")

    result = await _run(name, verifier)

    assert result.success, result.error
    _, _, _, expected = LOGINS[name]
    assert expected in result.output["stdout"]
    [learned] = [call for call in verifier.calls if call[0] == "learn"]
    assert learned[1:3] == (LAB.host, LAB.ssh_port)
    assert learned[3] in LAB.host_keys()

    # The next connection is checked against the recorded key and passes.
    again = await _run(name, verifier)
    assert again.success, again.error
    assert verifier.operations().count("learn") == 1


@pytest.mark.parametrize("name", sorted(LOGINS))
async def test_strict_mode_refuses_a_host_without_a_trusted_key(name):
    verifier = FakeVerifier(mode="strict")

    result = await _run(name, verifier)

    assert result.success is False
    assert "learn" not in verifier.operations()
    assert "no SSH host key" in (result.error or "") or "host key" in (result.error or "").lower()


@pytest.mark.parametrize("name", sorted(LOGINS))
async def test_a_server_whose_key_changed_is_refused_before_login(name):
    verifier = FakeVerifier(mode="strict")
    # Trust a key of the same types the server has, but not the server's.
    impostors = [
        asyncssh.generate_private_key(alg) for alg in ("ssh-ed25519", "ecdsa-sha2-nistp256")
    ]
    verifier.trust(LAB.host, LAB.ssh_port, *impostors)
    password = LAB.cli_password if LOGINS[name][1] == "cli" else LAB.shell_password

    result = await _run(name, verifier)

    assert result.success is False
    assert "host key" in (result.error or "").lower()
    assert key_line(impostors[0]) not in LAB.host_keys()
    assert password not in (result.error or "")


async def test_asyncssh_runs_each_command_on_its_own_exec_channel():
    path = f"/tmp/{marker('exec')}"
    services = _services("asyncssh", FakeVerifier(mode="off"))
    config = {"commands": [f"echo written > {path}", f"cat {path}", "exit 3", "echo after"]}

    result = await ExecuteCLIActionHandler().execute(
        context(config, services, devices=[device(platform="linux")])
    )

    # The file is there for the next channel; a failing command fails the step.
    assert LAB.exec("cat", path).strip() == "written"
    assert result.success is False
    by_name = {item["name"]: item["content_json"] for item in result.evidence}
    assert by_name[f"cat {path}"]["exit_code"] == 0
    assert by_name["exit 3"]["exit_code"] == 3
    assert "written" in result.output["stdout"]
