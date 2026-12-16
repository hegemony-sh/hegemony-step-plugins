# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The netcli steps through netmiko, scrapli and napalm against a real router CLI.

The router is FRRouting's vtysh, an IOS-like CLI, behind OpenSSH in the netlab
container: the transports log in, find the prompt, turn paging off, enter and
leave config mode and read what the device answers, as on a Cisco device. Each
test reads its change back from the router itself (``vtysh`` in the
container), not from the step's own report. ``tests/test_transport_*.py`` run
the same transports against a scripted in-process SSH server.

``scripts/run_device_integration.py network`` starts the lab and sets the
``HEGEMONY_IT_NETLAB_*`` variables; without them the module is skipped.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler
from hegemony_steps_netcli.execute import ExecuteCLIActionHandler
from hegemony_steps_netcli.wait_for import WaitForCliHandler
from hegemony_transport_napalm.transport import NapalmTransport
from hegemony_transport_netmiko.transport import SSHTransport
from hegemony_transport_scrapli.transport import ScrapliTransport
from tests.integration.network.harness import (
    CliServices,
    Netlab,
    Recorded,
    context,
    device,
    marker,
)

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]

# The napalm transport is the netmiko one for CLI steps (a device whose SSH
# transport is napalm runs netcli steps too), so it must behave the same.
TRANSPORTS = pytest.mark.parametrize(
    "transport",
    [SSHTransport, ScrapliTransport, NapalmTransport],
    ids=["netmiko", "scrapli", "napalm"],
)


def _services(transport: type, **kwargs) -> CliServices:
    return CliServices(
        transport,
        port=LAB.ssh_port,
        username=LAB.cli_user,
        password=LAB.cli_password,
        **kwargs,
    )


@TRANSPORTS
async def test_show_commands_return_what_the_router_prints(transport):
    services = _services(transport)
    config = {"commands": ["show version", "show running-config"]}

    result = await ExecuteCLIActionHandler().execute(context(config, services, devices=[device()]))

    assert result.success, result.error
    stdout = result.output["stdout"]
    assert "FRRouting" in stdout
    assert f"hostname {LAB.hostname}" in stdout
    # Each command's output is its own evidence, without the echo or the prompt.
    by_name = {item["name"]: item["content_text"] for item in result.evidence}
    assert by_name["show version"].startswith("FRRouting")
    assert f"{LAB.hostname}#" not in by_name["show running-config"]
    assert services.connects == 1


@TRANSPORTS
async def test_a_config_session_changes_the_running_configuration(transport):
    description = marker("desc")
    config = {
        "commands": ["configure terminal", "interface lo", f"description {description}", "end"]
    }

    result = await ExecuteCLIActionHandler().execute(
        context(config, _services(transport), devices=[device()])
    )

    assert result.success, result.error
    assert f" description {description}" in LAB.running_config()
    [evidence] = result.evidence
    assert evidence["name"] == "Configuration"
    assert evidence["content_json"]["commands"] == ["interface lo", f"description {description}"]


@TRANSPORTS
async def test_a_rejected_config_line_fails_and_nothing_after_it_is_sent(transport):
    """vtysh answers an unknown line with "% Unknown command"; the rest must not run."""
    description = marker("never")
    config = {
        "commands": [
            "configure terminal",
            "interface lo",
            "no-such-command at all",
            f"description {description}",
            "end",
        ]
    }

    result = await ExecuteCLIActionHandler().execute(
        context(config, _services(transport), devices=[device()])
    )

    assert result.success is False
    assert "netlab" in (result.error or "")
    assert description not in LAB.running_config()


@TRANSPORTS
async def test_long_output_arrives_whole_without_paging(transport):
    """Three hundred static routes: a pager would stop the output after a screen."""
    prefix = {SSHTransport: 61, ScrapliTransport: 62, NapalmTransport: 63}[transport]
    routes = [f"ip route 10.{prefix}.{n // 100}.{n % 100}/32 Null0" for n in range(300)]
    LAB.vtysh("configure terminal", *routes)
    try:
        config = {"commands": ["show running-config"]}
        result = await CollectEvidenceHandler().execute(
            context(config, _services(transport), devices=[device()])
        )
    finally:
        LAB.vtysh("configure terminal", *[f"no {route}" for route in routes])

    assert result.success, result.error
    output = result.output["devices"]["netlab"]["commands"]["show running-config"]
    shown = [line for line in output.splitlines() if line.startswith(f"ip route 10.{prefix}.")]
    assert shown == routes
    assert output.rstrip().endswith("end")


@TRANSPORTS
async def test_wait_for_reconnects_after_the_router_drops_the_session(transport):
    """The session is killed between polls; the step logs in again and sees the change."""
    description = marker("wait")
    services = _services(transport)
    config = {
        "command": "show interface lo",
        "pattern": f"Description: {description}",
        "poll_interval_seconds": 1,
        "max_wait_seconds": 90,
        "command_timeout_seconds": 20,
    }

    async def drop_then_configure() -> None:
        # Wait for the step's own login, then end it from the router's side.
        deadline = time.monotonic() + 30
        while "vtysh" not in LAB.exec("sh", "-c", "pgrep -u admin -a vtysh || true"):
            assert time.monotonic() < deadline, "the step never logged in"
            await asyncio.sleep(0.2)
        await asyncio.sleep(1.5)
        LAB.exec("pkill", "-KILL", "-u", "admin")
        await asyncio.sleep(1)
        LAB.vtysh("configure terminal", "interface lo", f"description {description}")

    step = asyncio.ensure_future(
        WaitForCliHandler().execute(context(config, services, devices=[device()]))
    )
    await drop_then_configure()
    result = await step

    assert result.success, result.error
    state = result.output["devices"]["netlab"]
    assert state["matched"] is True
    assert state["reconnects"] >= 1
    assert state["attempts"] >= 2
    assert f"Description: {description}" in state["last_output"]
    assert services.connects >= 1


@TRANSPORTS
async def test_a_session_the_last_command_closes_counts_only_when_allowed(transport):
    """``exit`` at vtysh's top level ends the SSH session, as a reload would.

    As for a reload, the command has a prompts entry (whose question never comes):
    that is what makes the step read the command's output itself and see the
    session close.
    """
    commands = {
        "commands": ["show version", "exit"],
        "prompts": [{"command": "^exit$", "expect": r"\[confirm\]"}],
    }

    refused = await ExecuteCLIActionHandler().execute(
        context(dict(commands), _services(transport), devices=[device()])
    )
    allowed = await ExecuteCLIActionHandler().execute(
        context(
            {**commands, "allow_disconnect_after_last_command": True},
            _services(transport),
            devices=[device()],
        )
    )

    assert refused.success is False
    assert allowed.success, allowed.error
    assert allowed.output["disconnected"] == ["netlab"]
    assert "FRRouting" in allowed.output["stdout"]


@TRANSPORTS
async def test_collect_evidence_keys_each_output_by_its_command(transport):
    description = marker("evidence")
    LAB.vtysh("configure terminal", "interface lo", f"description {description}")
    recorded = Recorded()
    config = {"commands": ["show interface lo", "show running-config"]}

    result = await CollectEvidenceHandler().execute(
        context(config, _services(transport), devices=[device()], recorded=recorded)
    )

    assert result.success, result.error
    commands = result.output["devices"]["netlab"]["commands"]
    assert "Interface lo is up" in commands["show interface lo"]
    assert f"Description: {description}" in commands["show interface lo"]
    assert f"description {description}" in commands["show running-config"]
    assert {item["name"] for item in result.evidence} == {
        "netlab:show interface lo",
        "netlab:show running-config",
    }
