# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""netcli and NETCONF against Nokia SR Linux, a real network OS.

containerlab deploys one SR Linux node (``srlinux.clab.yml``). The netcli step
drives its CLI through netmiko and scrapli, and the netconf steps its NETCONF
server on port 830. The platforms have no SR Linux entry, so the transports
fall back to their IOS drivers (prompt ``A:srl1#``), as a device added with an
unknown platform would be. Each change is read back with ``sr_cli`` in the
node, not from the step's report.

``scripts/run_device_integration.py srlinux`` deploys the lab; without it the
module is skipped. It needs a Docker host containerlab can run on.
"""

from __future__ import annotations

import os
import subprocess

import pytest

from hegemony_steps_netcli.execute import ExecuteCLIActionHandler
from hegemony_steps_netconf.edit_config import NetconfEditConfigHandler
from hegemony_steps_netconf.get import NetconfGetHandler
from hegemony_transport_netmiko.transport import SSHTransport
from hegemony_transport_scrapli.transport import ScrapliTransport
from tests.integration.network.harness import (
    CliServices,
    NetconfLab,
    NetconfServices,
    context,
    device,
    marker,
)


def _env(name: str) -> str:
    return os.environ.get(f"HEGEMONY_IT_SRLINUX_{name}", "")


NODE = _env("CONTAINER")
HOST = _env("HOST")
USERNAME = _env("USERNAME")
PASSWORD = _env("PASSWORD")
#: The image's tag, such as 26.7.2, which ``show version`` reports as v26.7.2
#: (or ``latest``, whose release the test cannot know).
VERSION = _env("VERSION")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (NODE and HOST), reason="needs the lab: run scripts/run_device_integration.py srlinux"
    ),
]

TRANSPORTS = pytest.mark.parametrize(
    "transport", [SSHTransport, ScrapliTransport], ids=["netmiko", "scrapli"]
)

#: SR Linux's system-information model.
INFO_NS = "urn:nokia.com:srlinux:linux:system-info"
SYSTEM_NS = "urn:nokia.com:srlinux:general:system"

ROUTER = device("srl1", platform="srlinux", host=HOST)


def _sr_cli(*options: str) -> str:
    """Run SR Linux's CLI in the node: ``-d`` and a show command, or ``-ec`` and a change."""
    result = subprocess.run(
        ["docker", "exec", NODE, "sr_cli", *options],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr[-500:]
    return result.stdout


def _location() -> str:
    return _sr_cli("-d", "info from running /system information location")


def _cli(transport: type) -> CliServices:
    return CliServices(transport, port=22, username=USERNAME, password=PASSWORD)


def _netconf() -> NetconfServices:
    return NetconfServices(
        NetconfLab(container=NODE, host=HOST, port=830, username=USERNAME, password=PASSWORD)
    )


def _information(location: str) -> str:
    return (
        f'<system xmlns="{SYSTEM_NS}"><information xmlns="{INFO_NS}">'
        f"<location>{location}</location></information></system>"
    )


@TRANSPORTS
async def test_show_version_reports_the_running_release(transport):
    result = await ExecuteCLIActionHandler().execute(
        context({"commands": ["show version"]}, _cli(transport), devices=[ROUTER])
    )

    assert result.success, result.error
    stdout = result.output["stdout"]
    assert "Software Version" in stdout
    if VERSION != "latest":
        assert f"v{VERSION}" in stdout


@TRANSPORTS
async def test_a_candidate_commit_changes_the_running_configuration(transport):
    location = marker("cli")
    config = {
        "commands": [
            "enter candidate private",
            f"set / system information location {location}",
            "commit now",
        ]
    }

    result = await ExecuteCLIActionHandler().execute(
        context(config, _cli(transport), devices=[ROUTER])
    )

    assert result.success, result.error
    # The session's output says what the CLI answered when the change is missing.
    assert location in _location(), result.output["stdout"]


@TRANSPORTS
async def test_a_line_the_cli_refuses_fails_the_step(transport):
    # SR Linux answers "Parsing error:" for a word it does not know; the step
    # used to report success and commit nothing.
    before = _location()
    config = {
        "commands": [
            "enter candidate private",
            f"set / system information locationx {marker('bad')}",
            "commit now",
        ]
    }

    result = await ExecuteCLIActionHandler().execute(
        context(config, _cli(transport), devices=[ROUTER])
    )

    assert not result.success, result.output["stdout"]
    assert "Parsing error:" in (result.error or ""), result.error
    assert _location() == before


@TRANSPORTS
async def test_a_commit_the_device_refuses_fails_the_step(transport):
    # A VLAN on a subinterface of a port without VLAN tagging parses, but the
    # device refuses it when it commits.
    config = {
        "commands": [
            "enter candidate private",
            "set / interface ethernet-1/1 subinterface 7 vlan encap single-tagged vlan-id 7",
            "commit now",
        ]
    }

    result = await ExecuteCLIActionHandler().execute(
        context(config, _cli(transport), devices=[ROUTER])
    )

    assert not result.success, result.output["stdout"]
    assert "Error:" in (result.error or ""), (result.error, result.output["stdout"])


async def test_netconf_get_reads_what_the_cli_configured():
    location = marker("get")
    # -e: in a candidate, -c: commit at the end.
    _sr_cli("-ec", f"set / system information location {location}")

    result = await NetconfGetHandler().execute(
        context(
            {
                "source": "running",
                "filter": f'<system xmlns="{SYSTEM_NS}"><information xmlns="{INFO_NS}"/></system>',
            },
            _netconf(),
            devices=[ROUTER],
        )
    )

    assert result.success, result.error
    assert f"<location>{location}</location>" in result.output["devices"]["srl1"]["data"]


async def test_netconf_edit_commits_to_running():
    location = marker("edit")

    result = await NetconfEditConfigHandler().execute(
        context({"config": _information(location)}, _netconf(), devices=[ROUTER])
    )

    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert entry["committed"] is True
    assert location in _location()
