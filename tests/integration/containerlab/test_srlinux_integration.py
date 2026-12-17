# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""netcli, NETCONF and gNMI against Nokia SR Linux, a real network OS.

containerlab deploys one SR Linux node (``srlinux.clab.yml``). The netcli step
drives its CLI through netmiko and scrapli, the netconf steps its NETCONF
server on port 830, and the gnmi steps its gNMI server on port 57400 over TLS,
trusting the CA containerlab made for the lab. The platforms have no SR Linux entry, so the transports
fall back to their IOS drivers (prompt ``A:srl1#``), as a device added with an
unknown platform would be. Each change is read back with ``sr_cli`` in the
node, not from the step's report.

``scripts/run_device_integration.py srlinux`` deploys the lab; without it the
module is skipped. It needs a Docker host containerlab can run on.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from typing import Any

import pytest

from hegemony_step_sdk import DeviceCredentials
from hegemony_steps_gnmi.commit import GnmiCancelCommitHandler, GnmiCommitHandler
from hegemony_steps_gnmi.get import GnmiGetHandler
from hegemony_steps_gnmi.set_config import GnmiSetHandler
from hegemony_steps_netcli.execute import ExecuteCLIActionHandler
from hegemony_steps_netconf.edit_config import NetconfEditConfigHandler
from hegemony_steps_netconf.get import NetconfGetHandler
from hegemony_transport_netmiko.transport import SSHTransport
from hegemony_transport_scrapli.transport import ScrapliTransport
from tests.integration.network.harness import (
    CliServices,
    EgressAllowed,
    NetconfLab,
    NetconfServices,
    Recorded,
    SecretRefs,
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
GNMI_PORT = int(_env("GNMI_PORT") or 57400)
GNMI_INSECURE_PORT = int(_env("GNMI_INSECURE_PORT") or 57401)
#: The lab CA that signed the node's gNMI certificate (PEM).
GNMI_CA = _env("GNMI_CA")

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


# --- gNMI ---------------------------------------------------------------------

LOCATION_PATH = "/system/information/location"


class GnmiServices(EgressAllowed, SecretRefs):
    """What the gnmi steps ask of the host: the egress gate, the login and trusted CAs.

    The organization trusts no CA of its own here, so a step without CA Bundle
    verifies the node against the system store alone, which does not hold the
    lab CA.
    """

    def __init__(self, *, username: str = USERNAME, password: str = PASSWORD) -> None:
        EgressAllowed.__init__(self)
        SecretRefs.__init__(self, {"gnmi-password": PASSWORD})
        self.credentials = DeviceCredentials(username=username, password=password)
        #: What ``fetch_run_step_outputs`` answers: step id -> that step's output.
        self.step_outputs: dict[str, Any] = {}

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, Any]:
        return self.step_outputs

    async def resolve_device_credentials(self, device: dict[str, Any]) -> DeviceCredentials:
        return self.credentials

    async def trusted_ca_certificates(self) -> str:
        return ""


def _gnmi(config: dict[str, Any]) -> dict[str, Any]:
    """A gnmi step's config for the lab node: its port and the lab CA as the CA bundle."""
    return {"port": GNMI_PORT, "ca_bundle": GNMI_CA, **config}


def _values_text(entry: dict[str, Any], key: str) -> str:
    """One device's values as JSON text. SR Linux names paths with module prefixes."""
    return json.dumps(entry.get(key) or {})


def _set_location(location: str) -> None:
    _sr_cli("-ec", f"set / system information location {location}")


async def test_gnmi_get_reads_what_the_cli_configured():
    location = marker("gnmi-get")
    _set_location(location)
    services = GnmiServices()
    recorded = Recorded()

    result = await GnmiGetHandler().execute(
        context(
            _gnmi({"paths": [LOCATION_PATH], "data_type": "config"}),
            services,
            devices=[ROUTER],
            recorded=recorded,
        )
    )

    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert entry["encoding"] == "json_ietf"
    assert location in _values_text(entry, "values")
    assert location in result.evidence[0]["content_text"]
    # The flow's egress policy was asked about the address dialled.
    assert (HOST, GNMI_PORT, "tcp", "gnmi") in services.egress
    log = recorded.log()
    assert "(TLS)" in log and "Capabilities: ok" in log and "Get: ok" in log
    assert PASSWORD not in log


async def test_gnmi_get_reads_state_with_the_steps_own_login():
    services = GnmiServices(username="nobody", password="wrong-password")

    result = await GnmiGetHandler().execute(
        context(
            _gnmi(
                {
                    "paths": ["/system/information/version"],
                    "data_type": "state",
                    "credentials": "step",
                    "username": USERNAME,
                    "password": "vault://it/gnmi-password",
                }
            ),
            services,
            devices=[ROUTER],
        )
    )

    assert result.success, result.error
    version = _values_text(result.output["devices"]["srl1"], "values")
    if VERSION != "latest":
        assert f"v{VERSION}" in version
    assert services.resolved == ["gnmi.password"]


async def test_gnmi_set_update_commits_and_reads_back():
    before = marker("gnmi-before")
    _set_location(before)
    location = marker("gnmi-set")

    result = await GnmiSetHandler().execute(
        context(
            _gnmi({"updates": [f"{LOCATION_PATH} = {json.dumps(location)}"]}),
            GnmiServices(),
            devices=[ROUTER],
        )
    )

    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert entry["applied"] is True
    assert before in _values_text(entry, "before")
    assert location in _values_text(entry, "after")
    assert entry["changed"], entry
    assert entry["results"] == ["update"]
    names = {item["name"] for item in result.evidence}
    assert names == {"srl1:gnmi set before", "srl1:gnmi set request", "srl1:gnmi set after"}
    assert location in _location()


async def test_gnmi_set_dry_run_changes_nothing():
    current = marker("gnmi-keep")
    _set_location(current)

    result = await GnmiSetHandler().execute(
        context(
            _gnmi({"updates": [f'{LOCATION_PATH} = "never-sent"'], "dry_run": True}),
            GnmiServices(),
            devices=[ROUTER],
        )
    )

    assert result.success, result.error
    assert result.output["dry_run"] is True
    entry = result.output["devices"]["srl1"]
    assert entry["applied"] is False
    assert current in _values_text(entry, "before")
    assert current in _location()
    assert "never-sent" not in _location()


async def test_gnmi_set_is_one_transaction_the_device_refuses_whole():
    current = marker("gnmi-whole")
    _set_location(current)

    result = await GnmiSetHandler().execute(
        context(
            _gnmi(
                {
                    "updates": [
                        f'{LOCATION_PATH} = "half-applied"',
                        '/system/information/no-such-leaf = "x"',
                    ],
                    "read_back": False,
                }
            ),
            GnmiServices(),
            devices=[ROUTER],
        )
    )

    assert not result.success
    entry = result.output["devices"]["srl1"]
    assert entry["applied"] is False
    assert "Set failed" in entry["error"]
    assert current in _location()
    assert "half-applied" not in _location()


async def test_gnmi_set_delete_removes_the_leaf():
    _set_location(marker("gnmi-delete"))

    result = await GnmiSetHandler().execute(
        context(_gnmi({"deletes": [LOCATION_PATH]}), GnmiServices(), devices=[ROUTER])
    )

    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert entry["results"] == ["delete"]
    assert "gnmi-delete" not in _values_text(entry, "after")
    assert "gnmi-delete" not in _location()


async def test_gnmi_refuses_a_certificate_no_trusted_ca_signed():
    result = await GnmiGetHandler().execute(
        context(
            _gnmi({"paths": [LOCATION_PATH], "ca_bundle": ""}),
            GnmiServices(),
            devices=[ROUTER],
        )
    )

    assert not result.success
    assert "srl1" in (result.error or "")


async def test_gnmi_reports_a_refused_login():
    result = await GnmiGetHandler().execute(
        context(
            _gnmi({"paths": [LOCATION_PATH]}),
            GnmiServices(password="not-the-password"),
            devices=[ROUTER],
        )
    )

    assert not result.success
    error = result.output["devices"]["srl1"]["error"]
    assert "refused the login" in error
    assert "not-the-password" not in error


async def test_gnmi_dials_the_port_the_device_record_sets():
    # The step's Port is one the node does not serve; the device names its own.
    own = {**ROUTER, "access_config": {"gnmi": {"port": GNMI_PORT}}}
    recorded = Recorded()

    result = await GnmiGetHandler().execute(
        context(
            _gnmi({"port": 9, "paths": [LOCATION_PATH], "connect_timeout_seconds": 10}),
            GnmiServices(),
            devices=[own],
            recorded=recorded,
        )
    )

    assert result.success, result.error
    assert f"port {GNMI_PORT} (TLS, the device's own)" in recorded.log()


def _change(location: str, **config: Any) -> dict[str, Any]:
    return _gnmi({"updates": [f"{LOCATION_PATH} = {json.dumps(location)}"], **config})


async def test_gnmi_set_confirmed_in_the_step_stays():
    location = marker("gnmi-check")
    recorded = Recorded()

    result = await GnmiSetHandler().execute(
        context(
            _change(location, commit_mode="check", confirm_timeout_seconds=120),
            GnmiServices(),
            devices=[ROUTER],
            recorded=recorded,
            run_id="run-check",
            step_run_id=marker("sr"),
        )
    )

    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert (entry["applied"], entry["confirmed"]) == (True, True)
    assert location in _values_text(entry, "after")
    assert location in _location()
    # The confirmation came over a second connection.
    assert recorded.log().count("Capabilities: ok") == 2
    # Confirmed, not pending: a plain Set goes through at once.
    plain = await GnmiSetHandler().execute(
        context(_change(marker("gnmi-after-check")), GnmiServices(), devices=[ROUTER])
    )
    assert plain.success, plain.error


async def _pending_change(location: str, services: GnmiServices) -> dict[str, Any]:
    result = await GnmiSetHandler().execute(
        context(
            _change(location, commit_mode="later", confirm_timeout_seconds=300),
            services,
            devices=[ROUTER],
            run_id="run-later",
            step_run_id=marker("sr"),
        )
    )
    assert result.success, result.error
    entry = result.output["devices"]["srl1"]
    assert entry["pending"] is True and entry["commit_id"], entry
    assert location in _location()
    return result.output


async def test_gnmi_commit_keeps_a_pending_change():
    location = marker("gnmi-later")
    services = GnmiServices()
    services.step_outputs = {"change": {"output": await _pending_change(location, services)}}

    result = await GnmiCommitHandler().execute(
        context(_gnmi({"change_step": "change"}), services, devices=[ROUTER], run_id="run-later")
    )

    assert result.success, result.error
    assert result.output["devices"]["srl1"]["confirmed"] is True
    assert location in _location()


async def test_gnmi_cancel_commit_restores_the_configuration():
    before = marker("gnmi-before-cancel")
    _set_location(before)
    location = marker("gnmi-cancel")
    services = GnmiServices()
    services.step_outputs = {"change": {"output": await _pending_change(location, services)}}

    result = await GnmiCancelCommitHandler().execute(
        context(_gnmi({"change_step": "change"}), services, devices=[ROUTER], run_id="run-later")
    )

    assert result.success, result.error
    assert result.output["devices"]["srl1"]["cancelled"] is True
    current = _location()
    assert before in current and location not in current


def _insecure_port_open() -> bool:
    try:
        with socket.create_connection((HOST, GNMI_INSECURE_PORT), timeout=3):
            return True
    except OSError:
        return False


async def test_gnmi_plaintext_needs_the_insecure_login_opt_in():
    if not _insecure_port_open():
        pytest.skip(f"this containerlab release serves no plaintext gNMI on {GNMI_INSECURE_PORT}")
    location = marker("gnmi-plain")
    _set_location(location)
    config = {"port": GNMI_INSECURE_PORT, "paths": [LOCATION_PATH], "use_tls": False}

    refused = await GnmiGetHandler().execute(context(config, GnmiServices(), devices=[ROUTER]))
    allowed = await GnmiGetHandler().execute(
        context({**config, "allow_insecure_auth": True}, GnmiServices(), devices=[ROUTER])
    )

    assert not refused.success
    assert "allow_insecure_auth" in (refused.error or "")
    assert allowed.success, allowed.error
    assert location in _values_text(allowed.output["devices"]["srl1"], "values")
