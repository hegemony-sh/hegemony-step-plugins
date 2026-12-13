# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The napalm steps through NAPALM's real IOS driver against a real router CLI.

The napalm transport opens NAPALM's own ``ios`` driver over the netmiko login
to the netlab container's FRRouting vtysh, an IOS-like CLI, as the worker's
``open_napalm`` does: every byte crosses a real SSH connection, and the
driver parses what a real CLI prints. Each test reads the router back with
``vtysh`` in the container, not from the step's own report.

vtysh is not IOS. It has the running configuration NAPALM reads and the
``enable password`` line IOS prints, but no flash file system, archive or
TCL shell, so NAPALM cannot load a candidate or roll back there. The tests
check that those steps then fail and leave the router as it was; committing,
confirming and rolling back on a real IOS, EOS or NX-OS device is covered by
the scripted CLIs of ``tests/test_transport_napalm.py`` only.

``scripts/run_device_integration.py network`` starts the lab and sets the
``HEGEMONY_IT_NETLAB_*`` variables; without them the module is skipped.
"""

from __future__ import annotations

import json
from typing import Any

import asyncssh
import pytest

from hegemony_steps_napalm.config import NapalmConfigHandler
from hegemony_steps_napalm.get import NapalmGetHandler
from hegemony_steps_napalm.rollback import NapalmRollbackHandler
from hegemony_transport_napalm.transport import NapalmTransport
from tests.integration.network.harness import CliServices, Netlab, Recorded, context, device, marker
from tests.ssh_fakes import FakeVerifier, checks_off

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]


class NapalmServices(CliServices):
    """``open_napalm``: the napalm transport's NAPALM session over the lab's SSH port."""

    def __init__(self, verifier: FakeVerifier | None = None) -> None:
        super().__init__(
            NapalmTransport,
            port=LAB.ssh_port,
            username=LAB.cli_user,
            password=LAB.cli_password,
            verifier=verifier if verifier is not None else checks_off(),
        )

    async def open_napalm(
        self,
        device: dict[str, Any],
        *,
        connect_timeout: float | None = None,
        command_timeout: float | None = None,
        **_: Any,
    ) -> Any:
        transport = self.connect(
            device, connect_timeout=connect_timeout, command_timeout=command_timeout
        )
        return await transport.open_napalm()


def _get(getters: list[str], services: NapalmServices, recorded: Recorded | None = None):
    return NapalmGetHandler().execute(
        context({"getters": getters}, services, devices=[device()], recorded=recorded)
    )


def _evidence(result: Any) -> dict[str, Any]:
    return {item["name"]: item for item in result.evidence}


async def test_get_config_reads_the_running_configuration_through_the_ios_driver():
    description = marker("napalm-get")
    LAB.vtysh("configure terminal", "interface lo", f"description {description}")
    services = NapalmServices()
    recorded = Recorded()

    result = await _get(["config"], services, recorded)

    assert result.success, result.error
    report = result.output["devices"]["netlab"]
    assert report["ok"] is True
    assert report["driver"] == "ios"
    running = report["data"]["config"]["running"]
    assert f"hostname {LAB.hostname}" in running
    assert f"description {description}" in running
    assert services.connects == 1
    # The Logs tab names the operations, never the configuration.
    log = recorded.log()
    assert "NAPALM session open (ios driver)" in log
    assert "get_config" in log
    assert description not in log


async def test_get_config_masks_the_cleartext_enable_password_ios_prints():
    secret = marker("enable-pw")
    LAB.vtysh("configure terminal", f"enable password {secret}")
    try:
        assert f"enable password {secret}" in LAB.running_config()

        result = await _get(["config"], NapalmServices())
    finally:
        LAB.vtysh("configure terminal", "no enable password")

    assert result.success, result.error
    running = result.output["devices"]["netlab"]["data"]["config"]["running"]
    assert "enable password <removed>" in running
    shown = json.dumps(result.output) + json.dumps(result.evidence, default=str)
    assert secret not in shown


async def test_a_getter_the_device_cannot_answer_fails_the_device_and_keeps_what_was_read():
    result = await _get(["config", "environment"], NapalmServices())

    assert result.success is False
    report = result.output["devices"]["netlab"]
    assert report["ok"] is False
    assert "config" in report["data"]
    assert "netlab:config" in _evidence(result)


async def test_first_contact_records_the_key_the_server_serves():
    verifier = FakeVerifier(mode="accept_new")

    first = await _get(["config"], NapalmServices(verifier))
    again = await _get(["config"], NapalmServices(verifier))

    assert first.success, first.error
    assert again.success, again.error
    [learned] = [call for call in verifier.calls if call[0] == "learn"]
    assert learned[1:3] == (LAB.host, LAB.ssh_port)
    assert learned[3] in LAB.host_keys()


async def test_strict_mode_refuses_a_host_without_a_trusted_key():
    verifier = FakeVerifier(mode="strict")

    result = await _get(["config"], NapalmServices(verifier))

    assert result.success is False
    assert "learn" not in verifier.operations()
    assert "no SSH host key" in (result.error or "")


async def test_a_server_whose_key_changed_is_refused_before_login():
    verifier = FakeVerifier(mode="strict")
    impostors = [
        asyncssh.generate_private_key(alg) for alg in ("ssh-ed25519", "ecdsa-sha2-nistp256")
    ]
    verifier.trust(LAB.host, LAB.ssh_port, *impostors)

    result = await _get(["config"], NapalmServices(verifier))

    assert result.success is False
    shown = json.dumps(result.output) + (result.error or "")
    assert "host key" in shown.lower()
    assert LAB.cli_password not in shown


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_device_without_a_candidate_store_fails_config_and_keeps_its_configuration(
    dry_run,
):
    description = marker("napalm-config")
    before = LAB.running_config()
    config = {
        "config": f"interface lo\n description {description}\n",
        "mode": "merge",
        "dry_run": dry_run,
    }

    result = await NapalmConfigHandler().execute(
        context(config, NapalmServices(), devices=[device()])
    )

    assert result.success is False
    report = result.output["devices"]["netlab"]
    assert report["ok"] is False
    assert report["changed"] is False
    assert report["committed"] is False
    # The device's failure, never the configuration text.
    assert report["error"]
    assert description not in json.dumps(result.output) + (result.error or "")
    after = LAB.running_config()
    assert description not in after
    assert after == before


async def test_a_rollback_the_device_cannot_do_fails_and_keeps_its_configuration():
    before = LAB.running_config()

    result = await NapalmRollbackHandler().execute(
        context({}, NapalmServices(), devices=[device()])
    )

    assert result.success is False
    report = result.output["devices"]["netlab"]
    assert report["ok"] is False
    # NAPALM reads no reply here; the transport's check of the replies does.
    assert "the device refused" in report["error"]
    assert LAB.running_config() == before
