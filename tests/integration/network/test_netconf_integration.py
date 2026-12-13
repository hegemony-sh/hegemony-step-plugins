# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The netconf steps against a real NETCONF server: netopeer2 with sysrepo.

netopeer2 offers what the steps use on a device: base:1.1 chunked framing, the
candidate datastore, confirmed-commit:1.1 with persist ids, validate,
rollback-on-error, startup and xpath. The tests change the small model in
``tests/integration/network/netconf/hegemony-it.yang`` and read every result
back from sysrepo itself (``sysrepocfg`` in the container), not from the
step's report. ``tests/test_netconf.py`` runs the same steps against an
in-process fake device.

``scripts/run_device_integration.py network`` starts the server and installs
the model; without it the module is skipped.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from hegemony_steps_netconf.commit import NetconfCancelCommitHandler, NetconfCommitHandler
from hegemony_steps_netconf.edit_config import NetconfEditConfigHandler
from hegemony_steps_netconf.get import NetconfGetHandler
from hegemony_steps_netconf.rpc import NetconfRpcHandler
from tests.integration.network.harness import NetconfLab, NetconfServices, context, device, marker

LAB = NetconfLab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]

NS = "urn:hegemony:it"
MODULE = "hegemony-it"
ROUTER = device("nc1", platform="netconf")


def _system(hostname: str, contact: str = "noc") -> str:
    return (
        f'<system xmlns="{NS}"><hostname>{hostname}</hostname><contact>{contact}</contact></system>'
    )


def _reset(hostname: str) -> None:
    """Start from a known configuration in running and startup, candidate in step."""
    for datastore in ("running", "startup"):
        LAB.load(datastore, MODULE, _system(hostname))


def _running() -> str:
    return LAB.datastore("running", MODULE)


async def _step(handler: Any, config: dict[str, Any], services: NetconfServices, **kwargs: Any):
    return await handler.execute(context(config, services, devices=[ROUTER], **kwargs))


async def test_get_reads_the_running_configuration_with_a_subtree_filter():
    name = marker("get")
    _reset(name)

    result = await _step(
        NetconfGetHandler(),
        {"source": "running", "filter": f'<system xmlns="{NS}"/>'},
        NetconfServices(LAB),
    )

    assert result.success, result.error
    data = result.output["devices"]["nc1"]["data"]
    assert f"<hostname>{name}</hostname>" in data
    # The filter kept the rest of the server's configuration out.
    assert "netconf-server" not in data


async def test_get_with_an_xpath_filter():
    name = marker("xpath")
    _reset(name)

    result = await _step(
        NetconfGetHandler(),
        {
            "source": "running",
            "filter_type": "xpath",
            "filter": "/hit:system/hit:hostname",
            "namespaces": {"hit": NS},
        },
        NetconfServices(LAB),
    )

    assert result.success, result.error
    data = result.output["devices"]["nc1"]["data"]
    assert name in data
    assert "<contact>" not in data


async def test_edit_commits_through_a_confirmed_commit_and_reports_the_diff():
    old, new = marker("old"), marker("new")
    _reset(old)
    services = NetconfServices(LAB)

    result = await _step(NetconfEditConfigHandler(), {"config": _system(new)}, services)

    assert result.success, result.error
    entry = result.output["devices"]["nc1"]
    assert entry["datastore"] == "candidate"
    assert entry["changed"] is True and entry["committed"] is True
    assert entry["pending"] is False
    assert entry["validated"] is True
    assert new in entry["diff"] and old in entry["diff"]
    assert f"<hostname>{new}</hostname>" in _running()
    # The confirming second session: the change was confirmed, not left to expire.
    assert services.sessions == 2


async def test_a_dry_run_shows_the_diff_and_changes_nothing():
    old, new = marker("keep"), marker("dry")
    _reset(old)

    result = await _step(
        NetconfEditConfigHandler(), {"config": _system(new), "dry_run": True}, NetconfServices(LAB)
    )

    assert result.success, result.error
    entry = result.output["devices"]["nc1"]
    assert entry["changed"] is True and entry["committed"] is False
    assert new in entry["diff"]
    assert f"<hostname>{old}</hostname>" in _running()
    # The step discarded what it left in the candidate.
    assert new not in LAB.datastore("candidate", MODULE)


async def test_an_invalid_change_fails_and_running_keeps_its_configuration():
    old = marker("valid")
    _reset(old)
    bad = f'<system xmlns="{NS}"><vlan><id>5000</id><name>out-of-range</name></vlan></system>'

    result = await _step(NetconfEditConfigHandler(), {"config": bad}, NetconfServices(LAB))

    assert result.success is False
    assert "nc1" in (result.error or "")
    running = _running()
    assert "out-of-range" not in running
    assert f"<hostname>{old}</hostname>" in running


async def test_a_later_step_confirms_the_pending_commit_and_saves_it():
    old, new = marker("before"), marker("pending")
    _reset(old)
    services = NetconfServices(LAB)
    run_id = f"run-{uuid.uuid4().hex[:12]}"

    change = await _step(
        NetconfEditConfigHandler(),
        {"config": _system(new), "commit_mode": "later", "confirm_timeout_seconds": 300},
        services,
        run_id=run_id,
        step_id="change",
    )

    assert change.success, change.error
    entry = change.output["devices"]["nc1"]
    assert entry["pending"] is True and entry["persist_id"]
    # A confirmed commit is live in running while it waits for confirmation.
    assert f"<hostname>{new}</hostname>" in _running()

    services.step_outputs = {"change": {"success": True, "output": change.output}}
    confirmed = await _step(
        NetconfCommitHandler(),
        {"change_step": "change", "save_config": True},
        services,
        run_id=run_id,
    )

    assert confirmed.success, confirmed.error
    assert confirmed.output["devices"]["nc1"]["confirmed"] is True
    assert f"<hostname>{new}</hostname>" in _running()
    assert f"<hostname>{new}</hostname>" in LAB.datastore("startup", MODULE)


async def test_a_later_step_cancels_the_pending_commit_and_the_server_rolls_back():
    old, new = marker("restore"), marker("cancel")
    _reset(old)
    services = NetconfServices(LAB)
    run_id = f"run-{uuid.uuid4().hex[:12]}"

    change = await _step(
        NetconfEditConfigHandler(),
        {"config": _system(new), "commit_mode": "later", "confirm_timeout_seconds": 300},
        services,
        run_id=run_id,
        step_id="change",
    )
    assert change.success, change.error
    assert f"<hostname>{new}</hostname>" in _running()

    services.step_outputs = {"change": {"success": True, "output": change.output}}
    cancelled = await _step(
        NetconfCancelCommitHandler(), {"change_step": "change"}, services, run_id=run_id
    )

    assert cancelled.success, cancelled.error
    running = _running()
    assert f"<hostname>{old}</hostname>" in running
    assert new not in running


async def test_rpc_sends_the_operation_and_keeps_the_reply():
    name = marker("rpc")
    _reset(name)
    operation = (
        "<get-config><source><running/></source>"
        f'<filter type="subtree"><system xmlns="{NS}"/></filter></get-config>'
    )

    result = await _step(NetconfRpcHandler(), {"rpc": operation}, NetconfServices(LAB))

    assert result.success, result.error
    assert f"<hostname>{name}</hostname>" in result.output["devices"]["nc1"]["reply"]


async def test_rpc_quotes_the_servers_error():
    result = await _step(
        NetconfRpcHandler(),
        {"rpc": '<no-such-operation xmlns="urn:hegemony:it:none"/>'},
        NetconfServices(LAB),
    )

    assert result.success is False
    assert result.output["devices"]["nc1"]["ok"] is False
    assert result.output["devices"]["nc1"]["error"]
