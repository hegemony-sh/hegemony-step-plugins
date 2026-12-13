# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ansible.playbook against a real Linux host, in the real ansible-runner image.

The step generates the inventory and credentials for the lab's ``netlab``
container, runs ``ansible-playbook`` in the runner image (its default, or
``HEGEMONY_IT_ANSIBLE_IMAGE``) on the run's Docker network, and parses the play
recap its callback wrote. Each test checks the host itself afterwards: the file
the play wrote, or that check mode left none.

``scripts/run_device_integration.py runners`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from hegemony_step_sdk import DeviceCredentials
from hegemony_steps_ansible.playbook import AnsiblePlaybookHandler
from tests.integration.network.harness import Netlab, context, device, marker
from tests.integration.runners.harness import (
    ANSIBLE_IMAGE,
    NETLAB_ALIAS,
    RunnerServices,
    SharedWorkspaces,
    available,
)

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not available(LAB), reason="needs the lab: run scripts/run_device_integration.py runners"
    ),
]

#: Writes a file on the host and publishes its path with set_stats.
PLAYBOOK = """\
- name: integration
  hosts: all
  gather_facts: false
  tasks:
    - name: write the marker
      ansible.builtin.copy:
        dest: "/tmp/{{ it_marker }}.txt"
        content: "{{ it_marker }}\\n"
        mode: "0644"
    - name: publish where it went
      ansible.builtin.set_stats:
        data:
          written: "/tmp/{{ it_marker }}.txt"
"""


@pytest.fixture
def workspaces() -> Iterator[SharedWorkspaces]:
    shared = SharedWorkspaces()
    yield shared
    shared.remove()


def _host() -> dict[str, Any]:
    return {**device("srv1", platform="linux", host=NETLAB_ALIAS), "mgmt_port": 22}


def _services(workspaces: SharedWorkspaces, password: str) -> RunnerServices:
    return RunnerServices(
        workspaces,
        attachments={"site.yml": PLAYBOOK},
        credentials=DeviceCredentials(username=LAB.shell_user, password=password),
    )


def _config(value: str, **extra: Any) -> dict[str, Any]:
    config: dict[str, Any] = {"playbook": "site.yml", "extra_vars": {"it_marker": value}}
    if ANSIBLE_IMAGE:
        config["image"] = ANSIBLE_IMAGE
    return {**config, **extra}


def _exists(path: str) -> bool:
    return LAB.exec("sh", "-c", f"test -e {path} && echo yes || echo no").strip() == "yes"


async def test_playbook_changes_the_host(workspaces):
    value = marker("ansible")
    services = _services(workspaces, LAB.shell_password)

    result = await AnsiblePlaybookHandler().execute(
        context(_config(value), services, devices=[_host()], timeout_seconds=600)
    )

    assert result.success, result.error
    assert LAB.exec("cat", f"/tmp/{value}.txt").strip() == value
    assert result.output["changed"] is True
    assert result.output["changed_hosts"] == ["srv1"]
    assert result.output["stats"] == {"_run": {"written": f"/tmp/{value}.txt"}}
    assert result.output["ansible_version"]


async def test_check_mode_reports_the_change_and_makes_none(workspaces):
    value = marker("check")
    services = _services(workspaces, LAB.shell_password)

    result = await AnsiblePlaybookHandler().execute(
        context(_config(value, check_mode=True), services, devices=[_host()], timeout_seconds=600)
    )

    assert result.success, result.error
    assert result.output["check_mode"] is True
    assert result.output["changed"] is True
    assert not _exists(f"/tmp/{value}.txt")


async def test_wrong_password_leaves_the_host_unreachable(workspaces):
    value = marker("denied")
    services = _services(workspaces, marker("wrong"))

    result = await AnsiblePlaybookHandler().execute(
        context(_config(value), services, devices=[_host()], timeout_seconds=600)
    )

    assert not result.success
    assert result.output["unreachable_hosts"] == ["srv1"]
    assert not _exists(f"/tmp/{value}.txt")
