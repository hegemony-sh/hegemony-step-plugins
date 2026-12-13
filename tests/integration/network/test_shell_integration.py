# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The shell steps against a real Linux host over SSH.

The host is the netlab container's ``ops`` account (bash, busybox and curl).
``open_shell`` opens a real asyncssh exec-channel session, as the worker's
does, and ``open_file_download`` hands out a link to the container's own HTTP
server, so ``shell.file_download`` really runs ``curl`` and ``sha256sum`` on
the host. Each test checks what the step did by reading the host's files.

``scripts/run_device_integration.py network`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

import asyncio
import hashlib
import os

import pytest

from hegemony_steps_shell.execute import ShellExecuteHandler
from hegemony_steps_shell.file_download import ShellFileDownloadHandler
from hegemony_steps_shell.wait_for import ShellWaitForHandler
from tests.integration.network.harness import Netlab, ShellServices, context, device, marker

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]

HOST = device("srv1", platform="linux")


async def test_execute_runs_each_line_with_its_exit_code_and_environment():
    path = f"/home/ops/{marker('exec')}"
    config = {
        "commands": [f'printf "%s" "$GREETING" > {path}', f"cat {path}", "id -un"],
        "shell": "bash",
        "env": {"GREETING": "hello from the step; $(not run)"},
    }

    result = await ShellExecuteHandler().execute(
        context(config, ShellServices(LAB), devices=[HOST])
    )

    assert result.success, result.error
    # The value reached the host as one literal word, command substitution unrun.
    assert LAB.exec("cat", path) == "hello from the step; $(not run)"
    assert "hello from the step; $(not run)" in result.output["stdout"]
    assert "ops" in result.output["stdout"]


async def test_execute_stops_at_the_first_failure_with_fail_fast():
    path = f"/home/ops/{marker('never')}"
    config = {"commands": ["echo before", "exit 7", f"touch {path}"], "fail_fast": True}

    result = await ShellExecuteHandler().execute(
        context(config, ShellServices(LAB), devices=[HOST])
    )

    assert result.success is False
    assert "before" in result.output["stdout"]
    assert LAB.exec("sh", "-c", f"test -e {path} && echo yes || echo no").strip() == "no"


async def test_wait_for_polls_until_the_host_reports_the_state():
    flag = f"/home/ops/{marker('ready')}"
    seen = f"{flag}.pending"
    config = {
        # A poll that answers "pending" leaves a mark, so the test knows one ran.
        "command": f"cat {flag} 2>/dev/null || {{ echo x >> {seen}; echo pending; }}",
        "pattern": "^state=ready$",
        "match_scope": "lines",
        "poll_interval_seconds": 1,
        "max_wait_seconds": 60,
    }
    services = ShellServices(LAB)
    step = asyncio.ensure_future(
        ShellWaitForHandler().execute(context(config, services, devices=[HOST]))
    )
    # However long the first SSH login takes, a "pending" poll has run before the flag.
    for _ in range(120):
        if LAB.exec("sh", "-c", f"test -s {seen} && echo yes || echo no").strip() == "yes":
            break
        assert not step.done(), step.result()
        await asyncio.sleep(0.5)
    else:
        pytest.fail("no poll answered pending within 60 s")
    assert not step.done()
    LAB.exec("sh", "-c", f"echo state=ready > {flag}")

    result = await step

    assert result.success, result.error
    state = result.output["devices"]["srv1"]
    assert state["matched"] is True
    assert state["attempts"] >= 2
    assert "state=ready" in state["last_output"]


async def test_wait_for_gives_up_at_its_deadline():
    config = {
        "command": "echo still-pending",
        "pattern": "never-there",
        "poll_interval_seconds": 1,
        "max_wait_seconds": 3,
    }

    result = await ShellWaitForHandler().execute(
        context(config, ShellServices(LAB), devices=[HOST])
    )

    assert result.success is False
    assert result.output["devices"]["srv1"]["matched"] is False
    assert result.output["devices"]["srv1"]["last_output"].strip() == "still-pending"


async def test_file_download_stores_the_verified_file_on_the_host():
    services = ShellServices(LAB)
    content = os.urandom(256 * 1024)
    file_id = services.publish("firmware-1.2.3.bin", content)
    name = f"{marker('fw')}.bin"
    config = {"file_ids": [file_id], "dest_dir": "/home/ops", "dest_filename": name}

    result = await ShellFileDownloadHandler().execute(context(config, services, devices=[HOST]))

    assert result.success, result.error
    assert result.output["verified"] is True
    assert result.output["dest_path"] == f"/home/ops/{name}"
    stored = LAB.exec("sha256sum", f"/home/ops/{name}").split()[0]
    assert stored == hashlib.sha256(content).hexdigest()
    # Only the finished file is left: no .part next to it.
    assert LAB.exec("sh", "-c", "ls /home/ops | grep -c '\\.part$' || true").strip() == "0"


async def test_file_download_refuses_a_copy_whose_checksum_does_not_match():
    services = ShellServices(LAB)
    file_id = services.publish("config-bundle.tgz", b"what the repository holds")
    # The server now serves other bytes than the repository's checksum says.
    LAB.exec("sh", "-c", f"echo tampered > /srv/www/{file_id}")
    name = marker("bundle")
    config = {"file_ids": [file_id], "dest_dir": "/home/ops", "dest_filename": name}

    result = await ShellFileDownloadHandler().execute(context(config, services, devices=[HOST]))

    assert result.success is False
    assert "SHA-256 does not match" in (result.error or "")
    assert LAB.exec("sh", "-c", f"ls /home/ops | grep -c {name} || true").strip() == "0"
