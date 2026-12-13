# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""container.run on a real Docker daemon.

The step pulls a real image, creates and starts the container, stages the run's
files into it and collects ``/hegemony/out`` after it exits, all through the
``docker`` CLI against this host's daemon. Each test reads back what the
container really did: its output file, its exit code, a file it left in the
run's shared workspace, and a request it made to the lab container by name on
the run's Docker network.

``scripts/run_device_integration.py runners`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from hegemony_steps_container.run import RunContainerHandler
from tests.integration.network.harness import Netlab, context, marker
from tests.integration.runners.harness import (
    NETLAB_ALIAS,
    STEP_IMAGE,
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


@pytest.fixture
def workspaces() -> Iterator[SharedWorkspaces]:
    shared = SharedWorkspaces()
    yield shared
    shared.remove()


def _run(*lines: str, **config) -> dict:
    """A step running ``lines`` as its shell script, under ``set -e``."""
    return {"image": STEP_IMAGE, "entrypoint": "/bin/sh", "command": list(lines), **config}


async def test_output_file_env_and_attachments_come_back(workspaces):
    value = marker("env")
    services = RunnerServices(workspaces, attachments={"input.txt": "from the flow\n"})
    script = _run(
        'input="$(cat /attachments/input.txt)"',
        'printf \'{"env": "%s", "input": "%s"}\' "$IT_VALUE" "$input" > /hegemony/out/output.json',
        'echo "done-$IT_VALUE"',
        env={"IT_VALUE": value},
    )

    result = await RunContainerHandler().execute(context(script, services))

    assert result.success, result.error
    assert result.output["data"] == {"env": value, "input": "from the flow"}
    assert f"done-{value}" in result.output["stdout"]


async def test_nonzero_exit_fails_with_the_code(workspaces):
    services = RunnerServices(workspaces)

    result = await RunContainerHandler().execute(
        context(_run("echo broken >&2", "exit 7"), services)
    )

    assert not result.success
    assert "7" in (result.error or "")
    assert "broken" in result.output["stderr"]


async def test_shared_workspace_outlives_the_container(workspaces):
    value = marker("shared")
    services = RunnerServices(workspaces)
    ctx = context(_run(f"echo {value} > /shared/kept.txt"), services, shared_workspace=True)
    run_dir = workspaces.prepare(ctx.run_id)

    result = await RunContainerHandler().execute(ctx)

    assert result.success, result.error
    assert (run_dir / "kept.txt").read_text().strip() == value


async def test_step_container_reaches_the_lab_on_the_run_network(workspaces):
    services = RunnerServices(workspaces)
    script = _run(f"wget -qO- http://{NETLAB_ALIAS}:8080/health")

    result = await RunContainerHandler().execute(context(script, services))

    assert result.success, result.error
    assert result.output["stdout"].strip() == "ok"
