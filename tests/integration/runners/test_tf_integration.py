# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""tf.plan then tf.apply with OpenTofu in the real opentofu-runner image.

The configuration uses only OpenTofu's built-in ``terraform_data`` resource, so
no provider is downloaded, and ephemeral state, so nothing outside the run's
shared workspace is touched. The plan step saves its plan there; the apply step
applies exactly that plan in the plan's image, and the test reads the state
file OpenTofu wrote back from the workspace.

The image is the step's default, or ``HEGEMONY_IT_TOFU_IMAGE``.
``scripts/run_device_integration.py runners`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from hegemony_steps_tf.apply import TfApplyHandler
from hegemony_steps_tf.plan import TfPlanHandler
from tests.integration.network.harness import Netlab, context, marker
from tests.integration.runners.harness import (
    TOFU_IMAGE,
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

MAIN_TF = """\
variable "greeting" {
  type = string
}

resource "terraform_data" "it" {
  input = var.greeting
}

output "greeting" {
  value = terraform_data.it.output
}
"""


@pytest.fixture
def workspaces() -> Iterator[SharedWorkspaces]:
    shared = SharedWorkspaces()
    yield shared
    shared.remove()


def _plan_config(value: str) -> dict[str, Any]:
    config: dict[str, Any] = {"state": "ephemeral", "vars": {"greeting": value}}
    if TOFU_IMAGE:
        config["image"] = TOFU_IMAGE
    return config


async def test_plan_then_apply_writes_the_planned_state(workspaces):
    value = marker("tofu")
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    run_dir = workspaces.prepare(run_id)
    services = RunnerServices(workspaces, attachments={"main.tf": MAIN_TF})

    plan = await TfPlanHandler().execute(
        context(
            _plan_config(value),
            services,
            run_id=run_id,
            step_id="plan",
            shared_workspace=True,
            timeout_seconds=600,
        )
    )

    assert plan.success, plan.error
    assert plan.output["has_changes"] is True
    assert (plan.output["add"], plan.output["change"], plan.output["destroy"]) == (1, 0, 0)
    assert plan.output["apply_ready"] is True
    assert plan.output["output_changes"] == ["greeting"]
    state_file = run_dir / "tf/plan/terraform.tfstate"
    assert not state_file.exists()

    services.step_outputs = {"plan": {"success": True, "output": plan.output}}
    apply = await TfApplyHandler().execute(
        context(
            {"plan_step": "plan"},
            services,
            run_id=run_id,
            step_id="apply",
            shared_workspace=True,
            timeout_seconds=600,
        )
    )

    assert apply.success, apply.error
    assert apply.output["applied"] is True
    assert apply.output["outputs"] == {"greeting": value}
    state = json.loads(workspaces.read(state_file))
    (resource,) = state["resources"]
    assert (resource["type"], resource["name"]) == ("terraform_data", "it")
    # A dynamic attribute: OpenTofu keeps its type next to the value.
    assert resource["instances"][0]["attributes"]["output"]["value"] == value


async def test_plan_of_an_invalid_configuration_fails(workspaces):
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    workspaces.prepare(run_id)
    services = RunnerServices(
        workspaces, attachments={"main.tf": 'resource "terraform_data" "it" {\n  input = \n}\n'}
    )

    plan = await TfPlanHandler().execute(
        context(
            _plan_config(marker("bad")),
            services,
            run_id=run_id,
            step_id="plan",
            shared_workspace=True,
            timeout_seconds=600,
        )
    )

    assert not plan.success
    assert "exited with code 1" in (plan.error or "")
    logged = "".join(str(item.get("content_text", "")) for item in plan.evidence)
    assert "main.tf" in logged
