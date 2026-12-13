# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ServiceNow steps and approval provider against a real ServiceNow instance.

ServiceNow cannot run in a container, so these run against a test instance (a
personal developer instance will do), nightly from ``main``
(``.github/workflows/integration-external-saas.yml``), or by hand with
``task test:integration:servicenow-cloud``. Settings, from the environment:

- ``HEGEMONY_IT_STEPS_SERVICENOW_URL``: the instance, such as
  ``https://dev12345.service-now.com``.
- ``HEGEMONY_IT_STEPS_SERVICENOW_USERNAME`` and
  ``HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD``: a user with the ``itil`` role (to
  create, read, update and comment on change requests) that may also delete
  change requests, for the cleanup (on a developer instance, the ``admin`` role).

Every change request a test opens is deleted when it ends, pass or fail; one a
crashed run left behind carries ``HEGEMONY_IT_MARK`` in its short description and
is deleted by the next run's first test.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from hegemony_step_sdk import ApprovalVerdictState
from hegemony_steps_servicenow.approval import ServiceNowApprovalProvider
from hegemony_steps_servicenow.comment import CommentHandler
from hegemony_steps_servicenow.create import CreateChangeHandler, correlation_marker
from hegemony_steps_servicenow.get import GetChangeHandler
from hegemony_steps_servicenow.update import UpdateChangeHandler
from hegemony_steps_servicenow.wait import MIN_POLL_INTERVAL_SECONDS, WaitChangeHandler
from tests.integration.external.live import LiveServices, context, env, everything, needs, ref

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_STEPS_SERVICENOW_URL",
        "HEGEMONY_IT_STEPS_SERVICENOW_USERNAME",
        "HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD",
        how="set them for the ServiceNow test instance (see this module's docstring)",
    ),
]

PASSWORD_REF = ref("servicenow/password")
#: In every change request's short description, so a leftover is found and deleted.
HEGEMONY_IT_MARK = "[hegemony-it]"
TABLE = "/api/now/table/change_request"


def _connection() -> dict[str, Any]:
    return {
        "url": env("HEGEMONY_IT_STEPS_SERVICENOW_URL"),
        "auth_type": "basic",
        "username": env("HEGEMONY_IT_STEPS_SERVICENOW_USERNAME"),
        "password": PASSWORD_REF,
    }


def _services() -> LiveServices:
    return LiveServices({PASSWORD_REF: env("HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD")})


async def _step(handler_class: type, config: dict[str, Any], **ctx: Any):
    result = await handler_class().execute(context({**_connection(), **config}, _services(), **ctx))
    assert env("HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD") not in everything(result)
    return result


@pytest.fixture(scope="module")
def instance():
    client = httpx.Client(
        base_url=env("HEGEMONY_IT_STEPS_SERVICENOW_URL").rstrip("/"),
        auth=(
            env("HEGEMONY_IT_STEPS_SERVICENOW_USERNAME"),
            env("HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD"),
        ),
        headers={"Accept": "application/json"},
        timeout=30,
    )
    leftovers = client.get(
        TABLE,
        params={
            "sysparm_query": f"short_descriptionLIKE{HEGEMONY_IT_MARK}",
            "sysparm_fields": "sys_id",
            "sysparm_limit": "50",
        },
    )
    leftovers.raise_for_status()
    for record in leftovers.json()["result"]:
        client.delete(f"{TABLE}/{record['sys_id']}")
    yield client
    client.close()


@pytest.fixture
def opened(instance):
    """sys_ids of the change requests a test opened; each is deleted afterwards."""
    sys_ids: list[str] = []
    yield sys_ids
    for sys_id in sys_ids:
        response = instance.delete(f"{TABLE}/{sys_id}")
        assert response.status_code in (204, 404), response.text


def _record(instance: httpx.Client, sys_id: str, fields: str) -> dict[str, Any]:
    response = instance.get(
        f"{TABLE}/{sys_id}", params={"sysparm_fields": fields, "sysparm_display_value": "all"}
    )
    response.raise_for_status()
    return response.json()["result"]


async def _open(opened: list[str], **extra: Any):
    short = f"{HEGEMONY_IT_MARK} Upgrade core-1 {uuid.uuid4().hex[:8]}"
    ids = {"run_id": f"it-{uuid.uuid4().hex[:8]}", "step_run_id": uuid.uuid4().hex}
    result = await _step(
        CreateChangeHandler,
        {
            "short_description": short,
            "description": "Opened by the step integration tests; deleted when they end.",
            "type": "normal",
            "start_date": "2030-01-05 01:00:00",
            "end_date": "2030-01-05 03:00:00",
            "fields": {"justification": "Integration test"},
            **extra,
        },
        **ids,
    )
    if result.output.get("sys_id"):
        opened.append(result.output["sys_id"])
    return result, short, ids


async def test_create_marks_its_change_and_reuses_it_on_a_retry(instance, opened):
    first, short, ids = await _open(opened)
    assert first.success, first.error
    stored = _record(
        instance,
        first.output["sys_id"],
        "number,short_description,type,correlation_id,start_date,justification",
    )
    assert stored["number"]["value"] == first.output["number"]
    assert stored["short_description"]["value"] == short
    assert stored["type"]["value"] == "normal"
    assert stored["justification"]["value"] == "Integration test"
    marker = correlation_marker(ids["run_id"], ids["step_run_id"])
    assert stored["correlation_id"]["value"] == marker
    # Sent in UTC: the stored value is UTC whatever the account's time zone.
    assert stored["start_date"]["value"] == "2030-01-05 01:00:00"

    retry = await _step(CreateChangeHandler, {"short_description": short}, attempt=2, **ids)
    assert retry.success, retry.error
    assert retry.output["reused"] is True
    assert retry.output["sys_id"] == first.output["sys_id"]


async def test_get_comment_update_wait_and_approval(instance, opened):
    made, short, _ = await _open(opened)
    assert made.success, made.error
    sys_id, number = made.output["sys_id"], made.output["number"]

    by_number = await _step(GetChangeHandler, {"change": number, "fields": ["justification"]})
    assert by_number.success, by_number.error
    assert by_number.output["sys_id"] == sys_id
    assert by_number.output["short_description"] == short
    assert by_number.output["fields"]["justification"]["value"] == "Integration test"
    state = by_number.output["state"]

    note = f"Work note from the integration test {uuid.uuid4().hex[:6]}"
    noted = await _step(CommentHandler, {"change": sys_id, "comment": note})
    assert noted.success, noted.error
    assert note in _record(instance, sys_id, "work_notes")["work_notes"]["display_value"]

    updated = await _step(
        UpdateChangeHandler,
        {"change": sys_id, "fields": {"risk": "4", "implementation_plan": "Step by step"}},
    )
    assert updated.success, updated.error
    assert sorted(updated.output["updated_fields"]) == ["implementation_plan", "risk"]
    stored = _record(instance, sys_id, "risk,implementation_plan")
    assert stored["risk"]["value"] == "4"
    assert stored["implementation_plan"]["value"] == "Step by step"

    canceled = await _step(UpdateChangeHandler, {"change": sys_id, "state": "Canceled"})
    assert canceled.success, canceled.error
    assert canceled.output["previous_state"] == state
    assert canceled.output["changed"] is True
    assert _record(instance, sys_id, "state")["state"]["value"] == "4"

    again = await _step(UpdateChangeHandler, {"change": sys_id, "state": "Canceled"})
    assert again.success, again.error
    assert again.output["changed"] is False

    waited = await _step(
        WaitChangeHandler,
        {
            "change": sys_id,
            "until_states": ["Canceled"],
            "poll_interval_seconds": MIN_POLL_INTERVAL_SECONDS,
        },
    )
    assert waited.success, waited.error
    assert waited.output["state"] == "Canceled"

    verdict = await ServiceNowApprovalProvider().check(
        {
            **_connection(),
            "change": sys_id,
            "use_approval_field": False,
            "approve_states": ["Implement"],
            "reject_states": ["Canceled"],
            "_approval": {"id": "it-approval", "kind": "approval"},
        },
        context({}, _services()),
    )
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.ref is not None


async def test_a_state_servicenow_does_not_take_fails_the_step(instance, opened):
    made, _, _ = await _open(opened)
    assert made.success, made.error
    before = _record(instance, made.output["sys_id"], "state")["state"]["value"]
    # The change model does not let a new normal change jump to Review.
    refused = await _step(UpdateChangeHandler, {"change": made.output["sys_id"], "state": "Review"})
    assert not refused.success
    assert _record(instance, made.output["sys_id"], "state")["state"]["value"] == before


async def test_an_unknown_change_and_a_wrong_password_fail(instance, opened):
    missing = await _step(GetChangeHandler, {"change": "CHG9999999"})
    assert not missing.success

    # A change the right password reads, so only the password can fail the second read.
    made, _, _ = await _open(opened)
    assert made.success, made.error
    readable = await _step(GetChangeHandler, {"change": made.output["sys_id"]})
    assert readable.success, readable.error
    services = LiveServices({PASSWORD_REF: "not-the-password-0000"})
    refused = await GetChangeHandler().execute(
        context({**_connection(), "change": made.output["sys_id"]}, services)
    )
    assert not refused.success
    assert "HTTP 401" in (refused.error or ""), refused.error
    assert "not-the-password-0000" not in everything(refused)
