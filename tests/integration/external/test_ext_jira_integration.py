# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Jira steps and approval provider against a real Jira Cloud site.

Jira Cloud cannot run in a container, so these run against a test site, nightly
from ``main`` (``.github/workflows/integration-external-saas.yml``), or by hand
with ``task test:integration:jira-cloud``. Settings, from the environment:

- ``HEGEMONY_IT_STEPS_JIRA_URL``: the site, such as ``https://example.atlassian.net``.
- ``HEGEMONY_IT_STEPS_JIRA_EMAIL`` and ``HEGEMONY_IT_STEPS_JIRA_API_TOKEN``: an
  account (and its API token) that may browse, create, edit, comment on,
  transition and **delete** issues in the test project.
- ``HEGEMONY_IT_STEPS_JIRA_PROJECT``: the test project's key (default ``HSTEP``), a
  project used only for these tests, with an issue type ``Task`` and a workflow
  that leads from the first status to ``HEGEMONY_IT_STEPS_JIRA_STATUS`` (default
  ``In Progress``), as Jira's default workflows do.

Every issue a test creates is deleted when it ends, pass or fail; an issue a
crashed run left behind carries the label ``hegemony-it`` and is deleted by the next
run's first test.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx
import pytest

from hegemony_step_sdk import ApprovalVerdictState
from hegemony_steps_jira.approval import JiraApprovalProvider
from hegemony_steps_jira.comment import CommentHandler
from hegemony_steps_jira.create import CreateIssueHandler, idempotency_label
from hegemony_steps_jira.get import GetIssueHandler
from hegemony_steps_jira.transition import TransitionHandler
from hegemony_steps_jira.wait import MIN_POLL_INTERVAL_SECONDS, WaitIssueHandler
from tests.integration.external.live import LiveServices, context, env, everything, needs, ref

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_STEPS_JIRA_URL",
        "HEGEMONY_IT_STEPS_JIRA_EMAIL",
        "HEGEMONY_IT_STEPS_JIRA_API_TOKEN",
        how="set them for the Jira test site (see this module's docstring)",
    ),
]

TOKEN_REF = ref("jira/token")
#: Every issue the tests create carries it, so a leftover is found and deleted.
RUN_LABEL = "hegemony-it"
PROJECT = os.environ.get("HEGEMONY_IT_STEPS_JIRA_PROJECT", "") or "HSTEP"
STATUS = os.environ.get("HEGEMONY_IT_STEPS_JIRA_STATUS", "") or "In Progress"


def _connection() -> dict[str, Any]:
    return {
        "url": env("HEGEMONY_IT_STEPS_JIRA_URL"),
        "auth_type": "basic",
        "username": env("HEGEMONY_IT_STEPS_JIRA_EMAIL"),
        "api_token": TOKEN_REF,
    }


def _services() -> LiveServices:
    return LiveServices({TOKEN_REF: env("HEGEMONY_IT_STEPS_JIRA_API_TOKEN")})


async def _step(handler_class: type, config: dict[str, Any], **ctx: Any):
    result = await handler_class().execute(context({**_connection(), **config}, _services(), **ctx))
    assert env("HEGEMONY_IT_STEPS_JIRA_API_TOKEN") not in everything(result)
    return result


@pytest.fixture(scope="module")
def jira():
    client = httpx.Client(
        base_url=env("HEGEMONY_IT_STEPS_JIRA_URL").rstrip("/") + "/rest/api/3",
        auth=(env("HEGEMONY_IT_STEPS_JIRA_EMAIL"), env("HEGEMONY_IT_STEPS_JIRA_API_TOKEN")),
        headers={"Accept": "application/json"},
        timeout=30,
    )
    _delete_labelled(client)
    yield client
    client.close()


def _delete_labelled(client: httpx.Client) -> None:
    """Delete what an earlier, crashed run left in the project."""
    found = client.post(
        "/search/jql",
        json={"jql": f'project = "{PROJECT}" AND labels = "{RUN_LABEL}"', "maxResults": 50},
    )
    found.raise_for_status()
    for issue in found.json().get("issues", []):
        client.delete(f"/issue/{issue['key']}")


@pytest.fixture
def created(jira):
    """Issue keys a test made; each is deleted afterwards, pass or fail."""
    keys: list[str] = []
    yield keys
    for key in keys:
        response = jira.delete(f"/issue/{key}")
        assert response.status_code in (204, 404), response.text


def _issue(jira: httpx.Client, key: str) -> dict[str, Any]:
    response = jira.get(f"/issue/{key}", params={"fields": "summary,status,labels"})
    response.raise_for_status()
    return response.json()


async def _create(created: list[str], **extra: Any):
    summary = f"Hegemony integration test {uuid.uuid4().hex[:8]}"
    ids = {"run_id": f"it-{uuid.uuid4().hex[:8]}", "step_run_id": uuid.uuid4().hex}
    result = await _step(
        CreateIssueHandler,
        {
            "project_key": PROJECT,
            "issue_type": "Task",
            "summary": summary,
            "description": "Made by the step integration tests; deleted when they end.",
            "labels": [RUN_LABEL, "network"],
            **extra,
        },
        **ids,
    )
    if result.output.get("key"):
        created.append(result.output["key"])
    return result, summary, ids


async def test_create_reuses_its_issue_on_a_retry(jira, created):
    first, summary, ids = await _create(created)
    assert first.success, first.error
    key = first.output["key"]
    stored = _issue(jira, key)
    assert stored["fields"]["summary"] == summary
    label = idempotency_label(ids["run_id"], ids["step_run_id"])
    assert set(stored["fields"]["labels"]) == {RUN_LABEL, "network", label}
    assert first.output["url"].endswith(f"/browse/{key}")

    # A retry of the same step run finds the issue through Jira's search.
    retry = await _step(
        CreateIssueHandler,
        {"project_key": PROJECT, "issue_type": "Task", "summary": summary},
        attempt=2,
        **ids,
    )
    assert retry.success, retry.error
    assert retry.output["reused"] is True
    assert retry.output["key"] == key


async def test_get_comment_transition_wait_and_approval(jira, created):
    made, summary, _ = await _create(created)
    assert made.success, made.error
    key = made.output["key"]

    read = await _step(GetIssueHandler, {"issue_key": key})
    assert read.success, read.error
    assert read.output["summary"] == summary
    assert RUN_LABEL in read.output["labels"]
    first_status = read.output["status"]

    required = await _step(GetIssueHandler, {"issue_key": key, "require_status": [STATUS]})
    assert not required.success

    comment_text = f"Comment from the integration test {uuid.uuid4().hex[:6]}"
    commented = await _step(CommentHandler, {"issue_key": key, "comment": comment_text})
    assert commented.success, commented.error
    comments = jira.get(f"/issue/{key}/comment").json()["comments"]
    assert commented.output["id"] in [c["id"] for c in comments]
    assert comment_text in str(comments[-1]["body"])

    moved = await _step(TransitionHandler, {"issue_key": key, "transition": STATUS})
    assert moved.success, moved.error
    assert moved.output["changed"] is True
    assert moved.output["previous_status"] == first_status
    assert _issue(jira, key)["fields"]["status"]["name"].lower() == STATUS.lower()

    again = await _step(TransitionHandler, {"issue_key": key, "transition": STATUS})
    assert again.success, again.error
    assert again.output["changed"] is False

    waited = await _step(
        WaitIssueHandler,
        {
            "issue_key": key,
            "until_statuses": [STATUS],
            "poll_interval_seconds": MIN_POLL_INTERVAL_SECONDS,
        },
    )
    assert waited.success, waited.error
    assert waited.output["status"].lower() == STATUS.lower()

    verdict = await JiraApprovalProvider().check(
        {
            **_connection(),
            "issue_key": key,
            "approve_statuses": [STATUS],
            "reject_statuses": ["Rejected"],
            "_approval": {"id": "it-approval", "kind": "approval"},
        },
        context({}, _services()),
    )
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.ref is not None and verdict.ref.ref == key


async def test_an_unknown_issue_and_an_unknown_transition_fail(jira, created):
    missing = await _step(GetIssueHandler, {"issue_key": f"{PROJECT}-999999999"})
    assert not missing.success

    made, _, _ = await _create(created)
    assert made.success, made.error
    before = _issue(jira, made.output["key"])["fields"]["status"]["name"]
    refused = await _step(
        TransitionHandler, {"issue_key": made.output["key"], "transition": "No Such Status"}
    )
    assert not refused.success
    assert _issue(jira, made.output["key"])["fields"]["status"]["name"] == before
