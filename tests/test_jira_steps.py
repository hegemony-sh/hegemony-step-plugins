# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Behaviour of the Jira steps and the Jira approval provider (hegemony-steps-jira).

Jira is a function behind an httpx mock transport, and host names resolve
through a fake resolver, so the destination checks of ``http.request``'s
client run for real without touching the network.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

from hegemony_step_sdk import (
    ApprovalCheckError,
    ApprovalVerdictState,
    BaseApprovalProvider,
    HandlerContext,
    HandlerServices,
)
from hegemony_step_sdk.docs import check_page, load_docs_bundle
from hegemony_steps_http import security
from hegemony_steps_jira import (
    ALL_HANDLERS,
    approval as approval_module,
    register,
    wait as wait_module,
)
from hegemony_steps_jira.adf import adf_to_text, rich_text, text_to_adf
from hegemony_steps_jira.approval import MAX_CHANGELOG_PAGES, JiraApprovalProvider, latest_change
from hegemony_steps_jira.comment import CommentHandler
from hegemony_steps_jira.create import CreateIssueHandler, idempotency_label
from hegemony_steps_jira.get import GetIssueHandler
from hegemony_steps_jira.transition import TransitionHandler
from hegemony_steps_jira.wait import WaitIssueHandler

TOKEN_REF = "vault://orgs/acme/secrets/jira/token"
TOKEN = "invented-jira-token-for-tests"
EMAIL = "bot@example.com"
JIRA = "https://acme.jira.example.test"
BASIC = "Basic " + base64.b64encode(f"{EMAIL}:{TOKEN}".encode()).decode()


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    async def resolve(host: str, port: int) -> list[str]:
        if host == "acme.jira.example.test":
            return ["192.0.2.20"]
        raise OSError(f"[Errno -2] Name or service not known: {host}")

    monkeypatch.setattr(security, "resolve_host", resolve)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    """Retries and pauses do not sleep; the waits are recorded."""
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", sleep)
    return waits


class FakeServices:
    def __init__(self, token: str = TOKEN, deny: set[str] | None = None) -> None:
        self.token = token
        self.deny = deny or set()

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        return self.token if ref == "{{ secret('" + TOKEN_REF + "') }}" else ""

    async def enforce_egress(
        self, host: str, port: int | None = None, *, proto: str | None = None, kind: str = ""
    ) -> None:
        if host in self.deny:
            raise PermissionError(f"{kind} to {host}:{port} refused by the flow egress policy")


class Jira:
    """Answers requests from ``respond``; records every request with its JSON body."""

    def __init__(self, respond: Callable[[httpx.Request, Any], httpx.Response]) -> None:
        self.respond = respond
        self.requests: list[httpx.Request] = []
        self.bodies: list[Any] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        raw = await request.aread()
        body = json.loads(raw) if raw else None
        self.requests.append(request)
        self.bodies.append(body)
        return self.respond(request, body)

    @property
    def calls(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]


def _json(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers)


def _issue(key: str = "HAPPR-12", status: str = "In Progress", **fields: Any) -> dict[str, Any]:
    category = {"Done": "done", "To Do": "new"}.get(status, "indeterminate")
    return {
        "id": "10012",
        "key": key,
        "fields": {
            "summary": "Upgrade core-1",
            "status": {"name": status, "statusCategory": {"key": category}},
            "assignee": {"displayName": "Ada Lovelace"},
            "labels": ["network"],
            **fields,
        },
    }


def _ctx(config: dict[str, Any], services: Any = None, **extra: Any) -> HandlerContext:
    return HandlerContext(
        run_id="run-1",
        flow_id="f",
        step_run_id="sr-1",
        step_id="s",
        config=config,
        services=cast(HandlerServices, services or FakeServices()),
        **extra,
    )


def _config(**fields: Any) -> dict[str, Any]:
    return {"url": JIRA, "username": EMAIL, "api_token": TOKEN_REF, **fields}


async def _run(handler_class: type, jira: Jira, config: dict[str, Any], **ctx: Any):
    handler = handler_class(transport=httpx.MockTransport(jira))
    return await handler.execute(_ctx(config, **ctx))


def _everything(result: Any) -> str:
    return json.dumps(
        {
            "summary": result.summary,
            "error": result.error,
            "output": result.output,
            "evidence": result.evidence,
            "metrics": result.metrics,
        },
        default=str,
    )


# --- Registration and docs ----------------------------------------------------


def test_the_wheel_registers_five_handlers_and_one_provider():
    registered: list[Any] = []

    class _Registry:
        api_version = 1

        def register_handler_type(self, handler_class: type) -> None:
            registered.append(handler_class)

        def register_approval_provider(self, provider_class: type) -> None:
            registered.append(provider_class)

    register(_Registry())
    assert [cls.handler_id for cls in registered] == [
        "jira.issue.create",
        "jira.issue.comment",
        "jira.issue.transition",
        "jira.issue.get",
        "jira.issue.wait",
    ]
    for cls in registered:
        assert cls.category == "Jira"
        assert cls.raw_config_keys == frozenset({"api_token", "ca_bundle"})
        assert cls.targeting.roles is False and cls.targeting.ips is False
    assert WaitIssueHandler.run_timeout_field == "max_wait_seconds"

    registered.clear()
    approval_module.register(_Registry())
    assert registered == [JiraApprovalProvider]
    assert issubclass(JiraApprovalProvider, BaseApprovalProvider)
    assert JiraApprovalProvider.provider_id == "jira"
    assert JiraApprovalProvider.supports_options is True
    assert JiraApprovalProvider.secret_fields == frozenset({"api_token", "ca_bundle"})


def test_every_handler_has_a_valid_docs_page_and_the_readme_names_it():
    bundle = load_docs_bundle("hegemony_steps_jira")
    assert set(bundle) == {cls.handler_id for cls in ALL_HANDLERS}
    for doc_id, text in bundle.items():
        assert check_page(doc_id, text) == []
    readme = (
        Path(__file__).resolve().parents[1] / "plugins" / "steps_jira" / "README.md"
    ).read_text()
    for cls in ALL_HANDLERS:
        assert f"`{cls.handler_id}`" in readme
    assert "hegemony.approval_providers" in readme


# --- ADF ------------------------------------------------------------------------


def test_plain_text_becomes_paragraphs_with_hard_breaks():
    doc = text_to_adf("First line\nsecond line\n\nNext paragraph")
    assert doc == {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "First line"},
                    {"type": "hardBreak"},
                    {"type": "text", "text": "second line"},
                ],
            },
            {"type": "paragraph", "content": [{"type": "text", "text": "Next paragraph"}]},
        ],
    }
    assert adf_to_text(doc) == "First line\nsecond line\nNext paragraph"


def test_an_adf_document_is_kept_and_empty_text_is_none():
    doc = {"type": "doc", "version": 1, "content": []}
    assert rich_text("description", doc) is doc
    assert rich_text("description", json.dumps(doc)) == doc
    assert rich_text("description", "  ") is None
    with pytest.raises(ValueError, match="ADF document"):
        rich_text("description", {"type": "paragraph"})


# --- jira.issue.create --------------------------------------------------------------


def _create_jira(found: list[list[dict[str, Any]]]) -> Jira:
    """Search answers ``found`` in turn (the last repeats); a create answers NET-42."""

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path == "/rest/api/3/search/jql":
            issues = found.pop(0) if len(found) > 1 else found[0]
            return _json({"issues": issues, "isLast": True})
        if request.url.path == "/rest/api/3/issue" and request.method == "POST":
            return _json(
                {"id": "10042", "key": "NET-42", "self": f"{JIRA}/rest/api/3/issue/10042"}, 201
            )
        return _json({"errorMessages": ["unexpected"]}, 500)

    return Jira(respond)


async def test_create_searches_its_label_then_creates_the_issue():
    jira = _create_jira([[]])
    config = _config(
        project_key="NET",
        summary="Upgrade core-1",
        description="Why:\nfirmware\n\nWhen: tonight",
        labels=["network-change"],
        fields={"priority": {"name": "High"}},
    )
    result = await _run(CreateIssueHandler, jira, config)
    assert result.success, result.error
    label = idempotency_label("run-1", "sr-1")
    assert label.startswith("hegemony-") and len(label) == len("hegemony-") + 16
    assert jira.calls == ["POST /rest/api/3/search/jql", "POST /rest/api/3/issue"]
    assert jira.bodies[0]["jql"] == f'labels = "{label}" ORDER BY created ASC'
    assert jira.requests[1].headers["authorization"] == BASIC
    fields = jira.bodies[1]["fields"]
    assert fields["project"] == {"key": "NET"}
    assert fields["issuetype"] == {"name": "Task"}
    assert fields["summary"] == "Upgrade core-1"
    assert fields["labels"] == ["network-change", label]
    assert fields["priority"] == {"name": "High"}
    assert fields["description"] == text_to_adf("Why:\nfirmware\n\nWhen: tonight")
    assert result.output == {
        "key": "NET-42",
        "id": "10042",
        "url": f"{JIRA}/browse/NET-42",
        "reused": False,
        "label": label,
    }
    assert {field.name for field in CreateIssueHandler.output_fields} == set(result.output)
    assert TOKEN not in _everything(result)


async def test_create_reuses_the_issue_its_label_finds():
    jira = _create_jira([[{"id": "10041", "key": "NET-41"}]])
    result = await _run(CreateIssueHandler, jira, _config(project_key="NET", summary="x"))
    assert result.success, result.error
    assert jira.calls == ["POST /rest/api/3/search/jql"]
    assert result.output["key"] == "NET-41"
    assert result.output["reused"] is True


async def test_a_retry_searches_again_while_the_index_lags(no_waiting):
    jira = _create_jira([[], [], [{"id": "10042", "key": "NET-42"}]])
    result = await _run(
        CreateIssueHandler, jira, _config(project_key="NET", summary="x"), attempt=2
    )
    assert result.success, result.error
    assert jira.calls == ["POST /rest/api/3/search/jql"] * 3
    assert result.output["reused"] is True
    assert no_waiting == [1.0, 1.0]


async def test_a_retry_creates_once_the_searches_find_nothing(no_waiting):
    jira = _create_jira([[]])
    result = await _run(
        CreateIssueHandler, jira, _config(project_key="NET", summary="x"), attempt=3
    )
    assert result.success, result.error
    assert jira.calls == ["POST /rest/api/3/search/jql"] * 4 + ["POST /rest/api/3/issue"]
    assert result.output["reused"] is False


async def test_a_first_attempt_does_not_wait_for_the_index(no_waiting):
    jira = _create_jira([[]])
    await _run(CreateIssueHandler, jira, _config(project_key="NET", summary="x"))
    assert jira.calls.count("POST /rest/api/3/search/jql") == 1
    assert no_waiting == []


async def test_create_creates_nothing_when_the_search_fails():
    jira = Jira(lambda request, body: _json({"errorMessages": ["The JQL is broken"]}, 400))
    result = await _run(CreateIssueHandler, jira, _config(project_key="NET", summary="x"))
    assert result.success is False
    assert jira.calls == ["POST /rest/api/3/search/jql"]
    assert "could not search Jira" in (result.error or "")
    assert "The JQL is broken" in (result.error or "")


@pytest.mark.parametrize("answer", [{}, {"issues": None}, "<html>proxy login</html>"])
async def test_create_creates_nothing_when_the_search_answer_is_not_a_result(answer):
    """A 200 that is not a search result says nothing about an earlier issue."""

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if isinstance(answer, str):
            return httpx.Response(200, text=answer, headers={"content-type": "text/html"})
        return _json(answer)

    jira = Jira(respond)
    result = await _run(CreateIssueHandler, jira, _config(project_key="NET", summary="x"))
    assert result.success is False
    assert jira.calls == ["POST /rest/api/3/search/jql"]
    assert "not a search result" in (result.error or "")


@pytest.mark.parametrize(
    "issues", [[None], [{}], [{"key": ""}], [{"id": "10012"}], [{"key": "HAPPR-12"}, "x"]]
)
async def test_create_creates_nothing_when_a_found_issue_has_no_key(issues):
    """An issue the search found but cannot name is neither reused nor a reason to create."""
    jira = Jira(lambda request, body: _json({"issues": issues}))
    result = await _run(CreateIssueHandler, jira, _config(project_key="NET", summary="x"))
    assert result.success is False
    assert jira.calls == ["POST /rest/api/3/search/jql"]
    assert "not a search result" in (result.error or "")


async def test_create_reports_jira_field_errors():
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path.endswith("/search/jql"):
            return _json({"issues": []})
        return _json({"errorMessages": [], "errors": {"components": "Component is required."}}, 400)

    result = await _run(CreateIssueHandler, Jira(respond), _config(project_key="NET", summary="x"))
    assert result.success is False
    assert result.error == "Jira refused the request (HTTP 400): components: Component is required."


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"project_key": "net work"}, "'project_key' must be a Jira project key"),
        ({"summary": "two\nlines"}, "'summary' must be one line"),
        ({"labels": ["has space"]}, "'labels' item 1"),
        ({"fields": {"summary": "x"}}, "'fields' must not set summary"),
        ({"username": ""}, "'username' is required for basic authentication"),
        ({"url": "http://acme.jira.example.test"}, "the token needs an https:// Jira URL"),
        ({"url": f"{JIRA}/rest/api/3"}, "without /rest/api"),
    ],
)
async def test_create_refuses_invalid_settings(fields, message):
    jira = _create_jira([[]])
    config = {**_config(project_key="NET", summary="x"), **fields}
    result = await _run(CreateIssueHandler, jira, config)
    assert result.success is False
    assert message in (result.error or "")
    assert jira.requests == []


def test_saved_templates_pass_validation():
    errors = CreateIssueHandler().validate_config(
        _config(project_key="{{ inputs.project }}", summary="{{ inputs.title }}")
    )
    assert errors == []


async def test_bearer_sends_a_personal_access_token():
    jira = _create_jira([[]])
    config = {**_config(project_key="NET", summary="x"), "auth_type": "bearer", "username": ""}
    result = await _run(CreateIssueHandler, jira, config)
    assert result.success, result.error
    assert jira.requests[0].headers["authorization"] == f"Bearer {TOKEN}"


# --- jira.issue.comment -------------------------------------------------------------


async def test_comment_sends_adf_and_returns_the_comment_id():
    jira = Jira(lambda request, body: _json({"id": "10100"}, 201))
    result = await _run(
        CommentHandler, jira, _config(issue_key="HAPPR-12", comment="Run finished.\n\nAll green.")
    )
    assert result.success, result.error
    assert jira.calls == ["POST /rest/api/3/issue/HAPPR-12/comment"]
    assert jira.bodies[0] == {"body": text_to_adf("Run finished.\n\nAll green.")}
    assert result.output == {"id": "10100", "key": "HAPPR-12", "url": f"{JIRA}/browse/HAPPR-12"}


async def test_comment_needs_a_comment_and_an_issue_key():
    jira = Jira(lambda request, body: _json({"id": "1"}, 201))
    result = await _run(CommentHandler, jira, _config(issue_key="not a key", comment=""))
    assert result.success is False
    assert "'issue_key' must be an issue key" in (result.error or "")
    assert "'comment' is required" in (result.error or "")
    assert jira.requests == []


# --- jira.issue.transition -----------------------------------------------------------

TRANSITIONS = {
    "transitions": [
        {"id": "11", "name": "Approve", "to": {"name": "Approved"}},
        {"id": "21", "name": "Reject", "to": {"name": "Rejected"}},
    ]
}


def _transition_jira(status: str = "In Progress") -> Jira:
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path.endswith("/transitions"):
            if request.method == "GET":
                return _json(TRANSITIONS)
            return httpx.Response(204)
        return _json(_issue(status=status))

    return Jira(respond)


@pytest.mark.parametrize("wanted", ["Approve", "approved", " APPROVED "])
async def test_transition_by_name_or_by_target_status(wanted):
    jira = _transition_jira()
    result = await _run(TransitionHandler, jira, _config(issue_key="HAPPR-12", transition=wanted))
    assert result.success, result.error
    assert jira.calls == [
        "GET /rest/api/3/issue/HAPPR-12",
        "GET /rest/api/3/issue/HAPPR-12/transitions",
        "POST /rest/api/3/issue/HAPPR-12/transitions",
    ]
    assert jira.bodies[2] == {"transition": {"id": "11"}}
    assert result.output == {
        "key": "HAPPR-12",
        "status": "Approved",
        "previous_status": "In Progress",
        "changed": True,
        "transition": "Approve",
        "url": f"{JIRA}/browse/HAPPR-12",
    }
    assert {field.name for field in TransitionHandler.output_fields} == set(result.output)


async def test_transition_adds_its_comment():
    jira = _transition_jira()
    result = await _run(
        TransitionHandler,
        jira,
        _config(issue_key="HAPPR-12", transition="Rejected", comment="Window missed"),
    )
    assert result.success, result.error
    assert jira.bodies[2] == {
        "transition": {"id": "21"},
        "update": {"comment": [{"add": {"body": text_to_adf("Window missed")}}]},
    }


async def test_an_issue_already_in_the_status_is_left_alone():
    jira = _transition_jira(status="Approved")
    result = await _run(
        TransitionHandler, jira, _config(issue_key="HAPPR-12", transition="approved")
    )
    assert result.success, result.error
    assert jira.calls == ["GET /rest/api/3/issue/HAPPR-12"]
    assert result.output["changed"] is False
    assert result.output["status"] == "Approved"


async def test_a_transition_the_issue_does_not_offer_lists_the_available_ones():
    jira = _transition_jira()
    result = await _run(TransitionHandler, jira, _config(issue_key="HAPPR-12", transition="Done"))
    assert result.success is False
    assert result.error == (
        "HAPPR-12 is In Progress and offers no transition named 'Done' or leading to status "
        "'Done'; available: Approve (to Approved), Reject (to Rejected)"
    )
    assert "POST /rest/api/3/issue/HAPPR-12/transitions" not in jira.calls


# --- jira.issue.get ---------------------------------------------------------------------


async def test_get_reads_the_issue_and_its_chosen_fields():
    jira = Jira(lambda request, body: _json(_issue(status="Approved", priority={"name": "High"})))
    result = await _run(
        GetIssueHandler,
        jira,
        _config(issue_key="HAPPR-12", fields=["priority"], require_status=["approved"]),
    )
    assert result.success, result.error
    assert jira.requests[0].url.params["fields"] == "summary,status,assignee,labels,priority"
    assert result.output == {
        "key": "HAPPR-12",
        "id": "10012",
        "status": "Approved",
        "status_category": "indeterminate",
        "summary": "Upgrade core-1",
        "assignee": "Ada Lovelace",
        "labels": ["network"],
        "fields": {"priority": {"name": "High"}},
        "url": f"{JIRA}/browse/HAPPR-12",
    }
    assert {field.name for field in GetIssueHandler.output_fields} == set(result.output)


async def test_get_fails_when_the_fields_asked_for_are_too_large():
    big = "x" * 24_000
    jira = Jira(lambda request, body: _json(_issue(f1=big, f2=big, f3=big)))
    result = await _run(
        GetIssueHandler, jira, _config(issue_key="HAPPR-12", fields=["f1", "f2", "f3"])
    )
    assert result.success is False
    assert "ask for fewer fields" in (result.error or "")
    assert result.output["key"] == "HAPPR-12"
    assert result.output["fields"] is None


async def test_get_fails_when_the_issue_is_not_in_a_required_status():
    jira = Jira(lambda request, body: _json(_issue(status="In Progress")))
    result = await _run(
        GetIssueHandler, jira, _config(issue_key="HAPPR-12", require_status=["Approved", "Done"])
    )
    assert result.success is False
    assert result.error == (
        "HAPPR-12 is in status 'In Progress'; the step requires 'Approved' or 'Done'"
    )
    assert result.output["status"] == "In Progress"


async def test_get_of_a_missing_issue_fails_with_jiras_message():
    jira = Jira(
        lambda request, body: _json(
            {"errorMessages": ["Issue does not exist or you do not have permission to see it."]},
            404,
        )
    )
    result = await _run(GetIssueHandler, jira, _config(issue_key="HAPPR-404"))
    assert result.success is False
    assert result.error == (
        "Jira has no such issue, or the account cannot see it (HTTP 404): Issue does not "
        "exist or you do not have permission to see it."
    )
    assert jira.calls == ["GET /rest/api/3/issue/HAPPR-404"]  # a 404 is not retried


async def test_a_busy_jira_is_read_again_after_retry_after(no_waiting):
    answers = [_json({}, 429, **{"Retry-After": "3"}), _json(_issue())]
    jira = Jira(lambda request, body: answers.pop(0))
    result = await _run(GetIssueHandler, jira, _config(issue_key="HAPPR-12"))
    assert result.success, result.error
    assert len(jira.requests) == 2
    assert no_waiting == [3.0]


# --- jira.issue.wait --------------------------------------------------------------------


class Clock:
    """A fake clock: sleeping moves it forward."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch) -> Clock:
    fake = Clock()
    monkeypatch.setattr(wait_module, "monotonic", fake.monotonic)
    monkeypatch.setattr(wait_module, "sleep", fake.sleep)
    return fake


def _statuses(*answers: Any) -> Jira:
    """Answers each read with the next status (a number is an HTTP error); the last repeats."""
    queue = list(answers)

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, int):
            return _json({"errorMessages": [f"error {answer}"]}, answer)
        return _json(_issue(status=answer))

    return Jira(respond)


def _progress_ctx() -> tuple[dict[str, Any], list[str]]:
    messages: list[str] = []

    async def emit(message: str, device_id: Any, attrs: Any) -> bool:
        messages.append(message)
        return True

    return {"_emit_progress": emit}, messages


async def test_wait_polls_until_an_until_status(clock):
    jira = _statuses("To Do", "To Do", "In Progress", "Approved")
    extra, messages = _progress_ctx()
    result = await _run(
        WaitIssueHandler,
        jira,
        _config(issue_key="HAPPR-12", until_statuses=["approved"], poll_interval_seconds=30),
        **extra,
    )
    assert result.success, result.error
    assert len(jira.requests) == 4
    assert clock.slept == [30, 30, 30]
    assert result.output == {
        "key": "HAPPR-12",
        "status": "Approved",
        "status_category": "indeterminate",
        "waited_seconds": 90,
        "url": f"{JIRA}/browse/HAPPR-12",
    }
    assert {field.name for field in WaitIssueHandler.output_fields} == set(result.output)
    assert messages == ["HAPPR-12 is To Do", "HAPPR-12 is In Progress", "HAPPR-12 is Approved"]


async def test_wait_fails_early_on_a_fail_status(clock):
    jira = _statuses("In Progress", "Rejected")
    result = await _run(
        WaitIssueHandler,
        jira,
        _config(issue_key="HAPPR-12", until_statuses=["Approved"], fail_statuses=["Rejected"]),
    )
    assert result.success is False
    assert result.error == "HAPPR-12 reached status 'Rejected', one of Fail Statuses"
    assert len(jira.requests) == 2


async def test_wait_times_out_with_the_last_status(clock):
    jira = _statuses("In Progress")
    result = await _run(
        WaitIssueHandler,
        jira,
        _config(
            issue_key="HAPPR-12",
            until_statuses=["Approved"],
            poll_interval_seconds=60,
            max_wait_seconds=300,
        ),
    )
    assert result.success is False
    assert result.error == (
        "HAPPR-12 did not reach Approved within 300 s (last status: In Progress)"
    )
    assert len(jira.requests) == 5
    assert result.output["waited_seconds"] == 300


async def test_wait_reads_again_after_a_transient_error(clock):
    jira = _statuses(503, 429, "Approved")
    extra, messages = _progress_ctx()
    result = await _run(
        WaitIssueHandler, jira, _config(issue_key="HAPPR-12", until_statuses=["Approved"]), **extra
    )
    assert result.success, result.error
    assert len(jira.requests) == 3  # no retries within a poll: the loop is the retry
    assert messages[0].startswith("could not read HAPPR-12 (Jira refused the request (HTTP 503)")


async def test_wait_keeps_the_evidence_of_its_latest_failures_only(clock):
    """A long wait can fail thousands of polls: the step keeps a few, and counts the rest."""
    from hegemony_steps_jira.client import MAX_FAILURE_EVIDENCE

    failures = 40
    jira = _statuses(*([503] * failures), "Approved")
    result = await _run(
        WaitIssueHandler,
        jira,
        _config(issue_key="HAPPR-12", until_statuses=["Approved"], max_wait_seconds=86400),
    )
    assert result.success, result.error
    kept = [r for r in result.evidence if r.get("name") == "http_request"]
    assert len(kept) == MAX_FAILURE_EVIDENCE
    [meta] = [r for r in result.evidence if r.get("name") == "jira"]
    assert meta["content_json"]["failed_requests_evidence_dropped"] == failures - len(kept)


@pytest.mark.parametrize("status", [401, 403, 404])
async def test_wait_stops_at_once_on_a_permanent_error(clock, status):
    jira = _statuses(status)
    result = await _run(
        WaitIssueHandler, jira, _config(issue_key="HAPPR-12", until_statuses=["Approved"])
    )
    assert result.success is False
    assert len(jira.requests) == 1
    assert f"HTTP {status}" in (result.error or "")


def test_wait_keeps_its_limits():
    errors = WaitIssueHandler().validate_config(
        _config(
            issue_key="HAPPR-12",
            until_statuses=["Done"],
            fail_statuses=["done"],
            poll_interval_seconds=5,
        )
    )
    assert any("poll_interval_seconds" in error for error in errors)
    errors = WaitIssueHandler().validate_config(
        _config(issue_key="HAPPR-12", until_statuses=["Done"], fail_statuses=["done"])
    )
    assert errors == [
        "a status cannot be in both Until Statuses and Fail Statuses: done",
    ]
    errors = WaitIssueHandler().validate_config(
        _config(issue_key="HAPPR-12", until_statuses=["Done"], max_wait_seconds=90_000)
    )
    assert any("max_wait_seconds" in error for error in errors)


# --- the jira approval provider ------------------------------------------------------------


def _with_changelog(status: str, histories: list[dict[str, Any]], total: int | None = None):
    issue = _issue(status=status)
    issue["changelog"] = {
        "startAt": 0,
        "maxResults": 100,
        "total": len(histories) if total is None else total,
        "histories": histories,
    }
    return issue


def _history(author: str, created: str, to: str, frm: str = "To Do") -> dict[str, Any]:
    return {
        "author": {"displayName": author},
        "created": created,
        "items": [{"field": "status", "fromString": frm, "toString": to}],
    }


HISTORIES = [
    _history("Ada Lovelace", "2026-12-11T03:20:00.000+0100", "Approved"),
    _history("Bob", "2026-12-11T03:24:00.000+0100", "In Progress", frm="Approved"),
    {
        "author": {"displayName": "Carol"},
        "created": "2026-12-11T03:25:00.000+0100",
        "items": [{"field": "assignee", "fromString": None, "toString": "Carol"}],
    },
    _history("Grace Hopper", "2026-12-11T03:26:03.600+0100", "Approved", frm="In Progress"),
]


async def _check(
    provider_config: dict[str, Any],
    respond: Callable[[httpx.Request, Any], httpx.Response],
    *,
    services: Any = None,
):
    jira = Jira(respond)
    provider = JiraApprovalProvider(transport=httpx.MockTransport(jira))
    verdict = await provider.check(
        {**_config(), **provider_config}, _ctx({}, services=services or FakeServices())
    )
    return verdict, jira


async def test_an_approved_status_approves_with_its_actor_and_time():
    verdict, jira = await _check(
        {"issue_key": "HAPPR-12", "_approval": {"id": "a1", "kind": "approval"}},
        lambda request, body: _json(_with_changelog("Approved", HISTORIES)),
    )
    assert jira.calls == ["GET /rest/api/3/issue/HAPPR-12"]
    assert jira.requests[0].url.params["expand"] == "changelog"
    assert jira.requests[0].url.params["fields"] == "status"
    assert jira.requests[0].headers["authorization"] == BASIC
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor == "Grace Hopper"
    assert verdict.decided_at == datetime(
        2026, 12, 11, 3, 26, 3, 600000, tzinfo=timezone(timedelta(hours=1))
    )
    assert verdict.decided_at.astimezone(UTC).hour == 2
    assert verdict.ref is not None
    assert (verdict.ref.ref, verdict.ref.url) == ("HAPPR-12", f"{JIRA}/browse/HAPPR-12")
    assert verdict.detail == "HAPPR-12 is Approved"
    assert verdict.option is None


async def test_a_rejected_status_rejects():
    verdict, _ = await _check(
        {"issue_key": "HAPPR-12"},
        lambda request, body: _json(
            _with_changelog(
                "rejected", [_history("Bob", "2026-12-11T04:00:00.000+0100", "Rejected")]
            )
        ),
    )
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.actor == "Bob"


async def test_any_other_status_is_pending_with_a_status_line():
    verdict, _ = await _check(
        {"issue_key": "HAPPR-12"},
        lambda request, body: _json(_with_changelog("In Progress", HISTORIES)),
    )
    assert verdict.state is ApprovalVerdictState.PENDING
    assert verdict.detail == "HAPPR-12 is In Progress"
    assert verdict.actor is None and verdict.decided_at is None
    assert verdict.ref is not None and verdict.ref.ref == "HAPPR-12"


async def test_a_decision_node_takes_the_option_its_status_names():
    approval = {
        "id": "d1",
        "kind": "decision",
        "options": [{"id": "go", "label": "Go"}, {"id": "later", "label": "Later"}],
    }
    config = {
        "issue_key": "HAPPR-12",
        "option_statuses": {"Approved": "go", "Postponed": "later"},
        "_approval": approval,
    }
    verdict, _ = await _check(
        config,
        lambda request, body: _json(
            _with_changelog(
                "postponed", [_history("Ada", "2026-12-11T05:00:00.000+0000", "Postponed")]
            )
        ),
    )
    assert verdict.state is ApprovalVerdictState.DECIDED
    assert verdict.option == "later"
    assert verdict.actor == "Ada"


async def test_a_decision_node_never_rejects():
    """The platform answers a decision only with an option: a rejection would be refused."""
    approval = {"id": "d1", "kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    config = {"issue_key": "HAPPR-12", "option_statuses": {"Approved": "go"}, "_approval": approval}
    verdict, _ = await _check(config, lambda request, body: _json(_with_changelog("Rejected", [])))
    assert verdict.state is ApprovalVerdictState.PENDING
    assert verdict.detail == "HAPPR-12 is Rejected"

    mapped = {**config, "option_statuses": {"Approved": "go", "Rejected": "stop"}}
    assert JiraApprovalProvider().validate_config({**_config(), **mapped}) == []
    verdict, _ = await _check(
        mapped,
        lambda request, body: _json(
            _with_changelog(
                "Rejected", [_history("Bob", "2026-12-11T04:00:00.000+0100", "Rejected")]
            )
        ),
    )
    assert verdict.state is ApprovalVerdictState.DECIDED
    assert verdict.option == "stop"


async def test_a_decision_option_the_node_does_not_have_is_a_permanent_error():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {
                "issue_key": "HAPPR-12",
                "option_statuses": {"Approved": "nope"},
                "_approval": {"id": "d1", "kind": "decision", "options": [{"id": "go"}]},
            },
            lambda request, body: _json(_issue()),
        )
    assert caught.value.permanent is True
    assert "nope" in str(caught.value)


async def test_the_actor_comes_from_older_changelog_pages_newest_first():
    """The issue carries the newest entries; older pages are read back from there."""
    asked: list[tuple[str, str]] = []

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path.endswith("/changelog"):
            params = request.url.params
            asked.append((params["startAt"], params["maxResults"]))
            found = params["startAt"] == "48"
            return _json({"values": HISTORIES if found else HISTORIES[1:3], "total": 250})
        return _json(_with_changelog("Approved", HISTORIES[1:3], total=250))

    verdict, jira = await _check({"issue_key": "HAPPR-12"}, respond)
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor == "Grace Hopper"
    assert asked == [("148", "100"), ("48", "100")]
    assert jira.calls[-1] == "GET /rest/api/3/issue/HAPPR-12/changelog"


async def test_the_changelog_search_stops_at_its_page_limit():
    asked: list[str] = []

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path.endswith("/changelog"):
            asked.append(request.url.params["startAt"])
            return _json({"values": HISTORIES[1:3], "total": 100_000})
        return _json(_with_changelog("Approved", HISTORIES[1:3], total=100_000))

    verdict, _ = await _check({"issue_key": "HAPPR-12"}, respond)
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor is None
    assert len(asked) == MAX_CHANGELOG_PAGES


def test_latest_change_picks_the_newest_change_to_the_status():
    actor, when = latest_change(list(reversed(HISTORIES)), "approved")
    assert actor == "Grace Hopper"
    assert when is not None and when.minute == 26
    assert latest_change(HISTORIES, "Done") == (None, None)


@pytest.mark.parametrize(
    ("status", "permanent", "fragment"),
    [
        (404, True, "not found, or the account has no access"),
        (401, True, "did not accept the credentials"),
        (403, True, "may not do this"),
        (429, False, "rate limiting"),
        (503, False, "HTTP 503"),
    ],
)
async def test_check_errors_are_classified(status, permanent, fragment):
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {"issue_key": "HAPPR-12"},
            lambda request, body: _json({"errorMessages": [f"echo {TOKEN}"]}, status),
        )
    assert caught.value.permanent is permanent
    assert fragment in str(caught.value)
    assert TOKEN not in str(caught.value)


async def test_a_network_failure_is_transient():
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"issue_key": "HAPPR-12"}, respond)
    assert caught.value.permanent is False


async def test_an_egress_refusal_is_permanent():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {"issue_key": "HAPPR-12"},
            lambda request, body: _json(_issue()),
            services=FakeServices(deny={"acme.jira.example.test"}),
        )
    assert caught.value.permanent is True
    assert "egress policy" in str(caught.value)


async def test_a_token_jira_echoes_never_reaches_the_verdict():
    issue = _with_changelog(
        "Approved", [_history(TOKEN, "2026-12-11T03:26:03.600+0100", "Approved")]
    )
    verdict, _ = await _check({"issue_key": "HAPPR-12"}, lambda request, body: _json(issue))
    assert verdict.actor == "[redacted]"


async def test_invalid_settings_are_a_permanent_error_without_a_request():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"issue_key": "not a key"}, lambda request, body: _json(_issue()))
    assert caught.value.permanent is True
    assert "'issue_key' must be an issue key" in str(caught.value)


def test_provider_validation_ignores_the_hosts_keys_and_accepts_templates():
    provider = JiraApprovalProvider()
    config = {
        **_config(issue_key="{{ steps.ticket.output.key }}"),
        "_approval": {"id": "a1", "kind": "approval"},
    }
    assert provider.validate_config(config) == []
    errors = provider.validate_config(
        {**_config(issue_key="HAPPR-1"), "approve_statuses": ["Done"], "reject_statuses": ["done"]}
    )
    assert errors == ["done is in both approve_statuses and reject_statuses"]
    assert provider.validate_config({"url": JIRA})  # api_token and issue_key missing


def test_provider_validation_checks_a_decision_nodes_option_map():
    """At commit, a map that picks no option, or a deleted one, is refused, not left to time out."""
    provider = JiraApprovalProvider()
    approval = {
        "id": "d1",
        "kind": "decision",
        "options": [{"id": "go", "label": "Go"}, {"id": "stop", "label": "Stop"}],
    }
    good = {
        **_config(issue_key="HAPPR-1"),
        "option_statuses": {"Ready for Change": "go"},
        "_approval": approval,
    }
    assert provider.validate_config(good) == []
    assert provider.validate_config({**_config(issue_key="HAPPR-1"), "_approval": approval}) == [
        "a decision node needs option_statuses: which status picks which option"
    ]
    assert provider.validate_config(
        {**good, "option_statuses": {"Approved": "go", "Rejected": "gone"}}
    ) == ["option_statuses names options the decision does not have: gone (it has go, stop)"]
    # An approval node, or a host that sends no options, has no option map to check.
    assert provider.validate_config(_config(issue_key="HAPPR-1")) == []
    assert (
        provider.validate_config(
            {**_config(issue_key="HAPPR-1"), "_approval": {"id": "a1", "kind": "approval"}}
        )
        == []
    )


async def test_a_templated_option_id_waits_for_rendering_before_it_is_checked():
    """At commit a template may still render to a real option; after rendering it may not."""
    provider = JiraApprovalProvider()
    approval = {"id": "d1", "kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    templated = {
        **_config(issue_key="HAPPR-1"),
        "option_statuses": {"Approved": "{{ inputs.approved_option }}", "Rejected": "gone"},
        "_approval": approval,
    }
    # The template is let through; the plain unknown option next to it is still refused.
    assert provider.validate_config(templated) == [
        "option_statuses names options the decision does not have: gone (it has go, stop)"
    ]
    assert provider.validate_config({**templated, "option_statuses": {"Approved": "{{ x }}"}}) == []
    # A template that reaches check() unrendered is not an option the node has.
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {
                "issue_key": "HAPPR-12",
                "option_statuses": {"Approved": "{{ inputs.approved_option }}"},
                "_approval": approval,
            },
            lambda request, body: _json(_issue()),
        )
    assert caught.value.permanent is True
    assert "inputs.approved_option" in str(caught.value)


# --- secrets --------------------------------------------------------------------------------


async def test_a_token_jira_echoes_is_scrubbed_from_the_step():
    issue = _issue(status="Approved", summary=f"token {TOKEN}")
    jira = Jira(lambda request, body: _json(issue))
    result = await _run(GetIssueHandler, jira, _config(issue_key="HAPPR-12"))
    assert result.success, result.error
    assert TOKEN not in _everything(result)
    assert result.output["summary"] == "token [redacted]"


async def test_an_unresolvable_token_reference_fails_without_a_request():
    jira = Jira(lambda request, body: _json(_issue()))
    result = await _run(
        GetIssueHandler, jira, _config(issue_key="HAPPR-12", api_token="vault://missing/token")
    )
    assert result.success is False
    assert "api_token resolved to an empty value" in (result.error or "")
    assert jira.requests == []
