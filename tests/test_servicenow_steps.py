# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Behaviour of the ServiceNow steps and approval provider (hegemony-steps-servicenow).

ServiceNow is a function behind an httpx mock transport, and host names
resolve through a fake resolver, so the destination checks of
``http.request``'s client run for real without touching the network. The
answers have the shapes a live instance gives (Table API, display values
``all``).
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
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
from hegemony_steps_servicenow import (
    ALL_HANDLERS,
    approval as approval_module,
    register,
    wait as wait_module,
)
from hegemony_steps_servicenow.approval import ServiceNowApprovalProvider, newest_decided
from hegemony_steps_servicenow.client import (
    MAX_FAILURE_EVIDENCE,
    change_ref_error,
    query_value,
    sn_time_text,
)
from hegemony_steps_servicenow.comment import CommentHandler
from hegemony_steps_servicenow.create import CreateChangeHandler, correlation_marker
from hegemony_steps_servicenow.get import GetChangeHandler
from hegemony_steps_servicenow.update import UpdateChangeHandler
from hegemony_steps_servicenow.wait import WaitChangeHandler

PASSWORD_REF = "vault://orgs/acme/secrets/servicenow/password"
PASSWORD = "invented-servicenow-password-for-tests"
USER = "hegemony.integration"
SN = "https://acme.servicenow.example.test"
BASIC = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
SYS_ID = "37ee202ec3c993102374f3ddd40131c3"
TABLE = "/api/now/table/change_request"
APPROVERS = "/api/now/table/sysapproval_approver"
STATES = {
    "-5": "New",
    "-4": "Assess",
    "-3": "Authorize",
    "-2": "Scheduled",
    "-1": "Implement",
    "0": "Review",
    "3": "Closed",
    "4": "Canceled",
}
APPROVALS = {
    "not requested": "Not Yet Requested",
    "requested": "Requested",
    "approved": "Approved",
    "rejected": "Rejected",
}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    async def resolve(host: str, port: int) -> list[str]:
        if host == "acme.servicenow.example.test":
            return ["192.0.2.30"]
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
    def __init__(self, secret: str = PASSWORD, deny: set[str] | None = None) -> None:
        self.secret = secret
        self.deny = deny or set()

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        return self.secret if ref == "{{ secret('" + PASSWORD_REF + "') }}" else ""

    async def enforce_egress(
        self, host: str, port: int | None = None, *, proto: str | None = None, kind: str = ""
    ) -> None:
        if host in self.deny:
            raise PermissionError(f"{kind} to {host}:{port} refused by the flow egress policy")


class Instance:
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


def _error(status: int, message: str, detail: str = "") -> httpx.Response:
    return _json({"error": {"message": message, "detail": detail}, "status": "failure"}, status)


def _field(value: str, display: str | None = None) -> dict[str, str]:
    return {"value": value, "display_value": value if display is None else display}


def _change(
    state: str = "-4",
    approval: str = "requested",
    *,
    number: str = "CHG0030001",
    sys_id: str = SYS_ID,
    **fields: Any,
) -> dict[str, Any]:
    """A change request as the Table API answers with sysparm_display_value=all."""
    record = {
        "number": _field(number),
        "sys_id": _field(sys_id),
        "state": _field(state, STATES.get(state, state)),
        "approval": _field(approval, APPROVALS.get(approval, approval)),
        "short_description": _field("[hegemony-test] Upgrade core-1"),
        "type": _field("normal", "Normal"),
        "assignment_group": _field("287ebd7da9fe198100f92cc8d1d2154e", "Network"),
    }
    record.update(fields)
    return record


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
    return {"url": SN, "username": USER, "password": PASSWORD_REF, **fields}


async def _run(handler_class: type, instance: Instance, config: dict[str, Any], **ctx: Any):
    handler = handler_class(transport=httpx.MockTransport(instance))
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


def _by_number(*records: dict[str, Any]) -> Callable[[httpx.Request, Any], httpx.Response]:
    """Answers a read by number (a query) or by sys_id with ``records[0]``."""

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path == TABLE:
            return _json({"result": list(records)})
        return _json({"result": records[0]})

    return respond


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
        "servicenow.change.create",
        "servicenow.change.comment",
        "servicenow.change.update",
        "servicenow.change.get",
        "servicenow.change.wait",
    ]
    for cls in registered:
        assert cls.category == "ServiceNow"
        assert cls.raw_config_keys == frozenset({"password", "ca_bundle"})
        assert cls.targeting.roles is False and cls.targeting.ips is False
    assert WaitChangeHandler.run_timeout_field == "max_wait_seconds"

    registered.clear()
    approval_module.register(_Registry())
    assert registered == [ServiceNowApprovalProvider]
    assert issubclass(ServiceNowApprovalProvider, BaseApprovalProvider)
    assert ServiceNowApprovalProvider.provider_id == "servicenow"
    assert ServiceNowApprovalProvider.supports_options is True
    assert ServiceNowApprovalProvider.secret_fields == frozenset({"password", "ca_bundle"})
    assert ServiceNowApprovalProvider.default_poll_interval_seconds == 60
    assert ServiceNowApprovalProvider.min_poll_interval_seconds == 15


def test_every_handler_has_a_valid_docs_page_and_the_readme_names_it():
    bundle = load_docs_bundle("hegemony_steps_servicenow")
    assert set(bundle) == {cls.handler_id for cls in ALL_HANDLERS}
    for doc_id, text in bundle.items():
        assert check_page(doc_id, text) == []
    readme = (
        Path(__file__).resolve().parents[1] / "plugins" / "steps_servicenow" / "README.md"
    ).read_text()
    for cls in ALL_HANDLERS:
        assert f"`{cls.handler_id}`" in readme
    assert "hegemony.approval_providers" in readme


# --- Identifiers and queries ------------------------------------------------------


@pytest.mark.parametrize("value", ["CHG0030001", "chg0030001", SYS_ID, SYS_ID.upper()])
def test_a_change_is_a_number_or_a_sys_id(value):
    assert change_ref_error("change", value, allow_templates=False) is None


@pytest.mark.parametrize(
    "value",
    [
        "CHG0030001^ORnumberISNOTEMPTY",
        "CHG0030001\nnumber=CHG0000001",
        "CHG0030001^",
    ],
)
def test_a_change_that_would_extend_the_query_is_refused(value):
    error = change_ref_error("change", value, allow_templates=False)
    assert error is not None and "^ or a line break" in error


@pytest.mark.parametrize("value", ["number=CHG1", "CHG 1", "0030001", "abc", ""])
def test_a_change_of_another_shape_is_refused(value):
    assert change_ref_error("change", value, allow_templates=False) is not None


def test_a_templated_change_waits_for_rendering():
    assert change_ref_error("change", "{{ steps.c.output.number }}", allow_templates=True) is None
    assert change_ref_error("change", "{{ steps.c.output.number }}", allow_templates=False)


@pytest.mark.parametrize("value", ["a^b", "a\nb", "a=b", ""])
def test_query_value_refuses_what_would_change_the_query(value):
    with pytest.raises(ValueError):
        query_value(value)
    assert query_value("CHG0030001") == "CHG0030001"


async def test_a_query_injection_never_reaches_the_instance():
    instance = Instance(_by_number(_change()))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001^ORnumberISNOTEMPTY"))
    assert result.success is False
    assert "^ or a line break" in (result.error or "")
    assert instance.requests == []


def test_times_are_sent_in_utc():
    assert sn_time_text("2026-12-20 01:00:00") == "2026-12-20 01:00:00"
    assert sn_time_text("2026-12-20T02:00:00+01:00") == "2026-12-20 01:00:00"
    with pytest.raises(ValueError, match="is not a time"):
        sn_time_text("tomorrow")


# --- reads -------------------------------------------------------------------------


async def test_a_number_is_read_with_a_query_and_display_values():
    instance = Instance(_by_number(_change()))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001"))
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}"]
    params = instance.requests[0].url.params
    assert params["sysparm_query"] == "number=CHG0030001"
    assert params["sysparm_display_value"] == "all"
    assert params["sysparm_limit"] == "2"
    assert instance.requests[0].headers["authorization"] == BASIC


async def test_a_sys_id_is_read_directly():
    instance = Instance(_by_number(_change()))
    result = await _run(GetChangeHandler, instance, _config(change=SYS_ID.upper()))
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}/{SYS_ID}"]
    assert "sysparm_query" not in instance.requests[0].url.params


async def test_records_a_query_did_not_ask_for_are_never_used():
    """ServiceNow answers a query it cannot apply with every record."""
    other = _change(number="CHG0000024", sys_id="1766f1de47410200e90d87e8dee490f6")
    instance = Instance(_by_number(other))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001"))
    assert result.success is False
    assert "holds other records" in (result.error or "")


async def test_a_number_two_changes_share_asks_for_the_sys_id():
    """Imported or demo records can reuse a number: neither is picked."""
    twin = _change(sys_id="ef75a3b1b7917210693cfeb0be11a9ce", state="3", approval="approved")
    instance = Instance(_by_number(_change(), twin))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001"))
    assert result.success is False
    assert "More than one ServiceNow change request has the number CHG0030001" in (
        result.error or ""
    )
    assert "sys_id" in (result.error or "")


async def test_a_number_nobody_has_is_not_found():
    instance = Instance(lambda request, body: _json({"result": []}))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0099999"))
    assert result.success is False
    assert result.error == (
        "ServiceNow has no change request CHG0099999, or the account cannot read it"
    )


async def test_a_busy_instance_is_read_again_after_retry_after(no_waiting):
    answers = [_json({}, 429, **{"Retry-After": "3"}), _json({"result": [_change()]})]
    instance = Instance(lambda request, body: answers.pop(0))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001"))
    assert result.success, result.error
    assert len(instance.requests) == 2
    assert no_waiting == [3.0]


# --- servicenow.change.create ---------------------------------------------------------


def _create_instance(
    found: list[dict[str, Any]], create_status: int = 201, *, keeps_marker: bool = True
) -> Instance:
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.method == "GET" and request.url.path == TABLE:
            return _json({"result": found})
        if request.method == "POST" and request.url.path == TABLE:
            if create_status != 201:
                return _error(create_status, "Operation Failed", "Data Policy Exception")
            # A business rule may clear the marker; the answer shows what was stored.
            marker = body.get("correlation_id", "") if keeps_marker else ""
            result = {"number": "CHG0030002", "sys_id": SYS_ID, "correlation_id": marker}
            return _json({"result": result}, 201)
        return _error(500, "unexpected")

    return Instance(respond)


async def test_create_searches_its_marker_then_creates_the_change():
    instance = _create_instance([])
    config = _config(
        short_description="[hegemony-test] Upgrade core-1",
        description="Why: firmware",
        type="emergency",
        assignment_group="Network",
        cmdb_ci="core-1",
        start_date="2026-12-20T02:00:00+01:00",
        end_date="2026-12-20 03:00:00",
        fields={"risk": "3"},
    )
    result = await _run(CreateChangeHandler, instance, config)
    assert result.success, result.error
    marker = correlation_marker("run-1", "sr-1")
    assert marker.startswith("hegemony-") and len(marker) == len("hegemony-") + 16
    assert instance.calls == [f"GET {TABLE}", f"POST {TABLE}"]
    assert instance.requests[0].url.params["sysparm_query"] == (
        f"correlation_id={marker}^ORDERBYsys_created_on"
    )
    assert instance.bodies[1] == {
        "risk": "3",
        "short_description": "[hegemony-test] Upgrade core-1",
        "description": "Why: firmware",
        "type": "emergency",
        "assignment_group": "Network",
        "cmdb_ci": "core-1",
        "start_date": "2026-12-20 01:00:00",
        "end_date": "2026-12-20 03:00:00",
        "correlation_id": marker,
        "correlation_display": "Hegemony",
    }
    assert result.output == {
        "number": "CHG0030002",
        "sys_id": SYS_ID,
        "url": f"{SN}/change_request.do?sys_id={SYS_ID}",
        "reused": False,
        "correlation_id": marker,
    }
    assert {field.name for field in CreateChangeHandler.output_fields} == set(result.output)
    assert PASSWORD not in _everything(result)


async def test_create_reuses_the_change_its_marker_finds():
    marker = correlation_marker("run-1", "sr-1")
    instance = _create_instance(
        [{"number": "CHG0030001", "sys_id": SYS_ID, "correlation_id": marker}]
    )
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"), attempt=2)
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}"]
    assert result.output["number"] == "CHG0030001"
    assert result.output["reused"] is True


async def test_create_creates_nothing_when_the_search_lists_records_without_its_marker():
    """A query ServiceNow could not apply lists every record: none of them is ours."""
    instance = _create_instance([{"number": "CHG0000024", "sys_id": SYS_ID, "correlation_id": ""}])
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"))
    assert result.success is False
    assert instance.calls == [f"GET {TABLE}"]
    assert "only records with the step's marker" in (result.error or "")


@pytest.mark.parametrize("answer", [{}, {"result": None}, "<html>Instance hibernating</html>"])
async def test_create_creates_nothing_when_the_search_answer_is_not_a_result(answer):
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if isinstance(answer, str):
            return httpx.Response(200, text=answer, headers={"content-type": "text/html"})
        return _json(answer)

    instance = Instance(respond)
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"))
    assert result.success is False
    assert instance.calls == [f"GET {TABLE}"]


async def test_create_creates_nothing_when_the_search_fails():
    instance = Instance(lambda request, body: _error(403, "Insufficient rights"))
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"))
    assert result.success is False
    assert instance.calls == [f"GET {TABLE}"]
    assert "could not search ServiceNow" in (result.error or "")
    assert "Insufficient rights" in (result.error or "")


async def test_create_reports_servicenows_refusal():
    instance = _create_instance([], create_status=403)
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"))
    assert result.success is False
    assert result.error == (
        "the ServiceNow account may not do this, or a business rule refused it (HTTP 403): "
        "Operation Failed: Data Policy Exception"
    )
    assert instance.calls == [f"GET {TABLE}", f"POST {TABLE}"]  # a write is never retried


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"short_description": "two\nlines"}, "'short_description' must be one line"),
        ({"short_description": "x" * 161}, "longer than 160 characters"),
        ({"start_date": "next week"}, "'start_date'"),
        ({"fields": {"correlation_id": "x"}}, "'fields' must not set correlation_id"),
        ({"fields": {"Bad Name": "x"}}, "'fields' item 1 must be a field name"),
        ({"fields": {" risk ": "3"}}, "'fields' item 1 must be a field name"),
        ({"fields": {"risk\n": "3"}}, "'fields' item 1 must be a field name"),
        (
            {"start_date": "0001-01-01T00:00:00+01:00"},
            "'start_date': '0001-01-01T00:00:00+01:00' is out of range",
        ),
        ({"fields": {"risk": {"value": "3"}}}, "'fields.risk' must be text"),
        ({"username": ""}, "'username' is required for basic authentication"),
        ({"url": "http://acme.servicenow.example.test"}, "needs an https:// instance URL"),
        ({"url": f"{SN}/api/now/table"}, "without /api"),
    ],
)
async def test_create_refuses_invalid_settings(fields, message):
    instance = _create_instance([])
    config = {**_config(short_description="x"), **fields}
    result = await _run(CreateChangeHandler, instance, config)
    assert result.success is False
    assert message in (result.error or "")
    assert instance.requests == []


async def test_create_fails_when_servicenow_does_not_keep_its_marker():
    """A retry could not find the change, so the step stops and names the change it made."""
    instance = _create_instance([], keeps_marker=False)
    result = await _run(CreateChangeHandler, instance, _config(short_description="x"))
    assert result.success is False
    assert "created CHG0030002, but ServiceNow did not keep its Correlation ID" in (
        result.error or ""
    )
    assert result.output["number"] == "CHG0030002"


def test_saved_templates_pass_validation():
    errors = CreateChangeHandler().validate_config(
        _config(short_description="{{ inputs.title }}", start_date="{{ inputs.start }}")
    )
    assert errors == []


async def test_bearer_sends_an_oauth_token():
    instance = _create_instance([])
    config = {**_config(short_description="x"), "auth_type": "bearer", "username": ""}
    result = await _run(CreateChangeHandler, instance, config)
    assert result.success, result.error
    assert instance.requests[0].headers["authorization"] == f"Bearer {PASSWORD}"


# --- servicenow.change.comment -----------------------------------------------------------


def _patch_instance(
    record: dict[str, Any], patch: Callable[[Any], httpx.Response] | None = None
) -> Instance:
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.method == "PATCH":
            if patch is not None:
                return patch(body)
            return _json({"result": {**record, "number": "CHG0030001", "sys_id": SYS_ID}})
        return _by_number(record)(request, body)

    return Instance(respond)


@pytest.mark.parametrize("journal", ["work_notes", "comments"])
async def test_comment_writes_the_chosen_journal_field(journal):
    instance = _patch_instance(_change())
    result = await _run(
        CommentHandler,
        instance,
        _config(change="CHG0030001", comment="Run finished.", journal_field=journal),
    )
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}", f"PATCH {TABLE}/{SYS_ID}"]
    assert instance.bodies[1] == {journal: "Run finished."}
    assert result.output == {
        "number": "CHG0030001",
        "sys_id": SYS_ID,
        "journal_field": journal,
        "url": f"{SN}/change_request.do?sys_id={SYS_ID}",
    }
    assert {field.name for field in CommentHandler.output_fields} == set(result.output)


async def test_comment_fails_when_servicenow_does_not_confirm_the_write():
    instance = _patch_instance(_change(), patch=lambda body: _json({"result": {}}))
    result = await _run(
        CommentHandler, instance, _config(change="CHG0030001", comment="Run finished.")
    )
    assert result.success is False
    assert "could not be confirmed" in (result.error or "")
    assert instance.calls == [f"GET {TABLE}", f"PATCH {TABLE}/{SYS_ID}"]


async def test_comment_needs_a_comment_and_a_change():
    instance = _patch_instance(_change())
    result = await _run(CommentHandler, instance, _config(change="not a change", comment=""))
    assert result.success is False
    assert "'change' must be a change number" in (result.error or "")
    assert "'comment' is required" in (result.error or "")
    assert instance.requests == []


async def test_comment_on_a_missing_change_writes_nothing():
    instance = Instance(lambda request, body: _json({"result": []}))
    result = await _run(CommentHandler, instance, _config(change="CHG0099999", comment="x"))
    assert result.success is False
    assert instance.calls == [f"GET {TABLE}"]
    assert "no change request CHG0099999" in (result.error or "")


# --- servicenow.change.update --------------------------------------------------------------


def _state_patch(new_state: str | None) -> Callable[[Any], httpx.Response]:
    """A PATCH answer: the change in ``new_state`` (None: the state stays Assess)."""

    def patch(body: Any) -> httpx.Response:
        state = new_state if new_state is not None and "state" in body else "-4"
        return _json({"result": _change(state=state)})

    return patch


@pytest.mark.parametrize(
    ("wanted", "display_mode"), [("Authorize", "true"), (" Authorize ", "true"), ("-3", "false")]
)
async def test_update_moves_the_state_by_name_or_value(wanted, display_mode):
    instance = _patch_instance(_change(state="-4"), _state_patch("-3"))
    result = await _run(UpdateChangeHandler, instance, _config(change="CHG0030001", state=wanted))
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}", f"PATCH {TABLE}/{SYS_ID}"]
    assert instance.bodies[1] == {"state": wanted.strip()}
    assert instance.requests[1].url.params["sysparm_input_display_value"] == display_mode
    assert result.output == {
        "number": "CHG0030001",
        "sys_id": SYS_ID,
        "state": "Authorize",
        "state_value": "-3",
        "previous_state": "Assess",
        "changed": True,
        "updated_fields": [],
        "url": f"{SN}/change_request.do?sys_id={SYS_ID}",
    }
    assert {field.name for field in UpdateChangeHandler.output_fields} == set(result.output)


async def test_update_writes_other_fields_before_the_state():
    instance = _patch_instance(_change(state="-1"), _state_patch("0"))
    result = await _run(
        UpdateChangeHandler,
        instance,
        _config(change=SYS_ID, state="Review", fields={"close_notes": "Done"}),
    )
    assert result.success, result.error
    assert instance.bodies[1:] == [{"close_notes": "Done"}, {"state": "Review"}]
    assert "sysparm_input_display_value" not in instance.requests[1].url.params
    assert result.output["updated_fields"] == ["close_notes"]
    assert result.output["state"] == "Review"


async def test_a_change_already_in_the_state_is_left_alone():
    instance = _patch_instance(_change(state="-1"))
    result = await _run(
        UpdateChangeHandler, instance, _config(change="CHG0030001", state="implement")
    )
    assert result.success, result.error
    assert instance.calls == [f"GET {TABLE}"]
    assert result.output["changed"] is False
    assert result.output["state"] == "Implement"


async def test_a_state_servicenow_did_not_take_fails_the_step():
    """ServiceNow answers 200 to a state name it does not know, and keeps the old state."""
    instance = _patch_instance(_change(state="-4"), _state_patch(None))
    result = await _run(UpdateChangeHandler, instance, _config(change="CHG0030001", state="Bogus"))
    assert result.success is False
    assert result.error == (
        "ServiceNow left CHG0030001 in state 'Assess' instead of 'Bogus': the change has no "
        "state of that name (ServiceNow matches the case) or value, or its change model does "
        "not allow the move from 'Assess'"
    )
    assert result.output["changed"] is False


async def test_a_move_the_change_model_refuses_reports_the_business_rule():
    detail = (
        "Operation against file 'change_request' was aborted by Business Rule 'Change Model: "
        "Check State Transition'"
    )
    instance = _patch_instance(
        _change(state="-4"), lambda body: _error(403, "Operation Failed", detail)
    )
    result = await _run(
        UpdateChangeHandler, instance, _config(change="CHG0030001", state="Implement")
    )
    assert result.success is False
    assert "business rule refused it (HTTP 403)" in (result.error or "")
    assert "Check State Transition" in (result.error or "")
    assert len(instance.requests) == 2  # the write is not retried


def test_update_needs_something_to_change():
    errors = UpdateChangeHandler().validate_config(_config(change="CHG0030001"))
    assert errors == ["set 'state', 'fields' or both: the step has nothing to change"]
    errors = UpdateChangeHandler().validate_config(
        _config(change="CHG0030001", fields={"state": "-1"})
    )
    assert errors == ["'fields' must not set state: each has its own setting"]


# --- servicenow.change.get --------------------------------------------------------------------


async def test_get_reads_the_change_and_its_chosen_fields():
    instance = Instance(
        _by_number(_change(state="-2", approval="approved", risk=_field("3", "Low")))
    )
    result = await _run(
        GetChangeHandler,
        instance,
        _config(
            change="CHG0030001",
            fields=["risk"],
            require_state=["scheduled"],
            require_approval=["Approved"],
        ),
    )
    assert result.success, result.error
    assert instance.requests[0].url.params["sysparm_fields"] == (
        "number,sys_id,short_description,state,approval,type,assignment_group,risk"
    )
    assert result.output == {
        "number": "CHG0030001",
        "sys_id": SYS_ID,
        "state": "Scheduled",
        "state_value": "-2",
        "approval": "approved",
        "short_description": "[hegemony-test] Upgrade core-1",
        "type": "normal",
        "assignment_group": "Network",
        "fields": {"risk": {"value": "3", "display_value": "Low"}},
        "url": f"{SN}/change_request.do?sys_id={SYS_ID}",
    }
    assert {field.name for field in GetChangeHandler.output_fields} == set(result.output)


async def test_get_fails_when_the_change_is_not_as_required():
    instance = Instance(_by_number(_change(state="-4", approval="requested")))
    result = await _run(
        GetChangeHandler,
        instance,
        _config(
            change="CHG0030001", require_state=["-2", "Implement"], require_approval=["approved"]
        ),
    )
    assert result.success is False
    assert result.error == (
        "CHG0030001 is in state 'Assess'; the step requires '-2' or 'Implement'; "
        "CHG0030001 has approval 'requested'; the step requires 'approved'"
    )
    assert result.output["state"] == "Assess"


async def test_get_fails_when_the_fields_asked_for_are_too_large():
    big = _field("x" * 24_000)
    instance = Instance(_by_number(_change(f1=big, f2=big, f3=big)))
    result = await _run(
        GetChangeHandler, instance, _config(change="CHG0030001", fields=["f1", "f2", "f3"])
    )
    assert result.success is False
    assert "ask for fewer fields" in (result.error or "")
    assert result.output["fields"] is None


async def test_get_counts_the_whole_output_against_the_limit():
    """The chosen fields fit alone, but not with the change's own details."""
    instance = Instance(
        _by_number(_change(short_description=_field("y" * 30_000), f1=_field("x" * 18_000)))
    )
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001", fields=["f1"]))
    assert result.success is False
    assert "ask for fewer fields" in (result.error or "")


async def test_get_of_a_missing_sys_id_fails_with_servicenows_message():
    instance = Instance(
        lambda request, body: _error(
            404, "No Record found", "Record doesn't exist or ACL restricts the record retrieval"
        )
    )
    result = await _run(GetChangeHandler, instance, _config(change=SYS_ID))
    assert result.success is False
    assert result.error == (
        "ServiceNow has no such record, or the account cannot read it (HTTP 404): No Record "
        "found: Record doesn't exist or ACL restricts the record retrieval"
    )
    assert len(instance.requests) == 1  # a 404 is not retried


# --- servicenow.change.wait ----------------------------------------------------------------------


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


def _answers(*answers: Any) -> Instance:
    """Answers each read with the next (state, approval) (a number is an HTTP error)."""
    queue = list(answers)

    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, int):
            return _error(answer, f"error {answer}")
        state, approval = answer
        return _json({"result": [_change(state=state, approval=approval)]})

    return Instance(respond)


def _progress_ctx() -> tuple[dict[str, Any], list[str]]:
    messages: list[str] = []

    async def emit(message: str, device_id: Any, attrs: Any) -> bool:
        messages.append(message)
        return True

    return {"_emit_progress": emit}, messages


async def test_wait_polls_until_an_until_approval(clock):
    instance = _answers(
        ("-5", "not requested"), ("-4", "requested"), ("-4", "requested"), ("-3", "approved")
    )
    extra, messages = _progress_ctx()
    result = await _run(
        WaitChangeHandler,
        instance,
        _config(change="CHG0030001", until_approvals=["Approved"], poll_interval_seconds=30),
        **extra,
    )
    assert result.success, result.error
    assert len(instance.requests) == 4
    assert clock.slept == [30, 30, 30]
    assert result.output == {
        "number": "CHG0030001",
        "sys_id": SYS_ID,
        "state": "Authorize",
        "state_value": "-3",
        "approval": "approved",
        "waited_seconds": 90,
        "url": f"{SN}/change_request.do?sys_id={SYS_ID}",
    }
    assert {field.name for field in WaitChangeHandler.output_fields} == set(result.output)
    assert messages == [
        "CHG0030001 is New (approval not requested)",
        "CHG0030001 is Assess (approval requested)",
        "CHG0030001 is Authorize (approval approved)",
    ]


async def test_wait_ends_on_an_until_state_by_value(clock):
    instance = _answers(("-3", "approved"), ("-2", "approved"))
    result = await _run(
        WaitChangeHandler, instance, _config(change="CHG0030001", until_states=["-2"])
    )
    assert result.success, result.error
    assert result.output["state"] == "Scheduled"


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (("4", "requested"), "CHG0030001 reached state 'Canceled', one of Fail States"),
        (("-4", "rejected"), "CHG0030001 reached approval 'rejected', one of Fail Approvals"),
    ],
)
async def test_wait_fails_early_on_a_fail_state_or_approval(clock, answer, message):
    instance = _answers(("-4", "requested"), answer)
    result = await _run(
        WaitChangeHandler,
        instance,
        _config(
            change="CHG0030001",
            until_states=["Scheduled"],
            fail_states=["canceled"],
            fail_approvals=["rejected"],
        ),
    )
    assert result.success is False
    assert result.error == message
    assert len(instance.requests) == 2


@pytest.mark.parametrize(
    ("answer", "settings", "message"),
    [
        (
            ("4", "approved"),
            {"until_approvals": ["approved"], "fail_states": ["Canceled"]},
            "CHG0030001 reached state 'Canceled', one of Fail States",
        ),
        (
            ("-2", "rejected"),
            {"until_states": ["Scheduled"], "fail_approvals": ["rejected"]},
            "CHG0030001 reached approval 'rejected', one of Fail Approvals",
        ),
    ],
)
async def test_wait_fails_when_one_field_succeeds_and_the_other_fails(
    clock, answer, settings, message
):
    """A cancelled change whose approval still reads approved is not a success."""
    instance = _answers(answer)
    result = await _run(WaitChangeHandler, instance, _config(change="CHG0030001", **settings))
    assert result.success is False
    assert result.error == message


async def test_wait_does_not_count_a_read_that_ends_after_max_wait(clock):
    def slow(request: httpx.Request, body: Any) -> httpx.Response:
        clock.now += 4000  # longer than Max Wait (3600 s)
        return _json({"result": [_change(state="-2", approval="approved")]})

    result = await _run(
        WaitChangeHandler, Instance(slow), _config(change="CHG0030001", until_states=["Scheduled"])
    )
    assert result.success is False
    assert "did not reach Scheduled" in (result.error or "")


async def test_wait_bounds_each_read_by_the_time_max_wait_has_left(clock, monkeypatch):
    budgets: list[float] = []

    async def hangs(read: Any, timeout: float) -> Any:
        read.close()  # never awaited: the read outlasts the budget
        budgets.append(timeout)
        raise TimeoutError

    monkeypatch.setattr(
        wait_module, "asyncio", SimpleNamespace(wait_for=hangs, sleep=asyncio.sleep)
    )
    result = await _run(
        WaitChangeHandler,
        _answers(("-2", "approved")),
        _config(change="CHG0030001", until_states=["-2"], max_wait_seconds=300),
    )
    assert budgets == [300]
    assert result.success is False
    assert "did not reach -2 within 300 s" in (result.error or "")


async def test_wait_times_out_with_the_last_state(clock):
    instance = _answers(("-4", "requested"))
    result = await _run(
        WaitChangeHandler,
        instance,
        _config(
            change="CHG0030001",
            until_approvals=["approved"],
            poll_interval_seconds=60,
            max_wait_seconds=300,
        ),
    )
    assert result.success is False
    assert result.error == (
        "CHG0030001 did not reach approved within 300 s (last state: Assess, approval: requested)"
    )
    assert len(instance.requests) == 5
    assert result.output["waited_seconds"] == 300


async def test_wait_reads_again_after_a_transient_error(clock):
    instance = _answers(503, 429, ("-3", "approved"))
    extra, messages = _progress_ctx()
    result = await _run(
        WaitChangeHandler,
        instance,
        _config(change="CHG0030001", until_approvals=["approved"]),
        **extra,
    )
    assert result.success, result.error
    assert len(instance.requests) == 3  # no retries within a poll: the loop is the retry
    assert messages[0].startswith(
        "could not read CHG0030001 (ServiceNow refused the request (HTTP 503)"
    )


async def test_wait_keeps_the_evidence_of_its_latest_failures_only(clock):
    failures = 40
    instance = _answers(*([503] * failures), ("-3", "approved"))
    result = await _run(
        WaitChangeHandler,
        instance,
        _config(change="CHG0030001", until_approvals=["approved"], max_wait_seconds=86400),
    )
    assert result.success, result.error
    kept = [r for r in result.evidence if r.get("name") == "http_request"]
    assert len(kept) == MAX_FAILURE_EVIDENCE
    [meta] = [r for r in result.evidence if r.get("name") == "servicenow"]
    assert meta["content_json"]["failed_requests_evidence_dropped"] == failures - len(kept)


@pytest.mark.parametrize("status", [401, 403, 404])
async def test_wait_stops_at_once_on_a_permanent_error(clock, status):
    instance = _answers(status)
    result = await _run(
        WaitChangeHandler, instance, _config(change=SYS_ID, until_approvals=["approved"])
    )
    assert result.success is False
    assert len(instance.requests) == 1
    assert f"HTTP {status}" in (result.error or "")


def test_wait_keeps_its_limits():
    handler = WaitChangeHandler()
    assert handler.validate_config(_config(change="CHG0030001")) == [
        "give 'until_states', 'until_approvals' or both: what ends the wait"
    ]
    assert handler.validate_config(
        _config(
            change="CHG0030001",
            until_states=["Closed"],
            fail_states=["closed"],
            until_approvals=["approved"],
            fail_approvals=["APPROVED"],
        )
    ) == [
        "a state cannot be in both Until States and Fail States: closed",
        "an approval cannot be in both Until Approvals and Fail Approvals: approved",
    ]
    errors = handler.validate_config(
        _config(change="CHG0030001", until_states=["Closed"], poll_interval_seconds=5)
    )
    assert any("poll_interval_seconds" in error for error in errors)


# --- the servicenow approval provider ---------------------------------------------------------


def _approver(name: str, state: str, updated: str, sys_id: str = SYS_ID) -> dict[str, Any]:
    return {
        "sysapproval": _field(sys_id, "CHG0030001"),
        "approver": _field("8d56406a0a0a0a6b004070b354aada28", name),
        "state": _field(state, APPROVALS.get(state, state)),
        "sys_updated_on": _field(updated, "local time"),
    }


ROWS = [
    _approver("Eric Schroeder", "approved", "2026-12-12 00:16:22"),
    _approver("Fred Luddy", "approved", "2026-12-12 00:20:05"),
    _approver("Bow Ruggeri", "rejected", "2026-12-12 00:30:00"),
]


def _provider_instance(
    change: dict[str, Any], rows: list[dict[str, Any]] | int | None = None
) -> Callable[[httpx.Request, Any], httpx.Response]:
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        if request.url.path == APPROVERS:
            if isinstance(rows, int):
                return _error(rows, "Insufficient rights")
            wanted = request.url.params["sysparm_query"].split("^")[1].split("=")[1]
            return _json({"result": [r for r in rows or [] if r["state"]["value"] == wanted]})
        return _by_number(change)(request, body)

    return respond


async def _check(
    provider_config: dict[str, Any],
    respond: Callable[[httpx.Request, Any], httpx.Response],
    *,
    services: Any = None,
):
    instance = Instance(respond)
    provider = ServiceNowApprovalProvider(transport=httpx.MockTransport(instance))
    verdict = await provider.check(
        {**_config(), **provider_config}, _ctx({}, services=services or FakeServices())
    )
    return verdict, instance


async def test_an_approved_change_approves_with_its_approver_and_time():
    verdict, instance = await _check(
        {"change": "CHG0030001", "_approval": {"id": "a1", "kind": "approval"}},
        _provider_instance(_change(state="-3", approval="approved"), ROWS),
    )
    assert instance.calls == [f"GET {TABLE}", f"GET {APPROVERS}"]
    params = instance.requests[1].url.params
    assert (
        params["sysparm_query"] == f"sysapproval={SYS_ID}^state=approved^ORDERBYDESCsys_updated_on"
    )
    assert instance.requests[1].headers["authorization"] == BASIC
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor == "Fred Luddy"
    assert verdict.decided_at == datetime(2026, 12, 12, 0, 20, 5, tzinfo=UTC)
    assert verdict.ref is not None
    assert (verdict.ref.ref, verdict.ref.url) == (
        "CHG0030001",
        f"{SN}/change_request.do?sys_id={SYS_ID}",
    )
    assert verdict.detail == "CHG0030001 is Authorize (approval approved)"
    assert verdict.option is None


async def test_a_rejected_change_rejects_with_its_rejecter():
    verdict, _ = await _check(
        {"change": "CHG0030001"},
        _provider_instance(_change(state="-4", approval="rejected"), ROWS),
    )
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.actor == "Bow Ruggeri"


@pytest.mark.parametrize("approval", ["requested", "not requested", ""])
async def test_any_other_approval_is_pending_without_a_lookup(approval):
    verdict, instance = await _check(
        {"change": "CHG0030001"}, _provider_instance(_change(approval=approval), ROWS)
    )
    assert verdict.state is ApprovalVerdictState.PENDING
    assert verdict.actor is None and verdict.decided_at is None
    assert instance.calls == [f"GET {TABLE}"]


async def test_states_decide_too_and_a_rejection_is_read_first():
    config = {"change": "CHG0030001", "approve_states": ["Scheduled"], "reject_states": ["-4"]}
    verdict, _ = await _check(config, _provider_instance(_change(state="-2", approval="requested")))
    assert verdict.state is ApprovalVerdictState.APPROVED
    # Approved by the field, but canceled since: the rejection wins.
    verdict, _ = await _check(
        {**config, "reject_states": ["Canceled"]},
        _provider_instance(_change(state="4", approval="approved"), ROWS),
    )
    assert verdict.state is ApprovalVerdictState.REJECTED


async def test_a_state_verdict_names_no_actor_when_the_approval_field_disagrees():
    """An older cycle's rejecter must not be reported for a later cancellation."""
    config = {"change": "CHG0030001", "reject_states": ["4"]}
    verdict, instance = await _check(
        config, _provider_instance(_change(state="4", approval="approved"), ROWS)
    )
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.actor is None and verdict.decided_at is None
    assert instance.calls == [f"GET {TABLE}"]
    # When the field agrees, the newest matching row still names who decided.
    verdict, _ = await _check(
        config, _provider_instance(_change(state="4", approval="rejected"), ROWS)
    )
    assert verdict.actor == "Bow Ruggeri"


async def test_without_the_approval_field_only_states_decide():
    config = {"change": "CHG0030001", "use_approval_field": False, "approve_states": ["Scheduled"]}
    verdict, _ = await _check(config, _provider_instance(_change(state="-3", approval="approved")))
    assert verdict.state is ApprovalVerdictState.PENDING
    verdict, _ = await _check(config, _provider_instance(_change(state="-2", approval="approved")))
    assert verdict.state is ApprovalVerdictState.APPROVED


async def test_a_decision_node_takes_the_option_its_state_names():
    approval = {
        "id": "d1",
        "kind": "decision",
        "options": [{"id": "go", "label": "Go"}, {"id": "stop", "label": "Stop"}],
    }
    config = {
        "change": "CHG0030001",
        "option_states": {"Scheduled": "go", "canceled": "stop"},
        "_approval": approval,
    }
    verdict, _ = await _check(
        config, _provider_instance(_change(state="-2", approval="approved"), ROWS)
    )
    assert verdict.state is ApprovalVerdictState.DECIDED
    assert verdict.option == "go"
    assert verdict.actor == "Fred Luddy"

    verdict, instance = await _check(
        config, _provider_instance(_change(state="4", approval="requested"), ROWS)
    )
    assert verdict.state is ApprovalVerdictState.DECIDED
    assert verdict.option == "stop"
    assert verdict.actor is None  # nobody approved or rejected it
    assert instance.calls == [f"GET {TABLE}"]


async def test_a_decision_node_never_rejects():
    """The platform answers a decision only with an option: a rejection would be refused."""
    approval = {"id": "d1", "kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    config = {"change": "CHG0030001", "option_states": {"Scheduled": "go"}, "_approval": approval}
    verdict, _ = await _check(config, _provider_instance(_change(state="-4", approval="rejected")))
    assert verdict.state is ApprovalVerdictState.PENDING
    assert verdict.detail == "CHG0030001 is Assess (approval rejected)"


async def test_a_decision_option_the_node_does_not_have_is_a_permanent_error():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {
                "change": "CHG0030001",
                "option_states": {"Scheduled": "nope"},
                "_approval": {"id": "d1", "kind": "decision", "options": [{"id": "go"}]},
            },
            _provider_instance(_change()),
        )
    assert caught.value.permanent is True
    assert "nope" in str(caught.value)


def test_newest_decided_skips_rows_that_are_not_the_changes():
    rows = [
        _approver("Someone else", "approved", "2026-12-13 00:00:00", sys_id="1" * 32),
        *ROWS,
        {"broken": True},
        _approver("Undated", "approved", ""),
    ]
    assert newest_decided(rows, SYS_ID, "approved") == (
        "Fred Luddy",
        datetime(2026, 12, 12, 0, 20, 5, tzinfo=UTC),
    )
    assert newest_decided(rows, SYS_ID, "cancelled") == (None, None)
    assert newest_decided("not rows", SYS_ID, "approved") == (None, None)


async def test_an_unreadable_approver_table_leaves_the_verdict_without_an_actor():
    verdict, _ = await _check(
        {"change": "CHG0030001"}, _provider_instance(_change(approval="approved"), 403)
    )
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor is None and verdict.decided_at is None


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
        await _check({"change": SYS_ID}, lambda request, body: _error(status, f"echo {PASSWORD}"))
    assert caught.value.permanent is permanent
    assert fragment in str(caught.value)
    assert PASSWORD not in str(caught.value)


async def test_a_number_nobody_has_is_a_permanent_error():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"change": "CHG0099999"}, lambda request, body: _json({"result": []}))
    assert caught.value.permanent is True
    assert "CHG0099999 not found" in str(caught.value)


async def test_a_shared_number_never_decides_and_asks_for_the_sys_id():
    twin = _change(sys_id="ef75a3b1b7917210693cfeb0be11a9ce", state="3", approval="approved")
    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"change": "CHG0030001"}, _by_number(_change(), twin))
    assert "More than one ServiceNow change request has the number" in str(caught.value)
    assert "{{ steps.change.output.sys_id }}" in str(caught.value)


async def test_a_hibernating_instance_is_transient():
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        return httpx.Response(
            200, text="<html>hibernating</html>", headers={"content-type": "text/html"}
        )

    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"change": "CHG0030001"}, respond)
    assert caught.value.permanent is False


async def test_a_network_failure_is_transient():
    def respond(request: httpx.Request, body: Any) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"change": "CHG0030001"}, respond)
    assert caught.value.permanent is False


async def test_an_egress_refusal_is_permanent():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {"change": "CHG0030001"},
            _provider_instance(_change()),
            services=FakeServices(deny={"acme.servicenow.example.test"}),
        )
    assert caught.value.permanent is True
    assert "egress policy" in str(caught.value)


async def test_a_password_servicenow_echoes_never_reaches_the_verdict():
    rows = [_approver(PASSWORD, "approved", "2026-12-12 00:16:22")]
    verdict, _ = await _check(
        {"change": "CHG0030001"}, _provider_instance(_change(approval="approved"), rows)
    )
    assert verdict.actor == "[redacted]"


@pytest.mark.parametrize(
    ("settings", "fragment"),
    [
        ({"change": "not a change"}, "'change' must be a change number"),
        ({"change": "CHG0030001^ORnumberISNOTEMPTY"}, "^ or a line break"),
        ({"change": "{{ steps.c.output.number }}"}, "template text after rendering"),
        ({"change": "CHG0030001", "use_approval_field": False}, "nothing can approve"),
    ],
)
async def test_invalid_settings_are_a_permanent_error_without_a_request(settings, fragment):
    instance = Instance(_provider_instance(_change()))
    provider = ServiceNowApprovalProvider(transport=httpx.MockTransport(instance))
    with pytest.raises(ApprovalCheckError) as caught:
        await provider.check({**_config(), **settings}, _ctx({}))
    assert caught.value.permanent is True
    assert fragment in str(caught.value)
    assert instance.requests == []


def test_provider_validation_ignores_the_hosts_keys_and_accepts_templates():
    provider = ServiceNowApprovalProvider()
    config = {
        **_config(change="{{ steps.change.output.number }}"),
        "_approval": {"id": "a1", "kind": "approval"},
    }
    assert provider.validate_config(config) == []
    errors = provider.validate_config(
        {**_config(change="CHG0030001"), "approve_states": ["Closed"], "reject_states": ["closed"]}
    )
    assert errors == ["closed is in both approve_states and reject_states"]
    assert provider.validate_config({"url": SN})  # password and change missing


def test_provider_validation_checks_a_decision_nodes_option_map():
    """At commit, a map that picks no option, or a deleted one, is refused, not left to time out."""
    provider = ServiceNowApprovalProvider()
    approval = {
        "id": "d1",
        "kind": "decision",
        "options": [{"id": "go", "label": "Go"}, {"id": "stop", "label": "Stop"}],
    }
    good = {
        **_config(change="CHG0030001"),
        "option_states": {"Scheduled": "go"},
        "_approval": approval,
    }
    assert provider.validate_config(good) == []
    assert provider.validate_config({**_config(change="CHG0030001"), "_approval": approval}) == [
        "a decision node needs option_states: which state picks which option"
    ]
    assert provider.validate_config(
        {**good, "option_states": {"Scheduled": "go", "Canceled": "gone"}}
    ) == ["option_states names options the decision does not have: gone (it has go, stop)"]
    # Two spellings of one state: both options are checked, and the map is refused.
    assert provider.validate_config(
        {**good, "option_states": {"Scheduled": "deleted", " scheduled ": "go"}}
    ) == [
        "option_states names a state more than once (case and spaces ignored): scheduled",
        "option_states names options the decision does not have: deleted (it has go, stop)",
    ]
    # An approval node, or a host that sends no options, has no option map to check.
    assert provider.validate_config(_config(change="CHG0030001")) == []
    # A decision node needs no approve states, even with the Approval field off.
    assert provider.validate_config({**good, "use_approval_field": False}) == []


async def test_a_templated_option_id_waits_for_rendering_before_it_is_checked():
    """At commit a template may still render to a real option; after rendering it may not."""
    provider = ServiceNowApprovalProvider()
    approval = {"id": "d1", "kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    templated = {
        **_config(change="CHG0030001"),
        "option_states": {"Scheduled": "{{ inputs.go_option }}", "Canceled": "gone"},
        "_approval": approval,
    }
    # The template is let through; the plain unknown option next to it is still refused.
    assert provider.validate_config(templated) == [
        "option_states names options the decision does not have: gone (it has go, stop)"
    ]
    assert provider.validate_config({**templated, "option_states": {"Scheduled": "{{ x }}"}}) == []
    # A template that reaches check() unrendered is not an option the node has.
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(
            {
                "change": "CHG0030001",
                "option_states": {"Scheduled": "{{ inputs.go_option }}"},
                "_approval": approval,
            },
            _provider_instance(_change()),
        )
    assert caught.value.permanent is True
    assert "inputs.go_option" in str(caught.value)


# --- secrets -------------------------------------------------------------------------------------


async def test_a_password_servicenow_echoes_is_scrubbed_from_the_step():
    change = _change(short_description=_field(f"password {PASSWORD}"))
    instance = Instance(_by_number(change))
    result = await _run(GetChangeHandler, instance, _config(change="CHG0030001"))
    assert result.success, result.error
    assert PASSWORD not in _everything(result)
    assert result.output["short_description"] == "password [redacted]"


async def test_an_unresolvable_password_reference_fails_without_a_request():
    instance = Instance(_by_number(_change()))
    result = await _run(
        GetChangeHandler, instance, _config(change="CHG0030001", password="vault://missing/pw")
    )
    assert result.success is False
    assert "password resolved to an empty value" in (result.error or "")
    assert instance.requests == []
