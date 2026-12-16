# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Behaviour of the GLPI steps and approval provider (hegemony-steps-glpi).

GLPI is a small stateful fake behind an httpx mock transport, with the
answers' shapes a live GLPI 10, 11 or 12 gives (``apirest.php``); host names
resolve through a fake resolver, so the destination checks of
``http.request``'s client run for real without touching the network.
``tests/integration/external/test_ext_glpi_integration.py`` runs the same
steps against a real GLPI.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime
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
from hegemony_steps_glpi import (
    ALL_HANDLERS,
    approval as approval_module,
    register,
    wait as wait_module,
)
from hegemony_steps_glpi.approval import GlpiApprovalProvider, newest_decided, user_display
from hegemony_steps_glpi.client import (
    GlpiClock,
    GlpiConnection,
    approval_value,
    change_ref_error,
    connection_errors,
    status_value,
)
from hegemony_steps_glpi.comment import CommentHandler
from hegemony_steps_glpi.create import CreateChangeHandler, correlation_marker
from hegemony_steps_glpi.get import GetChangeHandler
from hegemony_steps_glpi.update import UpdateChangeHandler
from hegemony_steps_glpi.wait import WaitChangeHandler
from hegemony_steps_http import security

TOKEN_REF = "vault://orgs/acme/secrets/glpi/user_token"
APP_REF = "vault://orgs/acme/secrets/glpi/app_token"
TOKEN = "invented-glpi-user-token-for-tests"
APP_TOKEN = "invented-glpi-app-token-for-tests"
PASSWORD_REF = "vault://orgs/acme/secrets/glpi/password"
PASSWORD = "  invented password with spaces  "
PIN_REF = "vault://orgs/acme/secrets/glpi/pin"
GLPI = "https://glpi.example.test"
API = "/apirest.php"


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    async def resolve(host: str, port: int) -> list[str]:
        if host == "glpi.example.test":
            return ["192.0.2.40"]
        raise OSError(f"[Errno -2] Name or service not known: {host}")

    monkeypatch.setattr(security, "resolve_host", resolve)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", sleep)
    return waits


class FakeServices:
    def __init__(self, deny: set[str] | None = None) -> None:
        self.deny = deny or set()

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        return {
            "{{ secret('" + TOKEN_REF + "') }}": TOKEN,
            "{{ secret('" + APP_REF + "') }}": APP_TOKEN,
            "{{ secret('" + PASSWORD_REF + "') }}": PASSWORD,
            "{{ secret('" + PIN_REF + "') }}": "4821",
        }.get(ref or "", "")

    async def enforce_egress(
        self, host: str, port: int | None = None, *, proto: str | None = None, kind: str = ""
    ) -> None:
        if host in self.deny:
            raise PermissionError(f"{kind} to {host}:{port} refused by the flow egress policy")


def _json(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers)


class FakeGlpi:
    """Enough of GLPI's REST API for the steps, with GLPI's answers and quirks."""

    def __init__(self) -> None:
        self.changes: dict[int, dict[str, Any]] = {}
        self.validations: dict[int, dict[str, Any]] = {}
        self.followups: dict[int, dict[str, Any]] = {}
        self.users = {7: {"id": 7, "name": "jdoe", "firstname": "Jane", "realname": "Doe"}}
        self.sessions: set[str] = set()
        self.requests: list[httpx.Request] = []
        self.bodies: list[Any] = []
        #: (method, path) -> response, answered instead of the fake's own.
        self.override: dict[tuple[str, str], httpx.Response] = {}
        #: Statuses the user's profile may not move a change to: GLPI keeps the old one.
        self.forbidden_status: set[int] = set()
        self.active_entity: Any = None
        self.offset_hours = 1
        self.echo_token = False
        #: Answers a request before the fake does, or None to let the fake answer.
        self.intercept: Callable[[httpx.Request, str], httpx.Response | None] | None = None

    def add_change(self, **fields: Any) -> int:
        change_id = len(self.changes) + 1
        self.changes[change_id] = {
            "id": change_id,
            "name": "Upgrade core-1",
            "content": "",
            "status": 1,
            "global_validation": 1,
            "urgency": 3,
            "impact": 3,
            "priority": 3,
            "itilcategories_id": 0,
            "entities_id": 0,
            "is_deleted": 0,
            **fields,
        }
        return change_id

    def add_validation(self, change: int, user: int, status: int = 2, **fields: Any) -> int:
        row_id = len(self.validations) + 1
        self.validations[row_id] = {
            "id": row_id,
            "changes_id": change,
            "itemtype_target": "User",
            "items_id_target": user,
            "users_id_validate": 0,
            "status": status,
            "validation_date": None,
            "comment_validation": None,
            **fields,
        }
        return row_id

    @property
    def calls(self) -> list[str]:
        return [f"{r.method} {r.url.path.removeprefix(API)}" for r in self.requests]

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        raw = await request.aread()
        body = json.loads(raw) if raw else None
        self.requests.append(request)
        self.bodies.append(body)
        path = request.url.path.removeprefix(API)
        override = self.override.get((request.method, path))
        if override is not None:
            return override
        if request.headers.get("app-token") != APP_TOKEN:
            return _json(["ERROR_WRONG_APP_TOKEN_PARAMETER", "missing or wrong app token"], 400)
        if path == "/initSession":
            if request.headers.get("authorization") != f"user_token {TOKEN}":
                return _json(
                    ["ERROR_GLPI_LOGIN_USER_TOKEN", "parameter user_token seems invalid"], 401
                )
            token = f"session-{len(self.sessions) + 1:04d}-abcdefghijklmnop"
            self.sessions.add(token)
            return _json({"session_token": token})
        if request.headers.get("session-token") not in self.sessions:
            return _json(
                [
                    "ERROR_SESSION_TOKEN_INVALID",
                    "session_token seems invalid; view documentation in your browser at x",
                ],
                401,
            )
        if self.intercept is not None:
            answer = self.intercept(request, path)
            if answer is not None:
                return answer
        return self._session_call(request, path, body)

    def _session_call(self, request: httpx.Request, path: str, body: Any) -> httpx.Response:
        method = request.method
        params = request.url.params
        if path == "/killSession":
            self.sessions.discard(request.headers.get("session-token"))
            return _json(True)
        if path == "/changeActiveEntities":
            self.active_entity = body["entities_id"]
            return _json(body["entities_id"] in (0, 3))
        if path == "/getFullSession":
            now = datetime(2026, 12, 16, 12, 0, 0)
            local = now.replace(hour=12 + self.offset_hours)
            return _json(
                {"session": {"glpi_currenttime": local.strftime("%Y-%m-%d %H:%M:%S")}},
                date="Wed, 16 Dec 2026 12:00:00 GMT",
            )
        if path == "/Change" and method == "GET":
            wanted = params.get("searchText[content]", "")
            rows = [
                c for c in self.changes.values() if wanted in c["content"] and not c["is_deleted"]
            ]
            return _json(rows)
        if path == "/Change" and method == "POST":
            fields = body["input"]
            change_id = self.add_change(**fields)
            return _json(
                {"id": change_id, "message": f"Item successfully added: {fields['name']}"}, 201
            )
        if path.startswith("/Change/"):
            parts = path.split("/")
            change_id = int(parts[2])
            change = self.changes.get(change_id)
            if change is None:
                return _json(["ERROR_ITEM_NOT_FOUND", "Item not found"], 404)
            if len(parts) == 3 and method == "GET":
                return _json(dict(change))
            if len(parts) == 3 and method == "PUT":
                fields = dict(body["input"])
                if fields.get("status") in self.forbidden_status:
                    fields.pop("status")
                change.update(fields)
                return _json([{str(change_id): True, "message": ""}])
            if parts[3] == "ChangeValidation":
                rows = [v for v in self.validations.values() if v["changes_id"] == change_id]
                first, _, last = params.get("range", "0-999").partition("-")
                page = rows[int(first) : int(last) + 1]
                if int(last) + 1 >= len(rows):
                    return _json(page)
                return _json(page, 206, **{"content-range": f"{first}-{last}/{len(rows)}"})
            if parts[3] == "ITILFollowup" and method == "POST":
                followup_id = len(self.followups) + 1
                self.followups[followup_id] = body["input"]
                return _json({"id": followup_id, "message": ""}, 201)
        if path == "/ChangeValidation" and method == "POST":
            fields = body["input"]
            row = self.add_validation(fields["changes_id"], fields["items_id_target"])
            self.changes[fields["changes_id"]]["global_validation"] = 2
            return _json({"id": row, "message": ""}, 201)
        if path.startswith("/User/"):
            user = self.users.get(int(path.split("/")[2]))
            if user is None:
                return _json(["ERROR_ITEM_NOT_FOUND", "Item not found"], 404)
            return _json({**user, "api_token": TOKEN if self.echo_token else None})
        return _json(["ERROR", f"unexpected {method} {path}"], 400)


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
    return {
        "url": GLPI,
        "password": "{{ secret('" + TOKEN_REF + "') }}",
        "app_token": "{{ secret('" + APP_REF + "') }}",
        **fields,
    }


async def _run(handler_class: type, glpi: FakeGlpi, config: dict[str, Any], **ctx: Any):
    handler = handler_class(transport=httpx.MockTransport(glpi))
    return await handler.execute(_ctx(config, **ctx))


async def _check(glpi: FakeGlpi, approval: dict[str, Any] | None = None, **settings: Any):
    config = _config(**settings)
    if approval is not None:
        config["_approval"] = approval
    provider = GlpiApprovalProvider(transport=httpx.MockTransport(glpi))
    return await provider.check(config, _ctx({}))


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


def _no_secret(glpi: FakeGlpi, result: Any) -> None:
    text = _everything(result)
    assert TOKEN not in text and APP_TOKEN not in text
    for session in glpi.sessions | {"session-0001-abcdefghijklmnop"}:
        assert session not in text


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
        "glpi.change.create",
        "glpi.change.comment",
        "glpi.change.update",
        "glpi.change.get",
        "glpi.change.wait",
    ]
    for cls in registered:
        assert cls.category == "GLPI"
        assert cls.raw_config_keys == frozenset({"password", "app_token", "ca_bundle"})
        assert cls.targeting.roles is False and cls.targeting.ips is False
    assert WaitChangeHandler.run_timeout_field == "max_wait_seconds"

    registered.clear()
    approval_module.register(_Registry())
    assert registered == [GlpiApprovalProvider]
    assert issubclass(GlpiApprovalProvider, BaseApprovalProvider)
    assert GlpiApprovalProvider.provider_id == "glpi"
    assert GlpiApprovalProvider.supports_options is True
    assert GlpiApprovalProvider.secret_fields == frozenset({"password", "app_token", "ca_bundle"})


def test_every_handler_has_a_valid_docs_page_and_the_readme_names_it():
    bundle = load_docs_bundle("hegemony_steps_glpi")
    assert set(bundle) == {cls.handler_id for cls in ALL_HANDLERS}
    for doc_id, text in bundle.items():
        assert check_page(doc_id, text) == []
    readme = (
        Path(__file__).resolve().parents[1] / "plugins" / "steps_glpi" / "README.md"
    ).read_text()
    for cls in ALL_HANDLERS:
        assert f"`{cls.handler_id}`" in readme
    assert "hegemony.approval_providers" in readme


# --- Settings ------------------------------------------------------------------


@pytest.mark.parametrize("value", ["1", "42", "4294967295"])
def test_a_change_is_its_id(value):
    assert change_ref_error("change", value, allow_templates=False) is None


@pytest.mark.parametrize("value", ["0", "-1", "CHG001", "4 2", "42&x=1", ""])
def test_a_change_of_another_shape_is_refused(value):
    assert change_ref_error("change", value, allow_templates=False) is not None


def test_a_templated_change_waits_for_rendering():
    assert change_ref_error("change", "{{ steps.c.output.id }}", allow_templates=True) is None
    assert change_ref_error("change", "{{ steps.c.output.id }}", allow_templates=False)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("7", 7),
        ("accepted", 7),
        (" Cancelled ", 14),
        ("canceled", 14),
        ("99", None),
        ("Done", None),
    ],
)
def test_statuses_by_value_or_name(text, value):
    assert status_value(text) == value


@pytest.mark.parametrize(
    ("text", "value"),
    [("3", 3), ("accepted", 3), ("Approved", 3), ("granted", 3), ("rejected", 4), ("maybe", None)],
)
def test_approvals_by_value_or_name(text, value):
    assert approval_value(text) == value


@pytest.mark.parametrize(
    ("url", "fragment"),
    [
        ("https://glpi.example.test/apirest.php", "without /apirest.php"),
        ("http://glpi.example.test", "needs an https://"),
        ("https://u:p@glpi.example.test", "must not carry credentials"),
        ("ftp://glpi.example.test", "http:// or https://"),
    ],
)
def test_the_url_is_glpis_address(url, fragment):
    errors = connection_errors(
        GlpiConnection.model_validate({"url": url, "password": "x"}), allow_templates=False
    )
    assert any(fragment in error for error in errors)


def test_glpi_clock_reads_the_zone_offset():
    clock = GlpiClock.read("2026-12-16 13:00:07", "Wed, 16 Dec 2026 12:00:00 GMT")
    assert clock is not None
    assert clock.to_utc(datetime(2026, 12, 16, 13, 30)) == datetime(
        2026, 12, 16, 12, 30, tzinfo=UTC
    )
    assert GlpiClock.read("garbage", "Wed, 16 Dec 2026 12:00:00 GMT") is None


# --- Sessions -------------------------------------------------------------------


async def test_a_step_opens_a_session_with_both_tokens_and_closes_it():
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(GetChangeHandler, glpi, _config(change=str(change)))
    assert result.success, result.error
    assert glpi.calls == ["GET /initSession", f"GET /Change/{change}", "GET /killSession"]
    init = glpi.requests[0]
    assert init.headers["authorization"] == f"user_token {TOKEN}"
    assert init.headers["app-token"] == APP_TOKEN
    assert "session-token" not in init.headers
    assert glpi.sessions == set()
    _no_secret(glpi, result)


async def test_basic_signs_in_with_login_and_password():
    glpi = FakeGlpi()
    glpi.override[("GET", "/initSession")] = _json(
        {"session_token": "session-basic-abcdefghijklmnop"}
    )
    glpi.sessions.add("session-basic-abcdefghijklmnop")
    change = glpi.add_change()
    result = await _run(
        GetChangeHandler, glpi, _config(change=str(change), auth_type="basic", username="hegemony")
    )
    assert result.success, result.error
    assert glpi.requests[0].headers["authorization"].startswith("Basic ")


async def test_basic_sends_the_password_with_its_spaces():
    glpi = FakeGlpi()
    glpi.override[("GET", "/initSession")] = _json(
        {"session_token": "session-basic-abcdefghijklmnop"}
    )
    glpi.sessions.add("session-basic-abcdefghijklmnop")
    change = glpi.add_change()
    config = _config(change=str(change), auth_type="basic", username="hegemony")
    config["password"] = "{{ secret('" + PASSWORD_REF + "') }}"
    result = await _run(GetChangeHandler, glpi, config)
    assert result.success, result.error
    sent = glpi.requests[0].headers["authorization"].removeprefix("Basic ")
    assert base64.b64decode(sent).decode() == f"hegemony:{PASSWORD}"


async def test_a_change_id_holding_a_numeric_password_is_still_read():
    glpi = FakeGlpi()
    glpi.override[("GET", "/initSession")] = _json(
        {"session_token": "session-basic-abcdefghijklmnop"}
    )
    glpi.sessions.add("session-basic-abcdefghijklmnop")
    glpi.changes[48213] = {**glpi.changes[glpi.add_change()], "id": 48213}
    config = _config(change="48213", auth_type="basic", username="hegemony")
    config["password"] = "{{ secret('" + PIN_REF + "') }}"
    result = await _run(GetChangeHandler, glpi, config)
    assert result.success, result.error
    assert result.output["id"] == 48213


async def test_an_update_keyed_by_an_id_holding_a_numeric_password_succeeds():
    glpi = FakeGlpi()
    glpi.override[("GET", "/initSession")] = _json(
        {"session_token": "session-basic-abcdefghijklmnop"}
    )
    glpi.sessions.add("session-basic-abcdefghijklmnop")
    glpi.changes[48213] = {**glpi.changes[glpi.add_change()], "id": 48213}
    config = _config(
        change="48213",
        auth_type="basic",
        username="hegemony",
        fields={"rolloutplancontent": "Done"},
    )
    config["password"] = "{{ secret('" + PIN_REF + "') }}"
    result = await _run(UpdateChangeHandler, glpi, config)
    assert result.success, result.error
    assert result.output["updated_fields"] == ["rolloutplancontent"]


async def test_an_entity_is_made_active_first():
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(GetChangeHandler, glpi, _config(change=str(change), entity_id=3))
    assert result.success, result.error
    assert glpi.calls[:2] == ["GET /initSession", "POST /changeActiveEntities"]
    assert glpi.bodies[1] == {"entities_id": 3, "is_recursive": True}


async def test_an_entity_glpi_will_not_activate_stops_the_step():
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(GetChangeHandler, glpi, _config(change=str(change), entity_id=9))
    assert result.success is False
    assert "would not make entity 9 active" in (result.error or "")
    assert f"GET /Change/{change}" not in glpi.calls


async def test_an_entity_left_inactive_is_made_active_before_the_retry(no_waiting):
    glpi = FakeGlpi()
    change = glpi.add_change()
    busy = iter([_json(["ERROR", "maintenance"], 503)])

    def busy_once(request, path):
        if path == "/changeActiveEntities":
            return next(busy, None)
        return None

    glpi.intercept = busy_once
    result = await _run(GetChangeHandler, glpi, _config(change=str(change), entity_id=3))
    assert result.success, result.error
    read = glpi.calls.index(f"GET /Change/{change}")
    assert glpi.calls[:read].count("POST /changeActiveEntities") == 2
    assert glpi.calls[read - 1] == "POST /changeActiveEntities"
    assert glpi.active_entity == 3


async def test_an_expired_session_is_opened_again_once():
    glpi = FakeGlpi()
    change = glpi.add_change()
    handler = GetChangeHandler(transport=httpx.MockTransport(glpi))

    expired = {"done": False}

    def expire_first(request, path):
        if path.startswith("/Change/") and not expired["done"]:
            expired["done"] = True
            glpi.sessions.clear()
            return _json(["ERROR_SESSION_TOKEN_INVALID", "session_token seems invalid"], 401)
        return None

    glpi.intercept = expire_first
    result = await handler.execute(_ctx(_config(change=str(change))))
    assert result.success, result.error
    assert glpi.calls.count("GET /initSession") == 2


async def test_refused_credentials_are_reported_without_the_token():
    glpi = FakeGlpi()
    glpi.override[("GET", "/initSession")] = _json(
        ["ERROR_GLPI_LOGIN_USER_TOKEN", f"parameter user_token seems invalid: {TOKEN}"], 401
    )
    result = await _run(GetChangeHandler, glpi, _config(change="1"))
    assert result.success is False
    assert "did not accept the credentials" in (result.error or "")
    _no_secret(glpi, result)


async def test_a_wrong_app_token_is_named():
    glpi = FakeGlpi()
    services = FakeServices()
    config = _config(change="1", app_token="literal-but-wrong-app-token")
    handler = GetChangeHandler(transport=httpx.MockTransport(glpi))
    result = await handler.execute(_ctx(config, services))
    assert result.success is False
    assert "App Token" in (result.error or "")


async def test_an_unresolvable_token_reference_fails_without_a_request():
    glpi = FakeGlpi()
    result = await _run(
        GetChangeHandler, glpi, _config(change="1", password="{{ secret('vault://x/y') }}")
    )
    assert result.success is False
    assert glpi.requests == []


async def test_a_busy_glpi_is_read_again(no_waiting):
    glpi = FakeGlpi()
    change = glpi.add_change()
    answers = iter([_json(["ERROR", "busy"], 503, **{"Retry-After": "2"})])

    def busy_once(request, path):
        if path.startswith("/Change/"):
            try:
                return next(answers)
            except StopIteration:
                pass
        return None

    glpi.intercept = busy_once
    result = await _run(GetChangeHandler, glpi, _config(change=str(change)))
    assert result.success, result.error
    assert 2.0 in no_waiting


# --- create ----------------------------------------------------------------------


async def test_create_searches_its_marker_then_creates_and_asks_approvers():
    glpi = FakeGlpi()
    result = await _run(
        CreateChangeHandler,
        glpi,
        _config(
            name="Upgrade core-1",
            content="Firmware 17.12",
            urgency=4,
            category_id=5,
            approvers=[7],
            approval_comment="Please approve",
            fields={"rolloutplancontent": "One node at a time"},
        ),
    )
    assert result.success, result.error
    marker = correlation_marker("run-1", "sr-1")
    assert result.output["id"] == 1
    assert result.output["url"] == f"{GLPI}/front/change.form.php?id=1"
    assert result.output["reused"] is False
    assert result.output["marker"] == marker
    assert result.output["approvers_requested"] == [7]
    assert result.output["approval"] == "waiting"
    search = glpi.requests[1]
    assert search.url.params["searchText[content]"] == marker
    created = glpi.bodies[2]["input"]
    assert created["content"] == f"Firmware 17.12\n\nHegemony reference: {marker}"
    assert created["urgency"] == 4 and created["itilcategories_id"] == 5
    assert created["rolloutplancontent"] == "One node at a time"
    row = glpi.validations[1]
    assert row["items_id_target"] == 7
    validation_body = next(
        b
        for r, b in zip(glpi.requests, glpi.bodies, strict=True)
        if r.url.path.endswith("/ChangeValidation") and r.method == "POST"
    )
    assert validation_body["input"]["users_id_validate"] == 7
    assert validation_body["input"]["comment_submission"] == "Please approve"
    _no_secret(glpi, result)


async def test_create_reuses_its_change_and_asks_nobody_twice():
    glpi = FakeGlpi()
    marker = correlation_marker("run-1", "sr-1")
    change = glpi.add_change(content=f"x\n\nHegemony reference: {marker}")
    glpi.add_validation(change, 7)
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7, 8]))
    assert result.success, result.error
    assert result.output["reused"] is True and result.output["id"] == change
    assert result.output["approvers_requested"] == [8]
    assert "POST /Change" not in glpi.calls


async def test_create_creates_nothing_when_the_search_lists_unmarked_changes():
    glpi = FakeGlpi()
    glpi.add_change(content="someone else's change")
    glpi.override[("GET", "/Change")] = _json([dict(glpi.changes[1])])
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade"))
    assert result.success is False
    assert "did not list only changes with the step's marker" in (result.error or "")
    assert "POST /Change" not in glpi.calls


async def test_create_creates_nothing_when_the_search_fails():
    glpi = FakeGlpi()
    glpi.override[("GET", "/Change")] = _json(
        ["ERROR_RIGHT_MISSING", "You don't have permission"], 403
    )
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade"))
    assert result.success is False
    assert "may not do this" in (result.error or "")
    assert "POST /Change" not in glpi.calls


async def test_create_asks_nobody_when_the_approval_list_is_not_a_list():
    glpi = FakeGlpi()
    marker = correlation_marker("run-1", "sr-1")
    change = glpi.add_change(content=f"x\n\nHegemony reference: {marker}")
    glpi.override[("GET", f"/Change/{change}/ChangeValidation")] = _json({"unexpected": 1})
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7]))
    assert result.success is False
    assert "not a list" in (result.error or "")
    assert "POST /ChangeValidation" not in glpi.calls


async def test_create_reads_every_page_of_approval_requests_before_asking():
    glpi = FakeGlpi()
    marker = correlation_marker("run-1", "sr-1")
    change = glpi.add_change(content=f"x\n\nHegemony reference: {marker}")
    for _ in range(1000):
        glpi.add_validation(change, 99)
    glpi.add_validation(change, 7)
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7]))
    assert result.success, result.error
    assert result.output["approvers_requested"] == []
    assert "POST /ChangeValidation" not in glpi.calls
    ranges = [r.url.params.get("range") for r in glpi.requests if "ChangeValidation" in r.url.path]
    assert ranges == ["0-999", "1000-1999"]


async def test_create_asks_nobody_when_the_approval_list_changes_between_pages():
    glpi = FakeGlpi()
    marker = correlation_marker("run-1", "sr-1")
    change = glpi.add_change(content=f"x\n\nHegemony reference: {marker}")
    for _ in range(1000):
        glpi.add_validation(change, 99)
    glpi.add_validation(change, 7)

    def delete_one_after_the_first_page(request, path):
        if path.endswith("/ChangeValidation") and request.url.params.get("range") != "0-999":
            glpi.validations.pop(1, None)
        return None

    glpi.intercept = delete_one_after_the_first_page
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7]))
    assert result.success is False
    assert "changed while it was read" in (result.error or "")
    assert "POST /ChangeValidation" not in glpi.calls


async def test_create_asks_a_user_who_only_answered_a_group_request():
    glpi = FakeGlpi()
    marker = correlation_marker("run-1", "sr-1")
    change = glpi.add_change(content=f"x\n\nHegemony reference: {marker}")
    glpi.add_validation(change, 4, status=3, itemtype_target="Group", users_id_validate=7)
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7]))
    assert result.success, result.error
    assert result.output["approvers_requested"] == [7]


async def test_a_failed_approval_request_names_the_change_it_created():
    glpi = FakeGlpi()
    glpi.override[("POST", "/ChangeValidation")] = _json(["ERROR_RIGHT_MISSING", "no right"], 403)
    result = await _run(CreateChangeHandler, glpi, _config(name="Upgrade", approvers=[7]))
    assert result.success is False
    assert result.output["id"] == 1
    assert "could not ask user 7 to approve change 1" in (result.error or "")


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"name": "two\nlines"}, "one line"),
        ({"name": "x" * 256}, "longer than 255"),
        ({"name": "ok", "fields": {"status": 7}}, "must not set status"),
        ({"name": "ok", "fields": {"Bad Name": 1}}, "must be a field name"),
        ({"name": "ok", "approvers": [0]}, "must be a user id"),
    ],
)
async def test_create_refuses_invalid_settings(fields, message):
    glpi = FakeGlpi()
    result = await _run(CreateChangeHandler, glpi, _config(**fields))
    assert result.success is False
    assert message in (result.error or "")
    assert glpi.requests == []


def test_saved_templates_pass_validation():
    handler = CreateChangeHandler()
    assert (
        handler.validate_config(
            _config(name="Upgrade {{ inputs.site }}", url="{{ vars.GLPI.url }}")
        )
        == []
    )
    assert GetChangeHandler().validate_config(_config(change="{{ steps.c.output.id }}")) == []


# --- comment ------------------------------------------------------------------------


@pytest.mark.parametrize(("private", "flag"), [(True, 1), (False, 0)])
async def test_comment_adds_a_followup(private, flag):
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(
        CommentHandler, glpi, _config(change=str(change), comment="Run done", is_private=private)
    )
    assert result.success, result.error
    assert result.output["followup_id"] == 1
    assert glpi.followups[1] == {
        "itemtype": "Change",
        "items_id": change,
        "content": "Run done",
        "is_private": flag,
    }


async def test_comment_on_a_missing_change_writes_nothing():
    glpi = FakeGlpi()
    result = await _run(CommentHandler, glpi, _config(change="5", comment="x"))
    assert result.success is False
    assert "no change 5" in (result.error or "")
    assert glpi.followups == {}


async def test_comment_needs_a_comment():
    result = await _run(CommentHandler, FakeGlpi(), _config(change="1", comment=" "))
    assert result.success is False and "'comment' is required" in (result.error or "")


# --- update ---------------------------------------------------------------------------


@pytest.mark.parametrize("wanted", ["Accepted", "accepted", "7"])
async def test_update_moves_the_status_by_name_or_value(wanted):
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(UpdateChangeHandler, glpi, _config(change=str(change), status=wanted))
    assert result.success, result.error
    assert result.output["previous_status"] == "New"
    assert result.output["status"] == "Accepted" and result.output["status_value"] == 7
    assert result.output["changed"] is True
    assert {"input": {"status": 7}} in glpi.bodies


async def test_update_writes_other_fields_before_the_status():
    glpi = FakeGlpi()
    change = glpi.add_change()
    result = await _run(
        UpdateChangeHandler,
        glpi,
        _config(change=str(change), status="Testing", fields={"rolloutplancontent": "Done"}),
    )
    assert result.success, result.error
    puts = [b for r, b in zip(glpi.requests, glpi.bodies, strict=True) if r.method == "PUT"]
    assert puts == [{"input": {"rolloutplancontent": "Done"}}, {"input": {"status": 11}}]
    assert result.output["updated_fields"] == ["rolloutplancontent"]


async def test_update_fails_when_the_change_cannot_be_read_after_its_fields():
    glpi = FakeGlpi()
    change = glpi.add_change(status=7)
    reads = []

    def reads_after_the_first_fail(request, path):
        if request.method == "GET" and path == f"/Change/{change}":
            reads.append(path)
            if len(reads) > 1:
                return _json(["ERROR", "maintenance"], 503)
        return None

    glpi.intercept = reads_after_the_first_fail
    result = await _run(
        UpdateChangeHandler,
        glpi,
        _config(change=str(change), status="Accepted", fields={"rolloutplancontent": "Done"}),
    )
    assert result.success is False
    assert "could not read it back" in (result.error or "")
    assert result.output["updated_fields"] == ["rolloutplancontent"]


async def test_a_change_already_in_the_status_is_left_alone():
    glpi = FakeGlpi()
    change = glpi.add_change(status=7)
    result = await _run(UpdateChangeHandler, glpi, _config(change=str(change), status="Accepted"))
    assert result.success and result.output["changed"] is False
    assert not any(r.method == "PUT" for r in glpi.requests)


async def test_a_status_glpi_kept_fails_the_step():
    glpi = FakeGlpi()
    glpi.forbidden_status = {6}
    change = glpi.add_change()
    result = await _run(UpdateChangeHandler, glpi, _config(change=str(change), status="Closed"))
    assert result.success is False
    assert "left change 1 in status 'New' instead of 'Closed'" in (result.error or "")


async def test_an_update_glpi_answers_with_false_fails():
    glpi = FakeGlpi()
    change = glpi.add_change()
    glpi.override[("PUT", f"/Change/{change}")] = _json(
        [{str(change): False, "message": "Field locked"}]
    )
    result = await _run(UpdateChangeHandler, glpi, _config(change=str(change), status="Accepted"))
    assert result.success is False
    assert "Field locked" in (result.error or "")


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({}, "nothing to change"),
        ({"status": "99"}, "is not a change status"),
        ({"status": "Done"}, "is not a change status"),
    ],
)
async def test_update_refuses_what_glpi_would_store_anyway(fields, message):
    glpi = FakeGlpi()
    result = await _run(UpdateChangeHandler, glpi, _config(change="1", **fields))
    assert result.success is False and message in (result.error or "")
    assert glpi.requests == []


# --- get -------------------------------------------------------------------------------


async def test_get_reads_the_change_and_its_chosen_fields():
    glpi = FakeGlpi()
    change = glpi.add_change(
        status=9,
        global_validation=2,
        itilcategories_id="Network > Core",
        entities_id="Root entity",
        rolloutplancontent="Plan",
    )
    result = await _run(
        GetChangeHandler, glpi, _config(change=str(change), fields=["rolloutplancontent"])
    )
    assert result.success, result.error
    out = result.output
    assert out["status"] == "Evaluation" and out["status_value"] == 9
    assert out["approval"] == "waiting" and out["approval_value"] == 2
    assert out["category"] == "Network > Core" and out["entity"] == "Root entity"
    assert out["fields"] == {"rolloutplancontent": "Plan"}
    assert glpi.requests[1].url.params["expand_dropdowns"] == "true"


async def test_get_fails_when_the_change_is_not_as_required():
    glpi = FakeGlpi()
    change = glpi.add_change(global_validation=2)
    result = await _run(
        GetChangeHandler,
        glpi,
        _config(change=str(change), require_approval=["accepted"], require_status=["New"]),
    )
    assert result.success is False
    assert "has approval 'waiting'; the step requires 'accepted'" in (result.error or "")
    assert result.output["id"] == change


async def test_get_of_a_change_in_the_trash_fails():
    glpi = FakeGlpi()
    change = glpi.add_change(is_deleted=1)
    result = await _run(GetChangeHandler, glpi, _config(change=str(change)))
    assert result.success is False and "in the trash" in (result.error or "")


async def test_get_refuses_an_unknown_required_approval():
    result = await _run(
        GetChangeHandler, FakeGlpi(), _config(change="1", require_approval=["maybe"])
    )
    assert result.success is False and "is not an approval" in (result.error or "")


# --- wait ---------------------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(wait_module, "monotonic", fake.monotonic)
    monkeypatch.setattr(wait_module, "sleep", fake.sleep)
    return fake


def _scripted(glpi: FakeGlpi, change: int, states: list[tuple[int, int]]) -> None:
    """Each read of ``change`` moves it to the next (status, approval)."""
    script = iter(states)

    def respond(request, path):
        if path == f"/Change/{change}" and request.method == "GET":
            try:
                status, approval = next(script)
                glpi.changes[change].update(status=status, global_validation=approval)
            except StopIteration:
                pass
        return None

    glpi.intercept = respond


async def test_wait_polls_until_an_until_approval(clock):
    glpi = FakeGlpi()
    change = glpi.add_change()
    _scripted(glpi, change, [(1, 2), (1, 2), (1, 3)])
    result = await _run(
        WaitChangeHandler,
        glpi,
        _config(change=str(change), until_approvals=["accepted"], poll_interval_seconds=30),
    )
    assert result.success, result.error
    assert result.metrics["polls"] == 3
    assert result.output["approval"] == "accepted"
    assert result.output["waited_seconds"] == 60


async def test_wait_fails_early_on_a_fail_status_even_when_approved(clock):
    glpi = FakeGlpi()
    change = glpi.add_change()
    _scripted(glpi, change, [(14, 3)])
    result = await _run(
        WaitChangeHandler,
        glpi,
        _config(
            change=str(change),
            until_approvals=["accepted"],
            fail_statuses=["Cancelled"],
        ),
    )
    assert result.success is False
    assert "one of Fail Statuses" in (result.error or "")


async def test_wait_times_out_with_the_last_status(clock):
    glpi = FakeGlpi()
    change = glpi.add_change(status=9, global_validation=2)
    result = await _run(
        WaitChangeHandler,
        glpi,
        _config(
            change=str(change),
            until_statuses=["Accepted"],
            max_wait_seconds=100,
            poll_interval_seconds=30,
        ),
    )
    assert result.success is False
    assert "last status: Evaluation, approval: waiting" in (result.error or "")


async def test_wait_stops_at_once_on_a_missing_change(clock):
    glpi = FakeGlpi()
    result = await _run(WaitChangeHandler, glpi, _config(change="8", until_approvals=["accepted"]))
    assert result.success is False
    assert result.metrics["polls"] == 1


async def test_wait_reads_again_after_a_transient_error(clock):
    glpi = FakeGlpi()
    change = glpi.add_change(global_validation=3)
    answers = iter([_json(["ERROR", "down"], 502)])

    def flaky(request, path):
        if path == f"/Change/{change}":
            try:
                return next(answers)
            except StopIteration:
                pass
        return None

    glpi.intercept = flaky
    result = await _run(
        WaitChangeHandler, glpi, _config(change=str(change), until_approvals=["accepted"])
    )
    assert result.success, result.error
    assert result.metrics["polls"] == 2


def test_wait_refuses_a_value_in_both_lists():
    errors = WaitChangeHandler().validate_config(
        _config(change="1", until_statuses=["7"], fail_statuses=["Accepted"])
    )
    assert any("both Until Statuses and Fail Statuses" in e for e in errors)


# --- approval provider -----------------------------------------------------------------------


async def test_a_waiting_change_is_pending_without_reading_requests():
    glpi = FakeGlpi()
    change = glpi.add_change(global_validation=2)
    verdict = await _check(glpi, change=str(change))
    assert verdict.state is ApprovalVerdictState.PENDING
    assert verdict.ref is not None and verdict.ref.url == f"{GLPI}/front/change.form.php?id=1"
    assert not any("ChangeValidation" in call for call in glpi.calls)
    assert glpi.calls[-1] == "GET /killSession"


async def test_an_accepted_change_approves_with_its_approver_time_and_comment():
    glpi = FakeGlpi()
    change = glpi.add_change(global_validation=3)
    glpi.add_validation(
        change, 7, status=3, validation_date="2026-12-16 09:00:00", comment_validation="ok"
    )
    glpi.add_validation(
        change, 7, status=3, validation_date="2026-12-16 10:30:00", comment_validation="Go ahead"
    )
    verdict = await _check(glpi, change=str(change))
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor == "Jane Doe (jdoe)"
    assert verdict.comment == "Go ahead"
    # GLPI's clock runs an hour ahead of UTC.
    assert verdict.decided_at == datetime(2026, 12, 16, 9, 30, tzinfo=UTC)


async def test_the_actor_is_the_user_who_answered_not_the_one_asked():
    glpi = FakeGlpi()
    glpi.users[34] = {"id": 34, "name": "sub", "firstname": "Sam", "realname": "Stand-in"}
    change = glpi.add_change(global_validation=3)
    glpi.add_validation(
        change, 7, status=3, users_id_validate=34, validation_date="2026-12-16 10:00:00"
    )
    verdict = await _check(glpi, change=str(change))
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor == "Sam Stand-in (sub)"


async def test_a_refused_change_rejects():
    glpi = FakeGlpi()
    change = glpi.add_change(global_validation=4)
    glpi.add_validation(change, 7, status=4, validation_date="2026-12-16 10:00:00")
    verdict = await _check(glpi, change=str(change))
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.actor == "Jane Doe (jdoe)"


async def test_statuses_decide_too_and_a_rejection_is_read_first():
    glpi = FakeGlpi()
    change = glpi.add_change(status=14, global_validation=3)
    verdict = await _check(glpi, change=str(change), reject_statuses=["Cancelled"])
    assert verdict.state is ApprovalVerdictState.REJECTED
    # The approval says accepted, so a refusal row from earlier is not reported.
    assert verdict.actor is None


async def test_without_the_approval_field_only_statuses_decide():
    glpi = FakeGlpi()
    change = glpi.add_change(status=1, global_validation=3)
    verdict = await _check(
        glpi, change=str(change), use_approval_field=False, approve_statuses=["7"]
    )
    assert verdict.state is ApprovalVerdictState.PENDING


async def test_a_decision_node_takes_the_option_its_status_names():
    glpi = FakeGlpi()
    change = glpi.add_change(status=7)
    decision = {"kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    verdict = await _check(
        glpi, decision, change=str(change), option_statuses={"Accepted": "go", "14": "stop"}
    )
    assert verdict.state is ApprovalVerdictState.DECIDED and verdict.option == "go"


async def test_a_decision_node_never_rejects():
    glpi = FakeGlpi()
    change = glpi.add_change(status=1, global_validation=4)
    decision = {"kind": "decision", "options": [{"id": "go"}]}
    verdict = await _check(glpi, decision, change=str(change), option_statuses={"7": "go"})
    assert verdict.state is ApprovalVerdictState.PENDING


def test_provider_validation_checks_a_decision_nodes_option_map():
    provider = GlpiApprovalProvider()
    decision = {"kind": "decision", "options": [{"id": "go"}]}
    errors = provider.validate_config(
        {
            **_config(change="1", option_statuses={"7": "nope", "Accepted": "go"}),
            "_approval": decision,
        }
    )
    assert any("does not have: nope" in e for e in errors)
    assert any("more than once" in e for e in errors)
    assert (
        provider.validate_config({**_config(change="1"), "_approval": {"kind": "approval"}}) == []
    )
    errors = provider.validate_config(_config(change="1", use_approval_field=False))
    assert any("nothing can approve" in e for e in errors)


async def test_a_missing_change_is_a_permanent_error():
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(FakeGlpi(), change="3")
    assert caught.value.permanent is True


@pytest.mark.parametrize(("status", "permanent"), [(503, False), (403, True), (401, True)])
async def test_check_errors_are_classified(status, permanent):
    glpi = FakeGlpi()
    change = glpi.add_change()
    glpi.override[("GET", f"/Change/{change}")] = _json(["ERROR", "nope"], status)
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(glpi, change=str(change))
    assert caught.value.permanent is permanent


async def test_an_egress_refusal_is_permanent():
    provider = GlpiApprovalProvider(transport=httpx.MockTransport(FakeGlpi()))
    with pytest.raises(ApprovalCheckError) as caught:
        await provider.check(
            _config(change="1"), _ctx({}, FakeServices(deny={"glpi.example.test"}))
        )
    assert caught.value.permanent is True


async def test_invalid_settings_are_a_permanent_error_without_a_request():
    glpi = FakeGlpi()
    with pytest.raises(ApprovalCheckError) as caught:
        await _check(glpi, change="abc")
    assert caught.value.permanent is True
    assert glpi.requests == []


async def test_a_token_glpi_echoes_never_reaches_the_verdict():
    glpi = FakeGlpi()
    glpi.echo_token = True
    glpi.users[7]["name"] = TOKEN
    change = glpi.add_change(global_validation=3)
    glpi.add_validation(change, 7, status=3, validation_date="2026-12-16 10:00:00")
    verdict = await _check(glpi, change=str(change))
    assert TOKEN not in (verdict.actor or "")


def test_newest_decided_skips_other_changes_and_states():
    rows = [
        {"changes_id": 2, "status": 3, "validation_date": "2026-12-16 11:00:00"},
        {"changes_id": 1, "status": 4, "validation_date": "2026-12-16 12:00:00"},
        {"changes_id": 1, "status": 3, "validation_date": "2026-12-16 10:00:00", "id": 9},
    ]
    assert newest_decided(rows, 1, 3) == rows[2]
    assert newest_decided(rows, 1, 2) is None


def test_user_display():
    assert (
        user_display({"name": "jdoe", "firstname": "Jane", "realname": "Doe"}) == "Jane Doe (jdoe)"
    )
    assert user_display({"name": "jdoe"}) == "jdoe"
    assert user_display(None) is None
