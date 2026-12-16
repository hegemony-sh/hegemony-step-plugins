# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""flow.approval_watch: check an external approval until the platform says it is settled."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, cast

import httpx
import pytest

from hegemony_step_sdk import (
    ApprovalCheckError,
    ApprovalVerdict,
    ApprovalVerdictState,
    BaseApprovalProvider,
    ExternalApprovalRef,
    HandlerContext,
    HandlerServices,
    reset_loaded_approval_providers,
)
from hegemony_steps_flow import approval_watch as watch_module
from hegemony_steps_flow.approval_watch import ApprovalWatchHandler, next_delay_seconds

APPROVAL_ID = "6f1c2b9a-3d4e-4f50-8a61-7b8c9d0e1f23"
REF = ExternalApprovalRef(ref="HAPPR-12", url="https://jira.example/browse/HAPPR-12")


class ScriptedProvider(BaseApprovalProvider):
    """Answers each check with the next scripted verdict or error."""

    provider_id = "scripted"
    title = "Scripted"
    script: list[Any] = []
    seen_configs: list[dict[str, Any]] = []

    async def check(self, config, ctx):  # type: ignore[override]
        self.seen_configs.append(dict(config))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeApi:
    """The platform's external-check route: records reports, answers a status per call."""

    def __init__(self, statuses: list[Any]) -> None:
        self.statuses = statuses
        self.reports: list[dict[str, Any]] = []

    def client(self, **_kw: Any) -> httpx.AsyncClient:
        def handle(request: httpx.Request) -> httpx.Response:
            import json

            assert request.url.path.endswith("/external-check")
            self.reports.append(json.loads(request.content))
            answer = self.statuses.pop(0)
            if isinstance(answer, int):
                return httpx.Response(answer, json={"detail": "x"})
            if isinstance(answer, bytes):  # a 200 that is not the route's JSON
                return httpx.Response(200, content=answer)
            if isinstance(answer, dict):  # JSON without the expected fields
                return httpx.Response(200, json=answer)
            return httpx.Response(200, json={"status": answer, "applied": answer != "PENDING"})

        return httpx.AsyncClient(base_url="http://api", transport=httpx.MockTransport(handle))


class FakeServices:
    def __init__(self, api: FakeApi) -> None:
        self.open_api_client = api.client


@pytest.fixture(autouse=True)
def provider() -> Iterator[type[ScriptedProvider]]:
    ScriptedProvider.script = []
    ScriptedProvider.seen_configs = []
    reset_loaded_approval_providers({"scripted": ScriptedProvider()})
    yield ScriptedProvider
    reset_loaded_approval_providers(None)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch) -> list[float]:
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(watch_module.asyncio, "sleep", fake_sleep)
    return delays


def _ctx(api: FakeApi, **config: Any) -> HandlerContext:
    base = {
        "approval_id": APPROVAL_ID,
        "provider": "scripted",
        "poll_interval_seconds": 60,
        "provider_config": {"issue_key": "HAPPR-12"},
        "approval": {"kind": "approval"},
    }
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={**base, **config},
        target_roles=[],
        target_devices_by_role={},
        services=cast(HandlerServices, FakeServices(api)),
    )
    progress: list[str] = []

    async def emit(message: str, *_a: Any, **_k: Any) -> None:
        progress.append(message)

    ctx._emit_progress = emit  # type: ignore[attr-defined]
    return ctx


def _pending(detail: str = "HAPPR-12 is To Do") -> ApprovalVerdict:
    return ApprovalVerdict(state=ApprovalVerdictState.PENDING, ref=REF, detail=detail)


async def test_checks_until_the_verdict_is_applied(provider, no_sleep) -> None:
    decided_at = datetime(2026, 12, 11, 2, 26, tzinfo=UTC)
    provider.script = [
        _pending(),
        ApprovalVerdict(
            state=ApprovalVerdictState.APPROVED,
            ref=REF,
            actor="Jane Doe",
            decided_at=decided_at,
            detail="HAPPR-12 is Approved",
        ),
    ]
    api = FakeApi(["PENDING", "APPROVED"])

    result = await ApprovalWatchHandler().execute(_ctx(api))

    assert result.success
    assert result.output == {"checks": 2}
    assert no_sleep == [60]
    first, second = api.reports
    assert first["verdict"] is None
    assert first["ref"] == "HAPPR-12"
    assert first["url"] == REF.url
    assert second["verdict"] == {
        "state": "approved",
        "option": None,
        "actor": "Jane Doe",
        "decided_at": decided_at.isoformat(),
        "comment": None,
    }


async def test_an_interval_rendered_as_text_is_used(provider, no_sleep) -> None:
    """A templated setting arrives as a string; the watch still checks at that pace."""
    provider.script = [_pending(), ApprovalVerdict(state=ApprovalVerdictState.APPROVED, ref=REF)]
    api = FakeApi(["PENDING", "APPROVED"])

    result = await ApprovalWatchHandler().execute(_ctx(api, poll_interval_seconds="120"))

    assert result.success
    assert no_sleep == [120]


async def test_a_watch_started_without_its_settings_fails_without_checking(provider) -> None:
    api = FakeApi(["PENDING"])
    ctx = _ctx(api)
    ctx.config.pop("approval_id")

    result = await ApprovalWatchHandler().execute(ctx)

    assert result.success is False
    assert "approval_id" in (result.error or "")
    assert api.reports == []
    assert provider.seen_configs == []


async def test_provider_sees_the_approval_info(provider) -> None:
    provider.script = [ApprovalVerdict(state=ApprovalVerdictState.REJECTED, ref=REF)]
    api = FakeApi(["REJECTED"])
    options = [{"id": "go", "label": "Go"}]

    await ApprovalWatchHandler().execute(
        _ctx(api, approval={"kind": "decision", "options": options})
    )

    seen = provider.seen_configs[0]
    assert seen["issue_key"] == "HAPPR-12"
    assert seen["_approval"] == {"kind": "decision", "options": options, "id": APPROVAL_ID}


async def test_an_error_never_decides_and_a_permanent_one_slows_down(provider, no_sleep) -> None:
    provider.script = [
        ApprovalCheckError("HAPPR-12 not found or no access", permanent=True),
        ApprovalCheckError("Jira answered 503"),
        RuntimeError("boom with https://user:secret@jira"),
        ApprovalVerdict(state=ApprovalVerdictState.REJECTED, ref=REF),
    ]
    api = FakeApi(["PENDING", "PENDING", "PENDING", "REJECTED"])

    result = await ApprovalWatchHandler().execute(_ctx(api))

    assert result.success
    assert [r["verdict"] for r in api.reports[:3]] == [None, None, None]
    assert api.reports[0]["error"] == "HAPPR-12 not found or no access"
    assert api.reports[0]["error_permanent"] is True
    assert api.reports[1]["error_permanent"] is False
    # An unexpected exception is reported by type only: its text may quote a request.
    assert api.reports[2]["error"] == "Scripted check failed (RuntimeError)"
    assert "secret" not in str(api.reports)
    assert no_sleep == [300, 60, 60]


async def test_a_report_the_api_does_not_take_keeps_watching(provider, no_sleep) -> None:
    approved = ApprovalVerdict(state=ApprovalVerdictState.APPROVED, ref=REF)
    provider.script = [approved, approved]
    api = FakeApi([503, "APPROVED"])

    result = await ApprovalWatchHandler().execute(_ctx(api))

    assert result.success
    assert len(api.reports) == 2
    assert {report["step_run_id"] for report in api.reports} == {"sr"}


@pytest.mark.parametrize("answer", [{}, {"status": None}, b"<html>gateway</html>"])
async def test_an_answer_without_a_status_keeps_watching(provider, no_sleep, answer) -> None:
    """Only a clear status, or a 404, ends the watch: a malformed 200 is no answer."""
    approved = ApprovalVerdict(state=ApprovalVerdictState.APPROVED, ref=REF)
    provider.script = [approved, approved]
    api = FakeApi([answer, "APPROVED"])

    result = await ApprovalWatchHandler().execute(_ctx(api))

    assert result.success
    assert len(api.reports) == 2


async def test_an_approval_decided_elsewhere_ends_the_watch(provider) -> None:
    provider.script = [_pending()]
    api = FakeApi(["EXPIRED"])

    result = await ApprovalWatchHandler().execute(_ctx(api))

    assert result.success
    assert result.output == {"checks": 1}


async def test_a_missing_provider_is_reported_and_fails_the_watch(provider) -> None:
    api = FakeApi(["PENDING"])

    result = await ApprovalWatchHandler().execute(_ctx(api, provider="servicenow"))

    assert not result.success
    assert "not installed" in (result.error or "")
    assert api.reports[0]["error_permanent"] is True


def test_permanent_backoff_is_capped() -> None:
    assert next_delay_seconds(60, permanent_error=False) == 60
    assert next_delay_seconds(60, permanent_error=True) == 300
    assert next_delay_seconds(300, permanent_error=True) == 900
    assert next_delay_seconds(1800, permanent_error=True) == 1800


def test_poll_interval_uses_the_provider_default_and_minimum(provider) -> None:
    from hegemony_steps_flow.approval_watch import poll_interval

    p = provider()
    assert poll_interval(None, p) == 60
    assert poll_interval(120, p) == 120
    assert poll_interval(1, p) == 15


async def test_a_host_with_the_named_method_takes_the_report(provider) -> None:
    provider.script = [ApprovalVerdict(state=ApprovalVerdictState.APPROVED, ref=REF)]
    reports: list[tuple[str, dict[str, Any]]] = []

    class NamedServices:
        async def report_external_approval_check(self, approval_id, report):
            reports.append((approval_id, report))
            return "APPROVED"

    ctx = _ctx(FakeApi([]))
    ctx.services = cast(HandlerServices, NamedServices())

    result = await ApprovalWatchHandler().execute(ctx)

    assert result.success
    assert reports[0][0] == APPROVAL_ID
    assert reports[0][1]["verdict"]["state"] == "approved"


async def test_an_approval_id_that_is_not_a_uuid_makes_no_request(provider) -> None:
    provider.script = [_pending()]
    api = FakeApi([])

    result = await ApprovalWatchHandler().execute(_ctx(api, approval_id="../../runs/x"))

    assert result.success
    assert api.reports == []
