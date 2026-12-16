# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The GLPI steps and approval provider against a real GLPI.

GLPI runs from its official image with MariaDB beside it
(``scripts/run_glpi_integration.py``, which ``task test:integration:glpi`` and
the integration-external workflow call), or anywhere else these find it.
Settings, from the environment:

- ``HEGEMONY_IT_STEPS_GLPI_URL``: GLPI's address, such as ``http://127.0.0.1:8080``.
- ``HEGEMONY_IT_STEPS_GLPI_USER_TOKEN``: the API token of a user who may create,
  update, purge and approve changes (GLPI's ``glpi`` super-admin in the container).
- ``HEGEMONY_IT_STEPS_GLPI_APP_TOKEN``: the app token of an API client, or empty.
- ``HEGEMONY_IT_STEPS_GLPI_USER_ID``: that user's id (2 for ``glpi``), who is
  asked to approve and approves.

The same user approves through GLPI's API, as a person would in its UI. Every
change a test opens is purged when the module ends, pass or fail; one a crashed
run left behind carries ``HEGEMONY_IT_MARK`` in its title and is purged by the
next run.
"""

from __future__ import annotations

import uuid
from typing import Any, cast
from urllib.parse import urlparse

import httpx
import pytest

from hegemony_step_sdk import ApprovalVerdictState, HandlerServices
from hegemony_steps_glpi.approval import GlpiApprovalProvider
from hegemony_steps_glpi.client import GlpiClient, GlpiConnection
from hegemony_steps_glpi.comment import CommentHandler
from hegemony_steps_glpi.create import CreateChangeHandler, correlation_marker
from hegemony_steps_glpi.get import GetChangeHandler
from hegemony_steps_glpi.update import UpdateChangeHandler
from hegemony_steps_glpi.wait import WaitChangeHandler
from tests.integration.external.live import (
    LiveServices,
    context,
    env,
    everything,
    loopback_allowed,
    needs,
    ref,
)

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_STEPS_GLPI_URL",
        "HEGEMONY_IT_STEPS_GLPI_USER_TOKEN",
        "HEGEMONY_IT_STEPS_GLPI_USER_ID",
        how="run task test:integration:glpi, or set them for a GLPI (see this module's docstring)",
    ),
]

TOKEN_REF = ref("glpi/user_token")
APP_REF = ref("glpi/app_token")
HEGEMONY_IT_MARK = "[hegemony-it]"


def _url() -> str:
    return env("HEGEMONY_IT_STEPS_GLPI_URL").rstrip("/")


def _user() -> int:
    return int(env("HEGEMONY_IT_STEPS_GLPI_USER_ID"))


def _connection() -> dict[str, Any]:
    config: dict[str, Any] = {
        "url": _url(),
        "password": TOKEN_REF,
        "allow_insecure_auth": _url().startswith("http://"),
    }
    if env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN"):
        config["app_token"] = APP_REF
    return config


def _services() -> LiveServices:
    return LiveServices(
        {
            TOKEN_REF: env("HEGEMONY_IT_STEPS_GLPI_USER_TOKEN"),
            APP_REF: env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN"),
        }
    )


def _secrets() -> list[str]:
    return [
        s
        for s in (env("HEGEMONY_IT_STEPS_GLPI_USER_TOKEN"), env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN"))
        if s
    ]


@pytest.fixture(autouse=True)
def _reach_glpi(monkeypatch):
    """The container publishes GLPI on loopback, which the steps refuse by default."""
    host = urlparse(_url()).hostname or ""
    with loopback_allowed(monkeypatch, host, "127.0.0.1", "::1"):
        yield


async def _step(handler_class: type, config: dict[str, Any], **ctx: Any):
    result = await handler_class().execute(context({**_connection(), **config}, _services(), **ctx))
    text = everything(result)
    for secret in _secrets():
        assert secret not in text
    return result


async def _check(config: dict[str, Any], approval: dict[str, Any] | None = None):
    settings = {**_connection(), **config}
    if approval:
        settings["_approval"] = approval
    return await GlpiApprovalProvider().check(settings, context({}, _services()))


class Glpi:
    """GLPI's API as a person or an admin uses it: approve, refuse, purge."""

    def __init__(self) -> None:
        headers = {"Authorization": f"user_token {env('HEGEMONY_IT_STEPS_GLPI_USER_TOKEN')}"}
        if env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN"):
            headers["App-Token"] = env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN")
        self.http = httpx.Client(base_url=f"{_url()}/apirest.php", headers=headers, timeout=30)
        token = self.http.get("/initSession").raise_for_status().json()["session_token"]
        self.http.headers["Session-Token"] = token
        self.http.headers.pop("Authorization")
        self.created: list[int] = []

    def decide(self, change: int, status: int, comment: str = "") -> None:
        rows = self.http.get(f"/Change/{change}/ChangeValidation").raise_for_status().json()
        for row in rows:
            body = {"status": status, "comment_validation": comment}
            self.http.put(f"/ChangeValidation/{row['id']}", json={"input": body}).raise_for_status()

    def purge(self, change: int) -> None:
        self.http.request("DELETE", f"/Change/{change}", params={"force_purge": "true"})

    def leftovers(self) -> list[int]:
        rows = self.http.get(
            "/Change", params={"searchText[name]": HEGEMONY_IT_MARK, "range": "0-200"}
        ).json()
        return [row["id"] for row in rows] if isinstance(rows, list) else []

    def close(self) -> None:
        self.http.get("/killSession")
        self.http.close()


@pytest.fixture(scope="module")
def glpi():
    admin = Glpi()
    for change in admin.leftovers():
        admin.purge(change)
    yield admin
    for change in admin.created:
        admin.purge(change)
    admin.close()


async def _create(glpi: Glpi, **config: Any) -> dict[str, Any]:
    result = await _step(
        CreateChangeHandler,
        {
            "name": f"{HEGEMONY_IT_MARK} {uuid.uuid4().hex[:8]}",
            "content": "Upgrade core-1",
            **config,
        },
    )
    assert result.success, result.error
    glpi.created.append(result.output["id"])
    return result.output


async def test_create_asks_for_approval_and_a_retry_reuses_the_change(glpi):
    ids = {"run_id": f"it-{uuid.uuid4().hex[:8]}", "step_run_id": uuid.uuid4().hex}
    config = {
        "name": f"{HEGEMONY_IT_MARK} create",
        "content": "Upgrade core-1",
        "urgency": 4,
        "approvers": [_user()],
        "approval_comment": "Please approve",
        "fields": {"rolloutplancontent": "One node at a time"},
    }
    first = await _step(CreateChangeHandler, config, **ids)
    assert first.success, first.error
    glpi.created.append(first.output["id"])
    assert first.output["reused"] is False
    assert first.output["marker"] == correlation_marker(ids["run_id"], ids["step_run_id"])
    assert first.output["approvers_requested"] == [_user()]
    assert first.output["approval"] == "waiting"

    again = await _step(CreateChangeHandler, config, **ids)
    assert again.success, again.error
    assert again.output["id"] == first.output["id"]
    assert again.output["reused"] is True
    # Nobody is asked twice.
    assert again.output["approvers_requested"] == []

    got = await _step(
        GetChangeHandler,
        {"change": str(first.output["id"]), "fields": ["rolloutplancontent", "urgency"]},
    )
    assert got.success, got.error
    assert got.output["status"] == "New"
    assert got.output["approval"] == "waiting"
    assert got.output["fields"]["rolloutplancontent"] == "One node at a time"
    assert got.output["entity"]


async def test_the_provider_waits_then_approves_with_the_approver(glpi):
    change = await _create(glpi, approvers=[_user()])
    settings = {"change": str(change["id"])}
    pending = await _check(settings)
    assert pending.state is ApprovalVerdictState.PENDING
    assert pending.ref is not None and pending.ref.url and str(change["id"]) in pending.ref.url

    glpi.decide(change["id"], 3, "Looks good")
    verdict = await _check(settings)
    assert verdict.state is ApprovalVerdictState.APPROVED
    assert verdict.actor
    assert verdict.comment == "Looks good"
    assert verdict.decided_at is not None and verdict.decided_at.tzinfo is not None

    gate = await _step(
        GetChangeHandler, {"change": str(change["id"]), "require_approval": ["accepted"]}
    )
    assert gate.success, gate.error
    waited = await _step(
        WaitChangeHandler,
        {"change": str(change["id"]), "until_approvals": ["accepted"], "max_wait_seconds": 60},
    )
    assert waited.success, waited.error


async def test_a_refusal_rejects_and_fails_the_wait(glpi):
    change = await _create(glpi, approvers=[_user()])
    glpi.decide(change["id"], 4, "Not this week")
    verdict = await _check({"change": str(change["id"])})
    assert verdict.state is ApprovalVerdictState.REJECTED
    assert verdict.comment == "Not this week"
    waited = await _step(
        WaitChangeHandler,
        {
            "change": str(change["id"]),
            "until_approvals": ["accepted"],
            "fail_approvals": ["refused"],
            "max_wait_seconds": 60,
        },
    )
    assert waited.success is False
    assert "Fail Approvals" in (waited.error or "")


async def test_update_moves_the_status_and_a_decision_reads_it(glpi):
    change = await _create(glpi)
    ref_ = str(change["id"])
    decision = {"kind": "decision", "options": [{"id": "go"}, {"id": "stop"}]}
    settings = {"change": ref_, "option_statuses": {"Accepted": "go", "14": "stop"}}
    assert (await _check(settings, decision)).state is ApprovalVerdictState.PENDING

    moved = await _step(
        UpdateChangeHandler,
        {"change": ref_, "status": "accepted", "fields": {"backoutplancontent": "Reload"}},
    )
    assert moved.success, moved.error
    assert moved.output["previous_status"] == "New"
    assert moved.output["status"] == "Accepted"
    assert moved.output["changed"] is True
    assert moved.output["updated_fields"] == ["backoutplancontent"]

    again = await _step(UpdateChangeHandler, {"change": ref_, "status": "7"})
    assert again.success and again.output["changed"] is False

    verdict = await _check(settings, decision)
    assert verdict.state is ApprovalVerdictState.DECIDED
    assert verdict.option == "go"


async def test_comment_adds_a_private_followup(glpi):
    change = await _create(glpi)
    result = await _step(
        CommentHandler, {"change": str(change["id"]), "comment": "Run finished: ok"}
    )
    assert result.success, result.error
    assert result.output["followup_id"]
    row = glpi.http.get(f"/ITILFollowup/{result.output['followup_id']}").json()
    assert row["items_id"] == change["id"] and row["is_private"] == 1


async def test_a_session_glpi_closed_is_opened_again(glpi):
    change = await _create(glpi)
    client = GlpiClient(
        "glpi.change.get",
        GlpiConnection.model_validate(_connection()),
        cast(HandlerServices, _services()),
    )
    await client.prepare()
    assert (await client.get_change(str(change["id"]))).ok
    await client.close()
    # The client still holds no session; make it hold a dead one.
    await client.open_session()
    dead = client._session
    await client._session_call("GET", "killSession", None, None, "200")
    client._session = dead
    reply = await client.get_change(str(change["id"]))
    assert reply.ok, reply.error
    await client.close()


async def test_a_missing_change_is_a_permanent_error(glpi):
    from hegemony_step_sdk import ApprovalCheckError

    with pytest.raises(ApprovalCheckError) as caught:
        await _check({"change": "999999"})
    assert caught.value.permanent is True
    result = await _step(GetChangeHandler, {"change": "999999"})
    assert result.success is False and "no change 999999" in (result.error or "")


async def test_wrong_credentials_are_reported(glpi):
    services = LiveServices(
        {TOKEN_REF: "not-a-valid-glpi-token-0000", APP_REF: env("HEGEMONY_IT_STEPS_GLPI_APP_TOKEN")}
    )
    result = await GetChangeHandler().execute(context({**_connection(), "change": "1"}, services))
    assert result.success is False
    assert "credentials" in (result.error or "")
