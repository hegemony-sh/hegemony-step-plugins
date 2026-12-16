# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The SDK's approval provider contract: config validation and entry-point loading."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import BaseModel, ConfigDict

import hegemony_step_sdk.approvals as approvals
from hegemony_step_sdk import (
    APPROVAL_PROVIDER_ENTRY_POINT_GROUP,
    ApprovalVerdict,
    ApprovalVerdictState,
    BaseApprovalProvider,
    load_approval_providers,
    reset_loaded_approval_providers,
)


class _Config(BaseModel):
    issue_key: str


class _Provider(BaseApprovalProvider):
    provider_id = "demo"
    config_model = _Config

    async def check(self, config, ctx):  # type: ignore[override]
        return ApprovalVerdict(state=ApprovalVerdictState.PENDING)


def test_validate_config_reports_model_errors_by_field() -> None:
    assert _Provider().validate_config({"issue_key": "HAPPR-1"}) == []
    errors = _Provider().validate_config({})
    assert errors and errors[0].startswith("issue_key:")


def test_validate_config_ignores_the_hosts_keys() -> None:
    """The host sends the node's kind and options under ``_approval``; a strict model must pass."""

    class _Strict(BaseModel):
        model_config = ConfigDict(extra="forbid")
        issue_key: str

    class _StrictProvider(_Provider):
        config_model = _Strict

    approval = {"id": "a1", "kind": "decision", "options": [{"id": "go", "label": "Go"}]}
    assert _StrictProvider().validate_config({"issue_key": "HAPPR-1", "_approval": approval}) == []
    assert _StrictProvider().validate_config({"issue_key": "HAPPR-1", "other": 1})


@pytest.fixture
def entry_points(monkeypatch):
    loaded: list = []

    def fake_entry_points(*, group: str):
        assert group == APPROVAL_PROVIDER_ENTRY_POINT_GROUP
        return loaded

    monkeypatch.setattr("importlib.metadata.entry_points", fake_entry_points)
    reset_loaded_approval_providers(None)
    yield loaded
    reset_loaded_approval_providers(None)


def _ep(name: str, register) -> SimpleNamespace:
    return SimpleNamespace(name=name, load=lambda: register)


def test_loads_each_plugin_once_and_skips_a_broken_one(entry_points) -> None:
    calls: list[str] = []

    def good(registry) -> None:
        calls.append("good")
        registry.register_approval_provider(_Provider)

    def broken(registry) -> None:
        raise RuntimeError("bad plugin")

    entry_points.extend([_ep("broken", broken), _ep("good", good)])

    providers = load_approval_providers()
    again = load_approval_providers()

    assert set(providers) == {"demo"}
    assert again is providers
    assert calls == ["good"]


def test_a_duplicate_provider_id_is_refused(entry_points) -> None:
    registry = approvals._LoaderRegistry()
    registry.register_approval_provider(_Provider)
    with pytest.raises(ValueError, match="already registered"):
        registry.register_approval_provider(_Provider)


def test_a_plugin_that_fails_halfway_leaves_nothing_registered(entry_points) -> None:
    """Its provider would answer checks for a broken plugin and hold the id."""

    def half(registry) -> None:
        registry.register_approval_provider(_Provider)
        raise RuntimeError("failed after registering")

    class _Working(_Provider):
        pass

    def good(registry) -> None:
        registry.register_approval_provider(_Working)

    entry_points.extend([_ep("half", half), _ep("good", good)])

    providers = load_approval_providers()

    assert set(providers) == {"demo"}
    assert type(providers["demo"]) is _Working
