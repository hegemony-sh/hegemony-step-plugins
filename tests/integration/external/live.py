# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What the external-system integration tests share: the host's services and a context.

The steps run exactly as on a worker, through ``BaseHandler.execute``, against a
real server. Only the platform around them is stood in for, by
:class:`LiveServices`: secret references resolve from a table, the egress gate lets
everything through and records it, and the organization's trusted CAs are what a
test sets.
"""

from __future__ import annotations

import json
import os
import uuid
from contextlib import contextmanager
from typing import Any, cast

import pytest

from hegemony_step_sdk import HandlerContext, HandlerResult, HandlerServices
from hegemony_steps_http import security


def env(name: str) -> str:
    return os.environ.get(name, "").strip()


def needs(*names: str, how: str) -> pytest.MarkDecorator:
    """Skip a module unless every variable in ``names`` is set; ``how`` says who sets them."""
    missing = [name for name in names if not env(name)]
    return pytest.mark.skipif(bool(missing), reason=f"needs {', '.join(missing)}; {how}")


def ref(path: str) -> str:
    """A secret reference as a flow author writes it in a secret field."""
    return f"vault://orgs/acme/secrets/{path}"


class LiveServices:
    """The platform's side of ``HandlerServices`` that the external steps use."""

    def __init__(self, secrets: dict[str, str] | None = None, trusted_cas: str = "") -> None:
        #: Reference (without the template around it) -> value.
        self.secrets = dict(secrets or {})
        self.trusted_cas = trusted_cas
        self.gated: list[tuple[str, int, str]] = []
        self.resolved: list[str] = []

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        text = (ref or "").strip()
        self.resolved.append(source)
        for key, value in self.secrets.items():
            if text in (key, "{{ secret('" + key + "') }}"):
                return value
        return ""

    async def enforce_egress(
        self, host: str, port: int | None = None, *, proto: str | None = None, kind: str = ""
    ) -> None:
        self.gated.append((host, port or 0, kind))

    async def trusted_ca_certificates(self) -> str:
        return self.trusted_cas


def context(
    config: dict[str, Any], services: Any, *, step_id: str = "step", **extra: Any
) -> HandlerContext:
    """A step run of its own: a fresh run id and step run id per call unless given."""
    return HandlerContext(
        run_id=extra.pop("run_id", f"it-{uuid.uuid4().hex[:12]}"),
        flow_id="flow-it",
        flow_name="Integration test",
        step_run_id=extra.pop("step_run_id", uuid.uuid4().hex),
        step_id=step_id,
        config=config,
        timeout_seconds=extra.pop("timeout_seconds", 300),
        services=cast(HandlerServices, services),
        **extra,
    )


def everything(result: HandlerResult) -> str:
    """The whole result as text, to check a credential appears nowhere in it."""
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


@contextmanager
def loopback_allowed(monkeypatch: pytest.MonkeyPatch, *addresses: str):
    """Let the steps reach the test server on loopback, and nothing else on it.

    ``http.request``'s client (which the NetBox, Jira and ServiceNow steps share)
    refuses loopback addresses; the servers a run starts listen only there. Every
    other address is still judged by the real rule.
    """
    allowed = set(addresses) or {"127.0.0.1", "::1"}
    real = security.blocked_address_reason

    def reason(address: str) -> str | None:
        return None if address in allowed else real(address)

    monkeypatch.setattr(security, "blocked_address_reason", reason)
    yield
