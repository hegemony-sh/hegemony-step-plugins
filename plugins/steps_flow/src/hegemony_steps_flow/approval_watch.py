# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The hidden ``flow.approval_watch`` step: let an external system decide an approval.

An approval node whose ``params.external`` names an approval provider (Jira,
ServiceNow) is decided by that system, not by a person in Hegemony. Nothing
outside can reach Hegemony, so the platform asks: when the approval is
created, the workflow starts this step next to the approval's wait, under the
approval's step run. It runs until the approval is no longer pending:

* every ``poll_interval_seconds`` it calls the provider's ``check``;
* it reports every check to the platform's
  ``POST /internal/approvals/{id}/external-check``, where the API records it
  and, on a verdict, decides the approval exactly as a person's decision
  would (one race-safe write, audit, the workflow's signal, notifications);
* it ends when the API says the approval is no longer pending, whoever
  decided it; the workflow also cancels it when the approval ends another way
  (timeout, admin override, run cancelled).

The checks run inside this one step rather than in the workflow: in the
workflow each check would add events to the run's Temporal history, and a week
of checks every minute would pass its limit. As a step, a check gets what any
step gets: the run organization's secret references (redacted in all output),
the flow's egress policy, the organization's trusted CAs.

A failed check never decides anything. It is reported (the API records it on
the approval and warns in the run log), and the next check comes at the usual
interval, or five times slower (at most every 15 minutes) after a permanent
error such as a ticket that does not exist, so a fix made in the external
system is still picked up. The approval's own timeout bounds the wait.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from hegemony_step_sdk import (
    ApprovalCheckError,
    ApprovalVerdict,
    ApprovalVerdictState,
    BaseApprovalProvider,
    BaseHandler,
    ExternalApprovalRef,
    HandlerContext,
    HandlerResult,
    OutputField,
    StepKind,
    load_approval_providers,
)

logger = logging.getLogger(__name__)

#: The handler id the platform starts for an external approval.
APPROVAL_WATCH_HANDLER = "flow.approval_watch"

#: The provider config key carrying the host's view of the approval.
APPROVAL_INFO_KEY = "_approval"

#: Longest pause between checks after a permanent error.
MAX_BACKOFF_SECONDS = 15 * 60

#: Factor the interval grows by after a permanent error.
PERMANENT_ERROR_BACKOFF_FACTOR = 5

#: Longest error or status text sent to the API.
MAX_TEXT_CHARS = 500


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def verdict_payload(verdict: ApprovalVerdict | None) -> dict[str, Any] | None:
    """The ``verdict`` object of a check report; None while the system has not decided."""
    if verdict is None:
        return None
    state = ApprovalVerdictState(verdict.state)
    if state == ApprovalVerdictState.PENDING:
        return None
    return {
        "state": state.value,
        "option": verdict.option,
        "actor": verdict.actor,
        "decided_at": _iso(verdict.decided_at),
        "comment": verdict.comment,
    }


def next_delay_seconds(interval: int, *, permanent_error: bool) -> int:
    """How long to wait before the next check."""
    if not permanent_error:
        return interval
    return min(interval * PERMANENT_ERROR_BACKOFF_FACTOR, max(interval, MAX_BACKOFF_SECONDS))


def poll_interval(requested: Any, provider: BaseApprovalProvider) -> int:
    """The node's interval, else the provider's default; never below the provider's minimum."""
    minimum = max(1, int(provider.min_poll_interval_seconds))
    if isinstance(requested, int) and not isinstance(requested, bool):
        return max(requested, minimum)
    return max(int(provider.default_poll_interval_seconds), minimum)


class ApprovalWatchConfig(BaseModel):
    """What the platform passes when it starts the watch."""

    approval_id: str = Field(title="Approval ID", description="Id of the pending approval request")
    provider: str = Field(title="Provider", description="Approval provider id (e.g. jira)")
    poll_interval_seconds: int | None = Field(
        default=None,
        ge=1,
        title="Poll interval (sec)",
        description=(
            "Seconds between checks; the provider's default when unset, never "
            "below the provider's minimum"
        ),
    )
    provider_config: dict[str, Any] = Field(
        default_factory=dict,
        title="Provider settings",
        description="The provider's settings from the approval node",
    )
    approval: dict[str, Any] = Field(
        default_factory=dict, title="Approval", description="The approval's kind and options"
    )


class ApprovalWatchHandler(BaseHandler):
    """Check an external approval on a schedule until it is decided."""

    handler_id = APPROVAL_WATCH_HANDLER
    supported_kinds = [StepKind.WAIT]
    display_name = "External approval watch"
    description = (
        "Started by the platform for an approval decided by an external system; "
        "not placed in flows."
    )
    category = "flow"
    hidden = True
    config_model = ApprovalWatchConfig
    output_fields = (OutputField("checks", "Number of checks made", "int"),)

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        """Check until the API says the approval is no longer pending."""
        config = ctx.config
        approval_id = str(config["approval_id"])
        provider_id = str(config["provider"])
        provider_config = dict(config.get("provider_config") or {})
        approval_info = dict(config.get("approval") or {})
        approval_info["id"] = approval_id
        provider_config[APPROVAL_INFO_KEY] = approval_info

        provider = load_approval_providers().get(provider_id)
        if provider is None:
            error = f"Approval provider '{provider_id}' is not installed on this worker"
            await self._report(ctx, approval_id, error=error, permanent=True)
            return HandlerResult(success=False, summary=error, error=error)

        title = provider.title or provider_id
        interval = poll_interval(config.get("poll_interval_seconds"), provider)
        await ctx.emit_progress(f"Waiting for {title} to decide (checking every {interval}s)")
        last_line: str | None = None
        checks = 0
        while True:
            checks += 1
            verdict: ApprovalVerdict | None = None
            error: str | None = None
            permanent = False
            try:
                verdict = await provider.check(provider_config, ctx)
            except asyncio.CancelledError:
                raise
            except ApprovalCheckError as exc:
                error, permanent = str(exc)[:MAX_TEXT_CHARS], exc.permanent
            except Exception as exc:
                # A provider bug or an unexpected transport error: never shown
                # raw (it could quote a request), never a decision.
                logger.warning(
                    "Approval provider %s check failed (approval_id=%s): %s",
                    provider_id,
                    approval_id,
                    type(exc).__name__,
                )
                error = f"{title} check failed ({type(exc).__name__})"

            still_pending = await self._report(
                ctx,
                approval_id,
                verdict=verdict,
                ref=verdict.ref if verdict is not None else None,
                error=error,
                permanent=permanent,
            )
            line = error or (verdict.detail if verdict is not None else None)
            if line and line != last_line:
                await ctx.emit_progress(line[:MAX_TEXT_CHARS])
                last_line = line
            if not still_pending:
                return HandlerResult(
                    success=True,
                    summary=f"External approval settled after {checks} check(s)",
                    output={"checks": checks},
                )
            await asyncio.sleep(next_delay_seconds(interval, permanent_error=permanent))

    async def _report(
        self,
        ctx: HandlerContext,
        approval_id: str,
        *,
        verdict: ApprovalVerdict | None = None,
        ref: ExternalApprovalRef | None = None,
        error: str | None = None,
        permanent: bool = False,
    ) -> bool:
        """Send one check to the API; return whether the approval is still pending.

        A report the API does not take (it is down, it answered an error)
        keeps the watch going: the next check reports again. Only a clear
        answer that the approval is no longer pending, or no longer exists,
        ends the watch.
        """
        payload: dict[str, Any] = {
            "ref": ref.ref[:255] if ref is not None else None,
            "url": ref.url if ref is not None else None,
            "checked_at": datetime.now(UTC).isoformat(),
            "error": error,
            "error_permanent": permanent,
            "verdict": verdict_payload(verdict),
        }
        try:
            async with ctx.require_services().open_api_client() as client:
                response = await client.post(
                    f"/internal/approvals/{approval_id}/external-check", json=payload
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Could not report external approval check (approval_id=%s): %s",
                approval_id,
                type(exc).__name__,
            )
            return True
        if response.status_code == 404:
            return False
        if response.status_code != 200:
            logger.warning(
                "API refused external approval check (approval_id=%s): HTTP %s",
                approval_id,
                response.status_code,
            )
            return True
        return response.json().get("status") == "PENDING"
