# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``glpi.change.wait``: wait until a change reaches a status or an approval.

Hegemony is not reachable from GLPI, so the step asks: it reads the change
every Poll Interval until its status is one of Until Statuses or its approval
one of Until Approvals (success), its status one of Fail Statuses or its
approval one of Fail Approvals (failure), or Max Wait runs out (failure).

A poll that cannot read the change because GLPI is busy or unreachable (a
rate limit, HTTP 5xx, a timeout) is tried again at the next poll. One that
cannot succeed later (no such change, credentials refused, no access, a
destination the egress policy refuses) ends the step at once. A session GLPI
has expired between two polls is opened again.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from pydantic import Field

from hegemony_step_sdk import (
    DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS,
    HandlerContext,
    HandlerResult,
    OutputField,
    StepKind,
)

from .client import (
    MAX_REQUEST_TIMEOUT_SECONDS,
    GlpiClient,
    GlpiConnection,
    approval_names_errors,
    approval_of,
    approval_value,
    status_names_errors,
    status_of,
    status_value,
)
from .common import ChangeField, GlpiStepHandler, change_output, describe

HANDLER_ID = "glpi.change.wait"
MIN_POLL_INTERVAL_SECONDS = 15
MAX_WAIT_LIMIT_SECONDS = 86_400
#: A poll starts only when at least this much time is left before the deadline.
MIN_POLL_SECONDS = 1.0


class WaitChangeConfig(GlpiConnection, ChangeField):
    """Config for ``glpi.change.wait``."""

    until_statuses: list[str] = Field(
        default_factory=list,
        title="Until Statuses",
        description=(
            "Statuses that end the wait with success, by value or English name, case "
            "ignored, such as 7 (Accepted)."
        ),
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "Accepted"},
    )
    until_approvals: list[str] = Field(
        default_factory=list,
        title="Until Approvals",
        description=(
            "Approvals that end the wait with success: none, waiting, accepted or "
            "refused, such as accepted. Give these, Until Statuses, or both."
        ),
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "accepted"},
    )
    fail_statuses: list[str] = Field(
        default_factory=list,
        title="Fail Statuses",
        description=(
            "Statuses that end the wait with failure at once, such as 14 (Cancelled). "
            "Empty waits until success or Max Wait."
        ),
        json_schema_extra={
            "x_group": "Wait until",
            "x_empty_text": "Only Max Wait fails the step",
            "x_placeholder": "Cancelled",
        },
    )
    fail_approvals: list[str] = Field(
        default_factory=list,
        title="Fail Approvals",
        description="Approvals that end the wait with failure at once, such as refused.",
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "refused"},
    )
    poll_interval_seconds: int = Field(
        default=60,
        ge=MIN_POLL_INTERVAL_SECONDS,
        le=3600,
        title="Poll Interval (sec)",
        description=(
            "Seconds from the start of one read of the change to the start of the next. "
            "Defaults to 60; at least 15, to spare GLPI."
        ),
        json_schema_extra={"x_group": "Timing"},
    )
    max_wait_seconds: int = Field(
        default=3600,
        ge=1,
        le=MAX_WAIT_LIMIT_SECONDS,
        title="Max Wait (sec)",
        description=(
            "Time limit for the whole step, in seconds; the step fails when the change "
            "has not reached Until Statuses or Until Approvals by then. Defaults to "
            "3600; at most 86400 (24 hours). The step's timeout is raised to cover it."
        ),
        json_schema_extra={"x_group": "Timing"},
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The change's id, once read", "int"),
    OutputField("name", "The change's title, once read", "string"),
    OutputField("status", "The change's last status read, or null", "string"),
    OutputField("status_value", "The status's value, or null", "int"),
    OutputField("approval", "The change's last approval read, or null", "string"),
    OutputField("approval_value", "The approval's value, or null", "int"),
    OutputField("waited_seconds", "Seconds the step waited", "int"),
    OutputField("url", "Link that opens the change in GLPI", "string"),
)


def monotonic() -> float:
    """The loop's clock; tests replace it with a fake one."""
    return time.monotonic()


async def sleep(seconds: float) -> None:
    """The loop's pause between polls; tests replace it with a fake one."""
    await asyncio.sleep(seconds)


class WaitChangeHandler(GlpiStepHandler):
    """Wait until a GLPI change reaches one of the given statuses or approvals."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.WAIT]
    display_name = "Wait For GLPI Change"
    description = (
        "Wait until a GLPI change reaches a status or an approval, such as accepted or "
        "Accepted, and fail early on another, such as refused or Cancelled."
    )
    config_model = WaitChangeConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"poll_interval_seconds": 60, "max_wait_seconds": 3600}
    run_timeout_field = "max_wait_seconds"
    # A poll that starts just before Max Wait may take its whole request timeout,
    # twice when GLPI has expired the session.
    run_timeout_margin_seconds = (
        DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS + 2 * MAX_REQUEST_TIMEOUT_SECONDS
    )
    # The loop is the retry: a busy GLPI is read again at the next poll.
    read_retries = 0

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if not config.until_statuses and not config.until_approvals:
            errors.append("give 'until_statuses', 'until_approvals' or both: what ends the wait")
        errors += status_names_errors("until_statuses", config.until_statuses)
        errors += status_names_errors("fail_statuses", config.fail_statuses)
        errors += approval_names_errors("until_approvals", config.until_approvals)
        errors += approval_names_errors("fail_approvals", config.fail_approvals)
        both = {status_value(s) for s in config.until_statuses} & {
            status_value(s) for s in config.fail_statuses
        }
        both.discard(None)
        if both:
            errors.append(
                "a status cannot be in both Until Statuses and Fail Statuses: "
                f"{', '.join(str(s) for s in sorted(v for v in both if v is not None))}"
            )
        both = {approval_value(s) for s in config.until_approvals} & {
            approval_value(s) for s in config.fail_approvals
        }
        both.discard(None)
        if both:
            errors.append(
                "an approval cannot be in both Until Approvals and Fail Approvals: "
                f"{', '.join(str(s) for s in sorted(v for v in both if v is not None))}"
            )
        return errors

    async def run(
        self, ctx: HandlerContext, client: GlpiClient, config: WaitChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        until_statuses = {status_value(s) for s in config.until_statuses}
        until_approvals = {approval_value(s) for s in config.until_approvals}
        fail_statuses = {status_value(s) for s in config.fail_statuses}
        fail_approvals = {approval_value(s) for s in config.fail_approvals}
        interval = config.poll_interval_seconds
        started = monotonic()
        deadline = started + config.max_wait_seconds
        output: dict[str, Any] = {
            "id": None,
            "name": None,
            "status": None,
            "status_value": None,
            "approval": None,
            "approval_value": None,
            "waited_seconds": 0,
            "url": None,
        }
        polls = 0
        last_error: str | None = None
        seen: str | None = None

        def finish(success: bool, summary: str, error: str | None = None) -> HandlerResult:
            output["waited_seconds"] = round(monotonic() - started)
            return client.result(
                success=success,
                summary=summary,
                output=output,
                error=error,
                metrics={"polls": polls},
                record={
                    "action": "wait",
                    "change": ref,
                    "polls": polls,
                    "status": output["status"],
                    "approval": output["approval"],
                },
            )

        async def progress(message: str) -> None:
            await ctx.emit_progress(client.scrub.text(message))

        while True:
            poll_started = monotonic()
            left = deadline - poll_started
            if left <= 0 or (polls and left < MIN_POLL_SECONDS):
                break
            polls += 1
            try:
                # A read may take no longer than Max Wait has left.
                reply = await asyncio.wait_for(client.get_change(ref), timeout=left)
            except TimeoutError:
                break
            if monotonic() > deadline:
                # The read outlasted Max Wait: its answer comes too late to count.
                break
            if reply.ok:
                last_error = None
                change = reply.data
                output.update(change_output(client, change))
                line = describe(change)
                if line != seen:
                    seen = line
                    await progress(line)
                status, approval = status_of(change), approval_of(change)
                if status in fail_statuses:
                    return finish(
                        False,
                        f"failed: {line}",
                        f"change {ref} reached status {output['status']!r}, one of Fail Statuses",
                    )
                if approval in fail_approvals:
                    return finish(
                        False,
                        f"failed: {line}",
                        f"change {ref} reached approval {output['approval']!r}, one of "
                        "Fail Approvals",
                    )
                # Failures first: a change can match an until list on one field
                # and a fail list on the other (accepted, but Cancelled).
                if status in until_statuses or approval in until_approvals:
                    return finish(True, f"reached: {line}")
            elif reply.permanent:
                return finish(False, f"waiting for change {ref} failed", reply.error)
            else:
                last_error = reply.error
                await progress(
                    f"could not read change {ref} ({reply.error}); trying again in {interval} s"
                )
            due = min(poll_started + interval, deadline)
            pause = due - monotonic()
            if pause > 0:
                await sleep(pause)
        wanted = " or ".join(s.strip() for s in [*config.until_statuses, *config.until_approvals])
        reason = f"; last poll: {last_error}" if last_error else ""
        last = (
            f" (last status: {output['status']}, approval: {output['approval']})"
            if output["status"] is not None
            else ""
        )
        return finish(
            False,
            f"change {ref} did not reach {wanted} in time",
            f"change {ref} did not reach {wanted} within {config.max_wait_seconds} s{last}{reason}",
        )


__all__ = ["HANDLER_ID", "WaitChangeConfig", "WaitChangeHandler"]
