# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``servicenow.change.wait``: wait until a change request reaches a state or approval.

Hegemony is not reachable from ServiceNow, so the step asks: it reads the
change request every Poll Interval until its state is one of Until States or
its approval one of Until Approvals (success), its state one of Fail States
or its approval one of Fail Approvals (failure), or Max Wait runs out
(failure).

A poll that cannot read the change because the instance is busy or
unreachable (a rate limit, HTTP 5xx, a timeout) is tried again at the next
poll. One that cannot succeed later (no such change, credentials refused, no
access, a destination the egress policy refuses) ends the step at once.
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
    ServiceNowClient,
    ServiceNowConnection,
    fold,
    matches,
    names_errors,
)
from .common import ChangeField, ServiceNowStepHandler, change_output, describe

HANDLER_ID = "servicenow.change.wait"
MIN_POLL_INTERVAL_SECONDS = 15
MAX_WAIT_LIMIT_SECONDS = 86_400
#: A poll starts only when at least this much time is left before the deadline.
MIN_POLL_SECONDS = 1.0


class WaitChangeConfig(ServiceNowConnection, ChangeField):
    """Config for ``servicenow.change.wait``."""

    until_states: list[str] = Field(
        default_factory=list,
        title="Until States",
        description=(
            "States that end the wait with success, by value or name, case ignored, such "
            "as -2 (Scheduled) or -1 (Implement). Names follow the account's language; "
            "values do not."
        ),
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "-2"},
    )
    until_approvals: list[str] = Field(
        default_factory=list,
        title="Until Approvals",
        description=(
            "Approval values that end the wait with success, case ignored, such as "
            "approved. Give these, Until States, or both."
        ),
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "approved"},
    )
    fail_states: list[str] = Field(
        default_factory=list,
        title="Fail States",
        description=(
            "States that end the wait with failure at once, such as 4 (Canceled). Empty "
            "waits until success or Max Wait."
        ),
        json_schema_extra={
            "x_group": "Wait until",
            "x_empty_text": "Only Max Wait fails the step",
            "x_placeholder": "4",
        },
    )
    fail_approvals: list[str] = Field(
        default_factory=list,
        title="Fail Approvals",
        description="Approval values that end the wait with failure at once, such as rejected.",
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "rejected"},
    )
    poll_interval_seconds: int = Field(
        default=60,
        ge=MIN_POLL_INTERVAL_SECONDS,
        le=3600,
        title="Poll Interval (sec)",
        description=(
            "Seconds from the start of one read of the change to the start of the next. "
            "Defaults to 60; at least 15, to spare the instance."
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
            "has not reached Until States or Until Approvals by then. Defaults to 3600; "
            "at most 86400 (24 hours). The step's timeout is raised to cover it."
        ),
        json_schema_extra={"x_group": "Timing"},
    )


_OUTPUT_FIELDS = (
    OutputField("number", "The change request's number, once read", "string"),
    OutputField("sys_id", "The change request's sys_id, once read", "string"),
    OutputField("state", "The change's last state read, or null", "string"),
    OutputField("state_value", "The state's value, or null", "string"),
    OutputField("approval", "The change's last approval read, or null", "string"),
    OutputField("waited_seconds", "Seconds the step waited", "int"),
    OutputField("url", "Link that opens the change request in ServiceNow", "string"),
)


def monotonic() -> float:
    """The loop's clock; tests replace it with a fake one."""
    return time.monotonic()


async def sleep(seconds: float) -> None:
    """The loop's pause between polls; tests replace it with a fake one."""
    await asyncio.sleep(seconds)


def _overlap(first: list[str], second: list[str]) -> set[str]:
    return {fold(s) for s in first} & {fold(s) for s in second}


class WaitChangeHandler(ServiceNowStepHandler):
    """Wait until a ServiceNow change request reaches one of the given states or approvals."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.WAIT]
    display_name = "Wait For ServiceNow Change"
    description = (
        "Wait until a ServiceNow change request reaches a state or an approval, such as "
        "approved or Scheduled, and fail early on another, such as rejected or Canceled."
    )
    config_model = WaitChangeConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"poll_interval_seconds": 60, "max_wait_seconds": 3600}
    run_timeout_field = "max_wait_seconds"
    # A poll that starts just before Max Wait may take its whole request timeout.
    run_timeout_margin_seconds = DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS + MAX_REQUEST_TIMEOUT_SECONDS
    # The loop is the retry: a busy instance is read again at the next poll.
    read_retries = 0

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if not config.until_states and not config.until_approvals:
            errors.append("give 'until_states', 'until_approvals' or both: what ends the wait")
        for name in ("until_states", "until_approvals", "fail_states", "fail_approvals"):
            errors += names_errors(name, getattr(config, name))
        both = _overlap(config.until_states, config.fail_states)
        if both:
            errors.append(
                f"a state cannot be in both Until States and Fail States: {', '.join(sorted(both))}"
            )
        both = _overlap(config.until_approvals, config.fail_approvals)
        if both:
            errors.append(
                "an approval cannot be in both Until Approvals and Fail Approvals: "
                f"{', '.join(sorted(both))}"
            )
        return errors

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: WaitChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        until_states = {fold(s) for s in config.until_states}
        until_approvals = {fold(s) for s in config.until_approvals}
        fail_states = {fold(s) for s in config.fail_states}
        fail_approvals = {fold(s) for s in config.fail_approvals}
        interval = config.poll_interval_seconds
        started = monotonic()
        deadline = started + config.max_wait_seconds
        output: dict[str, Any] = {
            "number": None,
            "sys_id": None,
            "state": None,
            "state_value": None,
            "approval": None,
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
                    "state": output["state"],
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
                reply = await asyncio.wait_for(
                    client.get_change(ref, fields=["state", "approval"]), timeout=left
                )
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
                if matches(change, "state", fail_states):
                    return finish(
                        False,
                        f"failed: {line}",
                        f"{output['number']} reached state {output['state']!r}, one of Fail States",
                    )
                if matches(change, "approval", fail_approvals):
                    return finish(
                        False,
                        f"failed: {line}",
                        f"{output['number']} reached approval {output['approval']!r}, one of "
                        "Fail Approvals",
                    )
                # Failures first: a change can match an until list on one field
                # and a fail list on the other (approved, but Canceled).
                if matches(change, "state", until_states) or matches(
                    change, "approval", until_approvals
                ):
                    return finish(True, f"reached: {line}")
            elif reply.permanent:
                return finish(False, f"waiting for {ref} failed", reply.error)
            else:
                last_error = reply.error
                await progress(
                    f"could not read {ref} ({reply.error}); trying again in {interval} s"
                )
            due = min(poll_started + interval, deadline)
            pause = due - monotonic()
            if pause > 0:
                await sleep(pause)
        wanted = " or ".join([*config.until_states, *config.until_approvals])
        reason = f"; last poll: {last_error}" if last_error else ""
        last = (
            f" (last state: {output['state']}, approval: {output['approval']})"
            if output["state"] is not None
            else ""
        )
        return finish(
            False,
            f"{ref} did not reach {wanted} in time",
            f"{ref} did not reach {wanted} within {config.max_wait_seconds} s{last}{reason}",
        )


__all__ = ["HANDLER_ID", "WaitChangeConfig", "WaitChangeHandler"]
