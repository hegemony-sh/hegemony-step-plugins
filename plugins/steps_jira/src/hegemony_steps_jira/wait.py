# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``jira.issue.wait``: wait until a Jira issue reaches a status.

Hegemony is not reachable from Jira, so the step asks: it reads the issue
every Poll Interval until its status is one of Until Statuses (success), one
of Fail Statuses (failure), or Max Wait runs out (failure). Each poll is a
direct read of the issue, never a search, so a change Jira has made is seen
at the next poll whatever its search index says.

A poll that cannot read the issue because Jira is busy or unreachable (a
rate limit, HTTP 5xx, a timeout) is tried again at the next poll. One that
cannot succeed later (no such issue, credentials refused, no access, a
destination the egress policy refuses) ends the step at once.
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
    JiraClient,
    JiraConnection,
    fold,
    status_names_errors,
    status_of,
)
from .common import IssueKeyField, JiraStepHandler

HANDLER_ID = "jira.issue.wait"
MIN_POLL_INTERVAL_SECONDS = 15
MAX_WAIT_LIMIT_SECONDS = 86_400
#: A poll starts only when at least this much time is left before the deadline.
MIN_POLL_SECONDS = 1.0


class WaitIssueConfig(JiraConnection, IssueKeyField):
    """Config for ``jira.issue.wait``."""

    until_statuses: list[str] = Field(
        min_length=1,
        title="Until Statuses",
        description=(
            "Statuses that end the wait with success, case ignored, such as Approved or Done."
        ),
        json_schema_extra={"x_group": "Wait until", "x_placeholder": "Approved"},
    )
    fail_statuses: list[str] = Field(
        default_factory=list,
        title="Fail Statuses",
        description=(
            "Statuses that end the wait with failure at once, case ignored, such as "
            "Rejected. Empty waits until Until Statuses or Max Wait."
        ),
        json_schema_extra={
            "x_group": "Wait until",
            "x_empty_text": "Only Max Wait fails the step",
            "x_placeholder": "Rejected",
        },
    )
    poll_interval_seconds: int = Field(
        default=60,
        ge=MIN_POLL_INTERVAL_SECONDS,
        le=3600,
        title="Poll Interval (sec)",
        description=(
            "Seconds from the start of one read of the issue to the start of the next. "
            "Defaults to 60; at least 15, to spare Jira's rate limits."
        ),
        json_schema_extra={"x_group": "Timing"},
    )
    max_wait_seconds: int = Field(
        default=3600,
        ge=1,
        le=MAX_WAIT_LIMIT_SECONDS,
        title="Max Wait (sec)",
        description=(
            "Time limit for the whole step, in seconds; the step fails when the issue "
            "has not reached Until Statuses by then. Defaults to 3600; at most 86400 "
            "(24 hours). The step's timeout is raised to cover it."
        ),
        json_schema_extra={"x_group": "Timing"},
    )


_OUTPUT_FIELDS = (
    OutputField("key", "The issue's key", "string"),
    OutputField("status", "The issue's last status read, or null", "string"),
    OutputField("status_category", "The status's category: new, indeterminate or done", "string"),
    OutputField("waited_seconds", "Seconds the step waited", "int"),
    OutputField("url", "Link that opens the issue in Jira", "string"),
)


def monotonic() -> float:
    """The loop's clock; tests replace it with a fake one."""
    return time.monotonic()


async def sleep(seconds: float) -> None:
    """The loop's pause between polls; tests replace it with a fake one."""
    await asyncio.sleep(seconds)


class WaitIssueHandler(JiraStepHandler):
    """Wait until a Jira issue reaches one of the given statuses."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.WAIT]
    display_name = "Wait For Jira Issue"
    description = (
        "Wait until a Jira issue reaches a status, such as Approved, and fail early on "
        "another, such as Rejected."
    )
    config_model = WaitIssueConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"poll_interval_seconds": 60, "max_wait_seconds": 3600}
    run_timeout_field = "max_wait_seconds"
    # A poll that starts just before Max Wait may take its whole request timeout.
    run_timeout_margin_seconds = DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS + MAX_REQUEST_TIMEOUT_SECONDS
    # The loop is the retry: a busy Jira is read again at the next poll.
    read_retries = 0

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        errors += status_names_errors("until_statuses", config.until_statuses)
        errors += status_names_errors("fail_statuses", config.fail_statuses)
        both = {fold(s) for s in config.until_statuses} & {fold(s) for s in config.fail_statuses}
        if both:
            errors.append(
                f"a status cannot be in both Until Statuses and Fail Statuses: {', '.join(sorted(both))}"
            )
        return errors

    async def run(
        self, ctx: HandlerContext, client: JiraClient, config: WaitIssueConfig
    ) -> HandlerResult:
        key = config.issue_key.strip()
        until = {fold(s) for s in config.until_statuses}
        fail = {fold(s) for s in config.fail_statuses}
        interval = config.poll_interval_seconds
        started = monotonic()
        deadline = started + config.max_wait_seconds
        output: dict[str, Any] = {
            "key": key,
            "status": None,
            "status_category": None,
            "waited_seconds": 0,
            "url": client.browse_url(key),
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
                record={"action": "wait", "key": key, "polls": polls, "status": output["status"]},
            )

        async def progress(message: str) -> None:
            await ctx.emit_progress(client.scrub.text(message))

        while True:
            poll_started = monotonic()
            left = deadline - poll_started
            if left <= 0 or (polls and left < MIN_POLL_SECONDS):
                break
            polls += 1
            reply = await client.get_issue(key, fields=["status"])
            if reply.ok:
                last_error = None
                status, category = status_of(reply.data)
                output["status"], output["status_category"] = status, category
                if status != seen:
                    seen = status
                    await progress(f"{key} is {status}")
                if fold(status) in until:
                    return finish(True, f"{key} reached {status}")
                if fold(status) in fail:
                    return finish(
                        False,
                        f"{key} reached {status}",
                        f"{key} reached status {status!r}, one of Fail Statuses",
                    )
            elif reply.permanent:
                return finish(False, f"waiting for {key} failed", reply.error)
            else:
                last_error = reply.error
                await progress(
                    f"could not read {key} ({reply.error}); trying again in {interval} s"
                )
            due = min(poll_started + interval, deadline)
            pause = due - monotonic()
            if pause > 0:
                await sleep(pause)
        wanted = " or ".join(config.until_statuses)
        reason = f"; last poll: {last_error}" if last_error else ""
        last = f" (last status: {output['status']})" if output["status"] else ""
        return finish(
            False,
            f"{key} did not reach {wanted} in time",
            f"{key} did not reach {wanted} within {config.max_wait_seconds} s{last}{reason}",
        )


__all__ = ["HANDLER_ID", "WaitIssueConfig", "WaitIssueHandler"]
