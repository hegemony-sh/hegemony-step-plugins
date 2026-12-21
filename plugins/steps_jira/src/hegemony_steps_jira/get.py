# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``jira.issue.get``: read a Jira issue, and optionally require a status.

With Required Status the step is a gate: a flow that may change the network
only under an approved ticket starts with it, and fails when the ticket is
in any other status.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField, StepKind

from .client import (
    MAX_OUTPUT_DATA_BYTES,
    JiraClient,
    JiraConnection,
    fits_output,
    fold,
    status_names_errors,
)
from .common import BASE_FIELDS, IssueKeyField, JiraStepHandler, issue_output

HANDLER_ID = "jira.issue.get"
_FIELD_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,100}$")
MAX_FIELDS = 50


class GetIssueConfig(JiraConnection, IssueKeyField):
    """Config for ``jira.issue.get``."""

    fields: list[str] = Field(
        default_factory=list,
        title="Fields",
        description=(
            "More fields to read, by field ID, such as priority, duedate or "
            "customfield_10010; later steps read steps.<id>.output.fields.<field>. "
            "Summary, status, assignee and labels are always read."
        ),
        json_schema_extra={"x_group": "Issue", "x_placeholder": "priority"},
    )
    require_status: list[str] = Field(
        default_factory=list,
        title="Required Status",
        description=(
            "Statuses the issue must be in, case ignored, such as Approved; the step "
            "fails when it is in any other. Empty only reads the issue."
        ),
        json_schema_extra={
            "x_group": "Require",
            "x_empty_text": "Any status",
            "x_placeholder": "Approved",
        },
    )


_OUTPUT_FIELDS = (
    OutputField("key", "The issue's key", "string"),
    OutputField("id", "The issue's numeric ID", "string"),
    OutputField("status", "The issue's status, such as In Progress", "string"),
    OutputField("status_category", "The status's category: new, indeterminate or done", "string"),
    OutputField("summary", "The issue's summary", "string"),
    OutputField("assignee", "The assignee's display name, or null", "string"),
    OutputField("labels", "The issue's labels", "list"),
    OutputField("fields", "The fields Fields asked for, by field ID", "object"),
    OutputField("url", "Link that opens the issue in Jira", "string"),
)


class GetIssueHandler(JiraStepHandler):
    """Read a Jira issue; optionally fail unless it is in a required status."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.CHECK]
    display_name = "Get Jira Issue"
    description = (
        "Read a Jira issue's status, summary, assignee and chosen fields, and optionally "
        "require a status, such as an approved change ticket."
    )
    config_model = GetIssueConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if len(config.fields) > MAX_FIELDS:
            errors.append(f"'fields' lists more than {MAX_FIELDS} fields")
        for index, name in enumerate(config.fields, 1):
            if not _FIELD_ID_RE.match(name.strip()):
                errors.append(f"'fields' item {index} must be a field ID such as priority")
        errors += status_names_errors("require_status", config.require_status)
        return errors

    async def run(
        self, ctx: HandlerContext, client: JiraClient, config: GetIssueConfig
    ) -> HandlerResult:
        key = config.issue_key.strip()
        extra = [name.strip() for name in config.fields]
        reply = await client.get_issue(key, fields=list(dict.fromkeys([*BASE_FIELDS, *extra])))
        record: dict[str, Any] = {"action": "get", "key": key, "status": reply.status}
        if not reply.ok or not isinstance(reply.data, dict):
            return client.result(
                success=False,
                summary=f"get {key} failed",
                output={"key": key, "url": client.browse_url(key)},
                error=reply.error or "Jira's answer holds no issue",
                record=record,
            )
        issue = reply.data
        output = issue_output(client, issue)
        raw_fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
        chosen = {name: raw_fields.get(name) for name in extra}
        if not fits_output(chosen):
            output["fields"] = None
            return client.result(
                success=False,
                summary=f"{output['key']}: the fields asked for are too large",
                output=output,
                error=(
                    f"the fields asked for are larger than {MAX_OUTPUT_DATA_BYTES // 1024} KiB "
                    "together, more than a step's output holds; ask for fewer fields"
                ),
                record=record,
            )
        output["fields"] = chosen
        status = output["status"]
        required = [name.strip() for name in config.require_status]
        if required and fold(status) not in {fold(name) for name in required}:
            return client.result(
                success=False,
                summary=f"{output['key']} is {status}, not {' or '.join(required)}",
                output=output,
                error=(
                    f"{output['key']} is in status {status!r}; the step requires "
                    f"{' or '.join(repr(name) for name in required)}"
                ),
                record=record,
            )
        return client.result(
            success=True,
            summary=f"{output['key']} is {status}",
            output=output,
            record=record,
        )


__all__ = ["HANDLER_ID", "GetIssueConfig", "GetIssueHandler"]
