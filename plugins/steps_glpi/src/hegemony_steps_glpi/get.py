# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``glpi.change.get``: read a change, and optionally require a status or an approval.

With Required Status or Required Approval the step is a gate: a flow that may
change the network only under an approved change starts with it, and fails
when the change has any other status or approval.
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField, StepKind

from .client import (
    MAX_OUTPUT_DATA_BYTES,
    GlpiClient,
    GlpiConnection,
    approval_names_errors,
    approval_of,
    approval_value,
    as_int,
    field_names_errors,
    fits_output,
    status_names_errors,
    status_of,
    status_value,
    text_of,
)
from .common import ChangeField, GlpiStepHandler, change_output

HANDLER_ID = "glpi.change.get"
MAX_FIELDS = 50


class GetChangeConfig(GlpiConnection, ChangeField):
    """Config for ``glpi.change.get``."""

    fields: list[str] = Field(
        default_factory=list,
        title="Fields",
        description=(
            "More fields to read, by GLPI field name, such as rolloutplancontent or "
            "time_to_resolve; later steps read steps.<id>.output.fields.<field>. A "
            "dropdown, such as locations_id, gives its name. Id, title, status, "
            "approval, urgency, impact, priority, category and entity are always read."
        ),
        json_schema_extra={"x_group": "Change", "x_placeholder": "rolloutplancontent"},
    )
    require_status: list[str] = Field(
        default_factory=list,
        title="Required Status",
        description=(
            "Statuses the change must have, by value or English name, case ignored, "
            "such as 7 (Accepted); the step fails on any other. Empty requires none."
        ),
        json_schema_extra={
            "x_group": "Require",
            "x_empty_text": "Any status",
            "x_placeholder": "Accepted",
        },
    )
    require_approval: list[str] = Field(
        default_factory=list,
        title="Required Approval",
        description=(
            "Approvals the change must have: none, waiting, accepted or refused, case "
            "ignored, such as accepted; the step fails on any other. Empty requires none."
        ),
        json_schema_extra={
            "x_group": "Require",
            "x_empty_text": "Any approval",
            "x_placeholder": "accepted",
        },
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The change's id", "int"),
    OutputField("name", "The change's title", "string"),
    OutputField("status", "The change's status, such as Evaluation", "string"),
    OutputField("status_value", "The status's value, such as 9", "int"),
    OutputField("approval", "The change's approval: none, waiting, accepted or refused", "string"),
    OutputField("approval_value", "The approval's value, 1 to 4", "int"),
    OutputField("urgency", "The change's urgency, 1 to 5", "int"),
    OutputField("impact", "The change's impact, 1 to 5", "int"),
    OutputField("priority", "The change's priority, 1 to 6", "int"),
    OutputField("category", "The change's ITIL category, by name, or null", "string"),
    OutputField("entity", "The change's entity, by name", "string"),
    OutputField("fields", "The fields Fields asked for", "object"),
    OutputField("url", "Link that opens the change in GLPI", "string"),
)


class GetChangeHandler(GlpiStepHandler):
    """Read a GLPI change; optionally fail unless it has a required status or approval."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.CHECK]
    display_name = "Get GLPI Change"
    description = (
        "Read a GLPI change's status, approval and chosen fields, and optionally require "
        "a status or an approval, such as an accepted change."
    )
    config_model = GetChangeConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if len(config.fields) > MAX_FIELDS:
            errors.append(f"'fields' lists more than {MAX_FIELDS} fields")
        errors += field_names_errors("fields", config.fields)
        errors += status_names_errors("require_status", config.require_status)
        errors += approval_names_errors("require_approval", config.require_approval)
        return errors

    async def run(
        self, ctx: HandlerContext, client: GlpiClient, config: GetChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        reply = await client.get_change(ref, expand=True)
        record: dict[str, Any] = {"action": "get", "change": ref, "status": reply.status}
        if not reply.ok:
            return client.result(
                success=False,
                summary=f"get change {ref} failed",
                output={"id": None, "url": None},
                error=reply.error,
                record=record,
            )
        change = reply.data
        output = change_output(client, change)
        category = change.get("itilcategories_id")
        output.update(
            {
                "urgency": as_int(change.get("urgency")),
                "impact": as_int(change.get("impact")),
                "priority": as_int(change.get("priority")),
                # Expanded: a name, or 0 when the change has none.
                "category": None if category in (None, 0, "0", "") else str(category),
                "entity": text_of(change, "entities_id") or None,
            }
        )
        chosen = {name.strip(): change.get(name.strip()) for name in config.fields}
        if not fits_output({**output, "fields": chosen}):
            output["fields"] = None
            return client.result(
                success=False,
                summary=f"change {ref}: the fields asked for are too large",
                output=output,
                error=(
                    f"the fields asked for are larger than {MAX_OUTPUT_DATA_BYTES // 1024} KiB "
                    "together, more than a step's output holds; ask for fewer fields"
                ),
                record=record,
            )
        output["fields"] = chosen
        status, approval = output["status"], output["approval"]
        problems: list[str] = []
        statuses = {status_value(s) for s in config.require_status}
        if statuses and status_of(change) not in statuses:
            problems.append(
                f"change {ref} has status {status!r}; the step requires "
                f"{' or '.join(repr(s.strip()) for s in config.require_status)}"
            )
        approvals = {approval_value(s) for s in config.require_approval}
        if approvals and approval_of(change) not in approvals:
            problems.append(
                f"change {ref} has approval {approval!r}; the step requires "
                f"{' or '.join(repr(s.strip()) for s in config.require_approval)}"
            )
        if problems:
            return client.result(
                success=False,
                summary=f"change {ref} is {status} (approval {approval}), not as required",
                output=output,
                error="; ".join(problems),
                record=record,
            )
        return client.result(
            success=True,
            summary=f"change {ref} is {status} (approval {approval})",
            output=output,
            record=record,
        )


__all__ = ["HANDLER_ID", "GetChangeConfig", "GetChangeHandler"]
