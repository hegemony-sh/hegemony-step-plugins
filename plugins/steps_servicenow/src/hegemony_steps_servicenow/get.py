# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``servicenow.change.get``: read a change request, and optionally require a state.

With Required State or Required Approval the step is a gate: a flow that may
change the network only under an approved change starts with it, and fails
when the change is in any other state or approval.
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField, StepKind

from .client import (
    MAX_OUTPUT_DATA_BYTES,
    ServiceNowClient,
    ServiceNowConnection,
    display_of,
    field_names_errors,
    fits_output,
    fold,
    matches,
    names_errors,
    value_of,
)
from .common import BASE_FIELDS, ChangeField, ServiceNowStepHandler, change_output

HANDLER_ID = "servicenow.change.get"
MAX_FIELDS = 50


class GetChangeConfig(ServiceNowConnection, ChangeField):
    """Config for ``servicenow.change.get``."""

    fields: list[str] = Field(
        default_factory=list,
        title="Fields",
        description=(
            "More fields to read, by field name, such as risk, start_date or cmdb_ci; "
            "later steps read steps.<id>.output.fields.<field>.value and .display_value. "
            "Number, state, approval, short description, type and assignment group are "
            "always read."
        ),
        json_schema_extra={"x_group": "Change", "x_placeholder": "risk"},
    )
    require_state: list[str] = Field(
        default_factory=list,
        title="Required State",
        description=(
            "States the change must be in, by value or name, case ignored, such as -2 "
            "(Scheduled) or -1 (Implement); the step fails when it is in any other. Names "
            "follow the account's language; values do not. Empty requires none."
        ),
        json_schema_extra={
            "x_group": "Require",
            "x_empty_text": "Any state",
            "x_placeholder": "-2",
        },
    )
    require_approval: list[str] = Field(
        default_factory=list,
        title="Required Approval",
        description=(
            "Approval values the change must have, case ignored, such as approved; the "
            "step fails on any other. Empty requires none."
        ),
        json_schema_extra={
            "x_group": "Require",
            "x_empty_text": "Any approval",
            "x_placeholder": "approved",
        },
    )


_OUTPUT_FIELDS = (
    OutputField("number", "The change request's number", "string"),
    OutputField("sys_id", "The change request's sys_id", "string"),
    OutputField("state", "The change's state, such as Assess", "string"),
    OutputField("state_value", "The state's value, such as -4", "string"),
    OutputField("approval", "The change's approval: not requested, requested, approved…", "string"),
    OutputField("short_description", "The change's short description", "string"),
    OutputField("type", "The change's type: normal, standard or emergency", "string"),
    OutputField("assignment_group", "The assignment group's name, or null", "string"),
    OutputField("fields", "The fields Fields asked for, with value and display_value", "object"),
    OutputField("url", "Link that opens the change request in ServiceNow", "string"),
)


class GetChangeHandler(ServiceNowStepHandler):
    """Read a ServiceNow change request; optionally fail unless it is in a required state."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.CHECK]
    display_name = "Get ServiceNow Change"
    description = (
        "Read a ServiceNow change request's state, approval and chosen fields, and "
        "optionally require a state or an approval, such as an approved change."
    )
    config_model = GetChangeConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if len(config.fields) > MAX_FIELDS:
            errors.append(f"'fields' lists more than {MAX_FIELDS} fields")
        errors += field_names_errors("fields", config.fields)
        errors += names_errors("require_state", config.require_state)
        errors += names_errors("require_approval", config.require_approval)
        return errors

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: GetChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        extra = [name.strip() for name in config.fields]
        reply = await client.get_change(ref, fields=list(dict.fromkeys([*BASE_FIELDS, *extra])))
        record: dict[str, Any] = {"action": "get", "change": ref, "status": reply.status}
        if not reply.ok:
            return client.result(
                success=False,
                summary=f"get {ref} failed",
                output={"number": None, "sys_id": None, "url": None},
                error=reply.error,
                record=record,
            )
        change = reply.data
        output = change_output(client, change)
        group = display_of(change, "assignment_group")
        output.update(
            {
                "short_description": value_of(change, "short_description"),
                "type": value_of(change, "type"),
                "assignment_group": group or None,
            }
        )
        chosen = {
            name: {
                "value": value_of(change, name),
                "display_value": display_of(change, name),
            }
            for name in extra
        }
        number = output["number"]
        if not fits_output({**output, "fields": chosen}):
            output["fields"] = None
            return client.result(
                success=False,
                summary=f"{number}: the fields asked for are too large",
                output=output,
                error=(
                    f"the fields asked for are larger than {MAX_OUTPUT_DATA_BYTES // 1024} KiB "
                    "together, more than a step's output holds; ask for fewer fields"
                ),
                record=record,
            )
        output["fields"] = chosen
        state, approval = output["state"], output["approval"]
        problems: list[str] = []
        states = [name.strip() for name in config.require_state]
        if states and not matches(change, "state", {fold(name) for name in states}):
            problems.append(
                f"{number} is in state {state!r}; the step requires "
                f"{' or '.join(repr(name) for name in states)}"
            )
        approvals = [name.strip() for name in config.require_approval]
        if approvals and not matches(change, "approval", {fold(name) for name in approvals}):
            problems.append(
                f"{number} has approval {approval!r}; the step requires "
                f"{' or '.join(repr(name) for name in approvals)}"
            )
        if problems:
            return client.result(
                success=False,
                summary=f"{number} is {state} (approval {approval}), not as required",
                output=output,
                error="; ".join(problems),
                record=record,
            )
        return client.result(
            success=True,
            summary=f"{number} is {state} (approval {approval})",
            output=output,
            record=record,
        )


__all__ = ["HANDLER_ID", "GetChangeConfig", "GetChangeHandler"]
