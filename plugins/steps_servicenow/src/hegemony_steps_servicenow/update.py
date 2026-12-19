# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``servicenow.change.update``: set a change request's state and other fields.

The step reads the change request first. Other Fields are written first, as
a change model may need them (an assignment group, close notes) before it
lets the state move. Then the state, unless the change is already in it
(``changed`` is false, so a re-run passes). A state is given by its name
(Implement), sent with ``sysparm_input_display_value`` so ServiceNow maps it
to its value, or by its value (-1).

ServiceNow ignores a state name it does not know (it matches names case and
all: ``implement`` is not ``Implement``) and answers as if it had written it, and a change model refuses a move it does not allow. So the step
compares the state ServiceNow answers with the one asked for, and fails when
they differ.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import (
    CHANGE_TABLE,
    Reply,
    ServiceNowClient,
    ServiceNowConnection,
    as_dict,
    display_of,
    fold,
    matches,
    value_of,
)
from .common import ChangeField, ServiceNowStepHandler
from .create import fields_errors

HANDLER_ID = "servicenow.change.update"
#: Fields the step must not set through ``fields``.
RESERVED_FIELDS = frozenset({"state", "number", "sys_id"})
#: A state given by its value, such as -1 or 3.
_STATE_VALUE_RE = re.compile(r"^-?[0-9]{1,6}$")
_READ_FIELDS = "number,sys_id,state"


class UpdateChangeConfig(ServiceNowConnection, ChangeField):
    """Config for ``servicenow.change.update``."""

    state: str = Field(
        default="",
        title="State",
        description=(
            "The state to move the change to: its name as ServiceNow shows it, such as "
            "Implement or Closed (ServiceNow matches the case), or its value, such as -1. "
            "A change already in it is left alone, so a re-run passes. Empty sets only "
            "Other Fields."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_empty_text": "Unchanged",
            "x_placeholder": "Implement",
        },
    )
    fields: dict[str, Any] = Field(
        default_factory=dict,
        title="Other Fields",
        description=(
            "Fields to set as JSON, by field name, such as "
            '{"close_code": "successful", "close_notes": "Done"}. Values are text, '
            "numbers or true/false. Written before the state."
        ),
        json_schema_extra={"x_group": "Change", "x_rows": 4, "x_col_span": 2},
    )


_OUTPUT_FIELDS = (
    OutputField("number", "The change request's number", "string"),
    OutputField("sys_id", "The change request's sys_id", "string"),
    OutputField("state", "The change's state after the step, such as Implement", "string"),
    OutputField("state_value", "The state's value, such as -1", "string"),
    OutputField("previous_state", "The change's state before the step", "string"),
    OutputField("changed", "Whether the step moved the change to another state", "bool"),
    OutputField("updated_fields", "Names of the Other Fields the step wrote", "list"),
    OutputField("url", "Link that opens the change request in ServiceNow", "string"),
)


class UpdateChangeHandler(ServiceNowStepHandler):
    """Move a ServiceNow change request to a state, and set other fields."""

    handler_id = HANDLER_ID
    display_name = "Update ServiceNow Change"
    description = (
        "Move a ServiceNow change request to a state, such as Implement or Closed, and "
        "set other fields, such as close notes."
    )
    config_model = UpdateChangeConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        state = config.state.strip()
        if not state and not config.fields:
            errors.append("set 'state', 'fields' or both: the step has nothing to change")
        if state and not (allow_templates and is_templated(state)) and "\n" in state:
            errors.append("'state' must be one line")
        errors += fields_errors("fields", config.fields, RESERVED_FIELDS)
        return errors

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: UpdateChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        wanted = config.state.strip()
        output: dict[str, Any] = {
            "number": None,
            "sys_id": None,
            "state": None,
            "state_value": None,
            "previous_state": None,
            "changed": False,
            "updated_fields": [],
            "url": None,
        }
        record: dict[str, Any] = {"action": "update", "change": ref, "wanted": wanted or None}

        def failed(reply: Reply) -> HandlerResult:
            return client.result(
                success=False,
                summary=f"update of {output['number'] or ref} failed",
                output=output,
                error=reply.error,
                record={**record, "status": reply.status},
            )

        def seen(change: Any) -> None:
            output["state"] = display_of(change, "state")
            output["state_value"] = value_of(change, "state")

        reply = await client.get_change(ref, fields=["state"])
        if not reply.ok:
            return failed(reply)
        change = reply.data
        number = value_of(change, "number")
        sys_id = value_of(change, "sys_id")
        output.update({"number": number, "sys_id": sys_id, "url": client.record_url(sys_id)})
        output["previous_state"] = display_of(change, "state")
        seen(change)
        path = f"{CHANGE_TABLE}/{sys_id}"
        query = {
            "sysparm_display_value": "all",
            "sysparm_exclude_reference_link": "true",
            "sysparm_fields": _READ_FIELDS,
        }

        if config.fields:
            reply = await client.call(
                "PATCH", path, query=query, body=dict(config.fields), expected_status="200"
            )
            if not reply.ok:
                return failed(reply)
            output["updated_fields"] = sorted(config.fields)
            written = as_dict(reply.data).get("result")
            if isinstance(written, dict) and value_of(written, "state"):
                change = written
                seen(change)

        target = {fold(wanted)}
        if not wanted or matches(change, "state", target):
            summary = f"{number} is already {output['state']}" if wanted else f"updated {number}"
            if wanted and config.fields:
                summary = f"updated {number}; it is already {output['state']}"
            return client.result(
                success=True,
                summary=summary,
                output=output,
                record={**record, "changed": False},
            )

        by_name = not _STATE_VALUE_RE.fullmatch(wanted)
        reply = await client.call(
            "PATCH",
            path,
            query={**query, "sysparm_input_display_value": str(by_name).lower()},
            body={"state": wanted},
            expected_status="200",
        )
        if not reply.ok:
            return failed(reply)
        after = as_dict(reply.data).get("result")
        if not isinstance(after, dict) or not value_of(after, "state"):
            return failed(
                Reply(status=reply.status, error="ServiceNow's answer to the update has no state")
            )
        seen(after)
        if not matches(after, "state", target):
            return failed(
                Reply(
                    status=reply.status,
                    error=(
                        f"ServiceNow left {number} in state {output['state']!r} instead of "
                        f"{wanted!r}: the change has no state of that name (ServiceNow "
                        "matches the case) or value, or its change model does not allow "
                        f"the move from {output['previous_state']!r}"
                    ),
                )
            )
        output["changed"] = True
        return client.result(
            success=True,
            summary=f"{number}: {output['previous_state']} to {output['state']}",
            output=output,
            record={**record, "changed": True},
        )


__all__ = ["HANDLER_ID", "UpdateChangeConfig", "UpdateChangeHandler"]
