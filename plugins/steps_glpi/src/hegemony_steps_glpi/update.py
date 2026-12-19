# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``glpi.change.update``: set a change's status and other fields.

The step reads the change first. Other Fields are written first, then the
status, unless the change already has it (``changed`` is false, so a re-run
passes). A status is given by its value (7) or its English name (Accepted).

GLPI stores any number as a status, even one a change does not have, so the
step accepts only a change's statuses. And GLPI may keep the old status (a
profile's status matrix forbids the move) while it answers that the update
worked, so the step reads the change again and fails when its status is not
the one asked for.
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import (
    CHANGE,
    GlpiClient,
    GlpiConnection,
    Reply,
    status_name,
    status_names_errors,
    status_of,
    status_value,
)
from .common import ChangeField, GlpiStepHandler
from .create import fields_errors

HANDLER_ID = "glpi.change.update"
#: Fields the step must not set through ``fields``.
RESERVED_FIELDS = frozenset({"id", "status", "global_validation", "is_deleted"})


class UpdateChangeConfig(GlpiConnection, ChangeField):
    """Config for ``glpi.change.update``."""

    status: str = Field(
        default="",
        title="Status",
        description=(
            "The status to move the change to: its value, such as 7, or its English "
            "name, such as Accepted, case ignored. A change's statuses: 1 New, 9 "
            "Evaluation, 10 Approval, 7 Accepted, 4 Pending, 11 Testing, 12 "
            "Qualification, 5 Applied, 8 Review, 6 Closed, and from GLPI 11 on 13 "
            "Refused and 14 Cancelled. A change already in it is left alone, so a re-run "
            "passes. Empty sets only Other Fields."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_empty_text": "Unchanged",
            "x_placeholder": "Accepted",
        },
    )
    fields: dict[str, Any] = Field(
        default_factory=dict,
        title="Other Fields",
        description=(
            "Fields to set as JSON, by GLPI field name, such as "
            '{"rolloutplancontent": "Done in two waves", "urgency": 4}. Values are '
            "text, numbers or true/false. Written before the status."
        ),
        json_schema_extra={"x_group": "Change", "x_rows": 4, "x_col_span": 2},
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The change's id", "int"),
    OutputField("status", "The change's status after the step, such as Accepted", "string"),
    OutputField("status_value", "The status's value, such as 7", "int"),
    OutputField("previous_status", "The change's status before the step", "string"),
    OutputField("changed", "Whether the step moved the change to another status", "bool"),
    OutputField("updated_fields", "Names of the Other Fields the step wrote", "list"),
    OutputField("url", "Link that opens the change in GLPI", "string"),
)


def _write_error(reply: Reply, change_id: int) -> Reply:
    """``reply`` as a failure when GLPI answered the update with false."""
    if not reply.ok:
        return reply
    # GLPI keys its answer by the change id, as text: read the unscrubbed answer,
    # where a short numeric password cannot have replaced the key.
    raw = reply.raw if reply.raw is not None else reply.data
    accepted = raw[0] if isinstance(raw, list) and raw else raw
    if isinstance(accepted, dict) and accepted.get(str(change_id)) is True:
        return reply
    answer = reply.data[0] if isinstance(reply.data, list) and reply.data else reply.data
    message = answer.get("message") if isinstance(answer, dict) else None
    return Reply(
        status=reply.status,
        error=f"GLPI did not update change {change_id}: {message or 'it answered false'}",
    )


class UpdateChangeHandler(GlpiStepHandler):
    """Move a GLPI change to a status, and set other fields."""

    handler_id = HANDLER_ID
    display_name = "Update GLPI Change"
    description = (
        "Move a GLPI change to a status, such as Accepted or Closed, and set other "
        "fields, such as its rollout plan."
    )
    config_model = UpdateChangeConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        status = config.status.strip()
        if not status and not config.fields:
            errors.append("set 'status', 'fields' or both: the step has nothing to change")
        if status and not (allow_templates and is_templated(status)):
            errors += status_names_errors("status", [status])
        errors += fields_errors("fields", config.fields, RESERVED_FIELDS)
        return errors

    async def run(
        self, ctx: HandlerContext, client: GlpiClient, config: UpdateChangeConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        wanted = status_value(config.status) if config.status.strip() else None
        output: dict[str, Any] = {
            "id": None,
            "status": None,
            "status_value": None,
            "previous_status": None,
            "changed": False,
            "updated_fields": [],
            "url": None,
        }
        record: dict[str, Any] = {"action": "update", "change": ref, "wanted": wanted}

        def failed(reply: Reply) -> HandlerResult:
            return client.result(
                success=False,
                summary=f"update of change {ref} failed",
                output=output,
                error=reply.error,
                record={**record, "status": reply.status},
            )

        def seen(change: Any) -> None:
            output["status_value"] = status_of(change)
            output["status"] = status_name(output["status_value"])

        reply = await client.get_change(ref)
        if not reply.ok:
            return failed(reply)
        change_id = int(ref)
        output.update({"id": change_id, "url": client.change_url(change_id)})
        seen(reply.data)
        output["previous_status"] = output["status"]
        path = f"{CHANGE}/{change_id}"

        if config.fields:
            reply = _write_error(
                await client.call(
                    "PUT", path, body={"input": dict(config.fields)}, expected_status="200"
                ),
                change_id,
            )
            if not reply.ok:
                return failed(reply)
            output["updated_fields"] = sorted(config.fields)
            # The status read before the write may be stale by now: without a
            # fresh one the step cannot tell whether the status is still right.
            reread = await client.get_change(ref)
            if not reread.ok:
                return failed(
                    Reply(
                        status=reread.status,
                        error=(
                            f"updated the fields of change {change_id}, but could not read "
                            f"it back: {reread.error}"
                        ),
                        transient=reread.transient,
                    )
                )
            seen(reread.data)

        if wanted is None or output["status_value"] == wanted:
            if wanted is None:
                summary = f"updated change {change_id}"
            elif config.fields:
                summary = f"updated change {change_id}; it is already {output['status']}"
            else:
                summary = f"change {change_id} is already {output['status']}"
            return client.result(
                success=True, summary=summary, output=output, record={**record, "changed": False}
            )

        reply = _write_error(
            await client.call(
                "PUT", path, body={"input": {"status": wanted}}, expected_status="200"
            ),
            change_id,
        )
        if not reply.ok:
            return failed(reply)
        after = await client.get_change(ref)
        if not after.ok:
            return failed(after)
        seen(after.data)
        if output["status_value"] != wanted:
            return failed(
                Reply(
                    status=after.status,
                    error=(
                        f"GLPI left change {change_id} in status {output['status']!r} instead "
                        f"of {status_name(wanted)!r}: the user's profile may not allow the "
                        f"move from {output['previous_status']!r} (Administration, Profiles, "
                        "Life cycle of changes)"
                    ),
                )
            )
        output["changed"] = True
        return client.result(
            success=True,
            summary=f"change {change_id}: {output['previous_status']} to {output['status']}",
            output=output,
            record={**record, "changed": True},
        )


__all__ = ["HANDLER_ID", "UpdateChangeConfig", "UpdateChangeHandler"]
