# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``servicenow.change.comment``: add a work note or a comment to a change request."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import CHANGE_TABLE, Reply, ServiceNowClient, ServiceNowConnection, as_dict, value_of
from .common import ChangeField, ServiceNowStepHandler

HANDLER_ID = "servicenow.change.comment"


class CommentConfig(ServiceNowConnection, ChangeField):
    """Config for ``servicenow.change.comment``."""

    comment: str = Field(
        default="",
        title="Comment",
        description=(
            "The text to add, as plain text. May use templates such as Run {{ run_id }} finished."
        ),
        json_schema_extra={"x_group": "Change", "x_rows": 4, "x_col_span": 2},
    )
    journal_field: Literal["work_notes", "comments"] = Field(
        default="work_notes",
        title="Add As",
        description=(
            "Where the text goes: a work note (work_notes, the default), which only "
            "fulfillers see, or an additional comment (comments), which the caller "
            "sees too."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_option_labels": {
                "work_notes": "Work note",
                "comments": "Additional comment",
            },
        },
    )


_OUTPUT_FIELDS = (
    OutputField("number", "The change request's number", "string"),
    OutputField("sys_id", "The change request's sys_id", "string"),
    OutputField("journal_field", "Where the text went: work_notes or comments", "string"),
    OutputField("url", "Link that opens the change request in ServiceNow", "string"),
)


class CommentHandler(ServiceNowStepHandler):
    """Add a work note or a comment to a ServiceNow change request."""

    handler_id = HANDLER_ID
    display_name = "Comment on ServiceNow Change"
    description = (
        "Add a work note or an additional comment to a ServiceNow change request, such "
        "as a run's result or a link to it."
    )
    config_model = CommentConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"journal_field": "work_notes"}

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if not (allow_templates and is_templated(config.comment)) and not config.comment.strip():
            errors.append("'comment' is required")
        return errors

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: CommentConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        journal = config.journal_field
        output: dict[str, Any] = {
            "number": None,
            "sys_id": None,
            "journal_field": journal,
            "url": None,
        }
        record: dict[str, Any] = {"action": "comment", "change": ref, "field": journal}
        reply = await client.get_change(ref, fields=[])
        if reply.ok:
            number = value_of(reply.data, "number")
            sys_id = value_of(reply.data, "sys_id")
            output.update({"number": number, "sys_id": sys_id, "url": client.record_url(sys_id)})
            reply = await client.call(
                "PATCH",
                f"{CHANGE_TABLE}/{sys_id}",
                query={"sysparm_fields": "number,sys_id"},
                body={journal: config.comment},
                expected_status="200",
            )
            written = as_dict(as_dict(reply.data).get("result"))
            if reply.ok and value_of(written, "sys_id") != sys_id:
                # Not sent again: the entry may already be on the change.
                reply = Reply(
                    status=reply.status,
                    error=(
                        f"ServiceNow's answer to the comment is not {number}, so the comment "
                        "could not be confirmed; check the change before running the step again"
                    ),
                )
        name = output["number"] or ref
        return client.result(
            success=reply.ok,
            summary=f"commented on {name}" if reply.ok else f"comment on {name} failed",
            output=output,
            error=reply.error,
            record={**record, "status": reply.status},
        )


__all__ = ["HANDLER_ID", "CommentConfig", "CommentHandler"]
