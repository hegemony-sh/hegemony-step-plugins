# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``glpi.change.comment``: add a followup to a change, private or public."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import CHANGE, GlpiClient, GlpiConnection, Reply, as_dict, as_int
from .common import ChangeField, GlpiStepHandler

HANDLER_ID = "glpi.change.comment"


class CommentConfig(GlpiConnection, ChangeField):
    """Config for ``glpi.change.comment``."""

    comment: str = Field(
        default="",
        title="Comment",
        description=(
            "The followup's text, as plain text. May use templates such as Run "
            "{{ run_id }} finished."
        ),
        json_schema_extra={"x_group": "Change", "x_rows": 4, "x_col_span": 2},
    )
    is_private: bool = Field(
        default=True,
        title="Private",
        description=(
            "Add a private followup (the default), which only technicians see, rather "
            "than a public one, which the requester sees too."
        ),
        json_schema_extra={"x_group": "Change"},
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The change's id", "int"),
    OutputField("followup_id", "The id of the followup the step added", "int"),
    OutputField("is_private", "Whether the followup is private", "bool"),
    OutputField("url", "Link that opens the change in GLPI", "string"),
)


class CommentHandler(GlpiStepHandler):
    """Add a followup to a GLPI change."""

    handler_id = HANDLER_ID
    display_name = "Comment on GLPI Change"
    description = (
        "Add a private or public followup to a GLPI change, such as a run's result or a link to it."
    )
    config_model = CommentConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"is_private": True}

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if not (allow_templates and is_templated(config.comment)) and not config.comment.strip():
            errors.append("'comment' is required")
        return errors

    async def run(
        self, ctx: HandlerContext, client: GlpiClient, config: CommentConfig
    ) -> HandlerResult:
        ref = config.change.strip()
        output: dict[str, Any] = {
            "id": None,
            "followup_id": None,
            "is_private": config.is_private,
            "url": None,
        }
        record: dict[str, Any] = {"action": "comment", "change": ref}
        reply = await client.get_change(ref)
        if reply.ok:
            change_id = int(ref)
            output.update({"id": change_id, "url": client.change_url(change_id)})
            reply = await client.call(
                "POST",
                f"{CHANGE}/{change_id}/ITILFollowup",
                body={
                    "input": {
                        "itemtype": CHANGE,
                        "items_id": change_id,
                        "content": config.comment,
                        "is_private": 1 if config.is_private else 0,
                    }
                },
                expected_status="201",
            )
            followup = as_int(as_dict(reply.data).get("id")) if reply.ok else None
            if reply.ok and not followup:
                # Not sent again: the followup may already be on the change.
                reply = Reply(
                    status=reply.status,
                    error=(
                        f"GLPI's answer to the followup has no id "
                        f"({as_dict(reply.data).get('message') or 'no message'}), so it could "
                        "not be confirmed; check the change before running the step again"
                    ),
                )
            output["followup_id"] = followup
        return client.result(
            success=reply.ok,
            summary=f"commented on change {ref}" if reply.ok else f"comment on change {ref} failed",
            output=output,
            error=reply.error,
            record={**record, "status": reply.status},
        )


__all__ = ["HANDLER_ID", "CommentConfig", "CommentHandler"]
