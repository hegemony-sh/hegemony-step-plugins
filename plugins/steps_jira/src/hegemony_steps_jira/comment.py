# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``jira.issue.comment``: add a comment to a Jira issue."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .adf import rich_text
from .client import JiraClient, JiraConnection
from .common import IssueKeyField, JiraStepHandler

HANDLER_ID = "jira.issue.comment"


class CommentConfig(JiraConnection, IssueKeyField):
    """Config for ``jira.issue.comment``."""

    comment: Any = Field(
        default="",
        title="Comment",
        description=(
            "The comment. Plain text: a blank line starts a new paragraph. An Atlassian "
            "Document Format document (JSON with type doc) is sent as written. May use "
            "templates such as Run {{ run_id }} finished."
        ),
        json_schema_extra={"x_group": "Issue", "x_rows": 4, "x_col_span": 2},
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The new comment's ID", "string"),
    OutputField("key", "The issue's key", "string"),
    OutputField("url", "Link that opens the issue in Jira", "string"),
)


class CommentHandler(JiraStepHandler):
    """Add a comment to a Jira issue."""

    handler_id = HANDLER_ID
    display_name = "Comment on Jira Issue"
    description = "Add a comment to a Jira issue, such as a run's result or a link to it."
    config_model = CommentConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if allow_templates and is_templated(config.comment):
            return errors
        try:
            if rich_text("comment", config.comment) is None:
                errors.append("'comment' is required")
        except ValueError as exc:
            errors.append(str(exc))
        return errors

    async def run(
        self, ctx: HandlerContext, client: JiraClient, config: CommentConfig
    ) -> HandlerResult:
        key = config.issue_key.strip()
        body = rich_text("comment", config.comment)
        reply = await client.call(
            "POST",
            f"issue/{quote(key, safe='')}/comment",
            body={"body": body},
            expected_status="201",
        )
        data = reply.data if isinstance(reply.data, dict) else {}
        comment_id = str(data.get("id") or "") or None
        return client.result(
            success=reply.ok,
            summary=f"commented on {key}" if reply.ok else f"comment on {key} failed",
            output={"id": comment_id, "key": key, "url": client.browse_url(key)},
            error=reply.error,
            record={"action": "comment", "key": key, "status": reply.status},
        )


__all__ = ["HANDLER_ID", "CommentConfig", "CommentHandler"]
