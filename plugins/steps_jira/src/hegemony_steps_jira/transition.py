# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``jira.issue.transition``: move a Jira issue through its workflow.

The step reads the issue's status first: an issue already in the target
status is left alone (``changed`` is false), so a re-run passes. Otherwise it
lists the transitions the issue offers from its status and takes the one
whose name, or whose target status, matches (case ignored).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .adf import rich_text
from .client import JiraClient, JiraConnection, Reply, as_dict, fold, status_of
from .common import IssueKeyField, JiraStepHandler

HANDLER_ID = "jira.issue.transition"


class TransitionConfig(JiraConnection, IssueKeyField):
    """Config for ``jira.issue.transition``."""

    transition: str = Field(
        min_length=1,
        title="Transition or Status",
        description=(
            "Where to move the issue: the target status (such as Done) or the "
            "transition's name (such as Approve), case ignored. A status is the safer "
            "choice: an issue already in it is left alone, so a re-run passes."
        ),
        json_schema_extra={"x_group": "Issue", "x_placeholder": "Done"},
    )
    comment: Any = Field(
        default="",
        title="Comment",
        description=(
            "A comment added with the transition, as plain text or an Atlassian Document "
            "Format document. Empty adds none. Not added when the issue is already in "
            "the target status."
        ),
        json_schema_extra={
            "x_group": "Issue",
            "x_empty_text": "No comment",
            "x_rows": 3,
            "x_col_span": 2,
        },
    )


_OUTPUT_FIELDS = (
    OutputField("key", "The issue's key", "string"),
    OutputField("status", "The issue's status after the step", "string"),
    OutputField("previous_status", "The issue's status before the step", "string"),
    OutputField("changed", "Whether the step moved the issue", "bool"),
    OutputField("transition", "Name of the transition taken, or null", "string"),
    OutputField("url", "Link that opens the issue in Jira", "string"),
)


def _describe(transition: dict[str, Any]) -> str:
    to = as_dict(transition.get("to"))
    return f"{transition.get('name')} (to {to.get('name')})"


def pick_transition(transitions: list[dict[str, Any]], wanted: str) -> dict[str, Any] | None:
    """The transition named ``wanted``, else the first one leading to status ``wanted``."""
    target = fold(wanted)
    for transition in transitions:
        if fold(transition.get("name")) == target:
            return transition
    for transition in transitions:
        to = transition.get("to")
        if isinstance(to, dict) and fold(to.get("name")) == target:
            return transition
    return None


class TransitionHandler(JiraStepHandler):
    """Move a Jira issue to a status, or through a named transition."""

    handler_id = HANDLER_ID
    display_name = "Transition Jira Issue"
    description = (
        "Move a Jira issue to a target status or through a named transition, with an "
        "optional comment."
    )
    config_model = TransitionConfig
    output_fields = _OUTPUT_FIELDS

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        if not config.transition.strip():
            errors.append("'transition' is required")
        if not (allow_templates and is_templated(config.comment)):
            try:
                rich_text("comment", config.comment)
            except ValueError as exc:
                errors.append(str(exc))
        return errors

    async def run(
        self, ctx: HandlerContext, client: JiraClient, config: TransitionConfig
    ) -> HandlerResult:
        key = config.issue_key.strip()
        wanted = config.transition.strip()
        output: dict[str, Any] = {
            "key": key,
            "status": None,
            "previous_status": None,
            "changed": False,
            "transition": None,
            "url": client.browse_url(key),
        }
        record: dict[str, Any] = {"action": "transition", "key": key, "wanted": wanted}

        def failed(reply: Reply) -> HandlerResult:
            return client.result(
                success=False,
                summary=f"transition of {key} failed",
                output=output,
                error=reply.error,
                record={**record, "status": reply.status},
            )

        reply = await client.get_issue(key, fields=["status"])
        if not reply.ok:
            return failed(reply)
        current, _ = status_of(reply.data)
        output["previous_status"] = current
        output["status"] = current
        if fold(current) == fold(wanted):
            return client.result(
                success=True,
                summary=f"{key} is already {current}",
                output=output,
                record={**record, "changed": False},
            )

        path = f"issue/{quote(key, safe='')}/transitions"
        reply = await client.call("GET", path, expected_status="200")
        if not reply.ok:
            return failed(reply)
        listed = reply.data.get("transitions") if isinstance(reply.data, dict) else None
        transitions = [t for t in listed if isinstance(t, dict)] if isinstance(listed, list) else []
        chosen = pick_transition(transitions, wanted)
        if chosen is None:
            available = ", ".join(_describe(t) for t in transitions) or "none"
            return failed(
                Reply(
                    status=reply.status,
                    error=(
                        f"{key} is {current} and offers no transition named {wanted!r} or "
                        f"leading to status {wanted!r}; available: {available}"
                    ),
                )
            )
        body: dict[str, Any] = {"transition": {"id": str(chosen.get("id"))}}
        comment = rich_text("comment", config.comment)
        if comment is not None:
            body["update"] = {"comment": [{"add": {"body": comment}}]}
        reply = await client.call("POST", path, body=body, expected_status="200-299")
        if not reply.ok:
            return failed(reply)
        to = as_dict(chosen.get("to"))
        new_status = str(to.get("name") or "") or None
        output.update(
            {"status": new_status, "changed": True, "transition": str(chosen.get("name") or "")}
        )
        return client.result(
            success=True,
            summary=f"{key}: {current} to {new_status} ({chosen.get('name')})",
            output=output,
            record={**record, "changed": True, "transition": chosen.get("name")},
        )


__all__ = ["HANDLER_ID", "TransitionConfig", "TransitionHandler", "pick_transition"]
