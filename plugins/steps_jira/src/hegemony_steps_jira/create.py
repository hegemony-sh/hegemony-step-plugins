# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``jira.issue.create``: open a Jira issue, once per step run.

Jira's REST API has no idempotency key, so the step labels the issue with a
label derived from the run and the step run (``hegemony-<hash>``) and looks
for an issue with that label before it creates one. A retry of the step then
finds the issue the first attempt made and reuses it.

Jira's search index lags behind a create, by 0.3 to 1 s in practice. A retry
within that window may not find the issue yet, so a retry (``ctx.attempt``
above 1) searches again a few times over about three seconds before it
creates. A retry that comes later than that finds the issue. What remains: an
issue Jira made whose search entry is still missing after those three seconds
(an index far behind) is created a second time, with the same label, so it
can be found and closed.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .adf import rich_text
from .client import PROJECT_KEY_RE, JiraClient, JiraConnection, Reply
from .common import JiraStepHandler

HANDLER_ID = "jira.issue.create"
#: Fields the step sets from its own settings, which ``fields`` must not set.
RESERVED_FIELDS = frozenset({"project", "issuetype", "summary", "description", "labels"})
#: Searches a retry makes for the issue before it creates one, and the pause between them.
RETRY_SEARCHES = 3
RETRY_SEARCH_PAUSE_SECONDS = 1.0
MAX_SUMMARY_CHARS = 255
_LABEL_RE = re.compile(r"^\S{1,255}$")


def idempotency_label(run_id: str, step_run_id: str) -> str:
    """The label that marks the issue a step run created (``hegemony-<16 hex digits>``)."""
    digest = hashlib.sha256(f"{run_id}/{step_run_id}".encode()).hexdigest()
    return f"hegemony-{digest[:16]}"


def _is_search_result(issues: Any) -> bool:
    """Whether ``issues`` is a list of issues that each carry a key."""
    return isinstance(issues, list) and all(
        isinstance(issue, dict) and isinstance(issue.get("key"), str) and issue["key"].strip()
        for issue in issues
    )


class CreateIssueConfig(JiraConnection):
    """Config for ``jira.issue.create``."""

    project_key: str = Field(
        min_length=1,
        title="Project Key",
        description="Key of the Jira project the issue goes to, such as NET. May use templates.",
        json_schema_extra={"x_group": "Issue", "x_placeholder": "NET"},
    )
    issue_type: str = Field(
        default="Task",
        min_length=1,
        title="Issue Type",
        description=(
            "Name of the issue type, as the project has it, such as Task, Bug or "
            "Change; a number is read as the type's ID. Defaults to Task."
        ),
        json_schema_extra={"x_group": "Issue", "x_placeholder": "Task"},
    )
    summary: str = Field(
        min_length=1,
        title="Summary",
        description=(
            "The issue's one-line title, at most 255 characters. May use templates such "
            "as Upgrade {{ inputs.site }}."
        ),
        json_schema_extra={
            "x_group": "Issue",
            "x_placeholder": "Upgrade {{ inputs.site }}",
            "x_col_span": 2,
        },
    )
    description: Any = Field(
        default="",
        title="Description",
        description=(
            "The issue's description. Plain text: a blank line starts a new paragraph. "
            "An Atlassian Document Format document (JSON with type doc) is sent as "
            "written. May use templates."
        ),
        json_schema_extra={"x_group": "Issue", "x_rows": 6, "x_col_span": 2},
    )
    labels: list[str] = Field(
        default_factory=list,
        title="Labels",
        description=(
            "Labels to put on the issue, without spaces. The step adds its own "
            "hegemony-<hash> label, which marks the issue as this step run's."
        ),
        json_schema_extra={"x_group": "Issue", "x_placeholder": "network-change"},
    )
    fields: dict[str, Any] = Field(
        default_factory=dict,
        title="Other Fields",
        description=(
            "More issue fields as JSON, by field ID, such as "
            '{"priority": {"name": "High"}, "customfield_10010": "x"}. Project, issue '
            "type, summary, description and labels have their own settings."
        ),
        json_schema_extra={"x_rows": 4, "x_col_span": 2, "x_advanced": True},
    )


_OUTPUT_FIELDS = (
    OutputField("key", "The issue's key, such as NET-42", "string"),
    OutputField("id", "The issue's numeric ID", "string"),
    OutputField("url", "Link that opens the issue in Jira", "string"),
    OutputField("reused", "True when an earlier attempt of the step had created it", "bool"),
    OutputField("label", "The label that marks the issue as this step run's", "string"),
)


class CreateIssueHandler(JiraStepHandler):
    """Open a Jira issue; a retry of the step reuses the issue it made."""

    handler_id = HANDLER_ID
    display_name = "Create Jira Issue"
    description = (
        "Open a Jira issue with a summary, description, labels and other fields, and "
        "return its key and link for later steps."
    )
    config_model = CreateIssueConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"issue_type": "Task"}

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)

        def unchecked(value: Any) -> bool:
            return allow_templates and is_templated(value)

        project = config.project_key.strip()
        if not unchecked(project) and not PROJECT_KEY_RE.match(project):
            errors.append("'project_key' must be a Jira project key such as NET")
        summary = config.summary.strip()
        if not unchecked(summary):
            if not summary:
                errors.append("'summary' is required")
            elif "\n" in summary or "\r" in summary:
                errors.append("'summary' must be one line")
            elif len(summary) > MAX_SUMMARY_CHARS:
                errors.append(f"'summary' is longer than {MAX_SUMMARY_CHARS} characters")
        if not config.issue_type.strip():
            errors.append("'issue_type' is required")
        for index, label in enumerate(config.labels, 1):
            if not unchecked(label) and not _LABEL_RE.match(label.strip()):
                errors.append(f"'labels' item {index} must be 1 to 255 characters without spaces")
        reserved = sorted(RESERVED_FIELDS & set(config.fields))
        if reserved:
            errors.append(f"'fields' must not set {', '.join(reserved)}: each has its own setting")
        if not unchecked(config.description):
            try:
                rich_text("description", config.description)
            except ValueError as exc:
                errors.append(str(exc))
        return errors

    async def run(
        self, ctx: HandlerContext, client: JiraClient, config: CreateIssueConfig
    ) -> HandlerResult:
        label = idempotency_label(ctx.run_id, ctx.step_run_id)
        project = config.project_key.strip()
        record: dict[str, Any] = {"action": "create", "project": project, "label": label}

        searches = 1 + (RETRY_SEARCHES if ctx.attempt > 1 else 0)
        found: dict[str, Any] | None = None
        for search in range(searches):
            if search:
                await asyncio.sleep(RETRY_SEARCH_PAUSE_SECONDS)
            reply = await self._search(client, label)
            issues = reply.data.get("issues") if isinstance(reply.data, dict) else None
            if not reply.ok or not _is_search_result(issues):
                # Creating without knowing could make a second issue: fail, and
                # let the step's retry search again. A 200 that is not a search
                # result (a proxy's HTML page, an empty object, an issue with no
                # key) is no answer either.
                why = reply.error if not reply.ok else "Jira's answer was not a search result"
                return client.result(
                    success=False,
                    summary=f"create in {project} failed",
                    output={"key": None, "id": None, "url": None, "reused": False, "label": label},
                    error=f"could not search Jira for an issue this step already created: {why}",
                    record=record,
                )
            if issues:
                found = issues[0]
                break
        if found is not None:
            key = str(found["key"]).strip()
            output = {
                "key": key,
                "id": str(found.get("id") or ""),
                "url": client.browse_url(key),
                "reused": True,
                "label": label,
            }
            return client.result(
                success=True,
                summary=f"{key} already created by this step: reused",
                output=output,
                record={**record, "key": key, "reused": True},
            )

        fields: dict[str, Any] = {
            **config.fields,
            "project": {"key": project},
            "issuetype": _issue_type(config.issue_type),
            "summary": config.summary.strip(),
            "labels": [*dict.fromkeys(item.strip() for item in config.labels), label],
        }
        description = rich_text("description", config.description)
        if description is not None:
            fields["description"] = description
        reply = await client.call("POST", "issue", body={"fields": fields}, expected_status="201")
        data = reply.data if isinstance(reply.data, dict) else {}
        key = str(data.get("key") or "")
        if reply.ok and not key:
            reply = Reply(status=reply.status, error="Jira's answer to the create has no issue key")
        output = {
            "key": key or None,
            "id": str(data.get("id") or "") or None,
            "url": client.browse_url(key) if key else None,
            "reused": False,
            "label": label,
        }
        return client.result(
            success=reply.ok,
            summary=f"created {key}" if reply.ok else f"create in {project} failed",
            output=output,
            error=reply.error,
            record={**record, "key": key or None, "reused": False, "status": reply.status},
            metrics={"reused": False},
        )

    @staticmethod
    async def _search(client: JiraClient, label: str) -> Reply:
        """The issues carrying ``label`` (oldest first), from Jira's search."""
        return await client.call(
            "POST",
            "search/jql",
            body={
                "jql": f'labels = "{label}" ORDER BY created ASC',
                "fields": ["summary", "status"],
                "maxResults": 5,
            },
            expected_status="200",
            retry=True,
        )


def _issue_type(value: str) -> dict[str, str]:
    """The issue type by ID (a number) or by name."""
    text = value.strip()
    return {"id": text} if text.isdigit() else {"name": text}


__all__ = ["HANDLER_ID", "CreateIssueConfig", "CreateIssueHandler", "idempotency_label"]
