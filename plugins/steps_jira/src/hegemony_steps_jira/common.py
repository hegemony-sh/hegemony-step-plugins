# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The base every Jira step builds on: parse the config, sign in, then act."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, Field

from hegemony_step_sdk import (
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    StepKind,
)

from .client import (
    READ_RETRIES,
    SECRET_KEYS,
    JiraClient,
    JiraConnection,
    as_dict,
    connection_errors,
    issue_key_error,
    status_of,
)

#: The issue fields every step reads.
BASE_FIELDS = ("summary", "status", "assignee", "labels")


class IssueKeyField(BaseModel):
    """The ``issue_key`` setting of the steps that act on one issue."""

    issue_key: str = Field(
        min_length=1,
        title="Issue Key",
        description=(
            "Key of the issue, such as HAPPR-12. May use templates such as "
            "{{ steps.ticket.output.key }}."
        ),
        json_schema_extra={"x_group": "Issue", "x_placeholder": "{{ steps.ticket.output.key }}"},
    )


class JiraStepHandler(BaseHandler):
    """A Jira step: subclasses set the metadata and implement :meth:`run`."""

    supported_kinds = [StepKind.ACTION]
    category = "Jira"
    targeting = HandlerTargeting(roles=False, ips=False)
    # Secret references reach the handler as written (see resolve_secret_text).
    raw_config_keys = SECRET_KEYS
    #: How often a read is tried again while Jira is busy, within one call.
    read_retries = READ_RETRIES

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        """Use ``transport`` instead of the network (tests only)."""
        self._transport = transport

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        """The step's own semantic checks, beyond the connection's."""
        errors: list[str] = []
        if isinstance(config, IssueKeyField):
            error = issue_key_error("issue_key", config.issue_key, allow_templates=allow_templates)
            if error:
                errors.append(error)
        return errors

    def _errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        return [
            *connection_errors(config, allow_templates=allow_templates),
            *self.step_errors(config, allow_templates=allow_templates),
        ]

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        """Validate the step's fields; templated values are checked again once rendered."""
        errors = super().validate_config(config)
        if errors or self.config_model is None:
            return errors
        return self._errors(self.config_model.model_validate(config), allow_templates=True)

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        """Check the rendered config, resolve the token, then run the step."""
        assert self.config_model is not None
        try:
            config: Any = self.parse_config(ctx.config, self.config_model)
        except InvalidConfigError as exc:
            return exc.result()
        errors = self._errors(config, allow_templates=False)
        if errors:
            return InvalidConfigError(self.handler_id, errors).result()
        client = JiraClient(
            self.handler_id,
            config,
            ctx.require_services(),
            retries=self.read_retries,
            transport=self._transport,
        )
        try:
            await client.prepare()
        except ValueError as exc:
            return HandlerResult(
                success=False,
                error=f"Invalid {self.handler_id} config: {exc}",
                summary="Config error",
            )
        return await self.run(ctx, client, config)

    async def run(self, ctx: HandlerContext, client: JiraClient, config: Any) -> HandlerResult:
        """Carry out the step with a signed-in client."""
        raise NotImplementedError


def issue_output(client: JiraClient, issue: dict[str, Any]) -> dict[str, Any]:
    """The common output keys of one issue."""
    fields = as_dict(issue.get("fields"))
    status, category = status_of(issue)
    assignee = fields.get("assignee")
    labels = fields.get("labels")
    key = str(issue.get("key") or "")
    return {
        "key": key,
        "id": str(issue.get("id") or ""),
        "status": status,
        "status_category": category,
        "summary": fields.get("summary") or "",
        "assignee": assignee.get("displayName") if isinstance(assignee, dict) else None,
        "labels": labels if isinstance(labels, list) else [],
        "url": client.browse_url(key) if key else None,
    }


__all__ = ["BASE_FIELDS", "IssueKeyField", "JiraConnection", "JiraStepHandler", "issue_output"]
