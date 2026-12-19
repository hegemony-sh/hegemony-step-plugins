# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The base every ServiceNow step builds on: parse the config, sign in, then act."""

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
    ServiceNowClient,
    ServiceNowConnection,
    change_ref_error,
    connection_errors,
    display_of,
    value_of,
)

#: The change request fields every step reads.
BASE_FIELDS = (
    "number",
    "sys_id",
    "short_description",
    "state",
    "approval",
    "type",
    "assignment_group",
)


class ChangeField(BaseModel):
    """The ``change`` setting of the steps that act on one change request."""

    change: str = Field(
        min_length=1,
        title="Change",
        description=(
            "The change request's sys_id, or its number such as CHG0030001. Prefer the "
            "sys_id, such as {{ steps.change.output.sys_id }}: a number can be shared by "
            "more than one change, and then the step fails."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_placeholder": "{{ steps.change.output.sys_id }}",
        },
    )


class ServiceNowStepHandler(BaseHandler):
    """A ServiceNow step: subclasses set the metadata and implement :meth:`run`."""

    supported_kinds = [StepKind.ACTION]
    category = "ServiceNow"
    targeting = HandlerTargeting(roles=False, ips=False)
    # Secret references reach the handler as written (see resolve_secret_text).
    raw_config_keys = SECRET_KEYS
    #: How often a read is tried again while the instance is busy, within one call.
    read_retries = READ_RETRIES

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        """Use ``transport`` instead of the network (tests only)."""
        self._transport = transport

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        """The step's own semantic checks, beyond the connection's."""
        errors: list[str] = []
        if isinstance(config, ChangeField):
            error = change_ref_error("change", config.change, allow_templates=allow_templates)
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
        """Check the rendered config, resolve the password, then run the step."""
        assert self.config_model is not None
        try:
            config: Any = self.parse_config(ctx.config, self.config_model)
        except InvalidConfigError as exc:
            return exc.result()
        errors = self._errors(config, allow_templates=False)
        if errors:
            return InvalidConfigError(self.handler_id, errors).result()
        client = ServiceNowClient(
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

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: Any
    ) -> HandlerResult:
        """Carry out the step with a signed-in client."""
        raise NotImplementedError


def change_output(client: ServiceNowClient, record: dict[str, Any]) -> dict[str, Any]:
    """The common output keys of one change request."""
    sys_id = value_of(record, "sys_id")
    return {
        "number": value_of(record, "number"),
        "sys_id": sys_id,
        "state": display_of(record, "state"),
        "state_value": value_of(record, "state"),
        "approval": value_of(record, "approval"),
        "url": client.record_url(sys_id) if sys_id else None,
    }


def describe(record: dict[str, Any]) -> str:
    """A change request's status line, such as ``CHG0030001 is Assess (approval requested)``."""
    approval = value_of(record, "approval") or "none"
    return (
        f"{value_of(record, 'number') or value_of(record, 'sys_id')} is "
        f"{display_of(record, 'state')} (approval {approval})"
    )


__all__ = [
    "BASE_FIELDS",
    "ChangeField",
    "ServiceNowConnection",
    "ServiceNowStepHandler",
    "change_output",
    "describe",
]
