# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The base every GLPI step builds on: parse the config, sign in, act, sign out."""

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
    GlpiClient,
    GlpiConnection,
    approval_name,
    approval_of,
    change_ref_error,
    connection_errors,
    status_name,
    status_of,
    text_of,
)


class ChangeField(BaseModel):
    """The ``change`` setting of the steps that act on one change."""

    change: str = Field(
        min_length=1,
        title="Change",
        description=(
            "The change's id, a whole number such as 42 (the number GLPI shows on the "
            "change), or a template such as {{ steps.change.output.id }}."
        ),
        json_schema_extra={"x_group": "Change", "x_placeholder": "{{ steps.change.output.id }}"},
    )


class GlpiStepHandler(BaseHandler):
    """A GLPI step: subclasses set the metadata and implement :meth:`run`."""

    supported_kinds = [StepKind.ACTION]
    category = "GLPI"
    targeting = HandlerTargeting(roles=False, ips=False)
    # Secret references reach the handler as written (see resolve_secret_text).
    raw_config_keys = SECRET_KEYS
    #: How often a read is tried again while GLPI is busy, within one call.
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
        """Check the rendered config, resolve the secrets, run the step, close the session."""
        assert self.config_model is not None
        try:
            config: Any = self.parse_config(ctx.config, self.config_model)
        except InvalidConfigError as exc:
            return exc.result()
        errors = self._errors(config, allow_templates=False)
        if errors:
            return InvalidConfigError(self.handler_id, errors).result()
        client = GlpiClient(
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
                error=client.scrub.text(f"Invalid {self.handler_id} config: {exc}"),
                summary="Config error",
            )
        try:
            return await self.run(ctx, client, config)
        finally:
            await client.close()

    async def run(self, ctx: HandlerContext, client: GlpiClient, config: Any) -> HandlerResult:
        """Carry out the step with a client that opens its session on its first call."""
        raise NotImplementedError


def change_output(client: GlpiClient, record: dict[str, Any]) -> dict[str, Any]:
    """The common output keys of one change."""
    change_id = record.get("id")
    status = status_of(record)
    approval = approval_of(record)
    return {
        "id": change_id,
        "name": text_of(record, "name"),
        "status": status_name(status),
        "status_value": status,
        "approval": approval_name(approval),
        "approval_value": approval,
        "url": client.change_url(change_id),
    }


def describe(record: dict[str, Any]) -> str:
    """A change's status line, such as ``change 42 is Evaluation (approval waiting)``."""
    return (
        f"change {record.get('id')} is {status_name(status_of(record))} "
        f"(approval {approval_name(approval_of(record)) or 'none'})"
    )


__all__ = ["ChangeField", "GlpiConnection", "GlpiStepHandler", "change_output", "describe"]
