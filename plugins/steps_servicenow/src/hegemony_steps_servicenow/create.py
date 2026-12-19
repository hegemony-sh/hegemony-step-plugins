# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``servicenow.change.create``: open a ServiceNow change request, once per step run.

The Table API has no idempotency key, so the step sets the change request's
Correlation ID (``correlation_id``, the field a task keeps for an external
system's reference) to a value derived from the run and the step run
(``hegemony-<hash>``), and looks for a change request with that value before
it creates one. A retry of the step then finds the record the first attempt
made and reuses it. ServiceNow reads from its database, not from a search
index, so a record it has created is found at once.

ServiceNow answers a query on a field the account may not read with every
record, not none, so each record the search returns must carry the marker;
an answer that does not is no answer, and the step creates nothing.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import (
    CHANGE_TABLE,
    Reply,
    ServiceNowClient,
    ServiceNowConnection,
    as_dict,
    field_names_errors,
    query_value,
    sn_time_text,
    value_of,
)
from .common import ServiceNowStepHandler

HANDLER_ID = "servicenow.change.create"
#: Fields the step sets from its own settings, which ``fields`` must not set.
RESERVED_FIELDS = frozenset(
    {
        "short_description",
        "description",
        "type",
        "assignment_group",
        "cmdb_ci",
        "start_date",
        "end_date",
        "correlation_id",
        "correlation_display",
        "number",
        "sys_id",
    }
)
#: What the step writes to Correlation Display, next to its marker.
CORRELATION_DISPLAY = "Hegemony"
MAX_SHORT_DESCRIPTION_CHARS = 160


def correlation_marker(run_id: str, step_run_id: str) -> str:
    """The Correlation ID that marks the change a step run created (``hegemony-<16 hex>``)."""
    digest = hashlib.sha256(f"{run_id}/{step_run_id}".encode()).hexdigest()
    return f"hegemony-{digest[:16]}"


class CreateChangeConfig(ServiceNowConnection):
    """Config for ``servicenow.change.create``."""

    short_description: str = Field(
        min_length=1,
        title="Short Description",
        description=(
            "The change request's one-line title, at most 160 characters. May use "
            "templates such as Upgrade {{ inputs.site }}."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_placeholder": "Upgrade {{ inputs.site }}",
            "x_col_span": 2,
        },
    )
    description: str = Field(
        default="",
        title="Description",
        description="The change request's description, as plain text. May use templates.",
        json_schema_extra={"x_group": "Change", "x_rows": 6, "x_col_span": 2},
    )
    type: Literal["normal", "standard", "emergency"] = Field(
        default="normal",
        title="Type",
        description="The change's type: normal (the default), standard or emergency.",
        json_schema_extra={
            "x_group": "Change",
            "x_option_labels": {
                "normal": "Normal",
                "standard": "Standard",
                "emergency": "Emergency",
            },
        },
    )
    assignment_group: str = Field(
        default="",
        title="Assignment Group",
        description=(
            "The group the change is assigned to: its name, such as Network, or its "
            "sys_id. Empty leaves it unset. A name ServiceNow cannot match is kept as "
            "written, without a group, so prefer the sys_id."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_empty_text": "Not set",
            "x_placeholder": "Network",
        },
    )
    cmdb_ci: str = Field(
        default="",
        title="Configuration Item",
        description=(
            "The configuration item the change is about: its name or sys_id. Empty "
            "leaves it unset. May use templates such as {{ device.name }}."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_empty_text": "Not set",
            "x_placeholder": "core-1",
        },
    )
    start_date: str = Field(
        default="",
        title="Planned Start",
        description=(
            "When the change is planned to start: 2026-12-20 01:00:00 (UTC) or ISO 8601 "
            "with an offset, such as 2026-12-20T02:00:00+01:00. Empty leaves it unset."
        ),
        json_schema_extra={
            "x_group": "Schedule",
            "x_empty_text": "Not set",
            "x_placeholder": "2026-12-20 01:00:00",
        },
    )
    end_date: str = Field(
        default="",
        title="Planned End",
        description=(
            "When the change is planned to end, in the form of Planned Start. Empty leaves "
            "it unset."
        ),
        json_schema_extra={
            "x_group": "Schedule",
            "x_empty_text": "Not set",
            "x_placeholder": "2026-12-20 03:00:00",
        },
    )
    fields: dict[str, Any] = Field(
        default_factory=dict,
        title="Other Fields",
        description=(
            "More change request fields as JSON, by field name, such as "
            '{"risk": "3", "justification": "Firmware fix"}. Values are text, '
            "numbers or true/false. The fields above have their own settings."
        ),
        json_schema_extra={"x_rows": 4, "x_col_span": 2, "x_advanced": True},
    )


_OUTPUT_FIELDS = (
    OutputField("number", "The change request's number, such as CHG0030001", "string"),
    OutputField("sys_id", "The change request's sys_id", "string"),
    OutputField("url", "Link that opens the change request in ServiceNow", "string"),
    OutputField("reused", "True when an earlier attempt of the step had created it", "bool"),
    OutputField("correlation_id", "The Correlation ID that marks it as this step run's", "string"),
)


def fields_errors(field_name: str, fields: dict[str, Any], reserved: frozenset[str]) -> list[str]:
    """Errors in an Other Fields map: names, reserved names, and values that are not scalars."""
    errors = field_names_errors(field_name, list(fields))
    taken = sorted(reserved & set(fields))
    if taken:
        errors.append(f"'{field_name}' must not set {', '.join(taken)}: each has its own setting")
    for name, value in fields.items():
        if not isinstance(value, str | int | float | bool):
            errors.append(f"'{field_name}.{name}' must be text, a number or true/false")
    return errors


def _is_marked(records: Any, marker: str) -> bool:
    """Whether ``records`` is a list of change requests that each carry ``marker``."""
    return isinstance(records, list) and all(
        isinstance(record, dict)
        and value_of(record, "correlation_id") == marker
        and value_of(record, "number")
        and value_of(record, "sys_id")
        for record in records
    )


class CreateChangeHandler(ServiceNowStepHandler):
    """Open a ServiceNow change request; a retry of the step reuses the one it made."""

    handler_id = HANDLER_ID
    display_name = "Create ServiceNow Change"
    description = (
        "Open a ServiceNow change request with a short description, type, assignment "
        "group, configuration item, planned dates and other fields, and return its "
        "number and link for later steps."
    )
    config_model = CreateChangeConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"type": "normal"}

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)

        def unchecked(value: Any) -> bool:
            return allow_templates and is_templated(value)

        summary = config.short_description.strip()
        if not unchecked(summary):
            if not summary:
                errors.append("'short_description' is required")
            elif "\n" in summary or "\r" in summary:
                errors.append("'short_description' must be one line")
            elif len(summary) > MAX_SHORT_DESCRIPTION_CHARS:
                errors.append(
                    f"'short_description' is longer than {MAX_SHORT_DESCRIPTION_CHARS} characters"
                )
        for name in ("start_date", "end_date"):
            value = getattr(config, name).strip()
            if value and not unchecked(value):
                try:
                    sn_time_text(value)
                except ValueError as exc:
                    errors.append(f"'{name}': {exc}")
        errors += fields_errors("fields", config.fields, RESERVED_FIELDS)
        return errors

    async def run(
        self, ctx: HandlerContext, client: ServiceNowClient, config: CreateChangeConfig
    ) -> HandlerResult:
        marker = correlation_marker(ctx.run_id, ctx.step_run_id)
        record: dict[str, Any] = {"action": "create", "correlation_id": marker}
        empty = {"number": None, "sys_id": None, "url": None, "reused": False}

        reply = await self._search(client, marker)
        found = as_dict(reply.data).get("result")
        if not reply.ok or not _is_marked(found, marker):
            # Creating without knowing could make a second change: fail, and let
            # the step's retry search again. A 200 whose records do not carry the
            # marker (a query ServiceNow could not apply answers with every
            # record) or that is no list (a login page) is no answer either.
            why = (
                reply.error
                if not reply.ok
                else "ServiceNow's answer did not list only records with the step's marker"
            )
            return client.result(
                success=False,
                summary="create of a change request failed",
                output={**empty, "correlation_id": marker},
                error=f"could not search ServiceNow for a change this step already created: {why}",
                record=record,
            )
        if found:
            number = value_of(found[0], "number")
            sys_id = value_of(found[0], "sys_id")
            return client.result(
                success=True,
                summary=f"{number} already created by this step: reused",
                output={
                    "number": number,
                    "sys_id": sys_id,
                    "url": client.record_url(sys_id),
                    "reused": True,
                    "correlation_id": marker,
                },
                record={**record, "number": number, "reused": True},
            )

        body: dict[str, Any] = {
            **config.fields,
            "short_description": config.short_description.strip(),
            "type": config.type,
            "correlation_id": marker,
            "correlation_display": CORRELATION_DISPLAY,
        }
        if config.description.strip():
            body["description"] = config.description
        for name in ("assignment_group", "cmdb_ci"):
            value = getattr(config, name).strip()
            if value:
                body[name] = value
        for name in ("start_date", "end_date"):
            value = getattr(config, name).strip()
            if value:
                body[name] = sn_time_text(value)
        reply = await client.call(
            "POST",
            CHANGE_TABLE,
            query={"sysparm_fields": "number,sys_id,correlation_id"},
            body=body,
            expected_status="201",
        )
        created = as_dict(as_dict(reply.data).get("result"))
        number = value_of(created, "number")
        sys_id = value_of(created, "sys_id")
        if reply.ok and not (number and sys_id):
            reply = Reply(
                status=reply.status,
                error="ServiceNow's answer to the create has no number or sys_id",
            )
        elif reply.ok and value_of(created, "correlation_id") != marker:
            # Without the marker a retry cannot find this change and would open a
            # second one, so the step fails here, naming the change it created.
            reply = Reply(
                status=reply.status,
                error=(
                    f"created {number}, but ServiceNow did not keep its Correlation ID "
                    f"({marker}), so a retry could open a second change; a business rule "
                    "may clear the field. Use or cancel this change before running the "
                    "step again"
                ),
            )
        output = {
            "number": number or None,
            "sys_id": sys_id or None,
            "url": client.record_url(sys_id) if sys_id else None,
            "reused": False,
            "correlation_id": marker,
        }
        return client.result(
            success=reply.ok,
            summary=f"created {number}" if reply.ok else "create of a change request failed",
            output=output,
            error=reply.error,
            record={**record, "number": number or None, "reused": False, "status": reply.status},
            metrics={"reused": False},
        )

    @staticmethod
    async def _search(client: ServiceNowClient, marker: str) -> Reply:
        """The change requests carrying ``marker`` (oldest first)."""
        return await client.call(
            "GET",
            CHANGE_TABLE,
            query={
                "sysparm_query": f"correlation_id={query_value(marker)}^ORDERBYsys_created_on",
                "sysparm_fields": "number,sys_id,correlation_id",
                "sysparm_limit": 5,
            },
            expected_status="200",
        )


__all__ = [
    "HANDLER_ID",
    "CreateChangeConfig",
    "CreateChangeHandler",
    "correlation_marker",
    "fields_errors",
]
