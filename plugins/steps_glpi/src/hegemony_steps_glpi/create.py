# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``glpi.change.create``: open a GLPI change, once per step run, and request approvals.

GLPI's API has no idempotency key and a change has no field for an external
reference, so the step ends the change's description with a marker derived
from the run and the step run (``Hegemony reference: hegemony-<hash>``), and
looks for a change whose description carries it before it creates one. A
retry of the step then finds the change the first attempt made and reuses it.
GLPI reads from its database, so a change it has created is found at once.

Approvers listed in the step are asked for an approval (a ``ChangeValidation``
each), after the step has read which of them already have one, so a retry
asks nobody twice.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import Field

from hegemony_step_sdk import HandlerContext, HandlerResult, OutputField
from hegemony_steps_http.security import is_templated

from .client import (
    CHANGE,
    VALIDATION,
    GlpiClient,
    GlpiConnection,
    Reply,
    approval_name,
    approval_of,
    as_dict,
    as_int,
    field_names_errors,
    text_of,
)
from .common import GlpiStepHandler

HANDLER_ID = "glpi.change.create"
#: Fields the step sets from its own settings, which ``fields`` must not set.
RESERVED_FIELDS = frozenset(
    {
        "id",
        "name",
        "content",
        "urgency",
        "impact",
        "itilcategories_id",
        "entities_id",
        "status",
        "global_validation",
        "is_deleted",
    }
)
MAX_NAME_CHARS = 255
MAX_APPROVERS = 20
#: The line that marks the change a step run created.
MARKER_LABEL = "Hegemony reference:"


def correlation_marker(run_id: str, step_run_id: str) -> str:
    """The marker of the change a step run created (``hegemony-<16 hex>``)."""
    digest = hashlib.sha256(f"{run_id}/{step_run_id}".encode()).hexdigest()
    return f"hegemony-{digest[:16]}"


class CreateChangeConfig(GlpiConnection):
    """Config for ``glpi.change.create``."""

    name: str = Field(
        min_length=1,
        title="Title",
        description=(
            "The change's title, one line of at most 255 characters. May use templates "
            "such as Upgrade {{ inputs.site }}."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_placeholder": "Upgrade {{ inputs.site }}",
            "x_col_span": 2,
        },
    )
    content: str = Field(
        default="",
        title="Description",
        description=(
            "The change's description, as plain text. May use templates. The step adds "
            "a last line with its reference, so a retry finds the change it made."
        ),
        json_schema_extra={"x_group": "Change", "x_rows": 6, "x_col_span": 2},
    )
    urgency: int = Field(
        default=3,
        ge=1,
        le=5,
        title="Urgency",
        description="1 (very low) to 5 (very high); GLPI works out the priority. Defaults to 3.",
        json_schema_extra={"x_group": "Change"},
    )
    impact: int = Field(
        default=3,
        ge=1,
        le=5,
        title="Impact",
        description="1 (very low) to 5 (very high). Defaults to 3.",
        json_schema_extra={"x_group": "Change"},
    )
    category_id: int = Field(
        default=0,
        ge=0,
        title="Category",
        description=(
            "The id of the change's ITIL category (Setup, Dropdowns, ITIL categories). 0, "
            "the default, leaves it unset."
        ),
        json_schema_extra={"x_group": "Change"},
    )
    approvers: list[int] = Field(
        default_factory=list,
        title="Approvers",
        description=(
            "Ids of the GLPI users asked to approve the change (Administration, Users), "
            "such as 7. Each gets an approval request, unless one is already open for "
            "them. Empty asks nobody: GLPI's rules or a person may still ask."
        ),
        json_schema_extra={"x_group": "Approval", "x_empty_text": "Nobody", "x_placeholder": "7"},
    )
    approval_comment: str = Field(
        default="",
        title="Approval Request Comment",
        description="The comment sent with each approval request. May use templates.",
        json_schema_extra={"x_group": "Approval", "x_rows": 2, "x_col_span": 2},
    )
    fields: dict[str, Any] = Field(
        default_factory=dict,
        title="Other Fields",
        description=(
            "More change fields as JSON, by GLPI field name, such as "
            '{"rolloutplancontent": "Upgrade one node at a time", '
            '"backoutplancontent": "Reload the old image", "locations_id": 3}. Values '
            "are text, numbers or true/false. The fields above have their own settings."
        ),
        json_schema_extra={"x_rows": 4, "x_col_span": 2, "x_advanced": True},
    )


_OUTPUT_FIELDS = (
    OutputField("id", "The change's id, such as 42", "int"),
    OutputField("url", "Link that opens the change in GLPI", "string"),
    OutputField("reused", "True when an earlier attempt of the step had created it", "bool"),
    OutputField("marker", "The reference that marks it as this step run's", "string"),
    OutputField("approvers_requested", "Ids of the users this step asked to approve", "list"),
    OutputField("approval", "The change's approval after the step: none, waiting…", "string"),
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
    """Whether ``records`` is a list of changes that each carry ``marker``."""
    return isinstance(records, list) and all(
        isinstance(record, dict)
        and marker in text_of(record, "content")
        and as_int(record.get("id"))
        for record in records
    )


def validation_target(row: Any) -> int | None:
    """The user an approval request asks: GLPI 11 names a target, GLPI 10 a validator.

    A request to a group (or another target) asks no one user, even when a
    member has answered it.
    """
    if not isinstance(row, dict):
        return None
    itemtype = str(row.get("itemtype_target") or "")
    if itemtype:
        return as_int(row.get("items_id_target")) or None if itemtype == "User" else None
    return as_int(row.get("users_id_validate")) or None


def validation_answerer(row: Any) -> int | None:
    """The user who answered an approval request: a substitute may answer for the target."""
    if not isinstance(row, dict):
        return None
    return as_int(row.get("users_id_validate")) or validation_target(row)


class CreateChangeHandler(GlpiStepHandler):
    """Open a GLPI change; a retry of the step reuses the one it made."""

    handler_id = HANDLER_ID
    display_name = "Create GLPI Change"
    description = (
        "Open a GLPI change with a title, description, urgency, impact, category and "
        "other fields, ask users to approve it, and return its id and link for later steps."
    )
    config_model = CreateChangeConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"urgency": 3, "impact": 3}

    def step_errors(self, config: Any, *, allow_templates: bool) -> list[str]:
        errors = super().step_errors(config, allow_templates=allow_templates)
        name = config.name.strip()
        if not (allow_templates and is_templated(name)):
            if not name:
                errors.append("'name' is required")
            elif "\n" in name or "\r" in name:
                errors.append("'name' must be one line")
            elif len(name) > MAX_NAME_CHARS:
                errors.append(f"'name' is longer than {MAX_NAME_CHARS} characters")
        if len(config.approvers) > MAX_APPROVERS:
            errors.append(f"'approvers' lists more than {MAX_APPROVERS} users")
        errors += [
            f"'approvers' item {index} must be a user id, 1 or more"
            for index, user in enumerate(config.approvers, 1)
            if user < 1
        ]
        errors += fields_errors("fields", config.fields, RESERVED_FIELDS)
        return errors

    async def run(
        self, ctx: HandlerContext, client: GlpiClient, config: CreateChangeConfig
    ) -> HandlerResult:
        marker = correlation_marker(ctx.run_id, ctx.step_run_id)
        record: dict[str, Any] = {"action": "create", "marker": marker}
        output: dict[str, Any] = {
            "id": None,
            "url": None,
            "reused": False,
            "marker": marker,
            "approvers_requested": [],
            "approval": None,
        }

        def failed(error: str | None, summary: str = "create of a change failed") -> HandlerResult:
            return client.result(
                success=False, summary=summary, output=output, error=error, record=record
            )

        reply = await self._search(client, marker)
        if not reply.ok or not _is_marked(reply.data, marker):
            # Creating without knowing could make a second change: fail, and let
            # the step's retry search again.
            why = (
                reply.error
                if not reply.ok
                else "GLPI's answer did not list only changes with the step's marker"
            )
            return failed(f"could not search GLPI for a change this step already created: {why}")
        found = reply.data
        if found:
            change_id = as_int(found[0].get("id"))
            output.update({"id": change_id, "url": client.change_url(change_id), "reused": True})
            record.update({"id": change_id, "reused": True})
        else:
            body: dict[str, Any] = {
                **config.fields,
                "name": config.name.strip(),
                "content": _with_marker(config.content, marker),
                "urgency": config.urgency,
                "impact": config.impact,
            }
            if config.category_id:
                body["itilcategories_id"] = config.category_id
            if config.entity_id is not None:
                body["entities_id"] = config.entity_id
            reply = await client.call("POST", CHANGE, body={"input": body}, expected_status="201")
            change_id = as_int(as_dict(reply.data).get("id")) if reply.ok else None
            if reply.ok and not change_id:
                reply = Reply(
                    status=reply.status,
                    error=f"GLPI's answer to the create has no id: {as_dict(reply.data).get('message')}",
                )
            record.update({"id": change_id, "reused": False, "status": reply.status})
            if not reply.ok:
                return failed(reply.error)
            output.update({"id": change_id, "url": client.change_url(change_id)})

        assert change_id is not None
        if config.approvers:
            error = await self._request_approvals(client, change_id, config, output)
            if error:
                return failed(error, f"change {change_id}: approval requests failed")
        read = await client.get_change(str(change_id))
        if read.ok:
            output["approval"] = approval_name(approval_of(read.data))
        summary = (
            f"change {change_id} already created by this step: reused"
            if output["reused"]
            else f"created change {change_id}"
        )
        if output["approvers_requested"]:
            summary += f"; asked {len(output['approvers_requested'])} user(s) to approve"
        return client.result(
            success=True,
            summary=summary,
            output=output,
            record={**record, "approvers_requested": output["approvers_requested"]},
            metrics={"reused": output["reused"]},
        )

    @staticmethod
    async def _request_approvals(
        client: GlpiClient, change_id: int, config: CreateChangeConfig, output: dict[str, Any]
    ) -> str | None:
        """Ask each approver that has no request yet; the error, or None."""
        # The whole list, or nothing is sent: a request missed on a later page, or
        # in an answer that is not a list, would be sent a second time.
        reply = await client.list_rows(
            f"{CHANGE}/{change_id}/{VALIDATION}", "the change's approval requests"
        )
        if not reply.ok:
            return reply.error
        rows = reply.data
        asked = {
            validation_target(row)
            for row in rows
            if as_int(as_dict(row).get("changes_id")) in (None, change_id)
        }
        for user in dict.fromkeys(config.approvers):
            if user in asked:
                continue
            body: dict[str, Any] = {
                "changes_id": change_id,
                # GLPI 11 and 12 name the user as the request's target, GLPI 10 as
                # its validator; each ignores the other's fields.
                "itemtype_target": "User",
                "items_id_target": user,
                "users_id_validate": user,
            }
            if config.approval_comment.strip():
                body["comment_submission"] = config.approval_comment
            sent = await client.call(
                "POST", VALIDATION, body={"input": body}, expected_status="201"
            )
            if not sent.ok:
                return f"could not ask user {user} to approve change {change_id}: {sent.error}"
            if not as_int(as_dict(sent.data).get("id")):
                return (
                    f"GLPI did not add an approval request for user {user} on change "
                    f"{change_id}: {as_dict(sent.data).get('message') or 'no id in its answer'}"
                )
            output["approvers_requested"].append(user)
        return None

    @staticmethod
    async def _search(client: GlpiClient, marker: str) -> Reply:
        """The changes whose description carries ``marker`` (lowest id first)."""
        return await client.call(
            "GET",
            CHANGE,
            query={
                "searchText[content]": marker,
                "get_hateoas": "false",
                "range": "0-4",
                "sort": "id",
                "order": "ASC",
            },
            # A list GLPI cuts to the range answers 206.
            expected_status="200-206",
        )


def _with_marker(content: str, marker: str) -> str:
    text = content.rstrip()
    line = f"{MARKER_LABEL} {marker}"
    return f"{text}\n\n{line}" if text else line


__all__ = [
    "HANDLER_ID",
    "CreateChangeConfig",
    "CreateChangeHandler",
    "correlation_marker",
    "fields_errors",
    "validation_answerer",
    "validation_target",
]
