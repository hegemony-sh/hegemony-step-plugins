# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``glpi`` approval provider: a GLPI change decides an approval.

On an approval node the change's approval (``global_validation``) decides by
default: accepted approves, refused rejects, and none or waiting leave the
approval pending. GLPI works that value out from the change's approval
requests and its approval threshold, so it is the change's verdict as GLPI
shows it. Approve Statuses and Reject Statuses let the change's status decide
too (7, Accepted, approves; 14, Cancelled, rejects); a rejection, by the
approval or by a status, is read first. A decision node names only which
status picks which option: a decision has no rejection, so a status such as
Cancelled ends it only when mapped to an option.

Each check opens a GLPI session, reads the change (``GET Change/<id>``) and
closes the session. Who decided, when, and with what comment come from the
change's newest approval request (``ChangeValidation``) in the verdict's
state, and only when the change's approval agrees with the verdict. The
verdict stands without them when no request says.

Registered under the ``hegemony.approval_providers`` entry-point group
through :func:`register`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx
from pydantic import Field, ValidationError

from hegemony_step_sdk import (
    ApprovalCheckError,
    ApprovalProviderRegistry,
    ApprovalVerdict,
    ApprovalVerdictState,
    BaseApprovalProvider,
    ExternalApprovalRef,
    HandlerContext,
)
from hegemony_steps_http.security import is_templated

from .client import (
    CHANGE,
    SECRET_KEYS,
    VALIDATION,
    GlpiClient,
    GlpiClock,
    GlpiConnection,
    Reply,
    approval_of,
    as_dict,
    as_int,
    change_ref_error,
    connection_errors,
    parse_glpi_time,
    status_names_errors,
    status_of,
    status_value,
    text_of,
)
from .common import describe
from .create import validation_target

PROVIDER_ID = "glpi"
#: The key under which the host passes its view of the approval.
APPROVAL_KEY = "_approval"
#: A change's approval values (``global_validation``) and an approval request's states.
ACCEPTED = 3
REFUSED = 4


class GlpiApprovalConfig(GlpiConnection):
    """Settings of the ``glpi`` approval provider on an approval or decision node."""

    change: str = Field(
        min_length=1,
        title="Change",
        description=(
            "The change that decides: its id, such as 42, or a template such as "
            "{{ steps.change.output.id }}."
        ),
        json_schema_extra={"x_placeholder": "{{ steps.change.output.id }}"},
    )
    use_approval_field: bool = Field(
        default=True,
        title="Use the change's approval",
        description=(
            "Let the change's approval decide, as GLPI works it out from its approval "
            "requests: accepted approves, refused rejects, none or waiting waits. Turn "
            "off to let only Approve Statuses and Reject Statuses decide. Not used on a "
            "decision node."
        ),
    )
    approve_statuses: list[str] = Field(
        default_factory=list,
        title="Approve Statuses",
        description=(
            "Statuses that approve too, by value or English name, case ignored, such as "
            "7 (Accepted). Empty: only the change's approval approves. Not used on a "
            "decision node."
        ),
        json_schema_extra={"x_placeholder": "Accepted"},
    )
    reject_statuses: list[str] = Field(
        default_factory=list,
        title="Reject Statuses",
        description=(
            "Statuses that reject, by value or English name, case ignored, such as 14 "
            "(Cancelled) or 13 (Refused). A rejection is read before an approval. Not "
            "used on a decision node: map such a status to an option in Option Statuses "
            "instead."
        ),
        json_schema_extra={"x_placeholder": "Cancelled"},
    )
    option_statuses: dict[str, str] = Field(
        default_factory=dict,
        title="Option Statuses",
        description=(
            "For a decision node: which status picks which option, status=option ID one "
            "per line, such as 7=go (Accepted) and 14=stop (Cancelled). Statuses are "
            "given by value or English name, case ignored. A decision node reads only "
            "these."
        ),
        json_schema_extra={"x_widget": "env-vars", "x_placeholder": "7=go"},
    )


def config_errors(config: GlpiApprovalConfig, *, allow_templates: bool) -> list[str]:
    """Problems with the provider's settings a schema cannot express."""
    errors = connection_errors(config, allow_templates=allow_templates)
    error = change_ref_error("change", config.change, allow_templates=allow_templates)
    if error:
        errors.append(error)
    errors += status_names_errors("approve_statuses", config.approve_statuses)
    errors += status_names_errors("reject_statuses", config.reject_statuses)
    errors += status_names_errors("option_statuses", list(config.option_statuses))
    for status, option in config.option_statuses.items():
        if not option.strip():
            errors.append(f"'option_statuses.{status}' names no option")
    both = {status_value(s) for s in config.approve_statuses} & {
        status_value(s) for s in config.reject_statuses
    }
    both.discard(None)
    if both:
        names = ", ".join(str(s) for s in sorted(v for v in both if v is not None))
        errors.append(f"{names} is in both approve_statuses and reject_statuses")
    return errors


def approval_node_errors(config: GlpiApprovalConfig, approval: Mapping[str, Any]) -> list[str]:
    """Problems with an approval node's settings: something must be able to decide it."""
    if approval.get("kind") == "decision":
        return []
    if not config.use_approval_field and not config.approve_statuses:
        return ["nothing can approve: turn on use_approval_field or list approve_statuses"]
    return []


def decision_option_errors(
    config: GlpiApprovalConfig,
    approval: Mapping[str, Any],
    *,
    allow_templates: bool = False,
) -> list[str]:
    """Problems with a decision node's option map, given the host's view of the approval.

    ``approval`` is the host's ``_approval`` entry: ``kind`` and, for a
    decision node, its ``options``. With ``allow_templates`` (the check at
    commit, before templates render), an option that is still a template is
    not compared with the node's options; ``check()`` sees the rendered value.
    """
    if approval.get("kind") != "decision":
        return []
    errors: list[str] = []
    values = [status_value(status) for status in config.option_statuses]
    twice = sorted({v for v in values if v is not None and values.count(v) > 1})
    if twice:
        errors.append(
            "option_statuses names a status more than once (by value or name): "
            f"{', '.join(str(v) for v in twice)}"
        )
    known = {
        str(item.get("id")) for item in approval.get("options") or [] if isinstance(item, Mapping)
    }
    unknown = sorted(
        o
        for o in {o.strip() for o in config.option_statuses.values()}
        if known and o not in known and not (allow_templates and is_templated(o))
    )
    if unknown:
        errors.append(
            f"option_statuses names options the decision does not have: "
            f"{', '.join(unknown)} (it has {', '.join(sorted(known))})"
        )
    if not config.option_statuses:
        errors.append("a decision node needs option_statuses: which status picks which option")
    return errors


def _approval_info(config: Mapping[str, Any]) -> Mapping[str, Any]:
    """The host's ``_approval`` entry, or an empty mapping when it sent none."""
    approval = config.get(APPROVAL_KEY)
    return approval if isinstance(approval, Mapping) else {}


def _settings(config: Mapping[str, Any]) -> dict[str, Any]:
    """The provider's own settings: ``config`` without the host's reserved keys."""
    return {key: value for key, value in config.items() if not str(key).startswith("_")}


def verdict_of(
    change: Mapping[str, Any],
    settings: GlpiApprovalConfig,
    *,
    decision: bool,
) -> tuple[ApprovalVerdictState, str | None]:
    """The verdict a change's status and approval give, and a decision's option."""
    status = status_of(change)
    if decision:
        for name, option in settings.option_statuses.items():
            if status is not None and status == status_value(name):
                return ApprovalVerdictState.DECIDED, option.strip()
        # A decision is answered only with one of its options: the platform
        # refuses a rejection of it.
        return ApprovalVerdictState.PENDING, None
    approval = approval_of(change)
    use_field = settings.use_approval_field
    if (use_field and approval == REFUSED) or status in {
        status_value(s) for s in settings.reject_statuses
    }:
        return ApprovalVerdictState.REJECTED, None
    if (use_field and approval == ACCEPTED) or status in {
        status_value(s) for s in settings.approve_statuses
    }:
        return ApprovalVerdictState.APPROVED, None
    return ApprovalVerdictState.PENDING, None


def newest_decided(rows: Any, change_id: int, state: int) -> dict[str, Any] | None:
    """The newest approval request of ``change_id`` in ``state`` (3 or 4), or None.

    Rows that are not the change's, or not in ``state``, are skipped.
    """
    best: tuple[Any, dict[str, Any]] | None = None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        owner = as_int(row.get("changes_id"))
        if (owner is not None and owner != change_id) or as_int(row.get("status")) != state:
            continue
        when = parse_glpi_time(row.get("validation_date"))
        if best is None or (when is not None and (best[0] is None or when > best[0])):
            best = (when, row)
    return best[1] if best else None


def user_display(user: Any) -> str | None:
    """A GLPI user as people see them: first name and surname, else the login."""
    if not isinstance(user, dict):
        return None
    full = " ".join(
        part for part in (text_of(user, "firstname"), text_of(user, "realname")) if part.strip()
    ).strip()
    login = text_of(user, "name").strip()
    if full and login:
        return f"{full} ({login})"
    return full or login or None


class GlpiApprovalProvider(BaseApprovalProvider):
    """Decide an approval from a GLPI change."""

    provider_id = PROVIDER_ID
    title = "GLPI"
    description = (
        "A GLPI change decides: its approval accepts or refuses, and chosen statuses can too."
    )
    config_model = GlpiApprovalConfig
    secret_fields = SECRET_KEYS
    supports_options = True
    default_poll_interval_seconds = 60
    min_poll_interval_seconds = 15

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        """Use ``transport`` instead of the network (tests only)."""
        self._transport = transport

    def validate_config(self, config: Mapping[str, Any]) -> list[str]:
        """Validate the node's settings; templated values are checked once rendered."""
        settings = _settings(config)
        errors = super().validate_config(settings)
        if errors:
            return errors
        model = GlpiApprovalConfig.model_validate(settings)
        approval = _approval_info(config)
        return (
            config_errors(model, allow_templates=True)
            + approval_node_errors(model, approval)
            + decision_option_errors(model, approval, allow_templates=True)
        )

    async def check(self, config: Mapping[str, Any], ctx: HandlerContext) -> ApprovalVerdict:
        """Read the change and map its approval and status to a verdict."""
        approval = _approval_info(config)
        try:
            settings = GlpiApprovalConfig.model_validate(_settings(config))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
                for err in exc.errors()
            )
            raise ApprovalCheckError(
                f"Invalid GLPI approval settings: {problems}", permanent=True
            ) from None
        errors = config_errors(settings, allow_templates=False)
        if any(is_templated(value) for value in (settings.change, settings.url)):
            errors.append("a setting still holds template text after rendering")
        errors += approval_node_errors(settings, approval)
        errors += decision_option_errors(settings, approval)
        decision = approval.get("kind") == "decision"
        if errors:
            raise ApprovalCheckError(
                "Invalid GLPI approval settings: " + "; ".join(errors), permanent=True
            )

        ref = settings.change.strip()
        client = GlpiClient(
            f"approval.{PROVIDER_ID}",
            settings,
            ctx.require_services(),
            # The host checks again on its own schedule: no retries within a check.
            retries=0,
            transport=self._transport,
        )
        try:
            await client.prepare()
        except ValueError as exc:
            raise ApprovalCheckError(
                client.scrub.text(f"Invalid GLPI approval settings: {exc}"), permanent=True
            ) from None
        try:
            try:
                reply = await client.get_change(ref)
            except PermissionError as exc:
                # The flow's egress policy refuses GLPI: no later check gets through.
                raise ApprovalCheckError(client.scrub.text(str(exc)), permanent=True) from None
            if not reply.ok:
                raise _check_error(client, reply, ref)
            change = as_dict(reply.data)
            if status_of(change) is None:
                raise ApprovalCheckError(f"GLPI's answer for change {ref} holds no status")
            ref_out = ExternalApprovalRef(ref=f"Change {ref}", url=client.change_url(ref))
            detail = client.scrub.text(f"{describe(change)}: {text_of(change, 'name')}")

            state, option = verdict_of(change, settings, decision=decision)
            if state is ApprovalVerdictState.PENDING:
                return ApprovalVerdict(state=state, ref=ref_out, detail=detail)

            actor, decided_at, comment = await self._decided_by(client, change, state)
            return ApprovalVerdict(
                state=state,
                ref=ref_out,
                option=option,
                actor=client.scrub.text(actor) if actor else None,
                decided_at=decided_at,
                comment=client.scrub.text(comment) if comment else None,
                detail=detail,
            )
        finally:
            await client.close()

    @staticmethod
    async def _decided_by(
        client: GlpiClient, change: Mapping[str, Any], verdict: ApprovalVerdictState
    ) -> tuple[str | None, Any, str | None]:
        """Who decided, when and why, from the change's newest approval request.

        A rejection is looked up as refused requests, an approval as accepted
        ones, and a decision by the change's own approval when that is accepted
        or refused. Best effort: a request or user that cannot be read leaves the
        verdict without them.
        """
        change_id = as_int(change.get("id"))
        approval = approval_of(change)
        if verdict is ApprovalVerdictState.REJECTED:
            wanted = REFUSED
        elif verdict is ApprovalVerdictState.APPROVED:
            wanted = ACCEPTED
        else:
            wanted = approval
        # A verdict read from a status names an actor only when the change's
        # approval agrees: otherwise the newest request may be from an earlier cycle.
        if wanted != approval or wanted not in {ACCEPTED, REFUSED} or not change_id:
            return None, None, None
        try:
            reply = await client.call(
                "GET",
                f"{CHANGE}/{change_id}/{VALIDATION}",
                query={"get_hateoas": "false", "range": "0-999"},
                expected_status="200-206",
            )
            if not reply.ok:
                return None, None, None
            row = newest_decided(reply.data, change_id, wanted)
            if row is None:
                return None, None, None
            actor = None
            user = validation_target(row)
            if user:
                read = await client.call(
                    "GET", f"User/{user}", query={"get_hateoas": "false"}, expected_status="200"
                )
                actor = user_display(read.data) if read.ok else None
                actor = actor or f"GLPI user {user}"
            decided_at = None
            local = parse_glpi_time(row.get("validation_date"))
            if local is not None:
                clock: GlpiClock | None = await client.clock()
                decided_at = clock.to_utc(local) if clock else None
            comment = text_of(row, "comment_validation").strip() or None
            return actor, decided_at, comment
        except PermissionError:
            return None, None, None


def _check_error(client: GlpiClient, reply: Reply, ref: str) -> ApprovalCheckError:
    """The check error for a failed read, permanent when checking again cannot help."""
    if reply.status == 404:
        return ApprovalCheckError(
            client.scrub.text(reply.error or f"GLPI change {ref} not found"), permanent=True
        )
    message = client.scrub.text(reply.error or f"could not read change {ref} from GLPI")
    return ApprovalCheckError(message, permanent=reply.permanent)


def register(registry: ApprovalProviderRegistry) -> None:
    """Entry point: register the GLPI approval provider with the host registry."""
    registry.register_approval_provider(GlpiApprovalProvider)


__all__ = [
    "PROVIDER_ID",
    "GlpiApprovalConfig",
    "GlpiApprovalProvider",
    "decision_option_errors",
    "newest_decided",
    "register",
    "user_display",
    "verdict_of",
]
