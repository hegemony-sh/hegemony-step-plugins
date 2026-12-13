# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``servicenow`` approval provider: a change request decides an approval.

On an approval node the change request's Approval field decides by default:
``approved`` approves, ``rejected`` rejects, and ``requested``, ``not
requested`` or an empty value leave the approval pending. Approve States and
Reject States let the change's state decide too (-2, Scheduled, approves;
4, Canceled, rejects); a rejection, by the field or by a state, is read first. A
decision node names only which state picks which option: a decision has no
rejection, so a state such as Canceled ends it only when mapped to an
option.

Each check reads the change request directly from the Table API
(``GET /api/now/table/change_request``), with display values, so states
compare by name or by value. Who decided, and when, comes from the change's
approval rows (``sysapproval_approver``): the newest row in the state of
the verdict, and only when the Approval field agrees with the verdict.
The verdict stands without an actor when no row says.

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
    APPROVER_TABLE,
    SECRET_KEYS,
    SYS_ID_RE,
    Reply,
    ServiceNowClient,
    ServiceNowConnection,
    as_dict,
    change_ref_error,
    connection_errors,
    display_of,
    fold,
    matches,
    names_errors,
    parse_sn_time,
    query_value,
    value_of,
)
from .common import describe

PROVIDER_ID = "servicenow"
#: The key under which the host passes its view of the approval.
APPROVAL_KEY = "_approval"
#: Approval field values that decide; any other leaves the approval pending.
APPROVED = "approved"
REJECTED = "rejected"


class ServiceNowApprovalConfig(ServiceNowConnection):
    """Settings of the ``servicenow`` approval provider on an approval or decision node."""

    change: str = Field(
        min_length=1,
        title="Change",
        description=(
            "The change request that decides: its sys_id, or its number such as "
            "CHG0030001. Prefer the sys_id, such as {{ steps.change.output.sys_id }}: "
            "a number can be shared by more than one change, and then the approval "
            "keeps waiting."
        ),
        json_schema_extra={"x_placeholder": "{{ steps.change.output.sys_id }}"},
    )
    use_approval_field: bool = Field(
        default=True,
        title="Use the Approval field",
        description=(
            "Let the change's Approval field decide: approved approves, rejected "
            "rejects, any other value waits. Turn off to let only Approve States and "
            "Reject States decide. Not used on a decision node."
        ),
    )
    approve_states: list[str] = Field(
        default_factory=list,
        title="Approve States",
        description=(
            "States that approve too, by value or name, case ignored, such as -2 "
            "(Scheduled). Names follow the account's language; values do not. Empty: "
            "only the Approval field approves. Not used on a decision node."
        ),
        json_schema_extra={"x_placeholder": "-2"},
    )
    reject_states: list[str] = Field(
        default_factory=list,
        title="Reject States",
        description=(
            "States that reject, by value or name, case ignored, such as 4 (Canceled). A "
            "rejection is read before an approval. Not used on a decision node: map such "
            "a state to an option in Option States instead."
        ),
        json_schema_extra={"x_placeholder": "4"},
    )
    option_states: dict[str, str] = Field(
        default_factory=dict,
        title="Option States",
        description=(
            "For a decision node: which state picks which option, state=option ID one per "
            "line, such as -2=go (Scheduled) and 4=stop (Canceled). States are compared by "
            "value or name, case ignored; names follow the account's language, values "
            "do not. A decision node reads only these."
        ),
        json_schema_extra={"x_widget": "env-vars", "x_placeholder": "-2=go"},
    )


def config_errors(config: ServiceNowApprovalConfig, *, allow_templates: bool) -> list[str]:
    """Problems with the provider's settings a schema cannot express."""
    errors = connection_errors(config, allow_templates=allow_templates)
    error = change_ref_error("change", config.change, allow_templates=allow_templates)
    if error:
        errors.append(error)
    errors += names_errors("approve_states", config.approve_states)
    errors += names_errors("reject_states", config.reject_states)
    errors += names_errors("option_states", list(config.option_states))
    for state, option in config.option_states.items():
        if not option.strip():
            errors.append(f"'option_states.{state}' names no option")
    both = {fold(s) for s in config.approve_states} & {fold(s) for s in config.reject_states}
    if both:
        errors.append(f"{', '.join(sorted(both))} is in both approve_states and reject_states")
    return errors


def approval_node_errors(
    config: ServiceNowApprovalConfig, approval: Mapping[str, Any]
) -> list[str]:
    """Problems with an approval node's settings: something must be able to decide it."""
    if approval.get("kind") == "decision":
        return []
    if not config.use_approval_field and not config.approve_states:
        return [
            "nothing can approve: turn on use_approval_field or list approve_states",
        ]
    return []


def decision_option_errors(
    config: ServiceNowApprovalConfig,
    approval: Mapping[str, Any],
    *,
    allow_templates: bool = False,
) -> list[str]:
    """Problems with a decision node's option map, given the host's view of the approval.

    ``approval`` is the host's ``_approval`` entry: ``kind`` and, for a
    decision node, its ``options``. An approval node, or a host that sent no
    options, has nothing to check here. With ``allow_templates`` (the check at
    commit, before templates render), an option that is still a template is
    not compared with the node's options; ``check()`` sees the rendered value.
    """
    if approval.get("kind") != "decision":
        return []
    option_map = {fold(state): option.strip() for state, option in config.option_states.items()}
    errors: list[str] = []
    folded = [fold(state) for state in config.option_states]
    twice = sorted({state for state in folded if folded.count(state) > 1})
    if twice:
        errors.append(
            f"option_states names a state more than once (case and spaces ignored): "
            f"{', '.join(twice)}"
        )
    known = {
        str(item.get("id")) for item in approval.get("options") or [] if isinstance(item, Mapping)
    }
    unknown = sorted(
        o
        for o in {o.strip() for o in config.option_states.values()}
        if known and o not in known and not (allow_templates and is_templated(o))
    )
    if unknown:
        errors.append(
            f"option_states names options the decision does not have: "
            f"{', '.join(unknown)} (it has {', '.join(sorted(known))})"
        )
    if not option_map:
        errors.append("a decision node needs option_states: which state picks which option")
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
    settings: ServiceNowApprovalConfig,
    *,
    decision: bool,
) -> tuple[ApprovalVerdictState, str | None]:
    """The verdict a change request's state and approval give, and a decision's option."""
    if decision:
        for state, option in settings.option_states.items():
            if matches(change, "state", {fold(state)}):
                return ApprovalVerdictState.DECIDED, option.strip()
        # A decision is answered only with one of its options: the platform
        # refuses a rejection of it.
        return ApprovalVerdictState.PENDING, None
    approval = fold(value_of(change, "approval"))
    use_field = settings.use_approval_field
    if (use_field and approval == REJECTED) or matches(
        change, "state", {fold(s) for s in settings.reject_states}
    ):
        return ApprovalVerdictState.REJECTED, None
    if (use_field and approval == APPROVED) or matches(
        change, "state", {fold(s) for s in settings.approve_states}
    ):
        return ApprovalVerdictState.APPROVED, None
    return ApprovalVerdictState.PENDING, None


def newest_decided(rows: Any, sys_id: str, state: str) -> tuple[str | None, Any]:
    """``(actor, decided_at)`` of the newest approval row of ``sys_id`` in ``state``.

    Rows that are not the change's, or not in ``state``, are skipped: ServiceNow
    answers a query it cannot apply with every row.
    """
    best: tuple[Any, str | None] | None = None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        if value_of(row, "sysapproval") != sys_id or fold(value_of(row, "state")) != state:
            continue
        actor = display_of(row, "approver") or None
        when = parse_sn_time(value_of(row, "sys_updated_on"))
        if best is None or (when is not None and (best[0] is None or when > best[0])):
            best = (when, actor)
    if best is None:
        return None, None
    return best[1], best[0]


class ServiceNowApprovalProvider(BaseApprovalProvider):
    """Decide an approval from a ServiceNow change request."""

    provider_id = PROVIDER_ID
    title = "ServiceNow"
    description = (
        "A ServiceNow change request decides: its Approval field approves or rejects, "
        "and chosen states can too."
    )
    config_model = ServiceNowApprovalConfig
    secret_fields = SECRET_KEYS
    supports_options = True
    default_poll_interval_seconds = 60
    min_poll_interval_seconds = 15

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        """Use ``transport`` instead of the network (tests only)."""
        self._transport = transport

    def validate_config(self, config: Mapping[str, Any]) -> list[str]:
        """Validate the node's settings; templated values are checked once rendered.

        When the host sends the node's kind and options (``_approval``), a
        decision node's option map is checked too, so a flow whose states pick
        no option, or a deleted one, is refused at commit instead of waiting
        until its timeout.
        """
        settings = _settings(config)
        errors = super().validate_config(settings)
        if errors:
            return errors
        model = ServiceNowApprovalConfig.model_validate(settings)
        approval = _approval_info(config)
        return (
            config_errors(model, allow_templates=True)
            + approval_node_errors(model, approval)
            + decision_option_errors(model, approval, allow_templates=True)
        )

    async def check(self, config: Mapping[str, Any], ctx: HandlerContext) -> ApprovalVerdict:
        """Read the change request and map its approval and state to a verdict."""
        approval = _approval_info(config)
        try:
            settings = ServiceNowApprovalConfig.model_validate(_settings(config))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
                for err in exc.errors()
            )
            raise ApprovalCheckError(
                f"Invalid ServiceNow approval settings: {problems}", permanent=True
            ) from None
        errors = config_errors(settings, allow_templates=False)
        if any(is_templated(value) for value in (settings.change, settings.url)):
            errors.append("a setting still holds template text after rendering")
        errors += approval_node_errors(settings, approval)
        errors += decision_option_errors(settings, approval)
        decision = approval.get("kind") == "decision"
        if errors:
            raise ApprovalCheckError(
                "Invalid ServiceNow approval settings: " + "; ".join(errors), permanent=True
            )

        ref = settings.change.strip()
        client = ServiceNowClient(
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
                client.scrub.text(f"Invalid ServiceNow approval settings: {exc}"), permanent=True
            ) from None
        try:
            reply = await client.get_change(ref, fields=["state", "approval"])
        except PermissionError as exc:
            # The flow's egress policy refuses the instance: no later check gets through.
            raise ApprovalCheckError(client.scrub.text(str(exc)), permanent=True) from None
        if not reply.ok:
            raise _check_error(client, reply, ref)
        change = as_dict(reply.data)
        if not value_of(change, "state"):
            raise ApprovalCheckError(f"ServiceNow's answer for {ref} holds no state")
        number = value_of(change, "number") or ref
        sys_id = value_of(change, "sys_id")
        ref_out = ExternalApprovalRef(ref=number, url=client.record_url(sys_id) if sys_id else None)
        detail = client.scrub.text(describe(change))

        state, option = verdict_of(change, settings, decision=decision)
        if state is ApprovalVerdictState.PENDING:
            return ApprovalVerdict(state=state, ref=ref_out, detail=detail)

        actor, decided_at = await self._decided_by(client, change, state)
        return ApprovalVerdict(
            state=state,
            ref=ref_out,
            option=option,
            actor=client.scrub.text(actor) if actor else None,
            decided_at=decided_at,
            detail=detail,
        )

    @staticmethod
    async def _decided_by(
        client: ServiceNowClient, change: Mapping[str, Any], verdict: ApprovalVerdictState
    ) -> tuple[str | None, Any]:
        """Who decided, from the change's newest approval row in the verdict's state.

        A rejection is looked up as ``rejected`` rows, an approval as
        ``approved`` rows, and a decision by the change's own Approval value
        when that is approved or rejected. Best effort: a row that cannot be
        read leaves the verdict without an actor.
        """
        sys_id = value_of(change, "sys_id")
        if verdict is ApprovalVerdictState.REJECTED:
            wanted = REJECTED
        elif verdict is ApprovalVerdictState.APPROVED:
            wanted = APPROVED
        else:
            wanted = fold(value_of(change, "approval"))
        # A verdict read from a state names an actor only when the Approval
        # field agrees: otherwise the newest row may be from an earlier cycle.
        if wanted != fold(value_of(change, "approval")):
            return None, None
        if wanted not in {APPROVED, REJECTED} or not SYS_ID_RE.fullmatch(sys_id):
            return None, None
        try:
            reply = await client.call(
                "GET",
                APPROVER_TABLE,
                query={
                    "sysparm_query": (
                        f"sysapproval={query_value(sys_id)}^state={wanted}"
                        "^ORDERBYDESCsys_updated_on"
                    ),
                    "sysparm_display_value": "all",
                    "sysparm_exclude_reference_link": "true",
                    "sysparm_fields": "sysapproval,approver,state,sys_updated_on",
                    "sysparm_limit": 5,
                },
                expected_status="200",
            )
        except PermissionError:
            return None, None
        if not reply.ok:
            return None, None
        return newest_decided(as_dict(reply.data).get("result"), sys_id, wanted)


def _check_error(client: ServiceNowClient, reply: Reply, ref: str) -> ApprovalCheckError:
    """The check error for a failed read, permanent when checking again cannot help."""
    if reply.status == 404:
        return ApprovalCheckError(
            f"ServiceNow change request {ref} not found, or the account has no access to it",
            permanent=True,
        )
    message = client.scrub.text(reply.error or f"could not read {ref} from ServiceNow")
    return ApprovalCheckError(message, permanent=reply.permanent)


def register(registry: ApprovalProviderRegistry) -> None:
    """Entry point: register the ServiceNow approval provider with the host registry."""
    registry.register_approval_provider(ServiceNowApprovalProvider)


__all__ = [
    "PROVIDER_ID",
    "ServiceNowApprovalConfig",
    "ServiceNowApprovalProvider",
    "decision_option_errors",
    "newest_decided",
    "register",
    "verdict_of",
]
