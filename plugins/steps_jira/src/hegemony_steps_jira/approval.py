# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``jira`` approval provider: a Jira issue's status decides an approval.

The approval node names an issue and which statuses approve and reject it.
A decision node names only which status picks which option: a decision has
no rejection, so a status such as Rejected ends it only when mapped to an
option. Each check reads the
issue directly (``GET /rest/api/3/issue/{key}``, never a search, whose index
lags behind changes) with its changelog, and maps its status to a verdict.
Who decided, and when, comes from the changelog: the latest change of the
status field to the current status.

Registered under the ``hegemony.approval_providers`` entry-point group
through :func:`register`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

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
    SECRET_KEYS,
    JiraClient,
    JiraConnection,
    Reply,
    connection_errors,
    fold,
    issue_key_error,
    parse_jira_time,
    status_names_errors,
    status_of,
)

PROVIDER_ID = "jira"
#: The key under which the host passes its view of the approval.
APPROVAL_KEY = "_approval"


class JiraApprovalConfig(JiraConnection):
    """Settings of the ``jira`` approval provider on an approval or decision node."""

    issue_key: str = Field(
        min_length=1,
        title="Issue Key",
        description=(
            "Key of the issue whose status decides, such as HAPPR-12. May use templates "
            "such as {{ steps.ticket.output.key }}."
        ),
        json_schema_extra={"x_placeholder": "{{ steps.ticket.output.key }}"},
    )
    approve_statuses: list[str] = Field(
        default_factory=lambda: ["Approved"],
        title="Approve Statuses",
        description=(
            "Statuses that approve, case ignored. Defaults to Approved. Not used on a "
            "decision node."
        ),
    )
    reject_statuses: list[str] = Field(
        default_factory=lambda: ["Rejected"],
        title="Reject Statuses",
        description=(
            "Statuses that reject, case ignored. Defaults to Rejected. Not used on a "
            "decision node: map such a status to an option in Option Statuses instead."
        ),
    )
    option_statuses: dict[str, str] = Field(
        default_factory=dict,
        title="Option Statuses",
        description=(
            "For a decision node: which status picks which option, status=option ID one "
            "per line, such as Approved=go and Rejected=stop. Status names are "
            "compared case ignored. A decision node reads only these."
        ),
        json_schema_extra={"x_widget": "env-vars", "x_placeholder": "Approved=go"},
    )


def config_errors(config: JiraApprovalConfig, *, allow_templates: bool) -> list[str]:
    """Problems with the provider's settings a schema cannot express."""
    errors = connection_errors(config, allow_templates=allow_templates)
    error = issue_key_error("issue_key", config.issue_key, allow_templates=allow_templates)
    if error:
        errors.append(error)
    errors += status_names_errors("approve_statuses", config.approve_statuses)
    errors += status_names_errors("reject_statuses", config.reject_statuses)
    errors += status_names_errors("option_statuses", list(config.option_statuses))
    for status, option in config.option_statuses.items():
        if not option.strip():
            errors.append(f"'option_statuses.{status}' names no option")
    groups = {
        "approve_statuses": {fold(s) for s in config.approve_statuses},
        "reject_statuses": {fold(s) for s in config.reject_statuses},
        "option_statuses": {fold(s) for s in config.option_statuses},
    }
    names = list(groups)
    for index, first in enumerate(names):
        for second in names[index + 1 :]:
            if second == "option_statuses":
                # An approval node reads approve and reject statuses, a
                # decision node only the option statuses.
                continue
            both = groups[first] & groups[second]
            if both:
                errors.append(f"{', '.join(sorted(both))} is in both {first} and {second}")
    return errors


def decision_option_errors(
    config: JiraApprovalConfig, approval: Mapping[str, Any], *, allow_templates: bool = False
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
    option_map = {fold(status): option.strip() for status, option in config.option_statuses.items()}
    errors: list[str] = []
    known = {
        str(item.get("id")) for item in approval.get("options") or [] if isinstance(item, Mapping)
    }
    unknown = sorted(
        o
        for o in option_map.values()
        if known and o not in known and not (allow_templates and is_templated(o))
    )
    if unknown:
        errors.append(
            f"option_statuses names options the decision does not have: "
            f"{', '.join(unknown)} (it has {', '.join(sorted(known))})"
        )
    if not option_map:
        errors.append("a decision node needs option_statuses: which status picks which option")
    return errors


def _approval_info(config: Mapping[str, Any]) -> Mapping[str, Any]:
    """The host's ``_approval`` entry, or an empty mapping when it sent none."""
    approval = config.get(APPROVAL_KEY)
    return approval if isinstance(approval, Mapping) else {}


def _settings(config: Mapping[str, Any]) -> dict[str, Any]:
    """The provider's own settings: ``config`` without the host's reserved keys."""
    return {key: value for key, value in config.items() if not str(key).startswith("_")}


#: Changelog entries per page, Jira's own maximum.
CHANGELOG_PAGE_SIZE = 100
#: Older changelog pages read at most to find who decided (once, at the decision).
MAX_CHANGELOG_PAGES = 10


def decision_actor(issue: Any, status: str) -> tuple[str | None, Any]:
    """Who moved the issue to ``status`` last, and when, from its changelog."""
    changelog = issue.get("changelog") if isinstance(issue, dict) else None
    histories = changelog.get("histories") if isinstance(changelog, dict) else None
    return latest_change(histories, status)


def latest_change(histories: Any, status: str) -> tuple[str | None, Any]:
    """``(actor, decided_at)`` of the newest history that set the status to ``status``."""
    best: tuple[Any, str | None, Any] | None = None
    for history in histories if isinstance(histories, list) else []:
        if not isinstance(history, dict):
            continue
        items = history.get("items")
        if not isinstance(items, list):
            continue
        if not any(
            isinstance(item, dict)
            and item.get("field") == "status"
            and fold(item.get("toString")) == fold(status)
            for item in items
        ):
            continue
        when = parse_jira_time(history.get("created"))
        author = history.get("author")
        actor = author.get("displayName") if isinstance(author, dict) else None
        # Jira lists histories oldest first, but newest-first pages exist too:
        # compare the times, and fall back to the order when a time is missing.
        if best is None or when is None or best[0] is None or when >= best[0]:
            best = (when, actor, when)
    if best is None:
        return None, None
    return best[1], best[2]


class JiraApprovalProvider(BaseApprovalProvider):
    """Decide an approval from a Jira issue's status."""

    provider_id = PROVIDER_ID
    title = "Jira"
    description = "A Jira issue's status decides: Approved approves, Rejected rejects."
    config_model = JiraApprovalConfig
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
        decision node's option map is checked too, so a flow whose Jira
        statuses pick no option, or a deleted one, is refused at commit
        instead of waiting until its timeout.
        """
        settings = _settings(config)
        errors = super().validate_config(settings)
        if errors:
            return errors
        model = JiraApprovalConfig.model_validate(settings)
        return config_errors(model, allow_templates=True) + decision_option_errors(
            model, _approval_info(config), allow_templates=True
        )

    async def check(self, config: Mapping[str, Any], ctx: HandlerContext) -> ApprovalVerdict:
        """Read the issue and map its status to a verdict."""
        approval = _approval_info(config)
        try:
            settings = JiraApprovalConfig.model_validate(_settings(config))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
                for err in exc.errors()
            )
            raise ApprovalCheckError(
                f"Invalid Jira approval settings: {problems}", permanent=True
            ) from None
        errors = config_errors(settings, allow_templates=False)
        if any(is_templated(value) for value in (settings.issue_key, settings.url)):
            errors.append("a setting still holds template text after rendering")
        errors += decision_option_errors(settings, approval)
        decision = approval.get("kind") == "decision"
        option_map = {
            fold(status): option.strip() for status, option in settings.option_statuses.items()
        }
        if errors:
            raise ApprovalCheckError(
                "Invalid Jira approval settings: " + "; ".join(errors), permanent=True
            )

        key = settings.issue_key.strip()
        client = JiraClient(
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
                client.scrub.text(f"Invalid Jira approval settings: {exc}"), permanent=True
            ) from None
        try:
            reply = await client.get_issue(key, fields=["status"], expand="changelog")
        except PermissionError as exc:
            # The flow's egress policy refuses Jira: no later check gets through either.
            raise ApprovalCheckError(client.scrub.text(str(exc)), permanent=True) from None
        if not reply.ok:
            raise _check_error(client, reply, key)
        issue = reply.data if isinstance(reply.data, dict) else {}
        status, _ = status_of(issue)
        if not status:
            raise ApprovalCheckError(f"Jira's answer for {key} holds no status")
        key = str(issue.get("key") or key)
        ref = ExternalApprovalRef(ref=key, url=client.browse_url(key))
        detail = client.scrub.text(f"{key} is {status}")

        state = ApprovalVerdictState.PENDING
        option: str | None = None
        folded = fold(status)
        if decision and folded in option_map:
            state, option = ApprovalVerdictState.DECIDED, option_map[folded]
        elif not decision and folded in {fold(s) for s in settings.approve_statuses}:
            state = ApprovalVerdictState.APPROVED
        elif not decision and folded in {fold(s) for s in settings.reject_statuses}:
            # A decision is answered only with one of its options: the
            # platform refuses a rejection of it.
            state = ApprovalVerdictState.REJECTED
        if state is ApprovalVerdictState.PENDING:
            return ApprovalVerdict(state=state, ref=ref, detail=detail)

        actor, decided_at = decision_actor(issue, status)
        if actor is None:
            actor, decided_at = await self._actor_from_full_changelog(client, issue, key, status)
        return ApprovalVerdict(
            state=state,
            ref=ref,
            option=option,
            actor=client.scrub.text(actor) if actor else None,
            decided_at=decided_at,
            detail=detail,
        )

    @staticmethod
    async def _actor_from_full_changelog(
        client: JiraClient, issue: dict[str, Any], key: str, status: str
    ) -> tuple[str | None, Any]:
        """Search the older changelog pages when the issue's own entries miss the change.

        The issue carries only its newest entries (up to 100), and the
        changelog endpoint lists oldest first. So the pages before those are
        read newest first, at most :data:`MAX_CHANGELOG_PAGES`, until one has
        the change. Best effort: the verdict stands without an actor when no
        page has it or a read fails.
        """
        changelog = issue.get("changelog")
        if not isinstance(changelog, dict):
            return None, None
        total = changelog.get("total")
        histories = changelog.get("histories")
        shown = len(histories) if isinstance(histories, list) else 0
        if not isinstance(total, int):
            return None, None
        end = total - shown
        for _ in range(MAX_CHANGELOG_PAGES):
            if end <= 0:
                break
            start = max(0, end - CHANGELOG_PAGE_SIZE)
            reply = await client.call(
                "GET",
                f"issue/{quote(key, safe='')}/changelog",
                query={"startAt": start, "maxResults": end - start},
                expected_status="200",
            )
            if not reply.ok or not isinstance(reply.data, dict):
                return None, None
            actor, decided_at = latest_change(reply.data.get("values"), status)
            if actor is not None:
                return actor, decided_at
            end = start
        return None, None


def _check_error(client: JiraClient, reply: Reply, key: str) -> ApprovalCheckError:
    """The check error for a failed read, permanent when checking again cannot help."""
    if reply.status == 404:
        return ApprovalCheckError(
            f"Jira issue {key} not found, or the account has no access to it", permanent=True
        )
    message = client.scrub.text(reply.error or f"could not read {key} from Jira")
    return ApprovalCheckError(message, permanent=reply.permanent)


def register(registry: ApprovalProviderRegistry) -> None:
    """Entry point: register the Jira approval provider with the host registry."""
    registry.register_approval_provider(JiraApprovalProvider)


__all__ = [
    "PROVIDER_ID",
    "JiraApprovalConfig",
    "JiraApprovalProvider",
    "decision_actor",
    "latest_change",
    "register",
]
