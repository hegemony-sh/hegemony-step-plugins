# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Approval provider contract: let an external system decide a flow's approval.

An approval node is normally decided by a person in Hegemony. An *approval
provider* lets another system decide it instead: a Jira ticket that reaches
the "Approved" status, a ServiceNow change request whose approval is granted.
The flow author picks the provider on the approval node and fills in the
provider's own settings (``config_model``): which system, which ticket, which
statuses mean approve and reject.

Hegemony is not reachable from those systems, so nothing calls back. The host
asks instead: while the approval is pending it calls :meth:`BaseApprovalProvider.check`
on a schedule (every ``poll_interval_seconds``, at least
``min_poll_interval_seconds``) until the provider reports a decision. The
host runs each check as part of the run, as a hidden step under the approval's
step run, so a provider has what a step handler has: the run's organization
for secret references, the flow's egress policy for every connection, the
organization's trusted CAs, and redaction of every secret it resolves. It gets
them from the :class:`~hegemony_step_sdk.contract.HandlerContext` passed to
each call. Its config arrives rendered like any step's settings: templates
(a ticket key taken from an earlier step's output) are filled in, and
``{{ secret('...') }}`` references are resolved and registered for
redaction. A provider passes each of its :attr:`~BaseApprovalProvider.secret_fields`
through ``ctx.services.resolve_secret_ref`` as well, so a bare reference
(``vault://...``) resolves too; a value already resolved passes through unchanged.

A provider only reads. What a decision does to the run (continue, stop, take
an option), the audit entry, the notifications and the approval's timeout all
stay the host's, exactly as for a decision a person makes in Hegemony.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, ClassVar, Protocol, runtime_checkable

if TYPE_CHECKING:
    from pydantic import BaseModel

    from .contract import HandlerContext

#: The entry-point group out-of-tree approval providers register under.
APPROVAL_PROVIDER_ENTRY_POINT_GROUP = "hegemony.approval_providers"


class ApprovalVerdictState(StrEnum):
    """Where the external system stands on one approval."""

    PENDING = "pending"
    """No decision yet: the host checks again later."""

    APPROVED = "approved"
    """Approved: the run continues on the approval's success path."""

    REJECTED = "rejected"
    """Rejected: the run stops, or follows the approval's rejection path."""

    DECIDED = "decided"
    """One of a decision node's options was chosen (``ApprovalVerdict.option``)."""


@dataclass(frozen=True, slots=True)
class ExternalApprovalRef:
    """The external record an approval waits on, as people see it."""

    ref: str
    """The record's own name: a ticket key (``HAPPR-12``), a change number (``CHG0030001``)."""

    url: str | None = None
    """A link that opens the record in the external system's UI, if there is one."""


@dataclass(frozen=True, slots=True)
class ApprovalVerdict:
    """The outcome of one check."""

    state: ApprovalVerdictState
    """Whether the external system has decided, and how."""

    ref: ExternalApprovalRef | None = None
    """The record checked. Reported on the approval so people can open it."""

    option: str | None = None
    """For ``DECIDED``: the id of the option chosen, one of the node's option ids."""

    actor: str | None = None
    """Who decided, as the external system names them (a display name, a login)."""

    decided_at: datetime | None = None
    """When the external system recorded the decision, if it says."""

    comment: str | None = None
    """A reason or note recorded with the decision, if the system has one."""

    detail: str | None = None
    """A short status line for the run log, e.g. ``"HAPPR-12 is In Progress"``."""


class ApprovalCheckError(Exception):
    """A check that could not read the external system's answer.

    ``permanent`` marks an error that checking again cannot fix: the record
    does not exist, the credentials have no access to it, the config names a
    status the system does not have. The host still never decides the approval
    on an error. It records the error on the approval, warns in the run log,
    and keeps checking, at a slower pace for a permanent error, so that a fix
    made in the external system (a restored ticket, a corrected permission) is
    picked up without restarting the run. The approval's own timeout bounds
    the wait as for any approval.

    The message is shown to people: it must not contain a secret.
    """

    def __init__(self, message: str, *, permanent: bool = False) -> None:
        """Keep ``message`` (shown to people) and whether the error is permanent."""
        super().__init__(message)
        self.permanent = permanent


class BaseApprovalProvider(ABC):
    """Base class for approval providers.

    Subclasses set :attr:`provider_id`, :attr:`title` and :attr:`config_model`
    and implement :meth:`check`. Providers are stateless: configuration arrives
    on each call, so the host makes one instance per id and reuses it.
    """

    #: Stable id stored in flows and on approvals (``"jira"``, ``"servicenow"``).
    provider_id: ClassVar[str] = ""

    #: Name shown in the approval node editor and on the approval.
    title: ClassVar[str] = ""

    #: One sentence shown under the title in the editor.
    description: ClassVar[str] = ""

    #: Pydantic model of the provider's settings on the approval node. Its JSON
    #: schema drives the editor; :meth:`validate_config` checks a node with it.
    config_model: ClassVar[type[BaseModel] | None] = None

    #: Config fields that hold secrets (an API token). The editor masks them,
    #: and the provider resolves them with ``ctx.services.resolve_secret_ref``.
    secret_fields: ClassVar[frozenset[str]] = frozenset()

    #: Whether the provider can answer a decision node (pick one of its
    #: options), not only approve or reject.
    supports_options: ClassVar[bool] = False

    #: How often the host checks when the node sets no interval.
    default_poll_interval_seconds: ClassVar[int] = 60

    #: The shortest interval a node may set, to spare the external system.
    min_poll_interval_seconds: ClassVar[int] = 15

    def validate_config(self, config: Mapping[str, Any]) -> list[str]:
        """Return the problems with ``config`` (empty when it is valid).

        The host calls this when a flow is saved or committed. As for
        :meth:`check`, ``config`` carries the host's view of the node under
        the reserved key ``"_approval"`` (``kind``, and a decision node's
        ``options``), so a provider can check its settings against the
        node's options. Keys that start with ``_`` are the host's, not the
        provider's settings.

        The default validates the settings (``config`` without the host's
        keys) against :attr:`config_model`. Template text (``{{ ... }}``) is
        not rendered at this point; a provider whose fields hold templates
        must accept them here.
        """
        if self.config_model is None:
            return []
        from pydantic import ValidationError

        settings = {k: v for k, v in config.items() if not str(k).startswith("_")}
        try:
            self.config_model.model_validate(settings)
        except ValidationError as exc:
            return [
                f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
                for err in exc.errors()
            ]
        return []

    @abstractmethod
    async def check(self, config: Mapping[str, Any], ctx: HandlerContext) -> ApprovalVerdict:
        """Ask the external system for its decision on the approval ``config`` describes.

        ``config`` is the node's provider settings, rendered (see the module
        docstring for secrets). ``config`` also
        carries the host's view of the approval under the reserved key
        ``"_approval"``: ``id``, ``kind`` (``"approval"`` or ``"decision"``),
        and for a decision node ``options`` (a list of ``{"id", "label"}``).

        Return a verdict; ``PENDING`` means ask again later. Raise
        :class:`ApprovalCheckError` when the system cannot be read; any other
        exception counts as a transient error.
        """


@runtime_checkable
class ApprovalProviderRegistry(Protocol):
    """Facade passed to a provider plugin's ``register(registry)`` callable."""

    def register_approval_provider(self, provider_class: type) -> None:
        """Register one :class:`BaseApprovalProvider` subclass.

        Raises ``ValueError`` on a duplicate or empty ``provider_id``.
        """


class _LoaderRegistry:
    """The registry facade :func:`load_approval_providers` hands each plugin."""

    def __init__(self) -> None:
        self.providers: dict[str, BaseApprovalProvider] = {}

    def register_approval_provider(self, provider_class: type) -> None:
        provider_id = getattr(provider_class, "provider_id", "")
        if not provider_id:
            raise ValueError(f"Approval provider {provider_class.__name__} has no provider_id")
        if provider_id in self.providers:
            raise ValueError(f"Approval provider already registered: {provider_id}")
        self.providers[provider_id] = provider_class()


_loaded_providers: dict[str, BaseApprovalProvider] | None = None


def load_approval_providers() -> dict[str, BaseApprovalProvider]:
    """Load the installed approval providers from their entry points, once.

    For a step that runs provider checks (``flow.approval_watch``). A plugin
    whose ``register`` fails is skipped and logged, so one broken provider
    does not hide the others. The result is cached for the process.
    """
    global _loaded_providers
    if _loaded_providers is not None:
        return _loaded_providers
    import logging
    from importlib.metadata import entry_points

    registry = _LoaderRegistry()
    for ep in entry_points(group=APPROVAL_PROVIDER_ENTRY_POINT_GROUP):
        before = dict(registry.providers)
        try:
            ep.load()(registry)
        except Exception:
            # Undo what the plugin registered before it failed: a half-loaded
            # plugin must not answer checks, nor hold an id another one needs.
            registry.providers.clear()
            registry.providers.update(before)
            logging.getLogger(__name__).exception(
                "Could not load approval provider plugin %s", ep.name
            )
    _loaded_providers = registry.providers
    return _loaded_providers


def reset_loaded_approval_providers(
    providers: dict[str, BaseApprovalProvider] | None = None,
) -> None:
    """Replace the cached providers (tests), or clear the cache with ``None``."""
    global _loaded_providers
    _loaded_providers = providers
