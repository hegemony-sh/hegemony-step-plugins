# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ServiceNow step handlers and the ServiceNow approval provider for Hegemony.

- ``servicenow.change.create``: open a change request (a retry reuses the one it made).
- ``servicenow.change.comment``: add a work note or a comment to a change request.
- ``servicenow.change.update``: set a change request's state and other fields.
- ``servicenow.change.get``: read a change request, and optionally require a state.
- ``servicenow.change.wait``: wait until a change request reaches a state or approval.
- The ``servicenow`` approval provider (:mod:`hegemony_steps_servicenow.approval`):
  a change request's approval or state decides an approval or decision node.

Every call goes through ``http.request``'s client, so the flow's egress
policy and that step's safeguards apply to ServiceNow too. The handlers
register under the ``hegemony.step_handlers`` entry-point group (claimed
prefix ``servicenow``), the provider under ``hegemony.approval_providers``.
"""

from __future__ import annotations

from hegemony_step_sdk import BaseHandler, StepHandlerRegistry

from .comment import CommentHandler
from .create import CreateChangeHandler
from .get import GetChangeHandler
from .update import UpdateChangeHandler
from .wait import WaitChangeHandler

ALL_HANDLERS: tuple[type[BaseHandler], ...] = (
    CreateChangeHandler,
    CommentHandler,
    UpdateChangeHandler,
    GetChangeHandler,
    WaitChangeHandler,
)


def register(registry: StepHandlerRegistry) -> None:
    """Entry point: register this wheel's handlers with the host registry."""
    for handler_class in ALL_HANDLERS:
        registry.register_handler_type(handler_class)


__all__ = ["ALL_HANDLERS", "register", *sorted(cls.__name__ for cls in ALL_HANDLERS)]
