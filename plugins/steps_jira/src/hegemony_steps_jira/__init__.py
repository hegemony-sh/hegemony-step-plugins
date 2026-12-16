# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Jira step handlers and the Jira approval provider for Hegemony.

- ``jira.issue.create``: open an issue (a retry reuses the issue it made).
- ``jira.issue.comment``: add a comment to an issue.
- ``jira.issue.transition``: move an issue to a status or through a transition.
- ``jira.issue.get``: read an issue, and optionally require a status.
- ``jira.issue.wait``: wait until an issue reaches a status.
- The ``jira`` approval provider (:mod:`hegemony_steps_jira.approval`): an
  issue's status decides an approval or decision node.

Every call goes through ``http.request``'s client, so the flow's egress
policy and that step's safeguards apply to Jira too. The handlers register
under the ``hegemony.step_handlers`` entry-point group (claimed prefix
``jira``), the provider under ``hegemony.approval_providers``.
"""

from __future__ import annotations

from hegemony_step_sdk import BaseHandler, StepHandlerRegistry

from .comment import CommentHandler
from .create import CreateIssueHandler
from .get import GetIssueHandler
from .transition import TransitionHandler
from .wait import WaitIssueHandler

ALL_HANDLERS: tuple[type[BaseHandler], ...] = (
    CreateIssueHandler,
    CommentHandler,
    TransitionHandler,
    GetIssueHandler,
    WaitIssueHandler,
)


def register(registry: StepHandlerRegistry) -> None:
    """Entry point: register this wheel's handlers with the host registry."""
    for handler_class in ALL_HANDLERS:
        registry.register_handler_type(handler_class)


__all__ = ["ALL_HANDLERS", "register", *sorted(cls.__name__ for cls in ALL_HANDLERS)]
