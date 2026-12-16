# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""GLPI step handlers and the GLPI approval provider for Hegemony.

- ``glpi.change.create``: open a change and ask users to approve it (a retry reuses it).
- ``glpi.change.comment``: add a private or public followup to a change.
- ``glpi.change.update``: set a change's status and other fields.
- ``glpi.change.get``: read a change, and optionally require a status or an approval.
- ``glpi.change.wait``: wait until a change reaches a status or an approval.
- The ``glpi`` approval provider (:mod:`hegemony_steps_glpi.approval`): a change's
  approval or status decides an approval or decision node.

Every call goes through ``http.request``'s client, so the flow's egress policy
and that step's safeguards apply to GLPI too. The handlers register under the
``hegemony.step_handlers`` entry-point group (claimed prefix ``glpi``), the
provider under ``hegemony.approval_providers``.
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
