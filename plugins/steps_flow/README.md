<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-steps-flow

Platform-orchestration steps: launch nested flow runs and send on-demand
notifications.

Handlers: `flow.run`, `flow.notify`, and the hidden `flow.approval_watch`, which
the platform starts for an approval node decided by an external system (see its
page under `docs/`).

Namespace prefix (= entry-point name): `flow.` — see the repo-level
`CONVENTIONS.md` for the naming rules.
