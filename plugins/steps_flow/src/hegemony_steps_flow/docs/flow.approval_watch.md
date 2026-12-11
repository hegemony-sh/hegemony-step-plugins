<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# External Approval Watch

`flow.approval_watch` is not placed in flows. The platform starts it for an
approval node that an external system decides (the node's "Decided by"
setting names an approval provider, such as Jira). It runs under the
approval's step run for as long as the approval is pending.

## What It Does

Every poll interval it asks the provider for the external system's decision
and reports the answer to the platform, which records it on the approval and,
once the system has decided, approves, rejects or picks the option exactly as
a person's decision would: one audit entry, the usual notifications, and the
run continues or stops. The step ends when the approval is no longer pending,
whoever decided it.

Hegemony is never called by the external system: every check is an outbound
request from the worker, under the flow's egress policy, with the run
organization's secrets and trusted CAs.

## Errors

A failed check never decides the approval. The error is shown on the approval
and in the run log, and the step checks again: at the usual interval after a
transient error (a timeout, a 5xx), five times slower, at most every 15
minutes, after a permanent one (the record does not exist, no access), so a
fix made in the external system is picked up without restarting the run. The
approval's own timeout ends the wait as for any approval, and an admin can
still decide it in Hegemony.

## Output

- `checks`: how many checks the step made before the approval was settled.
