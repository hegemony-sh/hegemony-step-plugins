<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Wait For GLPI Change

`glpi.change.wait` waits until a GLPI change reaches a status, such as
Accepted, or an approval, such as `accepted`, and fails early when it reaches
another, such as Cancelled or `refused`. Hegemony is not reachable from GLPI,
so the step reads the change on a schedule. The step has no targets.

## Using It

The connection fields are those of `glpi.change.create`. Change is the
change's id. Until Statuses and Until Approvals end the wait with success
(give one or both), Fail Statuses and Fail Approvals with failure. Statuses
are given by value or English name, approvals as `none`, `waiting`,
`accepted` or `refused`, all case ignored. Poll Interval (default 60
seconds, at least 15) is the time from one read of the change to the next.
Max Wait (default 3600 seconds, at most 86400) limits the whole step; the
step's timeout is raised to cover it. Each change of status or approval is
written to the run's live log. When GLPI expires the step's session during a
long wait, the step opens a new one.

## Output

- `steps.NODE_ID.output.id` and `steps.NODE_ID.output.name`, once read.
- `steps.NODE_ID.output.status` and `steps.NODE_ID.output.status_value`: the
  last status read, or null.
- `steps.NODE_ID.output.approval` and `steps.NODE_ID.output.approval_value`:
  the last approval read, or null.
- `steps.NODE_ID.output.waited_seconds`: how long the step waited.
- `steps.NODE_ID.output.url`: the link that opens it in GLPI.

## Security

Requests go through `http.request`'s client with the rules of
`glpi.change.create`.

## When It Fails

The step fails when the change reaches one of Fail Statuses or Fail
Approvals, even if the other field matches an Until list at the same read,
when Max Wait runs out (the error names the last status and approval), and
at once when the change does not exist, is in the trash, the user cannot see
it, the credentials are refused or the egress policy refuses GLPI. A read
that fails because GLPI is busy or unreachable (a rate limit, HTTP 5xx, a
timeout) is tried again at the next poll.
