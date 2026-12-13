<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Wait For ServiceNow Change

`servicenow.change.wait` waits until a ServiceNow change request reaches a
state, such as Scheduled, or an approval, such as approved, and fails early
when it reaches another, such as Canceled or rejected. Hegemony is not
reachable from ServiceNow, so the step reads the change on a schedule. The
step has no targets.

## Using It

The connection fields are those of `servicenow.change.create`. Change names
the change request by sys_id or number. Prefer the sys_id: ServiceNow
does not keep numbers unique, and the step fails on a number that more
than one change has. Until States and Until Approvals end
the wait with success (give one or both), Fail States and Fail Approvals
with failure. States compare by value, such as -2 (Scheduled), or by name, approvals by
value such as `approved`, all case ignored. Prefer state values: names
follow the integration account's language. Poll Interval (default 60 seconds, at least
15) is the time from one read of the change to the next. Max Wait (default
3600 seconds, at most 86400) limits the whole step; the step's timeout is
raised to cover it. Each change of state or approval is written to the
run's live log.

## Output

- `steps.NODE_ID.output.number` and `steps.NODE_ID.output.sys_id`, once read.
- `steps.NODE_ID.output.state` and `steps.NODE_ID.output.state_value`: the
  last state read, or null.
- `steps.NODE_ID.output.approval`: the last approval read, or null.
- `steps.NODE_ID.output.waited_seconds`: how long the step waited.
- `steps.NODE_ID.output.url`: the link that opens it in ServiceNow.

## Security

Requests go through `http.request`'s client with the rules of
`servicenow.change.create`.

## When It Fails

The step fails when the change reaches one of Fail States or Fail
Approvals, even if the other field matches an Until list at the same read (a
Canceled change whose approval still reads approved fails), when Max Wait runs out (the error names the last state and
approval), and at once when the change does not exist, the user cannot read
it, the credentials are refused or the egress policy refuses the instance. A
read that fails because the instance is busy or unreachable (a rate limit,
HTTP 5xx, a timeout) is tried again at the next poll.
