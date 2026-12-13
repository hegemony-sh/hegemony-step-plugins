<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Get ServiceNow Change

`servicenow.change.get` reads a ServiceNow change request: its state,
approval, short description, type, assignment group and any fields asked
for. With Required State or Required Approval it is a gate, such as a flow
that may change the network only under an approved change. The step has no
targets.

## Using It

The connection fields are those of `servicenow.change.create`. Change names
the change request by sys_id or number. Prefer the sys_id: ServiceNow
does not keep numbers unique, and the step fails on a number that more
than one change has. Fields lists more field names to
read, such as `risk` or `start_date`. Required State lists states the change
must be in, by name or value, case ignored; Required Approval lists approval
values it must have, such as `approved`. Empty lists require nothing.

## Output

- `steps.NODE_ID.output.number` and `steps.NODE_ID.output.sys_id`.
- `steps.NODE_ID.output.state`: the state's name, such as Assess, and
  `steps.NODE_ID.output.state_value`: its value, such as `-4`.
- `steps.NODE_ID.output.approval`: `not requested`, `requested`, `approved`
  or `rejected`.
- `steps.NODE_ID.output.short_description`, `steps.NODE_ID.output.type` and
  `steps.NODE_ID.output.assignment_group` (the group's name, or null).
- `steps.NODE_ID.output.fields`: the fields Fields asked for, by name, each
  with `value` and `display_value`.
- `steps.NODE_ID.output.url`: the link that opens it in ServiceNow.

## Security

Requests go through `http.request`'s client with the rules of
`servicenow.change.create`. Reads are retried while the instance is busy
(HTTP 429 or 5xx).

## When It Fails

The step fails when the change is in a state Required State does not list or
has an approval Required Approval does not list (the output still holds the
change), when the fields Fields asked for are larger than 64 KiB together
(the output holds the change, with `fields` null), when the change does not
exist or the user cannot read it, and when the credentials are refused.
