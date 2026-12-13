<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Update ServiceNow Change

`servicenow.change.update` moves a ServiceNow change request to a state, such
as Implement or Closed, and sets other fields, such as close notes. The step
has no targets.

## Using It

The connection fields are those of `servicenow.change.create`. Change names
the change request by sys_id or number. Prefer the sys_id: ServiceNow
does not keep numbers unique, and the step fails on a number that more
than one change has. State is the state's name as
ServiceNow shows it, such as Implement (ServiceNow matches the case:
`implement` is not a state), or its value, such as `-1`. Other Fields sets fields
by field name, such as `{"close_code": "successful", "close_notes": "Done"}`.
Give State, Other Fields or both.

The step reads the change first. Other Fields are written first, because a
change model may need them (close notes, an assignment group) before it lets
the state move; then the state. A change already in the state is left alone
and the step succeeds with `changed` false, so a re-run passes.

ServiceNow ignores a state name it does not know, and its change model
refuses a move it does not allow (Assess straight to Implement, say). The
step compares the state ServiceNow answers with the one asked for, and fails
when they differ.

## Output

- `steps.NODE_ID.output.number` and `steps.NODE_ID.output.sys_id`.
- `steps.NODE_ID.output.state`: its state after the step, such as Implement.
- `steps.NODE_ID.output.state_value`: that state's value, such as `-1`.
- `steps.NODE_ID.output.previous_state`: its state before the step.
- `steps.NODE_ID.output.changed`: whether the step moved it to another state.
- `steps.NODE_ID.output.updated_fields`: the Other Fields the step wrote.
- `steps.NODE_ID.output.url`: the link that opens it in ServiceNow.

## Security

Requests go through `http.request`'s client with the rules of
`servicenow.change.create`. Writes are never retried.

## When It Fails

The step fails when ServiceNow leaves the change in another state than the
one asked for (the error names both), when a business rule or the change
model refuses the update (HTTP 403, with ServiceNow's message), and when the
change does not exist or the credentials are refused. Other Fields already
written stay written when the state then fails to move.
