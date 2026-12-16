<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Update GLPI Change

`glpi.change.update` moves a GLPI change to a status, such as Accepted or
Closed, and sets other fields, such as its rollout plan. The step has no
targets.

## Using It

The connection fields are those of `glpi.change.create`. Change is the
change's id. Status takes a value or an English name, case ignored: 1 New,
9 Evaluation, 10 Approval, 7 Accepted, 4 Pending, 11 Testing, 12
Qualification, 5 Applied, 8 Review, 6 Closed, and from GLPI 11 on 13 Refused
and 14 Cancelled. Other Fields sets fields by GLPI field name, such as
`{"rolloutplancontent": "Done in two waves"}`, and is written before the
status. Give Status, Other Fields or both.

A change already in Status is left alone, so a re-run passes.

## Output

- `steps.NODE_ID.output.id`: the change's id.
- `steps.NODE_ID.output.status` and `steps.NODE_ID.output.status_value`: the
  change's status after the step, such as Accepted and `7`.
- `steps.NODE_ID.output.previous_status`: its status before the step.
- `steps.NODE_ID.output.changed`: whether the step moved it to another status.
- `steps.NODE_ID.output.updated_fields`: the names of the Other Fields it wrote.
- `steps.NODE_ID.output.url`: the link that opens the change in GLPI.

## Security

Requests go through `http.request`'s client with the rules of
`glpi.change.create`.

## When It Fails

The step fails when Status is not a change status (GLPI itself would store
any number), when the change does not exist, is in the trash or the user
cannot see it, when GLPI answers the update with false (with its message),
and when GLPI keeps the old status after the update: the user's profile may
not allow that move (Administration, Profiles, Life cycle of changes).
