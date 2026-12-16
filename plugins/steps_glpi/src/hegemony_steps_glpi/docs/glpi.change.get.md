<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Get GLPI Change

`glpi.change.get` reads a GLPI change: its title, status, approval, urgency,
impact, priority, category, entity and any fields asked for. With Required
Status or Required Approval it is a gate, such as a flow that may change the
network only under an accepted change. The step has no targets.

## Using It

The connection fields are those of `glpi.change.create`. Change is the
change's id. Fields lists more GLPI field names to read, such as
`rolloutplancontent`; a dropdown, such as `locations_id`, gives its name.
Required Status lists statuses the change must have, by value or English
name; Required Approval lists approvals it must have: `none`, `waiting`,
`accepted` or `refused`. Empty lists require nothing.

## Output

- `steps.NODE_ID.output.id` and `steps.NODE_ID.output.name`: the change's id
  and title.
- `steps.NODE_ID.output.status`: the status's name, such as Evaluation, and
  `steps.NODE_ID.output.status_value`: its value, such as `9`.
- `steps.NODE_ID.output.approval`: `none`, `waiting`, `accepted` or
  `refused`, and `steps.NODE_ID.output.approval_value`: 1 to 4.
- `steps.NODE_ID.output.urgency`, `steps.NODE_ID.output.impact` and
  `steps.NODE_ID.output.priority`.
- `steps.NODE_ID.output.category` (by name, or null) and
  `steps.NODE_ID.output.entity` (by name).
- `steps.NODE_ID.output.fields`: the fields Fields asked for, by name.
- `steps.NODE_ID.output.url`: the link that opens it in GLPI.

## Security

Requests go through `http.request`'s client with the rules of
`glpi.change.create`. Reads are retried while GLPI is busy (HTTP 429 or 5xx).

## When It Fails

The step fails when the change has a status Required Status does not list or
an approval Required Approval does not list (the output still holds the
change), when the fields Fields asked for are larger than 64 KiB together
(the output holds the change, with `fields` null), when the change does not
exist, is in the trash or the user cannot see it, and when the credentials
are refused.
