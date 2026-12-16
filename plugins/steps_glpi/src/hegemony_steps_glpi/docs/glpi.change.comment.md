<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Comment on GLPI Change

`glpi.change.comment` adds a followup to a GLPI change, such as a run's
result or a link to it. The step has no targets.

## Using It

The connection fields are those of `glpi.change.create`. Change is the
change's id, such as `{{ steps.change.output.id }}`. Comment is the
followup's text, as plain text. Private (on by default) adds a private
followup, which only technicians see; turn it off for a public one, which
the requester sees too.

## Output

- `steps.NODE_ID.output.id`: the change's id.
- `steps.NODE_ID.output.followup_id`: the id of the followup the step added.
- `steps.NODE_ID.output.is_private`: whether the followup is private.
- `steps.NODE_ID.output.url`: the link that opens the change in GLPI.

## Security

Requests go through `http.request`'s client with the rules of
`glpi.change.create`. The followup is never sent twice: a retry of the step
adds another.

## When It Fails

The step fails when Comment is empty, when the change does not exist, is in
the trash or the user cannot see it, when the user may not add followups,
and when GLPI's answer does not confirm the followup (check the change
before running the step again).
