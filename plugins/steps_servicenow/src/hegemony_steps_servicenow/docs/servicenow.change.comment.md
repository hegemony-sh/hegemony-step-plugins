<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Comment on ServiceNow Change

`servicenow.change.comment` adds a work note or an additional comment to a
ServiceNow change request, such as the result of a change or a link to the
run. The step has no targets.

## Using It

The connection fields are those of `servicenow.change.create`. Change names
the change request by sys_id, such as `{{ steps.change.output.sys_id }}`,
or by number. Prefer the sys_id: ServiceNow does not keep numbers unique,
and the step fails on a number that more than one change has. Comment is plain text. Add As is Work note (the default),
which only fulfillers see, or Additional comment, which the caller sees too.

## Output

- `steps.NODE_ID.output.number`: the change's number.
- `steps.NODE_ID.output.sys_id`: its sys_id.
- `steps.NODE_ID.output.journal_field`: `work_notes` or `comments`.
- `steps.NODE_ID.output.url`: the link that opens it in ServiceNow.

## Security

Requests go through `http.request`'s client with the rules of
`servicenow.change.create`. The note is never sent twice by the step itself;
a retry of the whole step after ServiceNow added it but its answer was lost
adds it again.

## When It Fails

The step fails when the change does not exist or the user cannot read it,
when the credentials are refused (HTTP 401) or the user may not write the
field (HTTP 403), and when Comment is empty.
