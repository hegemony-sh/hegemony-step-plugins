<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Get Jira Issue

`jira.issue.get` reads a Jira issue: its status, summary, assignee, labels
and any fields asked for. With Required Status it is a gate, such as a flow
that may change the network only under an approved change ticket. The step
has no targets.

## Using It

The connection fields are those of `jira.issue.create`. Issue Key names the
issue. Fields lists more field IDs to read, such as `priority` or
`customfield_10010`. Required Status lists the statuses the issue must be in,
such as Approved, case ignored; empty only reads the issue.

## Output

- `steps.NODE_ID.output.key` and `steps.NODE_ID.output.id`.
- `steps.NODE_ID.output.status`: the status, such as In Progress.
- `steps.NODE_ID.output.status_category`: `new`, `indeterminate` or `done`.
- `steps.NODE_ID.output.summary`, `steps.NODE_ID.output.assignee` (the
  display name, or null) and `steps.NODE_ID.output.labels`.
- `steps.NODE_ID.output.fields`: the fields Fields asked for, by field ID,
  as Jira returns them.
- `steps.NODE_ID.output.url`: the link that opens it in Jira.

## Security

Requests go through `http.request`'s client with the rules of
`jira.issue.create`. Reads are retried while Jira is busy (HTTP 429 or 5xx).

## When It Fails

The step fails when the issue is in a status Required Status does not list
(the output still holds the issue), when the fields Fields asked for are
larger than 64 KiB together (the output holds the issue, with `fields` null),
when the issue does not exist or the account cannot see it (HTTP 404), and
when the credentials are refused.
