<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Comment on Jira Issue

`jira.issue.comment` adds a comment to a Jira issue, such as the result of
a change or a link to the run. The step has no targets.

## Using It

The connection fields are those of `jira.issue.create`. Issue Key names the
issue, such as `{{ steps.ticket.output.key }}`. Comment is plain text, where
a blank line starts a new paragraph, or an Atlassian Document Format
document (JSON with `"type": "doc"`) sent as written.

## Output

- `steps.NODE_ID.output.id`: the new comment's ID.
- `steps.NODE_ID.output.key`: the issue's key.
- `steps.NODE_ID.output.url`: the link that opens the issue in Jira.

## Security

Requests go through `http.request`'s client with the rules of
`jira.issue.create`. The comment is never sent twice by the step itself; a
retry of the whole step after Jira added the comment but its answer was lost
adds it again.

## When It Fails

The step fails when the issue does not exist or the account cannot see it
(HTTP 404), when the credentials are refused (HTTP 401) or may not comment
(HTTP 403), and when Comment is empty.
