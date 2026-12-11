<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Wait For Jira Issue

`jira.issue.wait` waits until a Jira issue reaches a status, such as
Approved or Done, and fails early when it reaches another, such as Rejected.
Hegemony is not reachable from Jira, so the step reads the issue on a
schedule. The step has no targets.

## Using It

The connection fields are those of `jira.issue.create`. Issue Key names the
issue. Until Statuses end the wait with success, Fail Statuses with failure,
both case ignored. Poll Interval (default 60 seconds, at least 15) is the
time from one read of the issue to the next. Max Wait (default 3600 seconds,
at most 86400) limits the whole step; the step's timeout is raised to cover
it. Each change of status is written to the run's live log.

Each read is a direct read of the issue, not a search, so a change is seen at
the next poll.

## Output

- `steps.NODE_ID.output.key`: the issue's key.
- `steps.NODE_ID.output.status`: the last status read, or null.
- `steps.NODE_ID.output.status_category`: `new`, `indeterminate` or `done`.
- `steps.NODE_ID.output.waited_seconds`: how long the step waited.
- `steps.NODE_ID.output.url`: the link that opens it in Jira.

## Security

Requests go through `http.request`'s client with the rules of
`jira.issue.create`.

## When It Fails

The step fails when the issue reaches one of Fail Statuses, when Max Wait
runs out (the error names the last status), and at once when the issue does
not exist, the account cannot see it, the credentials are refused or the
egress policy refuses Jira. A read that fails because Jira is busy or
unreachable (a rate limit, HTTP 5xx, a timeout) is tried again at the next
poll.
