<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Transition Jira Issue

`jira.issue.transition` moves a Jira issue through its workflow: to a
target status, such as Done, or through a named transition, such as Approve.
The step has no targets.

## Using It

The connection fields are those of `jira.issue.create`. Issue Key names the
issue. Transition or Status is compared with the names of the transitions the
issue offers from its current status, then with the statuses they lead to,
case ignored. Comment, when set, is added with the transition.

An issue already in the target status is left alone and the step succeeds
with `changed` false, so a re-run passes. That needs a status name: a
transition name such as Approve is not offered from the status it leads to,
so give the status when the step may run twice.

## Output

- `steps.NODE_ID.output.key`: the issue's key.
- `steps.NODE_ID.output.status`: its status after the step.
- `steps.NODE_ID.output.previous_status`: its status before the step.
- `steps.NODE_ID.output.changed`: whether the step moved it.
- `steps.NODE_ID.output.transition`: the transition taken, or null.
- `steps.NODE_ID.output.url`: the link that opens it in Jira.

## Security

Requests go through `http.request`'s client with the rules of
`jira.issue.create`. The transition itself is never retried.

## When It Fails

The step fails when the issue offers no transition with that name or to that
status from its current one (the error lists the transitions it offers),
when the transition needs fields its screen asks for (with Jira's message),
and when the issue does not exist or the credentials are refused.
