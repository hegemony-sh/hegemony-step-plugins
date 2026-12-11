<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Create Jira Issue

`jira.issue.create` opens an issue in a Jira project, such as a change
ticket for the work a flow is about to do, and returns its key and link for
later steps. The step has no targets.

## Using It

The connection fields are Jira URL, Authentication (Basic with the account's
email as Username and an API token, or Bearer with a personal access token),
API Token, and the advanced TLS and timeout settings. Prefer a secret
reference such as `vault://orgs/acme/secrets/jira/token` for the token.

Project Key and Summary are required; Issue Type defaults to Task (a number
is read as the type's ID). Description is plain text, where a blank line
starts a new paragraph, or an Atlassian Document Format document (JSON with
`"type": "doc"`) sent as written. Labels are added to the issue. Other Fields
sets more fields by field ID, such as `{"priority": {"name": "High"}}`.

## Running It Again

Jira has no idempotency key, so the step labels the issue with
`hegemony-` and a hash of the run and step run, and before it creates an
issue it searches for one with that label. A retry of the step finds the
issue the earlier attempt made and returns it with `reused` true, instead of
opening a second one. Because Jira's search index can lag a second behind a
new issue, a retry searches a few times over about three seconds before it
creates. An issue whose search entry is still missing after that is created
again, with the same label, so a duplicate can be found by it. A new run of
the flow opens a new issue.

## Output

- `steps.NODE_ID.output.key`: the issue's key, such as `NET-42`.
- `steps.NODE_ID.output.id`: its numeric ID.
- `steps.NODE_ID.output.url`: the link that opens it in Jira.
- `steps.NODE_ID.output.reused`: true when an earlier attempt had created it.
- `steps.NODE_ID.output.label`: the label that marks it as this step run's.

## Security

Every request goes through `http.request`'s client: the flow's egress policy
applies, the token travels only over HTTPS unless Allow token over HTTP is
on, and it is scrubbed from the step's output, errors and evidence. The
create itself is never retried.

## When It Fails

The step fails when the settings are invalid, when Jira refuses the
credentials (HTTP 401) or the account may not create issues in the project
(HTTP 403), when Jira rejects a field (with Jira's message, such as a
required field the project's screen asks for), and when the search for an
earlier attempt's issue cannot be made (the step then creates nothing).
