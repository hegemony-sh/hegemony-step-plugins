<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Create ServiceNow Change

`servicenow.change.create` opens a change request in ServiceNow for the work
a flow is about to do, and returns its number and link for later steps. The
step has no targets.

## Using It

The connection fields are Instance URL, Authentication (Basic with a
ServiceNow user's name and password, or Bearer with an OAuth access token),
Password or Token, and the advanced TLS and timeout settings. Prefer a
secret reference such as `vault://orgs/acme/secrets/servicenow/password`
for the password.

Short Description is required, one line of at most 160 characters. Type is
normal (the default), standard or emergency. Assignment Group and
Configuration Item take a name or a sys_id; ServiceNow keeps a name it
cannot match as written, without a link, so prefer the sys_id. Planned Start
and Planned End take `2026-12-20 01:00:00` (UTC) or ISO 8601 with an offset,
and are sent in UTC. Other Fields sets more fields by field name, such as
`{"risk": "3", "justification": "Firmware fix"}`.

## Running It Again

The Table API has no idempotency key, so the step sets the change's
Correlation ID to `hegemony-` and a hash of the run and step run, and before
it creates a change it looks for one with that Correlation ID. A retry of
the step finds the change the earlier attempt made and returns it with
`reused` true, instead of opening a second one. ServiceNow reads from its
database, so a change it created is found at once. A new run of the flow
opens a new change.

## Output

- `steps.NODE_ID.output.number`: the change's number, such as `CHG0030001`.
- `steps.NODE_ID.output.sys_id`: its sys_id.
- `steps.NODE_ID.output.url`: the link that opens it in ServiceNow.
- `steps.NODE_ID.output.reused`: true when an earlier attempt had created it.
- `steps.NODE_ID.output.correlation_id`: the Correlation ID that marks it as
  this step run's.

## Security

Every request goes through `http.request`'s client: the flow's egress policy
applies, the password travels only over HTTPS unless Allow password over
HTTP is on, and it is scrubbed from the step's output, errors and evidence.
The create itself is never retried.

## When It Fails

The step fails when the settings are invalid, when ServiceNow refuses the
credentials (HTTP 401) or the user may not create change requests (HTTP
403), when ServiceNow refuses a field (with its message), and when the
search for an earlier attempt's change cannot be made or its answer lists
records without the step's Correlation ID (the step then creates nothing). It
also fails when ServiceNow creates the change but does not keep its
Correlation ID, for example because a business rule clears it: a retry could
not find that change and would open a second one, so the error names the
change it created.
