<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Create GLPI Change

`glpi.change.create` opens a change in GLPI for the work a flow is about to
do, asks users to approve it, and returns its id and link for later steps.
The step has no targets.

## Using It

The connection fields are GLPI URL, Authentication (a GLPI user's API token,
the default, or Basic with the user's login and password), User Token or
Password, App Token (when GLPI's API client has one), and the advanced
entity, TLS and timeout settings. Prefer secret references such as
`vault://orgs/acme/secrets/glpi/user_token` for the tokens and the password.
GLPI's REST API must be on (Setup, General, API), with "Enable login with
external token" on for the API token and "Enable login with credentials" on
for Basic.

Title is required, one line of at most 255 characters. Description is plain
text. Urgency and Impact go from 1 (very low) to 5 (very high), 3 by
default; GLPI works out the priority from them. Category takes the id of an
ITIL category. With Entity set, the change is created in that entity. Other
Fields sets more fields by GLPI field name, such as
`{"rolloutplancontent": "One node at a time", "backoutplancontent": "Reload the old image"}`.

Approvers lists the ids of the GLPI users to ask for approval. Each gets an
approval request, with Approval Request Comment, and the change's approval
becomes `waiting` until GLPI's approval threshold is met. The
`glpi` approval provider, `glpi.change.get` and `glpi.change.wait` then read
the outcome. The user the step signs in as needs the right to create
approval requests.

## Running It Again

GLPI's API has no idempotency key, so the step ends the change's
description with a line `Hegemony reference: hegemony-` and a hash of the run
and step run, and before it creates a change it looks for one whose
description carries it. A retry of the step finds the change the earlier
attempt made and returns it with `reused` true, instead of opening a second
one. Approvers who already have an approval request on the change are not
asked again. A new run of the flow opens a new change.

## Output

- `steps.NODE_ID.output.id`: the change's id, such as `42`.
- `steps.NODE_ID.output.url`: the link that opens it in GLPI.
- `steps.NODE_ID.output.reused`: true when an earlier attempt had created it.
- `steps.NODE_ID.output.marker`: the reference that marks it as this step
  run's.
- `steps.NODE_ID.output.approvers_requested`: ids of the users this step
  asked to approve.
- `steps.NODE_ID.output.approval`: the change's approval after the step,
  such as `waiting`.

## Security

Every request goes through `http.request`'s client: the flow's egress policy
applies, the token or password travels only over HTTPS unless Allow
credentials over HTTP is on, and the tokens, the password and GLPI's session
token are scrubbed from the step's output, errors and evidence. The create
itself is never retried. The step closes its GLPI session when it ends.

## When It Fails

The step fails when the settings are invalid, when GLPI refuses the
credentials or the app token, when the user may not create changes or
approval requests, when GLPI refuses a field (with its message), and when the
search for an earlier attempt's change cannot be made or its answer lists
changes without the step's reference (the step then creates nothing). When
the change was created but an approval request failed, the error names the
change; running the step again reuses it and asks only those not yet asked.
