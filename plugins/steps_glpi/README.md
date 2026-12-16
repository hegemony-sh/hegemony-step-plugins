<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-steps-glpi

Steps that work with GLPI changes from a flow: open a change for a change
window and ask users to approve it, add followups to it, move it to a
status, read it (and require a status or an approval before a change
starts), and wait until it reaches a status or an approval. The wheel also
ships the `glpi` approval provider, which lets a change decide a flow's
approval or decision node.

Handlers: `glpi.change.create`, `glpi.change.comment`,
`glpi.change.update`, `glpi.change.get`, `glpi.change.wait`.

Hegemony is not reachable from GLPI, so nothing waits for a callback: the
steps and the provider ask GLPI through its REST API (`apirest.php`, served
by GLPI 10, 11 and 12) and poll where they wait. A change is named by its
id, the number GLPI shows on it, such as `42`.

## Signing in

Every step and the provider take the same connection settings:

- `url`: GLPI's address, such as `https://glpi.example.com`, without
  `/apirest.php`.
- `auth_type`: `user_token` (the default: a GLPI user's API token, from My
  settings) or `basic` (the user's `username`, their login, and `password`).
- `password`: the API token or password, as a secret reference such as
  `vault://orgs/acme/secrets/glpi/user_token`, a `{{ secret('...') }}`
  template, or literal text.
- `app_token`: the app token of the GLPI API client (Setup, General, API),
  when it has one; a secret like `password`.
- `entity_id`: the entity to work in, with the entities below it; empty uses
  the user's default entity.
- `allow_insecure_auth`, `verify_tls`, `ca_bundle`, `request_timeout_seconds`.

GLPI's REST API must be on (Setup, General, API), with "Enable login with
external token" on for `user_token` and "Enable login with credentials" on
for `basic`; GLPI refuses the other mode before it checks the credentials.
A user with two-factor authentication cannot sign in with `basic`. Each step opens a GLPI session (`initSession`),
works under it, and closes it (`killSession`); a wait opens a new one when
GLPI has expired the old. The user's profile needs to read, create and
update changes, add followups, and, for the create step's Approvers, create
approval requests.

Every call to GLPI goes through `http.request`'s client
(`hegemony-steps-http`, a dependency): each request passes the flow's egress
policy, loopback, link-local (cloud instance metadata included), unspecified
and multicast destinations are refused, the token or password is never sent
over plain HTTP unless the step allows it, GLPI's certificate is checked
against the public certificate authorities plus the organization's trusted
CAs unless CA Bundle pins other ones, and the tokens, the password and the
session token are scrubbed from everything the step reports. Each handler's
page under `src/hegemony_steps_glpi/docs/` documents its fields, output and
failures.

## Statuses and approvals

A status is given by its value or its English name, case ignored. A change's
statuses are 1 New, 9 Evaluation, 10 Approval, 7 Accepted, 4 Pending, 11
Testing, 12 Qualification, 5 Applied, 8 Review, 6 Closed, and from GLPI 11
on 13 Refused and 14 Cancelled. The names are the step's own, so they do not
follow the user's language.

A change's approval (`global_validation`) is `none` (1, not subject to
approval), `waiting` (2), `accepted` (3) or `refused` (4). GLPI works it out
from the change's approval requests and their threshold. `approved`,
`granted` and `rejected` are read as `accepted`, `accepted` and `refused`.

## Approval provider `glpi`

Registered under the `hegemony.approval_providers` entry-point group (id
`glpi`). On an approval node it takes the connection settings above plus:

- `change`: the change that decides, such as `{{ steps.change.output.id }}`.
- `use_approval_field` (default on): the change's approval decides.
  `accepted` approves, `refused` rejects, and `none` or `waiting` leave the
  approval pending.
- `approve_statuses` and `reject_statuses` (default empty): statuses, by
  value such as `7` (Accepted) or by name, that approve or reject too. A
  rejection, by the approval or a status, is read first. With
  `use_approval_field` off, only these decide.
- `option_statuses`: for a decision node, which status picks which option
  (`7=go`, `14=stop`). A decision node reads only these: a decision has no
  rejection, so the change's approval, `approve_statuses` and
  `reject_statuses` do not apply to it. When the host passes the node's
  options, an option the node does not have is refused when the flow is
  committed (an option that is still a template is checked once rendered).

Each check opens a session, reads the change and closes the session. On a
verdict, the change's newest approval request (`ChangeValidation`) in the
verdict's state names who decided (their name, read from the user), when
(converted to UTC with GLPI's own clock) and their comment; for a decision,
the request matching the change's approval does. A verdict read from a
status names an actor only when the change's approval agrees with it, so a
refusal from an earlier approval round is not reported. When no such
request can be read, the verdict stands without an actor. A change that is
missing or in the trash, refused credentials, no access or invalid settings
are reported as permanent errors, a rate limit, a GLPI error (HTTP 5xx) or a
network failure as transient ones; the host never decides the approval on an
error.

Namespace prefix (= entry-point name): `glpi.` — see the repo-level
`CONVENTIONS.md` for the naming rules.
