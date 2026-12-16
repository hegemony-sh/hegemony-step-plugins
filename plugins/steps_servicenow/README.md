<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-steps-servicenow

Steps that work with ServiceNow change requests from a flow: open a change
request for a change, add work notes or comments to it, move it to a state,
read it (and require a state or an approval before a change starts), and
wait until it reaches a state or an approval. The wheel also ships the
`servicenow` approval provider, which lets a change request decide a flow's
approval or decision node.

Handlers: `servicenow.change.create`, `servicenow.change.comment`,
`servicenow.change.update`, `servicenow.change.get`,
`servicenow.change.wait`.

Hegemony is not reachable from ServiceNow, so nothing waits for a callback:
the steps and the provider ask ServiceNow (the Table API,
`/api/now/table/change_request` and `/api/now/table/sysapproval_approver`)
and poll where they wait. A change request is named by its number, such as
`CHG0030001`, or its sys_id.

## Signing in

Every step and the provider take the same connection settings:

- `url`: the instance, such as `https://acme.service-now.com`.
- `auth_type`: `basic` (the default: a ServiceNow user's `username` and
  `password`) or `bearer` (`password` is an OAuth access token, sent as
  `Authorization: Bearer`).
- `password`: a secret reference such as
  `vault://orgs/acme/secrets/servicenow/password`, a `{{ secret('...') }}`
  template, or literal text. Only this field holds a secret; the user name is
  plain text, like `http.request`'s basic username.
- `allow_insecure_auth`, `verify_tls`, `ca_bundle`, `request_timeout_seconds`.

The user needs read and write access to `change_request` (the `itil` role
gives it) and read access to `sysapproval_approver` for the provider to say
who decided.

Every call to ServiceNow goes through `http.request`'s client
(`hegemony-steps-http`, a dependency): each request passes the flow's egress
policy, loopback, link-local (cloud instance metadata included), unspecified
and multicast destinations are refused, the password is never sent over
plain HTTP unless the step allows it, the instance's certificate is checked
against the public certificate authorities plus the organization's trusted
CAs unless CA Bundle pins other ones, and the password is scrubbed from
everything the step reports. A change number or sys_id is checked before it
goes into a query (`^` and line breaks are refused), and a record a query
returns is checked against what was asked for, because ServiceNow answers a
query it cannot apply with every record. Each handler's page under
`src/hegemony_steps_servicenow/docs/` documents its fields, output and
failures.

## Approval provider `servicenow`

Registered under the `hegemony.approval_providers` entry-point group (id
`servicenow`). On an approval node it takes the connection settings above
plus:

- `change`: the change request that decides, such as
  `{{ steps.change.output.sys_id }}`. Prefer the sys_id: ServiceNow does
  not keep numbers unique (imported or demo records can reuse one), and
  a number that more than one change has keeps the approval waiting.
- `use_approval_field` (default on): the change's Approval field decides.
  `approved` approves, `rejected` rejects, and `requested`, `not requested`
  or an empty value leave the approval pending.
- `approve_states` and `reject_states` (default empty): states, by value
  such as `-2` (Scheduled) or by name, compared case ignored, that approve
  or reject too. Prefer values: names follow the integration account's
  language, so `Scheduled` does not match an account set to German. A rejection, by the field or a state, is read first. With
  `use_approval_field` off, only these decide.
- `option_states`: for a decision node, which state picks which option
  (`-2=go`, `4=stop`). A decision node reads only these: a
  decision has no rejection, so the Approval field, `approve_states` and
  `reject_states` do not apply to it. When the host passes the node's options,
  an option the node does not have is refused when the flow is committed (an
  option that is still a template is checked once rendered).

Each check reads the change request directly, with display values, so a
state compares by name or by value. On a verdict, the change's newest
approval row (`sysapproval_approver`) in the verdict's state names who
decided and when; for a decision, the row matching the change's Approval
value does. A verdict read from a state names an actor only when the
Approval field agrees with it, so a rejecter from an earlier approval
cycle is not reported. When no such row can be read, the verdict stands
without an actor. Any other state and approval leave the approval pending. A missing
change, refused credentials, no access or invalid settings are reported as
permanent errors, a rate limit, a ServiceNow error (HTTP 5xx) or a network
failure as transient ones; the host never decides the approval on an error.

Namespace prefix (= entry-point name): `servicenow.` — see the repo-level
`CONVENTIONS.md` for the naming rules.
