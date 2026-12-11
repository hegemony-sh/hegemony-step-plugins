<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-steps-jira

Steps that work with Jira from a flow: open an issue for a change, comment on
it, move it through its workflow, read it (and require a status before a
change starts), and wait until it reaches a status. The wheel also ships the
`jira` approval provider, which lets a Jira issue's status decide a flow's
approval or decision node.

Handlers: `jira.issue.create`, `jira.issue.comment`, `jira.issue.transition`,
`jira.issue.get`, `jira.issue.wait`.

Hegemony is not reachable from Jira, so nothing waits for a webhook: the
steps and the provider ask Jira (REST API v3) and poll where they wait.

## Signing in

Every step and the provider take the same connection settings:

- `url`: the Jira site, such as `https://acme.atlassian.net`.
- `auth_type`: `basic` (the default, Jira Cloud: the account's email as
  `username` and an API token as `api_token`) or `bearer` (`api_token` is a
  personal access token, sent as `Authorization: Bearer`).
- `api_token`: a secret reference such as `vault://orgs/acme/secrets/jira/token`,
  a `{{ secret('...') }}` template, or literal text. Only this field holds a
  secret; the email is plain text, like `http.request`'s basic username.
- `allow_insecure_auth`, `verify_tls`, `ca_bundle`, `request_timeout_seconds`.

Every call to Jira goes through `http.request`'s client
(`hegemony-steps-http`, a dependency): each request passes the flow's egress
policy, loopback, link-local (cloud instance metadata included), unspecified
and multicast destinations are refused, the token is never sent over plain
HTTP unless the step allows it, Jira's certificate is checked against the
public certificate authorities plus the organization's trusted CAs unless CA
Bundle pins other ones, and the token is scrubbed from everything the step
reports. Each handler's page under `src/hegemony_steps_jira/docs/` documents
its fields, output and failures.

## Approval provider `jira`

Registered under the `hegemony.approval_providers` entry-point group (id
`jira`). On an approval node it takes the connection settings above plus:

- `issue_key`: the issue whose status decides, such as
  `{{ steps.ticket.output.key }}`.
- `approve_statuses` (default `["Approved"]`) and `reject_statuses` (default
  `["Rejected"]`), compared case ignored.
- `option_statuses`: for a decision node, which status picks which option
  (`Approved=go`, `Rejected=stop`). A decision node reads only these: a
  decision has no rejection, so `approve_statuses` and `reject_statuses` do
  not apply to it.

Each check reads the issue directly with its changelog (never a search, whose
index lags behind changes): a matching status gives the verdict, and the
changelog's latest change to that status names who decided and when. Any
other status leaves the approval pending. A missing issue, refused
credentials or no access are reported as permanent errors, a rate limit, a
Jira error (HTTP 5xx) or a network failure as transient ones; the host never
decides the approval on an error.

Namespace prefix (= entry-point name): `jira.` — see the repo-level
`CONVENTIONS.md` for the naming rules.
