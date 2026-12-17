<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Hegemony Step Plugins

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![CI](https://github.com/hegemony-sh/hegemony-step-plugins/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/hegemony-sh/hegemony-step-plugins/actions/workflows/ci.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/hegemony-sh/hegemony-step-plugins)](https://api.reuse.software/info/github.com/hegemony-sh/hegemony-step-plugins)
[![Latest release](https://img.shields.io/github/v/release/hegemony-sh/hegemony-step-plugins?label=Release)](https://github.com/hegemony-sh/hegemony-step-plugins/releases)
[![PyPI](https://img.shields.io/pypi/v/hegemony-step-sdk?label=PyPI)](https://pypi.org/project/hegemony-step-sdk/)
[![FOSSA license scan](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins.svg?type=shield&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins?ref=badge_shield&issueType=license)
[![FOSSA security scan](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins.svg?type=shield&issueType=security)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins?ref=badge_shield&issueType=security)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hegemony-sh/hegemony-step-plugins/badge)](https://scorecard.dev/viewer/?uri=github.com/hegemony-sh/hegemony-step-plugins)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16406/badge)](https://www.bestpractices.dev/projects/16406)

Step-handler SDK and plugin wheels for [Hegemony](https://github.com/hegemony-sh/hegemony),
a self-hosted orchestration platform for long-running infrastructure changes.
The platform's documentation is at [hegemony.sh](https://hegemony.sh).

Step handlers implement the work one flow step performs (run CLI commands on
devices, launch a container, run an Ansible playbook, …). Handler types are
pluggable: wheels register handler classes under the `hegemony.step_handlers`
entry-point group and the platform discovers them at startup.

## How this repository relates to the platform

- **The platform runs these wheels.** `hegemony-sh/hegemony` loads whatever
  is installed under the `hegemony.step_handlers` entry-point group, so a
  step type exists in a deployment when its wheel is installed there. The
  [Packages](#packages) section says which wheels the platform's images
  install.
- **The platform pins a release of this repository.** Its
  `.github/plugin-pins.json` names a release tag and commit. A release of
  the platform is built against exactly that tag, with each wheel at the
  version it has at that tag.
- **Release tags and package versions.** A release, tag `vX.Y.Z`, is
  started by a maintainer and publishes only the packages that changed since
  the last one; each gets the release version. Every plugin, probe and
  transport wheel therefore carries the version of the release that last
  published it, which can be older than the newest tag, and its versions can
  skip numbers. The SDK, `hegemony-step-sdk`, has its own version, which
  changes only when the SDK changes; its major version is the SDK's ABI
  version. Step-handler and
  probe wheels accept a range of SDK versions (`>=X.Y,<X+1`), transport
  wheels one exact SDK version. Neither number follows the platform's own
  version. The pins and the release workflow are described in
  [CONTRIBUTING.md](CONTRIBUTING.md#releasing).
- **Plugins never import platform code.** A handler reaches every platform
  facility (device transports, secret and template resolution, the internal
  API) through `ctx.services`; the SDK (`packages/step_sdk`) is the whole
  contract between the two sides.

## Packages

- `packages/step_sdk` — [`hegemony-step-sdk`](https://pypi.org/project/hegemony-step-sdk/): the public, dependency-light
  (pydantic only) SDK. Defines the handler contract (`BaseHandler`,
  `HandlerContext`, `HandlerResult`), the injected services ABI
  (`HandlerServices`, `Transport`), canonical enums (`StepKind`), and the
  registration protocol.
- Handler wheels, one namespace prefix each (see `CONVENTIONS.md` for the
  naming/grouping rules — the entry-point name is the claimed prefix).
  Every wheel in the table is installed in the platform's api and worker
  images, except `hegemony-steps-servicenow`, `hegemony-steps-glpi` and
  `hegemony-steps-gnmi`, which the platform does not pin yet; see below for how each one is limited and how a deployment leaves
  one out:

  | Wheel | PyPI package | Namespace | Handlers |
  | --- | --- | --- | --- |
  | `plugins/steps_general` | [`hegemony-steps-general`](https://pypi.org/project/hegemony-steps-general/) | `general.` | noop (hidden), sleep |
  | `plugins/steps_probe` | [`hegemony-steps-probe`](https://pypi.org/project/hegemony-steps-probe/) | `probe.` | connectivity, http, dns, tls, snmp (read only), wait_reachable, wait_unreachable |
  | `plugins/steps_netcli` | [`hegemony-steps-netcli`](https://pypi.org/project/hegemony-steps-netcli/) | `netcli.` | execute, collect_evidence, file_download |
  | `plugins/steps_evidence` | [`hegemony-steps-evidence`](https://pypi.org/project/hegemony-steps-evidence/) | `evidence.` | assert, compare |
  | `plugins/steps_container` | [`hegemony-steps-container`](https://pypi.org/project/hegemony-steps-container/) | `container.` | run |
  | `plugins/steps_flow` | [`hegemony-steps-flow`](https://pypi.org/project/hegemony-steps-flow/) | `flow.` | run, notify |
  | `plugins/steps_shell` | [`hegemony-steps-shell`](https://pypi.org/project/hegemony-steps-shell/) | `shell.` | execute, file_download — commands and file downloads on Linux/Unix hosts over SSH |
  | `plugins/steps_monitor` | [`hegemony-steps-monitor`](https://pypi.org/project/hegemony-steps-monitor/) | `monitor.` | connectivity — start a background monitor that probes targets on a schedule (the platform runs the monitor itself) |
  | `plugins/steps_ansible` | [`hegemony-steps-ansible`](https://pypi.org/project/hegemony-steps-ansible/) | `ansible.` | playbook (built on `container.run`'s runner) |
  | `plugins/steps_tf` | [`hegemony-steps-tf`](https://pypi.org/project/hegemony-steps-tf/) | `tf.` | plan, apply — OpenTofu or Terraform (built on `container.run`'s runner) |
  | `plugins/steps_http` | [`hegemony-steps-http`](https://pypi.org/project/hegemony-steps-http/) | `http.` | request |
  | `plugins/steps_secret` | [`hegemony-steps-secret`](https://pypi.org/project/hegemony-steps-secret/) | `secret.` | write — store, swap or delete a secret in the organization's secret store |
  | `plugins/steps_inventory` | [`hegemony-steps-inventory`](https://pypi.org/project/hegemony-steps-inventory/) | `inventory.` | sync — sync an inventory provider of the run's organization now |
  | `plugins/steps_git` | [`hegemony-steps-git`](https://pypi.org/project/hegemony-steps-git/) | `git.` | commit — commit an earlier step's evidence (configuration backups) to a Git repository over HTTPS, only when it changed (built on `container.run`'s runner) |
  | `plugins/steps_netconf` | [`hegemony-steps-netconf`](https://pypi.org/project/hegemony-steps-netconf/) | `netconf.` | get, edit_config, commit, cancel_commit, rpc — NETCONF (RFC 6241): read, change as one transaction (candidate, diff, validate, dry run, confirmed commit), settle a pending commit, any other operation |
  | `plugins/steps_gnmi` | [`hegemony-steps-gnmi`](https://pypi.org/project/hegemony-steps-gnmi/) | `gnmi.` | get, set, commit, cancel_commit — gNMI (gRPC Network Management Interface): read paths, change configuration as one transaction (delete, replace, update) with a dry run, the values before and after, and an optional confirmed commit |
  | `plugins/steps_napalm` | [`hegemony-steps-napalm`](https://pypi.org/project/hegemony-steps-napalm/) | `napalm.` | get, config, rollback — NAPALM on Cisco IOS and IOS XE, Arista EOS and Cisco NX-OS: vendor-neutral getters, merge or replace with diff, dry run and confirmed commit, rollback (needs `hegemony-transport-napalm` on the platform) |
  | `plugins/steps_netbox` | [`hegemony-steps-netbox`](https://pypi.org/project/hegemony-steps-netbox/) | `netbox.` | request, ipam.allocate/release, render_config — NetBox objects, IP address management and config rendering (needs `hegemony-steps-http`) |
  | `plugins/steps_jira` | [`hegemony-steps-jira`](https://pypi.org/project/hegemony-steps-jira/) | `jira.` | issue.create, issue.comment, issue.transition, issue.get, issue.wait — Jira issues for change tickets, plus the `jira` approval provider that lets an issue's status decide an approval (needs `hegemony-steps-http`) |
  | `plugins/steps_servicenow` | [`hegemony-steps-servicenow`](https://pypi.org/project/hegemony-steps-servicenow/) | `servicenow.` | change.create, change.comment, change.update, change.get, change.wait — ServiceNow change requests, plus the `servicenow` approval provider that lets a change request's approval or state decide an approval (needs `hegemony-steps-http`) |
  | `plugins/steps_glpi` | [`hegemony-steps-glpi`](https://pypi.org/project/hegemony-steps-glpi/) | `glpi.` | change.create, change.comment, change.update, change.get, change.wait — GLPI changes and their approval requests, plus the `glpi` approval provider that lets a change's approval or status decide an approval (needs `hegemony-steps-http`) |

Device transports (`transports/`: netmiko, scrapli, asyncssh, and napalm,
which builds on netmiko and adds NAPALM sessions) and the network
probes (`probes/probe_net`) are wheels of the same kind and release with the
rest:

- [`hegemony-transport-netmiko`](https://pypi.org/project/hegemony-transport-netmiko/): Netmiko network-CLI device transport.
- [`hegemony-transport-scrapli`](https://pypi.org/project/hegemony-transport-scrapli/): Scrapli network-CLI device transport.
- [`hegemony-transport-asyncssh`](https://pypi.org/project/hegemony-transport-asyncssh/): AsyncSSH exec-channel device transport.
- [`hegemony-transport-support`](https://pypi.org/project/hegemony-transport-support/): internal code the built-in transports
  share (no stability promise).
- [`hegemony-probe-net`](https://pypi.org/project/hegemony-probe-net/): network reachability probes (TCP, ICMP, HTTP, DNS).

Every wheel ships in the platform's images. The platform has no runtime
switch that hides an installed step, so a deployment that must not offer one
builds its api and worker images without the wheel (`uv pip uninstall` in a
derived image; see the platform's
[production hardening guide](https://github.com/hegemony-sh/hegemony/blob/main/docs/deployment/production-hardening.md#step-handlers-in-the-images)).
Hardened deployments may do that with `hegemony-steps-container` to disable
container execution entirely.

The wheels that reach outside the worker are limited in different ways:

- `hegemony-steps-shell`: only devices whose access config holds SSH
  credentials, checked against the organization's trusted host keys.
- `hegemony-steps-netconf`: the same as shell steps, on the NETCONF port
  (830 by default), and the flow's egress policy. On a device with a
  candidate datastore, configuration changes go through it with a confirmed
  commit by default. A device without one (`netconf.edit_config` Target
  `auto`) gets the change on running at once: no dry run and no confirmed
  commit.
- `hegemony-steps-gnmi`: the flow's egress policy for the device's name and
  every address it resolves to, and the same address refusals as
  `hegemony-steps-http`. It dials the device itself over gRPC with TLS,
  verified against the system store and the organization's trusted CAs
  (plaintext only on an explicit opt-in), and logs in with the device's SSH
  username and password. Devices behind a jump host are refused.
- `hegemony-steps-napalm`: the same as netcli steps: the device's SSH
  credentials, the organization's trusted host keys, the jump host and the
  flow's egress policy, through the platform's NAPALM transport. Only
  NAPALM's SSH drivers are used (IOS, EOS over SSH, NX-OS over SSH). A
  confirmed commit is confirmed only after a new session to the device
  succeeds.
- `hegemony-steps-http`, `hegemony-steps-netbox`, `hegemony-steps-jira`,
  `hegemony-steps-servicenow` and `hegemony-steps-glpi` (which need
  `hegemony-steps-http`): the flow's
  egress policy. A flow without one can
  reach any address the worker can, except loopback, link-local (cloud
  metadata included), unspecified and multicast addresses.
- `hegemony-steps-secret`: writes nothing until an organization admin turns on
  secret writes by steps, and then only under the path prefixes they name.
- `hegemony-steps-inventory`: syncs nothing until an administrator ticks
  "Flows may sync this provider" on a provider.

## Install the packages

Install by hand to add a wheel of your own to a derived platform image, or to
use the SDK on its own; the platform's images already carry the rest. Name the
release your Hegemony version pins (see [Compatibility](#compatibility)); the
newest is on the
[Releases page](https://github.com/hegemony-sh/hegemony-step-plugins/releases).
The SDK has its own version: each plugin declares the range of
`hegemony-step-sdk` it accepts (one major, from the minor it needs, such as
`>=1.1,<2`), and the built-in transports pin it exactly. Install the packages
at the versions they have at one release tag: the notes of each GitHub Release
end with a table, "Package versions at this tag", of every package and its
version, marking the ones that release published.

### From PyPI

Each release uploads the packages it publishes to [PyPI](https://pypi.org/)
as a wheel and an sdist, under the package names (`hegemony-step-sdk`,
`hegemony-steps-http`, ...; [Packages](#packages) links each one):

```bash
uv pip install hegemony-steps-netbox==X.Y.Z hegemony-step-sdk==A.B.C
# or: pip install hegemony-steps-netbox==X.Y.Z hegemony-step-sdk==A.B.C
```

Here `X.Y.Z` is the package's version, not necessarily the newest tag, and
`A.B.C` the SDK's version in the same table: a plugin accepts a range of SDK
versions, so without the pin the installer may take a newer SDK than the
tag holds. It pulls in the other dependencies at the versions they are
pinned to (here `hegemony-steps-http`). The release workflow
uploads the files with PyPI's trusted publishing, together with PEP 740
attestations that PyPI shows on each file's page. They are the same files as
the GitHub Release's, so `gh attestation verify` below works on a file
downloaded from PyPI as well. The first version of each package on PyPI was
uploaded by hand from its GitHub Release, as wheels only and without PEP 740
attestations. Earlier releases are only on their GitHub Release.

### From the GitHub Release

Each release also attaches the same wheels and sdists to its
[GitHub Release](https://github.com/hegemony-sh/hegemony-step-plugins/releases)
`vX.Y.Z`, with a `SHA256SUMS` file listing every one of them. A package's wheel
is in the Release that published it: Release `v<version>` for a plugin, probe
or transport at that version, and for the SDK the Release whose notes mark it
published (its `CHANGELOG.md` names that Release). Installing from local
files, name the SDK wheel in the same command, together with any wheel that
the wheels you install depend on (`hegemony-steps-netbox` needs
`hegemony-steps-http`; `hegemony-steps-ansible`, `hegemony-steps-tf` and
`hegemony-steps-git` need `hegemony-steps-container`), so the installer does
not look for them on an index. Take each wheel's file name from its Release's
`SHA256SUMS`:

```bash
# wheel=the tag of the Release that published it (see above)
releases="hegemony_step_sdk=vA.B.C hegemony_steps_http=vX.Y.Z hegemony_steps_netbox=vX.Y.Z"
mkdir wheels && cd wheels
for entry in $releases; do
  wheel=${entry%%=*} tag=${entry#*=}
  base="https://github.com/hegemony-sh/hegemony-step-plugins/releases/download/${tag}"
  curl -fsSL "${base}/SHA256SUMS" -o "SHA256SUMS-${tag}" || exit 1
  file=$(awk -v w="${wheel}-" 'index($2, w) == 1 && $2 ~ /\.whl$/ {print $2}' "SHA256SUMS-${tag}")
  [ -n "$file" ] && curl -fsSLO "${base}/${file}" || exit 1
  grep -F "  ${file}" "SHA256SUMS-${tag}" | sha256sum -c - || exit 1
done
(
  for wheel in ./hegemony_*.whl; do
    gh attestation verify "$wheel" \
      --repo hegemony-sh/hegemony-step-plugins \
      --signer-workflow hegemony-sh/hegemony-github-workflows/.github/workflows/plugin-release.yml \
      || exit 1
  done
) &&
uv pip install ./hegemony_*.whl
```

`pip install` takes the same wheel files. The file names use underscores
(`hegemony_steps_http-X.Y.Z-py3-none-any.whl`,
`hegemony_steps_http-X.Y.Z.tar.gz` for the sdist), the package names dashes
(`hegemony-steps-http`). `SHA256SUMS` is published beside the files in the
same Release, so it detects a damaged download, not a replaced release.
`gh attestation verify` (the GitHub CLI) checks a wheel's or sdist's signed
provenance, which proves this repository's release workflow built it; the
install runs only if every wheel passes. Newer releases also attach that
provenance as `hegemony-step-plugins-X.Y.Z.intoto.jsonl`; for older ones the
command fetches it from GitHub. The sdists, and their lines in `SHA256SUMS`
and the provenance, start with the release that added the PyPI upload.

### Runner images

The runner images (`ghcr.io/hegemony-sh/ansible-runner`,
`ghcr.io/hegemony-sh/opentofu-runner` and `ghcr.io/hegemony-sh/git-runner`)
are signed by the Images workflow from the release tag, and carry the same
kind of provenance. The Ansible and OpenTofu images are also published per
tool series (`ansible-runner:X.Y.Z-core2.21`, `opentofu-runner:X.Y.Z-tofu1.13`),
which the steps' version settings name; those tags verify the same way. Both checks
below accept only that workflow run at a release tag:

```bash
cosign verify ghcr.io/hegemony-sh/ansible-runner:X.Y.Z \
  --certificate-identity-regexp '^https://github.com/hegemony-sh/hegemony-step-plugins/\.github/workflows/images\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/hegemony-sh/ansible-runner:X.Y.Z \
  --repo hegemony-sh/hegemony-step-plugins \
  --cert-identity-regex '^https://github.com/hegemony-sh/hegemony-step-plugins/\.github/workflows/images\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
```

## Compatibility

Each Hegemony release pins one release of this repository in its
`.github/plugin-pins.json` and is built and tested against exactly that
release. Install the packages at the versions that release holds; the
newest release is on the
[Releases page](https://github.com/hegemony-sh/hegemony-step-plugins/releases).

A release bumps only the packages that changed in it, so a package's version
is the one in its `pyproject.toml` at the pinned tag, which can be older than
the tag; the Release's notes list them all. To read one, for example
`hegemony-steps-netbox` at `v0.60.0`:

```bash
curl -fsSL https://raw.githubusercontent.com/hegemony-sh/hegemony-step-plugins/v0.60.0/plugins/steps_netbox/pyproject.toml \
  | grep -m1 '^version'
```

[hegemony.sh/docs/compatibility](https://hegemony.sh/docs/compatibility) shows,
for the current stable Hegemony release, the release of this repository it
pins and every package at its tested version, marked bundled in the
platform images or optional. It is generated from that release's
`hegemony-release.json`. The table below lists the first public pin.

| Hegemony | hegemony-step-plugins |
| --- | --- |
| 1.0.0 | 0.33.0 |

Hegemony versions before 1.0.0 were not released publicly.

Up to v0.55.0 the SDK carried the release version. From the release that
gave it its own version on, the SDK version is in the name of the
`hegemony_step_sdk-*.whl`, which is attached to the releases that publish
that version. Up to v0.59.2 every release published every package. A plugin wheel from a newer release installs
with any SDK its requirement accepts, so it can also install on an older
platform whose SDK is in that range. It runs there only if that platform
provides the services its handlers call, or the handlers fall back when a
service is missing (an older host raises `NotImplementedError` for it).

## Develop a handler

A handler is a `BaseHandler` subclass with a pydantic config model, shipped in
a wheel that exposes a `register(registry)` callable under the
`hegemony.step_handlers` entry-point group. The entry-point name is the
handler-id namespace prefix the wheel claims; a third-party wheel claims its
own prefix (`acme.`) and organises ids below it.

- [`packages/step_sdk/README.md`](packages/step_sdk/README.md) is the handler
  contract: a worked example, `parse_config`, timeouts, and the services a
  handler may call through `ctx.services`.
- [`CONVENTIONS.md`](CONVENTIONS.md) holds the rules that keep ids and setting
  names stable (they are stored in flows and run histories), how to build a
  handler that runs a tool in a container, and which values must stay data.
- [`CONTRIBUTING.md`](CONTRIBUTING.md#documentation) describes what CI
  enforces for every handler: one documentation page per handler id, a title
  and a description on every config field, and a README that names the ids.
- A small wheel to start from: [`plugins/steps_general`](plugins/steps_general)
  (`general.sleep`) or [`plugins/steps_http`](plugins/steps_http).

To work on this repository you need Python 3.11 or newer and
[uv](https://docs.astral.sh/uv/); [Task](https://taskfile.dev/) is optional,
since every task is a `uv run` command:

```bash
git clone https://github.com/hegemony-sh/hegemony-step-plugins.git
cd hegemony-step-plugins
task setup   # uv sync --all-packages, then install the pre-commit hooks
task ci      # lint, typecheck, REUSE, plugin docs, tests, build wheels, smoke-install
```

Without Task, `uv sync --frozen --all-packages` followed by `uv run pytest`
runs the tests; the commands CI runs are in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) and listed in
[CONTRIBUTING.md](CONTRIBUTING.md#local-setup-and-checks).

## Contributing, security and licence

- Read [Contributing](CONTRIBUTING.md) first. Every commit needs a DCO sign-off
  (`git commit -s`) and follows Conventional Commits, because commits drive
  releases: a `feat`, `fix` or `perf` commit, or a `git revert` (with its
  `This reverts commit <sha>.` line), touching a package publishes a new
  version of it at the next release.
- Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes
  ([security@hegemony.sh](mailto:security@hegemony.sh)), and do not open
  public issues for them.
- Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
- Licensed under `AGPL-3.0-or-later`, apart from one MIT-licensed file that
  runs inside Ansible; see [LICENSE](LICENSE) and [Licensing](LICENSING.md).
  The repository is [REUSE](https://reuse.software/) compliant: every file
  carries its licence in an SPDX header.

[![FOSSA license report](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins.svg?type=large&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-step-plugins?ref=badge_large&issueType=license)
