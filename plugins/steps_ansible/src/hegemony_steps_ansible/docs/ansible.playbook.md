<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Ansible Playbook

`ansible.playbook` runs an Ansible playbook against the step's target
devices. The inventory is built from Hegemony's own inventory, so the
playbook needs no hand-kept hosts file: local devices and devices from
external providers such as NetBox or Git all work the same way. The play
runs in a container on the platform's Docker-in-Docker sandbox, under the
flow's egress policy.

## Using It

Add the playbook and anything it needs (roles, group_vars, an ansible.cfg)
to the flow's attachments, set Playbook to its path such as `site.yml` or
`ansible/site.yml`, and pick the target roles. The playbook runs from its own
folder under `/attachments`, so files next to it are found as usual.

A playbook kept in a registered Git repository needs no attachments: add
the repository under Sources (see `container.run`), and give Playbook,
Requirements file and Extra inventory as absolute paths inside its mount,
such as `/sources/playbooks/site.yml`. The run pins the source to one
commit when it starts.

Syntax check only runs `--syntax-check`: the playbook, roles and included
files are parsed without connecting to any host, a cheap gate before a real
run. Extra variables files (YAML or JSON, attachment paths or paths in a
Git source) are passed as `-e @file`; Extra variables win over them.

The generated inventory holds every target device once, with
`ansible_host`, `ansible_port`, `ansible_connection`, and for network
platforms `ansible_network_os` (IOS and IOS-XE, NX-OS, IOS-XR and EOS use
`network_cli` over libssh; Junos uses NETCONF; other platforms use SSH).
Each host also carries a `hegemony` variable with its id, platform, site,
tags, and attributes. A device attribute named `ansible_vars` holding a
mapping is merged into that host's variables, so inventory owners can tune
Ansible per device: playbook variables of their own, and of Ansible's
variables only `ansible_network_os`, `ansible_network_cli_ssh_type`,
`ansible_connect_timeout`, and `ansible_command_timeout`. How and where
Ansible connects (`ansible_host`, `ansible_port`, `ansible_connection`, the
login and become variables, ssh arguments, proxy commands, executables,
`ansible_python_interpreter`) comes from Hegemony, or from the playbook and
its group variables, since
whoever edits a device's attributes need not be allowed to run commands in
the step's container; any other `ansible_*` key there, `hegemony`, and any
key whose value contains template syntax (`{{`, `{%` or `{#`) is ignored and
listed in an `ansible_vars_ignored_<step id>` artifact. Ansible templates what
it reads from the inventory and from variable files, so everything the step
takes from device records (the management address, the `hegemony` variable
with the device's attributes) and from secrets (logins, passwords, Secrets,
Group secrets) is written escaped: Ansible reads it back exactly as written,
and nothing in it runs. Extra variables are written escaped as well: the
platform renders their `{{ }}` templates before the step runs, so a value may
carry a run input or another step's output, and Ansible reads the result as
plain text. Write Ansible expressions in the playbook, not in extra
variables. Groups
are derived from:

- role: the flow's role names, e.g. `routers`;
- platform: e.g. `platform_ios_xe`;
- site: every level of the site path, nested, e.g. `site_emea` containing
  `site_emea_nl` containing `site_emea_nl_ams01`;
- tag: e.g. `tag_env_prod`;
- provider: e.g. `provider_netbox_main`.

Group names use only letters, digits, and underscores; anything else becomes
`_`, and names are lowercased. A role whose group name would be `all` or
`ungrouped` (Ansible's own groups) or start with the prefix of a derived
group being built (`platform_`, `site_`, `tag_`, `provider_`) would merge
with that group, so the step refuses it; rename the role or leave that
dimension out of Inventory groups. Host names are the device names made
file-safe: every run of characters other than letters, digits, `_`, `.`, and
`-` becomes `_` and leading dots and dashes are dropped (`core 1:22` becomes
`core_1_22`), and a repeated name gets `__2`, `__3`, and so on. Use these
names in Limit, host patterns, and `host_vars`; the stored inventory shows
them. Avoid device names equal to a group name: Ansible warns about a host
and a group of the same name. Inventory scope `run` puts every device the
run targets into the inventory instead of only the step's own targets. A
device that is there only through `run` scope (none of its roles is a target
of this step) and has no usable credentials, or a management address that is
not a host name or IP address, is left out of the inventory instead of
failing the step, and named with the reason in an
`ansible_hosts_left_out_<step id>` artifact. When the target roles match no
device at all, the inventory has no hosts: the step still runs (a play for
`localhost` alone is fine), but says so in its progress and summary, and its
`target_devices` metric is 0.

## Ansible Configuration

An `ansible.cfg` next to the playbook applies as usual, except where the
step sets an `ANSIBLE_*` environment variable, which Ansible ranks above
`ansible.cfg` (and a command-line option above both). The step sets only
what it needs: `ANSIBLE_CALLBACK_PLUGINS` (its results callback's folder,
followed by any path the step's own environment gives), `ANSIBLE_LOCAL_TEMP`
(a private folder), the host key checking variables for the step's Host key
checking option, `ANSIBLE_FORCE_COLOR` (see Output), and, with a
requirements file, `ANSIBLE_COLLECTIONS_PATH` and `ANSIBLE_ROLES_PATH`. So a `callback_plugins` path in `ansible.cfg` is
replaced (plugins in `callback_plugins/` next to the playbook, in roles and
in collections still load; add another path through the step's
`ANSIBLE_CALLBACK_PLUGINS` environment variable), while `callbacks_enabled`,
`forks`, and every other setting keep their `ansible.cfg` values. The
results callback loads without a `callbacks_enabled` entry. `--forks` is
passed only when the step sets Forks.

## Credentials And Secrets

Each device's login comes from its access configuration: the username,
the password or private key, the enable password (used as `become` with the
`enable` method on network devices), and a key-based jump host. With Use
the login password for sudo, other hosts get their login password as
`ansible_become_password`; the playbook still decides where to become. They are
written to `host_vars` files beside the generated inventory, never into the
inventory itself, and private keys are copied to a private folder the
container's user owns. Turn off "Use device credentials" when the playbook
brings its own.

Secrets are `NAME=reference` lines; each becomes the Ansible variable NAME.
A reference is a `{{ secret('...') }}` template or a bare reference such as
`vault://orgs/acme/secrets/db/password`, resolved on its own (without step
variables) and only once. Group secrets use `GROUP:NAME` to give a variable
to one inventory group only. The Ansible Vault password and vault IDs let
playbooks with ansible-vault encrypted files run unchanged. Every value is
passed to Ansible from a file (never an environment variable or argument).
Anything written as `scheme://…` is read as a reference; references are
resolved by the platform and their values redacted from the step's output,
while other text is used as written and not redacted. Extra variables are
plain `NAME=value` lines and may use platform templates; Ansible does not
template their values again.

## Output

Ansible's normal output streams into the step's live log, in color, and is
stored as the container output artifact, as plain text. The container has no
terminal, so the step sets `ANSIBLE_FORCE_COLOR`; set `ANSIBLE_NOCOLOR` (or
`NO_COLOR`, or `ANSIBLE_FORCE_COLOR` yourself) in the step's environment to
choose otherwise. A results artifact per device lists every
task with its status, and failure messages and diffs where there are any.
The generated inventory is stored too, without credentials. Later steps
read `steps.NODE_ID.output.changed` (true when any host changed),
`changed_hosts`, `failed_hosts`, `unreachable_hosts`, the per-host counts
under `hosts`, and `stats`: values the play published with the `set_stats`
module. Check mode with "Show differences" makes a dry run: branch on
`steps.NODE_ID.output.changed` to skip an approval when nothing would change.
`changed` is null (unknown) when the play produced no results, so compare it
with `== false`, not `not`. Very large results are trimmed to fit (diffs
first, then long messages, then task records); the play recap and the counts
are always complete, and `results_trimmed` names what was left out.

The output keys:

- `steps.NODE_ID.output.exit_code`: the exit code of ansible-playbook.
- `steps.NODE_ID.output.ansible_version`: the version of ansible-core that
  ran, such as `2.19.13`, as `ansible-playbook --version` reported it before
  the play (empty when it reported none). The step's metrics carry it too.
- `steps.NODE_ID.output.check_mode`: whether the playbook ran in check mode.
- `steps.NODE_ID.output.syntax_check`: whether the step only checked the
  syntax; `changed` is then false.
- `steps.NODE_ID.output.changed`: whether any host changed (null when unknown).
- `steps.NODE_ID.output.hosts`: the per-host task counts from the play recap.
- `steps.NODE_ID.output.changed_hosts`, `steps.NODE_ID.output.failed_hosts`
  and `steps.NODE_ID.output.unreachable_hosts`: the hosts in each state.
- `steps.NODE_ID.output.stats`: the values the play published with `set_stats`.
- `steps.NODE_ID.output.results_trimmed`: what was left out of very large
  results, present only when something was.
- `steps.NODE_ID.output.changed_hosts_truncated`,
  `steps.NODE_ID.output.failed_hosts_truncated` and
  `steps.NODE_ID.output.unreachable_hosts_truncated`: true when that host
  list was cut to fit; present only then.
- `steps.NODE_ID.output.hosts_truncated` and
  `steps.NODE_ID.output.stats_truncated`: true when `hosts` or `stats` was
  left out to fit; present only then.

## Execution Image

The default image, `ghcr.io/hegemony-sh/ansible-runner:0.66`, bundles
ansible-core 2.19, ansible-pylibssh, ncclient, and the network collections the
platform maps device platforms onto. Its tag names a release of the plugins,
not the ansible-core inside: every run reports the exact version as
`steps.NODE_ID.output.ansible_version`, and the image carries it in its
`sh.hegemony.ansible-core.version` label. A patch release of the plugins may
bring a newer 2.19 patch release, never another series: that comes only with
a minor release of the plugins, and its changelog names it.

To choose the series yourself, set **ansible-core version**: `default` (the
series above), `2.19` or `2.21`. Each named series is the same image built
with that ansible-core, published as
`ghcr.io/hegemony-sh/ansible-runner:0.66-core2.21` and so on. A step that names
a series stays on it when a later release of the plugins moves the default,
and still gets that series' patch releases; a series is withdrawn only with a
minor release, and a step that names a withdrawn one fails its validation
rather than run another version. Collections follow ansible-core: check that
the ones your playbook uses support the series you pick. For any other
ansible-core version, set Execution image to an image that has it; an image
of your own replaces ansible-core version, so set only one of the two. (A
flow saved with an earlier release's default image is not such an image: with
a series named, the step runs this release's image for that series.)

The image is built from `images/ansible-runner/`
in the hegemony-step-plugins repository and published on ghcr.io with every
release, tagged with the release version and its minor version; the step
names the minor version of the wheel you run. The sandbox's Docker daemon
pulls the image from ghcr.io, so it must be able to reach it (directly or
through its proxy) at least on the first run; otherwise set Execution image
to a mirror it can reach. When the platform runs its own container registry,
Cache image (on by default) keeps a copy of the image there after the first
pull and later runs use it, asking ghcr.io only whether the tag moved; a run
with ghcr.io unreachable uses the copy. An image in a registry that needs a login pulls
with the organization's registry credential for that host, stored once by an
admin; the step itself needs no login settings. The step runs the image by
the registry digest it pulled, names it in its log ("Running the image by
digest: …") and records it in its evidence and metrics (`image_digest`), so the record
names the exact image even though the minor version's tag moves with each
release.

To add collections or Python packages, or to host the image yourself, build
it from a checkout of that repository and push it under your own tag, then
set Execution image to it:

```sh
docker build -t registry.example.com/ansible-runner:custom images/ansible-runner
docker push registry.example.com/ansible-runner:custom
```

When the default image cannot be pulled, the step fails at the pull with an
error saying so. Any other Ansible execution environment image works too, as
long as it has `/bin/sh` and the collections the playbook needs. An image in
a registry that needs a login pulls with the organization's registry
credential for that host, stored once by an admin; the step itself needs no
login settings.

## When It Fails

The step succeeds only when ansible-playbook exits with 0 and its results
were collected. Exit code 2 means a host failed, 4 means a host was
unreachable or the playbook did not parse. The error names the failed and
unreachable hosts (the first five of each) and, when a single host failed,
its failing task and message; when the play produced no recap it names the
exit code's meaning instead. A play that exits with 0 without results (the
results callback did not run, for example because the image's Ansible could
not load it, or the results could not be copied out of the container, which
the error then says) fails too: whether any host changed is then unknown.
The step also fails before running anything when the config is invalid, a
device the step targets has no usable credentials or a management address
that is not a host name or IP address, a jump host has only a password or a
host, user name or port that is not plain (a host name or IP address; a user
name of letters, digits and `. _ @ + -`), or a secret
resolves to nothing. The timeout covers the whole run, image pull included.
An empty Timeout uses the step's timeout; a longer Timeout raises the
step's timeout to fit it plus a minute.
At the timeout the play is also stopped from inside the container (SIGTERM,
then SIGKILL five minutes later, with the image's `timeout` command), so it
stops even when the worker that should stop the container is gone.
Installing a requirements file needs network access to the Galaxy server
under the flow's egress policy. Galaxy servers (`NAME=https URL` lines)
replace the configured server list for that install, in order, through
`ANSIBLE_GALAXY_SERVER_*` variables. Galaxy tokens (`NAME=reference`) are
kept out of the play's environment: `ansible-galaxy` reads them from a file,
which stays readable in the container for the whole run. They are redacted.
