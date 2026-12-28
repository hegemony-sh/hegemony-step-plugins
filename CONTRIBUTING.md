<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Contributing

This repository is part of the Hegemony project: the step-handler SDK and the
plugin wheels the platform runs. See the [README](README.md) for what is here
and how it relates to the platform.

## Code of Conduct and security

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Report vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md). Do **not** open public issues for vulnerabilities, leaked secrets, exploit details, or suspected
compromise.

## Licensing and DCO

The [Code of Conduct](CODE_OF_CONDUCT.md) is adapted third-party documentation
under CC-BY-4.0; preserve its attribution and license when editing it. The
source-code licensing and contribution rules below continue to apply to code.

The source is licensed under `AGPL-3.0-or-later`, apart from the one MIT file
that [LICENSING.md](LICENSING.md) describes. Your contribution is licensed
under the same terms, and contributing it transfers no copyright to the
project. There is no Contributor License Agreement.

The project's own files name Rexonix s.r.o. as the copyright holder, and those
with an SPDX header also name Jakub Trávník as the author (see
[LICENSING.md](LICENSING.md)). If you do not write on behalf of Rexonix s.r.o.,
you keep the copyright in your contribution and may add your own
`SPDX-FileCopyrightText` line to the header of a file you change, as REUSE
recommends.

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO),
version 1.1. A `Signed-off-by:` line certifies that you wrote the change, or
otherwise have the right to submit it under the project licence. Sign off with
`git commit -s`. The DCO GitHub App checks every commit in a pull request: the
sign-off's name and email must match the commit's author. Merge
commits and commits by GitHub bot accounts are skipped. To add a missing
sign-off to every commit on your branch, run
`git rebase --signoff origin/main` and force-push the branch.

A commit written by an AI coding agent is signed off by the person who directs
the agent and submits the work, as its author; the agent is credited in a
`Co-authored-by:` trailer and never signs off in its own name. See the
platform's
[CONTRIBUTING.md](https://github.com/hegemony-sh/hegemony/blob/main/CONTRIBUTING.md#licensing-and-dco).

## Local setup and checks

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/);
[Task](https://taskfile.dev/) is optional, because every task is a plain
`uv run` command. CI runs these, and a pull request needs them green:

```bash
uv sync --frozen --all-packages
uv run ruff check packages plugins probes transports tests scripts fuzz
uv run ruff format --check packages plugins probes transports tests scripts fuzz
uv run reuse lint
uv run ty check
uv run pytest
uv run python scripts/check_docs.py
uv run python scripts/build_wheels.py
uv run python scripts/smoke_install_wheels.py
```

`task setup` installs the workspace and the pre-commit hooks (formatting,
typos, secret scan with gitleaks, workflow scan with zizmor, REUSE, commit
message lint); `task ci` runs the checks above plus the licence checks
(`task licenses:images`, `task licenses:packages`). Every new file carries an
SPDX header, as the existing ones do, so that `reuse lint` passes.

A first-party file with an SPDX header names Rexonix s.r.o. as the copyright
holder and Jakub Trávník as the author, in the file's own comment syntax:

<!-- REUSE-IgnoreStart -->

```python
# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later
```

<!-- REUSE-IgnoreEnd -->

### Tests

Every change that adds or changes behaviour comes with tests in the same pull
request, and a pull request is not merged while CI is red:

- A new step handler, transport, probe or config field gets tests of its normal
  use and of how it fails (invalid input, an unreachable device, a refused
  credential).
- A bug fix adds a regression test that fails without the fix.
- Tests use synthetic credentials, hosts and keys only, and run offline: a test
  that needs a server starts a local one, as the SSH and HTTP tests do.
- Tests live under `tests/`, one module per handler or transport
  (`test_<area>.py`); `uv run pytest` runs them all, and CI runs the same
  command on every pull request to `main` and on every push to
  it.

### Device and runner integration tests

The tests under `tests/integration/network`, `tests/integration/runners` and
`tests/integration/containerlab` drive the steps against real servers in
throwaway Docker containers. They carry the `integration` marker and skip
themselves in a plain `uv run pytest`; `scripts/run_device_integration.py`
starts a suite's containers on loopback (or a Docker network of the run's own),
with passwords and keys made for the run, runs the suite with pytest and
removes everything it started, pass or fail:

```bash
task test:integration:network   # netcli, napalm, netconf, shell, probe steps; the transports
task test:integration:runners   # container.run, ansible.playbook, tf.plan/tf.apply
task test:integration:srlinux   # netcli, NETCONF and gNMI on Nokia SR Linux (containerlab)
# the same without Task, with pytest arguments after the second --
uv run python scripts/run_device_integration.py network -- -k netconf
```

- `network` builds the lab image in `tests/integration/network/netlab`
  (FRRouting's vtysh behind OpenSSH, a shell user, snmpd, nginx with a
  certificate made for the run, a Dante SOCKS5 proxy, dnsmasq) and starts a
  netopeer2 NETCONF server with the YANG module in
  `tests/integration/network/netconf`. A few probe tests reach the lab
  container by its own address, which needs a Linux Docker host.
- `runners` uses the Docker daemon the script runs against (`DOCKER_HOST`) as
  the steps' sandbox daemon. The tools run in the steps' default images;
  `--ansible-image` and `--tofu-image` test other ones, and
  `--build-runner-images` builds both from `images/` first (OpenTofu compiles
  from source: slow). The steps always pull their image, so the script pushes
  the built images to a registry on loopback it starts for the run; an image
  given with `--ansible-image` or `--tofu-image` must be pullable too.
- `srlinux` runs containerlab from its release image and needs a privileged
  Docker host with the kernel modules containerlab checks for (a GitHub
  ubuntu runner has them; most containers and Docker Desktop do not).
  `--image` picks the SR Linux release. The gNMI tests use the node's TLS
  server (port 57400), trusting the CA containerlab made for the lab, and
  its plaintext one (57401).

`--netlab-image` and `--netconf-image` reuse images you already have. CI runs
the same script in `.github/workflows/integration-network.yml` and
`.github/workflows/integration-runners.yml`: on a pull request only the suites
its changes can affect (`scripts/device_integration_scope.py`), all of them on
every push to `main`, and nightly also with the newest server images, SR Linux
and the runner images built from `images/`.

### Integration tests of the steps that call outside systems

`tests/integration/external/` runs the steps that reach an outside system
against a real one, through `BaseHandler.execute` as a worker runs them, and
checks every write by reading the system back. Only the platform around the
step is stood in for (`live.py`: secret references, the egress gate, the
organization's trusted CAs). Each module carries the `integration` marker and
skips itself until its variables are set, so plain `uv run pytest` stays
offline. A script starts the server, sets the variables, runs the module and
removes everything it started; CI runs the same script as the task:

| Step | Real system | Command |
| --- | --- | --- |
| `http.request` | go-httpbin on HTTP and on HTTPS with a CA made for the run | `task test:integration:http` |
| `git.commit` | Gitea over HTTPS; git runs in the step's runner image through the real container runner on the local Docker daemon | `task test:integration:git` |
| `secret.write` | OpenBao or Vault dev server, standing in for the platform's secret store as `apps/api/services/step_secrets.py` uses it | `task test:integration:openbao`, `task test:integration:vault` |
| `netbox.*` | NetBox from a source checkout, with PostgreSQL and Redis in Docker | `task test:integration:netbox NETBOX=... NETBOX_PYTHON=...` |
| `glpi.change.*` | GLPI and MariaDB in Docker | `task test:integration:glpi` |
| `jira.*` | a Jira Cloud test site | `task test:integration:jira-cloud` |
| `servicenow.change.*` | a ServiceNow test instance | `task test:integration:servicenow-cloud` |

The Docker servers bind to `127.0.0.1` on ports Docker picks, so the tests let
the steps reach loopback for that run only. `git.commit` reaches Gitea as
`gitea.it.test` on a network made for the run, as the platform attaches a step
to its egress network; the runner image must come from a registry, since the
runner always pulls. For NetBox, check out a release and install its
requirements in an interpreter of its own, as
[hegemony-inventory-plugins](https://github.com/hegemony-sh/hegemony-inventory-plugins)
does (the NetBox runner and seed are adapted from there):

```bash
git clone --depth 1 --branch v4.7.7 https://github.com/netbox-community/netbox.git ~/src/netbox
sed -E -i 's/^psycopg\[c([],])/psycopg[binary\1/' ~/src/netbox/requirements.txt
uv venv --python 3.12 ~/src/netbox-venv
VIRTUAL_ENV=~/src/netbox-venv uv pip install -r ~/src/netbox/requirements.txt
task test:integration:netbox NETBOX=~/src/netbox NETBOX_PYTHON=~/src/netbox-venv/bin/python
```

`.github/workflows/integration-external.yml` runs the Docker and NetBox jobs
on GitHub-hosted runners (never `CI_RUNNER`) with the pinned versions on every
push to `main`, nightly and by hand, and on a pull request only the jobs its
changes can affect (`scripts/integration_scope_external.py`). NetBox runs
every minor version hegemony-inventory-plugins tests. The nightly run adds
each server's newest release; when it passes, pin it.

Jira Cloud and ServiceNow cannot run in a container.
`.github/workflows/integration-external-saas.yml` runs them nightly and by
hand from `main` only, in the `integration-saas` environment, and each job
skips with a notice until its settings exist there:

| Setting | Kind | What |
| --- | --- | --- |
| `HEGEMONY_IT_STEPS_JIRA_URL` | variable | the site, such as `https://example.atlassian.net` |
| `HEGEMONY_IT_STEPS_JIRA_EMAIL` | secret | the test account's email |
| `HEGEMONY_IT_STEPS_JIRA_API_TOKEN` | secret | its API token |
| `HEGEMONY_IT_STEPS_JIRA_PROJECT` | variable, optional | the test project's key, `HSTEP` by default |
| `HEGEMONY_IT_STEPS_JIRA_STATUS` | variable, optional | a status the first status leads to, `In Progress` by default |
| `HEGEMONY_IT_STEPS_SERVICENOW_URL` | variable | the instance, such as `https://dev12345.service-now.com` |
| `HEGEMONY_IT_STEPS_SERVICENOW_USERNAME` | secret | the test user |
| `HEGEMONY_IT_STEPS_SERVICENOW_PASSWORD` | secret | its password |

The Jira account needs a project of its own for these tests, with the `Task`
issue type and a workflow from the first status to the status above (Jira's
default workflows have one), and may browse, create, edit, comment on,
transition and delete issues there. The ServiceNow user needs the `itil` role
and the right to delete change requests (`admin` on a personal developer
instance). Each test deletes what it created, pass or fail; an issue or change
request a crashed run left (labelled `hegemony-it`, or with `[hegemony-it]` in
its short description) is deleted by the next run. Set the same variables in
your shell to run the tasks locally.

`inventory.sync` has no test here: it never reaches a source of truth, only
the platform's `sync_inventory` service, so its unit tests cover it.

### Fuzzing

The Atheris targets in `fuzz/*_fuzzer.py` exercise code that reads input a
flow author or a network peer controls: the NETCONF client's framing, hello
and reply handling (`netconf_fuzzer`), Dockerfile image discovery
(`dockerfile_base_images_fuzzer`), the SOCKS5 client's `socks_proxy` setting
and handshake (`socks_fuzzer`), and the Docker Engine API pull stream
(`docker_pull_fuzzer`). Each input tests both the raw bytes, which may only
fail with the module's documented error, and a generated valid exchange,
Dockerfile, setting or pull whose expected result is asserted. The SOCKS
target also checks that a password never appears in an error.
`fuzz/seed_corpus.py` supplies reproducible seeds, including oversized chunk
sizes, decoy tags in comments and CDATA, oversized numbers, Unicode digits,
multi-stage Dockerfiles and replies nested deeper than Python's recursion
limit. Dockerfile seeds are plain UTF-8; NETCONF seeds are the device's byte
stream: a hello, then the reply to `<get-config>`; SOCKS seeds are a setting,
a newline, then the proxy's bytes; pull seeds are the daemon's JSON lines.
When a bug is found, add a unit regression and a seed.

PRs replay every seed in ordinary CI. A PR that changes `fuzz/`,
`.clusterfuzzlite/`, `.dockerignore` or the workflow also runs ClusterFuzzLite, for one minute
shared by all targets. The build includes seeds and any restored nightly
corpus. PRs only read the shared cache. `.github/workflows/fuzz_nightly.yml` runs on the default
branch daily, spends ten minutes on each target, minimizes the corpus with
libFuzzer's merge mode, and caches successful results for later runs. Cache
entries can be evicted; seeds remain available even on a cold start. A crash
fails the job and its reproducer is uploaded with the Python branch coverage
report as `fuzz-results`. The scheduled workflow starts after it is merged.
It requires no storage repository or additional credentials.

To run a short campaign, including corpus pruning and coverage:

```bash
uv sync --frozen --all-packages --group fuzz
uv run --frozen --group fuzz python fuzz/run_campaign.py --seconds 60
```

On Python 3.14 the `fuzz` group installs Atheris 3.1.0, which publishes wheels
for Linux x86-64 only and no source archive. Below 3.14 it installs Atheris
3.0.0, which builds from source where no wheel fits (that needs Clang with
libFuzzer).

On macOS, or on Linux on another processor, fuzz with Python 3.13 instead, with
Clang and libFuzzer installed (Apple's Clang does not include libFuzzer).
Atheris does not support Windows.

```bash
export UV_PYTHON=3.13
uv sync --frozen --all-packages --group fuzz
uv run --frozen --group fuzz python fuzz/run_campaign.py --seconds 60
```

Use `--seconds 0` to replay the corpus without mutation. Read
`build/fuzz-coverage/html/index.html` to see which branches remain unvisited;
the report includes the whole NETCONF client, SOCKS client and pull-stream
modules, so it is not a project-wide coverage target. Keep generators bounded
and deterministic, and strengthen properties before adding targets just to
increase their count. Replay a saved
crash with `uv run --group fuzz python fuzz/<target>_fuzzer.py <crash-file>`.
Changing the input encoding requires bumping the workflow corpus cache prefix.

To test the same packaged targets as ClusterFuzzLite:

```bash
docker build -t cflite -f .clusterfuzzlite/Dockerfile .
docker run --rm -e SANITIZER=address -e FUZZING_LANGUAGE=python \
  -v "$PWD/build/fuzz:/out" cflite compile
docker run --rm -v "$PWD/build/fuzz:/out" cflite /out/netconf_fuzzer -max_total_time=60
```

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/);
`commitlint.config.mjs` holds the rules, and the pull request's commits are
linted. The type and the paths a commit touches decide what the next release
publishes (see [Releasing](#releasing)): a `fix`, `perf` or `feat` commit, or
a revert, releases each package whose directory it touches, and the other
types release nothing. A revert counts only when its message carries the
`This reverts commit <sha>.` line that `git revert` writes. Use `docs`, `ci`,
`test`, `refactor` and `chore` for changes that must not ship, and `fix` or
`feat` only for a change to the packages themselves. A breaking change ships
whatever its type: `chore!:`, `refactor!:` or a `BREAKING CHANGE:` footer
releases each package the commit touches.

## Documentation

Every wheel documents its own handlers, and CI enforces it
(`task docs:check`, also run by plain `pytest`):

- **One page per handler id** at `src/<package>/docs/<handler_id>.md`,
  shipped in the wheel as package data and read by hosts through
  `hegemony_step_sdk.docs.load_docs_bundle`. A page opens with the SPDX
  header in an HTML comment (holder, `SPDX-FileContributor`, blank line,
  licence), has exactly one H1 naming its subject, names its handler id in a
  code span, and describes the step for the flow author using it - not for
  a developer of this repository. No raw HTML outside the SPDX comment, no
  images, no mermaid, no relative links; placeholders and `{{ ... }}`
  template examples always go in backticks or fences.
- **Every config-model field carries `title=` and `description=`.** These
  are user-facing three times over: the flow editor renders them as form
  help, the platform publishes them in its generated step-handler
  reference, and the in-app help shows them beside the step.
- **A plugin's README names every handler id it registers**, so the README
  cannot drift from the registry.

`scripts/smoke_install_wheels.py` additionally proves the docs bundle made
it into the built artifact: it loads every bundle from the *installed*
wheels and asserts one page per registered handler.

## Releasing

A maintainer starts a release with `task release:run` (the `Release` workflow
on `main`); merges collect on `main` until then. `task release:scope` shows
beforehand what a release would publish, and why.

The workflow first lists the packages to release (`scripts/release_scope.py`):

- each package with a releasable commit (see the table below) that touches
  its directory since the last tag; a commit under `images/<name>` counts for
  the step whose default image it is (`ansible-runner` for
  `hegemony-steps-ansible`, `opentofu-runner` for `hegemony-steps-tf`,
  `git-runner` for `hegemony-steps-git`). The paths decide, not the scope: a
  `fix(ci)` touching only workflows releases nothing, and a commit reverted
  (by `git revert`) before the release counts for neither side when both
  are since the last tag and the revert keeps the message `git revert`
  writes, quoting the original subject and its full hash (the revert of a
  commit an earlier release published still releases the package, and so
  does a revert whose subject was edited; git 2.43 and later write a revert
  of a revert as `Reapply "..."`, which is not a revert and releases
  nothing, so the original commit and its revert still cancel);
- the SDK when its own version moved since the last tag (next section),
  whatever the commit types;
- every package whose requirement on a released package of this repository
  moves with it: an exact pin always (the transports and
  `hegemony-transport-support` on the SDK, the transports on
  `hegemony-transport-support`, `hegemony-steps-ansible`, `-tf` and `-git` on
  `hegemony-steps-container`, `hegemony-steps-netbox`, `hegemony-steps-jira`,
  `hegemony-steps-servicenow` and `hegemony-steps-glpi` on `hegemony-steps-http`), a step's or probe's SDK range only when the range
  changed, after an SDK minor or major. This repeats until nothing is added;
- a package the last tag did not have.

When no package qualifies the run stops there. Otherwise it calls the shared
[`plugin-release.yml`](https://github.com/hegemony-sh/hegemony-github-workflows)
workflow, which runs [semantic-release](https://semantic-release.gitbook.io/):
it reads the Conventional Commits since the last tag, derives the next
version from them (at least a patch whenever a package qualifies, so an SDK
version moved by a `refactor` or a package added by a `chore` still
releases), sets it on the packages to release except the SDK, pins
every sibling wheel to that wheel's version and rewrites every SDK pin from
the SDK's own version (`scripts/set_version.py --since`), refreshes
`uv.lock`, prepends each released package's own `CHANGELOG.md`
(`scripts/package_changelog.py`) and the repository's, builds and
smoke-installs every package together, keeps only the released packages'
wheels and sdists (`scripts/prune_dist.py`), commits
`chore(release): X.Y.Z [skip ci]`, tags `vX.Y.Z` and publishes those files
and `SHA256SUMS` as the GitHub Release. The release notes end with a table of
every package and its version at the tag, marking the ones the release
publishes (`scripts/release_scope.py --notes`). A package left out keeps its
version, so versions can skip numbers (a plugin can go from 0.59.2 to
0.62.0); the tag names a snapshot of the repository, which the Hegemony
platform pins, and is always the version of at least one package it
publishes (an SDK release also releases `hegemony-transport-support`). Once that Release is published, the `pypi` job of `release.yml`
uploads the same wheels and sdists to PyPI with trusted publishing and PEP 740
attestations. That job is in this repository's workflow, not the shared one,
because trusted publishing does not work inside a reusable workflow; it runs
in the `pypi` environment, which waits for a required reviewer. The SDK's
wheel and sdist, when the release publishes them, carry the SDK's own
version. If the job fails (a package
without a matching trusted publisher, say), fix the cause and re-run the
failed job; it downloads the files from the published Release, so a re-run
works for as long as GitHub re-runs the run (30 days), and files PyPI already
holds are skipped. After that, upload by hand as described below. Publishing the
Release also starts the `Images` workflow, which publishes the steps' runner
images (`ansible-runner`, `opentofu-runner`, `git-runner`) as `X.Y.Z` and
`X.Y` from the tag; the release commit moves the default of each released
step to its `X.Y`, and a step the release leaves out keeps naming the `X.Y`
of its own version. Do not bump the release version or push `v*` tags by
hand. The one version you do set by hand is the SDK's (next section).

| Commits since the last tag (touching a package) | Release |
|---|---|
| `fix`, `perf`, a revert with its `This reverts commit <sha>.` line | patch |
| `feat` | minor |
| breaking change (any type with `!`, such as `feat!:` or `refactor!:`, or a `BREAKING CHANGE:` footer) | **minor, while the major is 0** |
| `chore`, `docs`, `ci`, `test`, `refactor`, `build`, `style` | none |

A change of the series (the `X.Y`) of a tool the steps run by default is a
`feat`, whatever else the commit does: ansible-core
(`images/ansible-runner/Dockerfile`), OpenTofu
(`images/opentofu-runner/Dockerfile`) and Terraform (`DEFAULT_IMAGES` in
`plugins/steps_tf/src/hegemony_steps_tf/common.py`). Flows on the default
image get the new tool with the upgrade, so it must be a minor release with
its own changelog line, such as `feat(tf): build the runner image on
OpenTofu 1.13`. `scripts/verify_release_version.py` refuses a patch release
whose tools differ in series from the previous release of that minor; if a
release fails on it, push a `feat` commit that names the change. A newer
patch release of the same series (1.12.6 to 1.12.7) may ship as a `fix`. The
files that state a series (the steps' docs, READMEs and Image field help) are
checked against the one that sets it, by the same script and by
`tests/test_release_versions.py`.

The series a step can choose (**ansible-core version**, **OpenTofu version**)
are the entries of `images/<name>/variants.json`: the Images workflow builds
the image's Dockerfile once per entry, with the entry's build arguments, and
tags it `X.Y.Z-<tag><series>` and `X.Y-<tag><series>`; the default series
also gets the plain tags. To offer another series, add its entry, a matrix
entry for it in `.github/workflows/images.yml`, the series in the step's
`Literal` (`AnsibleCoreVersion`, `OpenTofuVersion`) and in the step's docs;
the same script and test check that these agree, and that the Dockerfile's
`ARG` defaults are the default series' entry. An OpenTofu series needs its
own `GO_MODULE_RAISES`: build it on a pull request and raise what the scan
flags. Adding a series is a `feat`. Dropping one breaks the flows that name
it, so it needs a minor release too (the script refuses a patch release that
drops one): mark that commit as breaking.

The 0.x rule is the `"breaking": true` entry in `.releaserc.json`'s
`releaseRules`; once the packages reach 1.0, change its `release` to
`major`. Deleting it is not enough: the analyzer applies every rule that
matches and keeps the largest release, so a breaking `feat` would still get
the `feat` rule's minor and a breaking `fix` the `fix` rule's patch.

Do not add a `"release": false` rule for a type. Such a rule overrides every
other match, the breaking one included, so a breaking `refactor!:` would
release nothing. Types that no rule names already release nothing.

Releases are immutable. The pipeline refuses to run when a GitHub Release for
the next tag already exists and never replaces published assets: fix forward
with a new commit, which becomes the next release. Build provenance
attestations are created only for public repositories, so releases cut while
this repository was private ship `SHA256SUMS` only. Those checksums detect a
damaged download, not a replaced release.

One failure a re-run cannot repair: semantic-release pushes the release
commit and the `vX.Y.Z` tag before it publishes the GitHub Release, so if
publication fails after that push the tag exists without a Release, and the
next run reads the tag as the last release. Publish that tag's assets by hand
from a checkout of the tag, as the shared workflow's
[README](https://github.com/hegemony-sh/hegemony-github-workflows#recovering-a-tag-without-a-release)
describes (`gh release create vX.Y.Z --verify-tag ... dist/*.whl
dist/*.tar.gz dist/SHA256SUMS` after rebuilding the wheels and sdists at that
tag and keeping only that release's packages with `uv run python
scripts/prune_dist.py X.Y.Z --since <the tag before it>`, with `SHA256SUMS`
covering `*.whl *.tar.gz`). The `pypi` job does not run
for such a tag, so that release reaches PyPI only if its files are uploaded
separately.

When the `pypi` job cannot do the upload, a maintainer uploads that Release's
files to PyPI by hand. This covers a tag recovered by hand (the job does not
run for it), a Release cut while the repository was private (it has no
attestations, and the job refuses files without one), and a failed `pypi` job
whose run is older than 30 days (GitHub no longer re-runs it):

```bash
(
  set -euo pipefail
  mkdir pypi-upload
  cd pypi-upload
  gh release download vX.Y.Z --repo hegemony-sh/hegemony-step-plugins \
    --pattern '*.whl' --pattern '*.tar.gz' --pattern SHA256SUMS
  sha256sum --check --strict SHA256SUMS
  shopt -s nullglob
  files=(*.whl *.tar.gz)
  for file in "${files[@]}"; do
    awk -v f="$file" '$2 == f {found = 1} END {exit !found}' SHA256SUMS || { echo "${file} is not in SHA256SUMS" >&2; exit 1; }
  done
  TWINE_USERNAME=__token__ uvx twine upload --skip-existing "${files[@]}"
)
```

The subshell stops at the first failed step, so nothing is uploaded unless
every file downloaded, matched `SHA256SUMS` and is listed there.

Check the files with `gh attestation verify` first when the Release has
attestations. A PyPI token scoped to one project can upload only that
project, and the command above uploads every project in the Release. So
either create a short-lived account-wide token, paste it when twine asks for
the password and delete it right after, or keep project tokens and run the
upload once per project with only that project's files. A hand upload
carries no PEP 740 attestations.

After the upload, the release workflow's `pypi-verify` job checks what PyPI
serves, with `pypi-verify.yml` from hegemony-github-workflows: every wheel and
sdist in the Release's `SHA256SUMS` must be on PyPI under its project and
version with the same sha256, or the job fails. A file without PEP 740
provenance is a warning. After a hand upload, run the same check from a
checkout of
[hegemony-github-workflows](https://github.com/hegemony-sh/hegemony-github-workflows):

```bash
gh release download vX.Y.Z --repo hegemony-sh/hegemony-step-plugins \
  --pattern SHA256SUMS --dir /tmp/vX.Y.Z
python3 pypi-check/verify_pypi_release.py /tmp/vX.Y.Z/SHA256SUMS
```

### Maintenance branches

Fixes are released from `main`. A maintenance branch, named `X.Y.x` (`0.73.x`
for the 0.73 releases), is created only when it is needed: a Hegemony
long-term-support line needs a security fix, and it cannot move to the newest
release of this repository. The platform's
[security policy](https://github.com/hegemony-sh/hegemony/blob/main/SECURITY.md#supported-versions)
says which lines are supported.

A maintenance branch takes the security fix, what the fix needs to work, and
repairs that keep the branch buildable. It releases patch versions only:
semantic-release refuses a `feat` or a breaking change there, because the
version would leave the `X.Y` range.

1. Check that `main` has already released a newer minor version. Until it has,
   semantic-release refuses to release from the branch, and the fix belongs on
   `main`.
2. Create the branch from the last tag of that minor version (`v0.73.0` here):

   ```bash
   git fetch origin --tags
   git push origin 'refs/tags/v0.73.0^{commit}:refs/heads/0.73.x'
   ```

3. A repository admin protects the branch with the same rules and required
   checks as `main`, keeps the release GitHub App as a bypass actor, and
   allows the branch in the `pypi` environment. Rules for the pattern `*.*.x`
   cover every later branch too.
4. Open a pull request into the branch with the fix, cherry-picked with
   `git cherry-pick -x`. When the tag is older than this section, first
   cherry-pick the commits of the pull request that added it: the workflows,
   `.releaserc.json` and `scripts/` run as they are on the branch.
5. Start the release on the branch:

   ```bash
   gh workflow run release.yml --ref 0.73.x
   ```

6. Check that the newest release still has GitHub's "Latest" mark, and set it
   back if it moved: `gh release edit <newest tag> --latest`.
7. Move the plugin pin on the platform's `N.x` branch to the new tag.

What to watch for:

- **`main` and the branch share the SDK's version numbers**, and PyPI keeps
  the first file of a version, so each number can be used only once. Fetch the
  tags before you bump the SDK on either branch:
  `scripts/sdk_version.py bump` then skips the numbers another branch has
  released, and `check` refuses them. Neither sees a bump that is merged but
  not released yet, so release a branch's SDK bump before you start one on
  another branch.

### The SDK's own version

`hegemony-step-sdk` does not take the release version. Its version changes
only when the SDK changes, so a new SDK version always means a new contract
or an SDK fix, and a plugin-only release keeps it. The release that follows
a new SDK version publishes it, whatever the types of the commits that
changed the SDK, together with the wheels that pin it exactly; its
`CHANGELOG.md` names that release.

Set it in the pull request that changes anything in `packages/step_sdk`:

```bash
uv run python scripts/sdk_version.py bump minor   # or major, or patch
uv lock
```

This sets the version in the SDK's `pyproject.toml` and `_version.py`, every
wheel's SDK requirement, and the SDK's recorded public surface,
`packages/step_sdk/api-surface.json` (rewrite only that file with
`scripts/sdk_version.py write`). Which bump:

| Change in `packages/step_sdk` since the last release tag | SDK version |
|---|---|
| none | unchanged (a bump without a change fails) |
| code, docs or dependencies, but not the public surface | at least patch |
| the surface gains a name, an optional parameter or an optional field | at least minor |
| the internal device-transport interface changes (the names `hegemony_step_sdk.transports` lists as internal) | at least minor |
| the surface loses or changes something | major, and `SDK_ABI_VERSION` moves with it |

The device-transport interface needs no major because only the built-in
transports use it and they pin the SDK exactly; `DeviceCredentials` and
`JumpHostSpec` are part of the handler contract and follow the
additions-only rule. The SDK's major is always `SDK_ABI_VERSION`, and the platform refuses
plugins built for another ABI, so avoid a major: keep an old name working
and add a new one instead. CI runs `scripts/sdk_version.py check`, which
compares the tree with the newest release tag and fails when the version
does not match the change; the release runs it again. The surface record
holds names, call shapes and fields, not types or constants' values, so a
change the record cannot show (a constant's value, a narrower type, new
behaviour) is the author's and reviewer's call: the check accepts a larger
bump than it requires. Only one bump per release: a second pull request
before the next release keeps the version the first one set unless it needs
a larger bump.

Commit an SDK change with a type that releases (`feat(sdk):`, `fix(sdk):`)
when it is one, so the next release happens and its notes say what changed;
the new SDK version is published by the next release either way.

The shared workflow is pinned by commit in `.github/workflows/release.yml`;
a change merged to it reaches this repository through a pull request that
bumps that SHA.
