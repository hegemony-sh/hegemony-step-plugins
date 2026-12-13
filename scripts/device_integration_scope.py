# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide which device and runner integration jobs a change needs.

Reads the changed paths, one per line, on stdin and prints one ``<suite>=true``
or ``<suite>=false`` line per suite, the format of ``$GITHUB_OUTPUT``:

``network``
    the netcli, napalm, netconf, shell and probe steps, the probes and the transports
    (``.github/workflows/integration-network.yml``);
``runners``
    container.run, ansible.playbook and tf.plan/tf.apply
    (``.github/workflows/integration-runners.yml``);
``runner_images``
    whether the runner suite also runs against the ansible-runner and
    opentofu-runner images built from ``images/``, because they changed.

A suite's jobs run when its code or its tests changed, and every suite's jobs
run when something they all use changed: the SDK, the transport support
package, the lab harness, the runner script, these workflows or the
dependencies. Anything else (documentation, unit tests, other plugins) runs
none. ``runner_images`` follows ``images/`` alone, since building OpenTofu from
source takes long.

Usage:
    git diff --name-only BASE HEAD | python3 scripts/device_integration_scope.py
    python3 scripts/device_integration_scope.py --all   # every suite, e.g. nightly

Standard library only: the workflows run it before installing anything.
"""

from __future__ import annotations

import sys

# Suite -> path prefixes whose change runs its jobs.
SUITES: dict[str, tuple[str, ...]] = {
    "network": (
        "plugins/steps_netcli/",
        "plugins/steps_napalm/",
        "plugins/steps_netconf/",
        "plugins/steps_shell/",
        "plugins/steps_probe/",
        "probes/probe_net/",
        "transports/",
        "tests/integration/network/",
        "tests/ssh_fakes.py",
    ),
    "runners": (
        "plugins/steps_container/",
        "plugins/steps_ansible/",
        "plugins/steps_tf/",
        "tests/integration/runners/",
        # The runner suite's target host is the network suite's lab container.
        "tests/integration/network/netlab/",
        "images/ansible-runner/",
        "images/opentofu-runner/",
    ),
    "runner_images": (
        "images/ansible-runner/",
        "images/opentofu-runner/",
    ),
}

# Paths every suite's jobs depend on (runner_images excepted).
SHARED: tuple[str, ...] = (
    "packages/step_sdk/",
    "packages/transport_support/",
    "tests/integration/network/harness.py",
    "scripts/run_device_integration.py",
    "scripts/device_integration_scope.py",
    ".github/workflows/integration-network.yml",
    ".github/workflows/integration-runners.yml",
    "pyproject.toml",
    "uv.lock",
)


def _matches(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def scope(paths: list[str]) -> dict[str, bool]:
    """Which suites' integration jobs the changed ``paths`` need."""
    result = {
        name: any(_matches(path, prefixes) for path in paths) for name, prefixes in SUITES.items()
    }
    if any(_matches(path, SHARED) for path in paths):
        result.update(network=True, runners=True)
    return result


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--all"]:
        result = dict.fromkeys(SUITES, True)
    elif not argv:
        result = scope([line.strip() for line in sys.stdin if line.strip()])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for name, needed in result.items():
        print(f"{name}={'true' if needed else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
