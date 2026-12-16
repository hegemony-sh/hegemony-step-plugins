# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide which external-system integration jobs a change needs.

Reads the changed paths, one per line, on stdin and prints one ``<job>=true`` or
``<job>=false`` line per job of ``.github/workflows/integration-external.yml``, the
format of ``$GITHUB_OUTPUT``. A job runs when a path it depends on changed (its
step, a wheel the step builds on, its test or its runner script), and every job
runs when something they all use changed: the SDK, the shared test helpers, this
script, the workflow or the dependencies. Anything else (documentation, unit tests,
another step) runs none. The same shape as ``scripts/integration_scope.py`` of
hegemony-secret-plugins; the tables below are the only part specific to this repo.

Usage:
    git diff --name-only BASE HEAD | python3 scripts/integration_scope_external.py
    python3 scripts/integration_scope_external.py --all   # every job, e.g. nightly

Standard library only: the workflow runs it before installing anything.
"""

from __future__ import annotations

import sys

_TESTS = "tests/integration/external/"
_RUNNER = "scripts/run_integration_external.py"

# Job -> path prefixes whose change runs it. A prefix ending in "/" is a directory.
JOBS: dict[str, tuple[str, ...]] = {
    "http": (
        "plugins/steps_http/",
        f"{_TESTS}test_ext_http_integration.py",
        _RUNNER,
    ),
    # git.commit runs git through container.run's runner.
    "git": (
        "plugins/steps_git/",
        "plugins/steps_container/",
        f"{_TESTS}test_ext_git_integration.py",
        _RUNNER,
    ),
    "secret": (
        "plugins/steps_secret/",
        f"{_TESTS}test_ext_secret_integration.py",
        _RUNNER,
    ),
    # The NetBox steps send their requests through http.request's client.
    "netbox": (
        "plugins/steps_netbox/",
        "plugins/steps_http/",
        f"{_TESTS}test_ext_netbox_integration.py",
        f"{_TESTS}netbox_seed.py",
        "scripts/run_netbox_integration.py",
    ),
    # The GLPI steps send their requests through http.request's client.
    "glpi": (
        "plugins/steps_glpi/",
        "plugins/steps_http/",
        f"{_TESTS}test_ext_glpi_integration.py",
        _RUNNER,
    ),
}

# Paths every job depends on.
SHARED: tuple[str, ...] = (
    "packages/step_sdk/",
    f"{_TESTS}live.py",
    "scripts/integration_scope_external.py",
    ".github/workflows/integration-external.yml",
    "pyproject.toml",
    "uv.lock",
)


def _matches(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def scope(paths: list[str]) -> dict[str, bool]:
    """Which jobs the changed ``paths`` need."""
    if any(_matches(path, SHARED) for path in paths):
        return dict.fromkeys(JOBS, True)
    return {
        name: any(_matches(path, prefixes) for path in paths) for name, prefixes in JOBS.items()
    }


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--all"]:
        result = dict.fromkeys(JOBS, True)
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
