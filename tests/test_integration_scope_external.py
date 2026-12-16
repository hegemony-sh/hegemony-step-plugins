# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A pull request runs the external-system integration jobs it can affect."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
import yaml

from scripts.integration_scope_external import JOBS, SHARED, main, scope

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "integration-external.yml"
NONE = dict.fromkeys(JOBS, False)
ALL = dict.fromkeys(JOBS, True)


@pytest.mark.parametrize(
    ("path", "jobs"),
    [
        ("plugins/steps_http/src/hegemony_steps_http/request.py", {"http", "netbox", "glpi"}),
        ("plugins/steps_glpi/src/hegemony_steps_glpi/approval.py", {"glpi"}),
        ("tests/integration/external/test_ext_glpi_integration.py", {"glpi"}),
        ("plugins/steps_git/src/hegemony_steps_git/commit.py", {"git"}),
        ("plugins/steps_container/src/hegemony_steps_container/run.py", {"git"}),
        ("plugins/steps_secret/README.md", {"secret"}),
        ("plugins/steps_netbox/src/hegemony_steps_netbox/ipam.py", {"netbox"}),
        ("tests/integration/external/netbox_seed.py", {"netbox"}),
        ("tests/integration/external/test_ext_git_integration.py", {"git"}),
        ("scripts/run_netbox_integration.py", {"netbox"}),
        ("scripts/run_integration_external.py", {"http", "git", "secret", "glpi"}),
    ],
)
def test_a_change_runs_the_jobs_that_depend_on_it(path: str, jobs: set[str]):
    assert scope([path]) == {**NONE, **dict.fromkeys(jobs, True)}


@pytest.mark.parametrize(
    "path",
    [
        "packages/step_sdk/src/hegemony_step_sdk/__init__.py",
        "tests/integration/external/live.py",
        ".github/workflows/integration-external.yml",
        "scripts/integration_scope_external.py",
        "uv.lock",
        "pyproject.toml",
    ],
)
def test_a_shared_change_runs_every_job(path: str):
    assert scope(["README.md", path]) == ALL


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "tests/test_http_request.py",
        "plugins/steps_netcli/src/hegemony_steps_netcli/execute.py",
        # Jira and ServiceNow run in their own nightly workflow, never on a pull request.
        "plugins/steps_jira/src/hegemony_steps_jira/create.py",
        "tests/integration/external/test_ext_servicenow_integration.py",
        ".github/workflows/integration-external-saas.yml",
        # Only the root pyproject.toml is shared; a plugin's belongs to the plugin.
        "plugins/steps_general/pyproject.toml",
    ],
)
def test_anything_else_runs_nothing(path: str):
    assert scope([path]) == NONE


def test_two_steps_run_both():
    paths = ["plugins/steps_git/x.py", "plugins/steps_secret/y.py"]
    assert scope(paths) == {**NONE, "git": True, "secret": True}


def test_main_prints_github_output_lines(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("plugins/steps_secret/a.py\n\n"))
    assert main([]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "http=false",
        "git=false",
        "secret=true",
        "netbox=false",
        "glpi=false",
    ]


def test_all_runs_every_job_and_anything_else_is_a_usage_error(capsys):
    assert main(["--all"]) == 0
    assert capsys.readouterr().out.splitlines() == [f"{job}=true" for job in JOBS]
    assert main(["--bogus"]) == 2


def test_every_path_the_scope_names_exists():
    """A renamed file would silently stop starting its job."""
    for prefix in [p for prefixes in JOBS.values() for p in prefixes] + list(SHARED):
        assert (ROOT / prefix).exists(), prefix


def test_the_workflow_runs_exactly_the_scopes_jobs():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    jobs = workflow["jobs"]
    assert set(jobs["changes"]["outputs"]) == set(JOBS) | {"netbox-versions"}
    docker_jobs = {entry["job"] for entry in jobs["docker"]["strategy"]["matrix"]["include"]}
    assert docker_jobs | {"netbox"} == set(JOBS)
    assert "needs.changes.outputs.netbox" in jobs["netbox"]["if"]
