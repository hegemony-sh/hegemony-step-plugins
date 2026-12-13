# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A pull request runs the device and runner integration jobs it can affect."""

from __future__ import annotations

import io

import pytest

from scripts.device_integration_scope import SUITES, main, scope

NONE = dict.fromkeys(SUITES, False)


@pytest.mark.parametrize(
    ("path", "suite"),
    [
        ("plugins/steps_netcli/src/hegemony_steps_netcli/execute.py", "network"),
        ("plugins/steps_netconf/README.md", "network"),
        ("plugins/steps_napalm/src/hegemony_steps_napalm/config.py", "network"),
        ("transports/transport_napalm/src/hegemony_transport_napalm/transport.py", "network"),
        ("plugins/steps_shell/pyproject.toml", "network"),
        ("plugins/steps_probe/src/hegemony_steps_probe/x.py", "network"),
        ("probes/probe_net/src/hegemony_probe_net/snmp.py", "network"),
        ("transports/transport_scrapli/src/hegemony_transport_scrapli/transport.py", "network"),
        ("tests/integration/network/test_netconf_integration.py", "network"),
        ("tests/ssh_fakes.py", "network"),
        ("plugins/steps_container/src/hegemony_steps_container/run.py", "runners"),
        ("plugins/steps_ansible/src/hegemony_steps_ansible/playbook.py", "runners"),
        ("plugins/steps_tf/src/hegemony_steps_tf/apply.py", "runners"),
        ("tests/integration/runners/test_tf_integration.py", "runners"),
    ],
)
def test_a_plugin_change_runs_only_its_suite(path: str, suite: str):
    assert scope([path]) == {**NONE, suite: True}


def test_the_lab_image_serves_both_suites():
    # The netlab container is the network suite's device and the runner suite's host.
    assert scope(["tests/integration/network/netlab/Dockerfile"]) == {
        **NONE,
        "network": True,
        "runners": True,
    }


@pytest.mark.parametrize("image", ["ansible-runner", "opentofu-runner"])
def test_a_runner_image_change_builds_the_images(image: str):
    assert scope([f"images/{image}/Dockerfile"]) == {
        **NONE,
        "runners": True,
        "runner_images": True,
    }


@pytest.mark.parametrize(
    "path",
    [
        "packages/step_sdk/src/hegemony_step_sdk/services.py",
        "packages/transport_support/src/x.py",
        "tests/integration/network/harness.py",
        "scripts/run_device_integration.py",
        "scripts/device_integration_scope.py",
        ".github/workflows/integration-network.yml",
        ".github/workflows/integration-runners.yml",
        "uv.lock",
        "pyproject.toml",
    ],
)
def test_a_shared_change_runs_every_suite_but_builds_no_image(path: str):
    assert scope(["README.md", path]) == {**NONE, "network": True, "runners": True}


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "tests/test_netconf.py",
        "plugins/steps_jira/src/hegemony_steps_jira/x.py",
        "images/git-runner/Dockerfile",
        ".github/workflows/ci.yml",
        # Only the root pyproject.toml is shared; a plugin's belongs to the plugin.
        "plugins/steps_jira/pyproject.toml",
        # A name that merely starts like a suite's folder.
        "plugins/steps_netcli_extra/x.py",
    ],
)
def test_anything_else_runs_nothing(path: str):
    assert scope([path]) == NONE


def test_main_prints_github_output_lines(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("plugins/steps_tf/a.py\n\n"))
    assert main([]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "network=false",
        "runners=true",
        "runner_images=false",
    ]


def test_all_runs_everything(capsys):
    assert main(["--all"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "network=true",
        "runners=true",
        "runner_images=true",
    ]


def test_unknown_arguments_are_refused(capsys):
    assert main(["--bogus"]) == 2
