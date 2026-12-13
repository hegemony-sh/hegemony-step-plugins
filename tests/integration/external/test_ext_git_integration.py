# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``git.commit`` against a real Git server (Gitea, over HTTPS), with git in its runner image.

``scripts/run_integration_external.py git`` starts Gitea on a Docker network made
for the run, under the name ``gitea.it.test`` with a certificate the run's CA
signed, makes a user and a token, and sets the ``HEGEMONY_IT_GITEA_*`` variables.

Nothing of the step is stood in for: it stages its files and runs git through the
real container runner (``hegemony_steps_container.runner``) on this machine's
Docker daemon, in the git runner image (``HEGEMONY_IT_GIT_RUNNER_IMAGE``, or the
step's default), attached to the run's network the way the platform attaches a
step to its egress-policy network. The platform's side (the evidence of an earlier
step, the token behind a secret reference, the organization's trusted CAs) comes
from :class:`GitServices`. Every check reads the branch back through Gitea's API.
"""

from __future__ import annotations

import base64
import ssl
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from hegemony_step_sdk import ContainerRuntime
from hegemony_steps_git.commit import GitCommitHandler
from tests.integration.external.live import LiveServices, context, env, everything, needs, ref

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_GITEA_API",
        "HEGEMONY_IT_GITEA_CLONE_BASE",
        "HEGEMONY_IT_GITEA_NETWORK",
        "HEGEMONY_IT_GITEA_USER",
        "HEGEMONY_IT_GITEA_TOKEN",
        "HEGEMONY_IT_GITEA_CA",
        how="run scripts/run_integration_external.py git",
    ),
]

TOKEN_REF = ref("git/token")


def _artifact(device: str, command: str, text: str, **meta: Any) -> dict[str, Any]:
    """A capture of an earlier ``netcli.collect_evidence`` step, as the platform lists it."""
    return {
        "step_id": "collect",
        "name": f"{device}:{command}",
        "kind": "command_output",
        "created_at": "2026-11-20T10:00:00Z",
        "content_text": text,
        "content_json": {
            "device_id": f"id-{device}",
            "device_name": device,
            "command": command,
            **meta,
        },
    }


class GitServices(LiveServices):
    """The platform around the step: run artifacts, the sandbox daemon, the token, the CAs."""

    def __init__(self, artifacts: list[dict[str, Any]], token: str, trusted_cas: str) -> None:
        super().__init__({TOKEN_REF: token}, trusted_cas=trusted_cas)
        self.artifacts = artifacts

    async def fetch_run_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        return self.artifacts

    async def fetch_run_attachments(self, run_id: str) -> list[dict[str, Any]]:
        return []

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, dict[str, Any]]:
        return {}

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=False,
            shared_workspace_root="",
            shared_workspace_volume="",
            # The daemon the runner script started its services on.
            docker_host=env("HEGEMONY_IT_DOCKER_HOST") or "unix:///var/run/docker.sock",
            docker_network=env("HEGEMONY_IT_GITEA_NETWORK"),
        )


class Gitea:
    """Gitea's API as the test user: make repositories, read branches and files."""

    def __init__(self) -> None:
        self.user = env("HEGEMONY_IT_GITEA_USER")
        self.client = httpx.Client(
            base_url=env("HEGEMONY_IT_GITEA_API") + "/api/v1",
            headers={"Authorization": f"token {env('HEGEMONY_IT_GITEA_TOKEN')}"},
            verify=ssl.create_default_context(cafile=env("HEGEMONY_IT_GITEA_CA")),
            timeout=15,
            trust_env=False,
        )

    def create_repo(self, *, initialized: bool = True) -> str:
        name = f"backups-{uuid.uuid4().hex[:8]}"
        response = self.client.post(
            "/user/repos",
            json={"name": name, "auto_init": initialized, "default_branch": "main"},
        )
        response.raise_for_status()
        return name

    def head(self, repo: str, branch: str) -> str | None:
        # Gitea indexes a push into an empty repository after answering it, and its
        # branch API answers 500 until then.
        for _ in range(20):
            response = self.client.get(f"/repos/{self.user}/{repo}/branches/{branch}")
            if response.status_code < 500:
                break
            time.sleep(0.5)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()["commit"]["id"]

    def files(self, repo: str, branch: str) -> list[str]:
        # By commit: a branch name with a slash does not fit this route.
        response = self.client.get(
            f"/repos/{self.user}/{repo}/git/trees/{self.head(repo, branch)}",
            params={"recursive": "true"},
        )
        response.raise_for_status()
        return sorted(e["path"] for e in response.json()["tree"] if e["type"] == "blob")

    def read(self, repo: str, branch: str, path: str) -> str:
        response = self.client.get(
            f"/repos/{self.user}/{repo}/contents/{path}", params={"ref": branch}
        )
        response.raise_for_status()
        return base64.b64decode(response.json()["content"]).decode()

    def message(self, repo: str, sha: str) -> str:
        response = self.client.get(f"/repos/{self.user}/{repo}/git/commits/{sha}")
        response.raise_for_status()
        return response.json()["commit"]["message"]


@pytest.fixture(scope="module")
def gitea():
    api = Gitea()
    yield api
    api.client.close()


@pytest.fixture(scope="module")
def ca_pem() -> str:
    return Path(env("HEGEMONY_IT_GITEA_CA")).read_text()


def _config(repo: str, **extra: Any) -> dict[str, Any]:
    config = {
        "repository_url": f"{env('HEGEMONY_IT_GITEA_CLONE_BASE')}/{env('HEGEMONY_IT_GITEA_USER')}/{repo}.git",
        "source_step": "collect",
        "username": env("HEGEMONY_IT_GITEA_USER"),
        "password": TOKEN_REF,
        "path_template": "configs/{device}.cfg",
        "trusted_cas": True,
        "author_name": "Hegemony IT",
        "author_email": "it@example.com",
        **extra,
    }
    runner = env("HEGEMONY_IT_GIT_RUNNER_IMAGE")
    if runner and "image" not in extra:
        config["image"] = runner
    return config


async def _commit(
    config: dict[str, Any],
    artifacts: list[dict[str, Any]],
    ca_pem: str,
    *,
    token: str | None = None,
    trusted_cas: str | None = None,
):
    services = GitServices(
        artifacts,
        env("HEGEMONY_IT_GITEA_TOKEN") if token is None else token,
        ca_pem if trusted_cas is None else trusted_cas,
    )
    result = await GitCommitHandler().execute(context(config, services, step_id="git"))
    return result


async def test_commits_changed_files_only_and_nothing_when_nothing_changed(gitea, ca_pem):
    repo = gitea.create_repo()
    seeded = gitea.head(repo, "main")
    captures = [
        _artifact("r1", "show running-config", "hostname r1\n"),
        _artifact("core/sw 2", "show running-config", "hostname sw2\n"),
    ]

    first = await _commit(_config(repo, commit_message="backup one"), captures, ca_pem)
    assert first.success, first.error
    head = gitea.head(repo, "main")
    assert head != seeded
    assert first.output["changed"] is True
    assert first.output["commit"] == head
    assert sorted(first.output["changed_files"]) == ["configs/core_sw_2.cfg", "configs/r1.cfg"]
    # The step adds its files and keeps the rest of the branch.
    assert gitea.files(repo, "main") == ["README.md", "configs/core_sw_2.cfg", "configs/r1.cfg"]
    assert gitea.read(repo, "main", "configs/r1.cfg") == "hostname r1\n"
    assert gitea.message(repo, head).strip() == "backup one"
    assert env("HEGEMONY_IT_GITEA_TOKEN") not in everything(first)

    again = await _commit(_config(repo), captures, ca_pem)
    assert again.success, again.error
    assert again.output["changed"] is False
    assert again.output["commit"] == head
    assert gitea.head(repo, "main") == head

    captures[0] = _artifact("r1", "show running-config", "hostname r1\nntp server 192.0.2.1\n")
    third = await _commit(_config(repo), captures, ca_pem)
    assert third.success, third.error
    assert third.output["changed_files"] == ["configs/r1.cfg"]
    assert gitea.read(repo, "main", "configs/r1.cfg") == "hostname r1\nntp server 192.0.2.1\n"
    assert gitea.head(repo, "main") == third.output["commit"] != head


async def test_a_missing_branch_fails_unless_the_step_may_create_it(gitea, ca_pem):
    repo = gitea.create_repo()
    captures = [_artifact("r1", "show version", "Version 17.9\n")]
    refused = await _commit(_config(repo, branch="backups/routers"), captures, ca_pem)
    assert not refused.success
    assert "does not exist" in (refused.error or "")
    assert gitea.head(repo, "backups/routers") is None

    created = await _commit(
        _config(repo, branch="backups/routers", create_branch=True), captures, ca_pem
    )
    assert created.success, created.error
    assert gitea.head(repo, "backups/routers") == created.output["commit"]
    # A new branch starts empty: only the step's file.
    assert gitea.files(repo, "backups/routers") == ["configs/r1.cfg"]


async def test_the_first_backup_into_an_empty_repository(gitea, ca_pem):
    repo = gitea.create_repo(initialized=False)
    captures = [_artifact("r1", "show running-config", "hostname r1\n")]
    result = await _commit(_config(repo, create_branch=True), captures, ca_pem)
    assert result.success, result.error
    assert gitea.files(repo, "main") == ["configs/r1.cfg"]


async def test_a_refused_login_commits_nothing(gitea, ca_pem):
    repo = gitea.create_repo()
    head = gitea.head(repo, "main")
    captures = [_artifact("r1", "show running-config", "hostname r1\n")]
    result = await _commit(_config(repo), captures, ca_pem, token="not-the-token-0000")
    assert not result.success
    assert "not-the-token-0000" not in everything(result)
    assert gitea.head(repo, "main") == head


async def test_a_server_the_step_does_not_trust_is_refused(gitea, ca_pem):
    repo = gitea.create_repo()
    head = gitea.head(repo, "main")
    captures = [_artifact("r1", "show running-config", "hostname r1\n")]
    # Trust the organization's CAs is off: git trusts the public CAs only.
    result = await _commit(_config(repo, trusted_cas=False), captures, ca_pem)
    assert not result.success
    assert "certificate" in (result.error or "").lower()
    assert gitea.head(repo, "main") == head
