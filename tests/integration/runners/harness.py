# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The test host of the runner steps' integration tests.

``scripts/run_device_integration.py runners`` starts the network suite's
``netlab`` container on a Docker network made for the run and describes both in
``HEGEMONY_IT_*`` variables. :class:`RunnerServices` hands the steps this
host's Docker daemon as the sandbox daemon (``container_runtime``), with that
network as the step containers' network, so they reach the lab by its name, and
a shared-workspace directory under the test's temporary folder (a bind mount,
as a worker without a shared-workspace volume uses). Attachments, step outputs
and device credentials come from plain dictionaries the tests fill in.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from hegemony_step_sdk import ContainerRuntime, DeviceCredentials
from tests.integration.network.harness import EgressAllowed, Netlab, SecretRefs


def _env(name: str) -> str:
    return os.environ.get(f"HEGEMONY_IT_{name}", "")


#: The Docker network the lab and the step containers share, and the lab's name on it.
DOCKER_NETWORK = _env("DOCKER_NETWORK")
NETLAB_ALIAS = _env("NETLAB_ALIAS") or "netlab"
#: The daemon the steps run their containers on (this host's).
DOCKER_HOST = _env("DOCKER_HOST") or os.environ.get("DOCKER_HOST", "")
#: Runner images to test instead of the steps' defaults (empty: the defaults).
ANSIBLE_IMAGE = _env("ANSIBLE_IMAGE")
TOFU_IMAGE = _env("TOFU_IMAGE")


#: A small image the container.run tests run, pinned by digest: the published
#: git-runner (Alpine Linux with BusyBox, entrypoint /bin/sh, user ``git``). It
#: is on ghcr.io, so the tests do not hit Docker Hub's anonymous pull limit.
STEP_IMAGE = (
    "ghcr.io/hegemony-sh/git-runner:0.61"
    "@sha256:63d700a993936fad7428794e5870cfad20ddefcc9fb1b1bfa70fb93350433889"
)


def available(lab: Netlab) -> bool:
    return bool(lab.available and DOCKER_NETWORK and DOCKER_HOST)


class SharedWorkspaces:
    """A worker's shared-workspace root: one directory per run, bind-mounted.

    The directory is world-writable because the runner images run as a user of
    their own, and the files they leave there are removed through a container,
    since this host's user may not own them.
    """

    def __init__(self) -> None:
        self.root = tempfile.mkdtemp(prefix="hegemony-it-shared-")
        os.chmod(self.root, 0o777)

    def prepare(self, run_id: str) -> Path:
        """The run's directory, made writable for the step containers' users."""
        path = Path(self.root, run_id)
        path.mkdir(exist_ok=True)
        path.chmod(0o777)
        return path

    def read(self, path: Path) -> str:
        """A file a step container left, read as root through a container.

        The tf step's run script sets ``umask 077`` (state can hold secrets)
        and the runner images run as root, so this host's user may not read
        such a file directly.
        """
        relative = path.relative_to(self.root)
        return subprocess.run(
            ["docker", "run", "--rm", "--volume", f"{self.root}:/shared:ro", "--entrypoint",
             "cat", "--user", "0", STEP_IMAGE, f"/shared/{relative.as_posix()}"],
            check=True, capture_output=True, text=True, timeout=120,
        ).stdout  # fmt: skip

    def remove(self) -> None:
        subprocess.run(
            ["docker", "run", "--rm", "--volume", f"{self.root}:/shared", "--entrypoint", "sh",
             "--user", "0", STEP_IMAGE, "-c", "rm -rf /shared/* /shared/.[!.]*"],
            check=False, capture_output=True, timeout=120,
        )  # fmt: skip
        shutil.rmtree(self.root, ignore_errors=True)


class RunnerServices(EgressAllowed, SecretRefs):
    """The host side ``container.run``, ``ansible.playbook`` and ``tf.*`` use."""

    def __init__(
        self,
        workspaces: SharedWorkspaces,
        *,
        attachments: dict[str, str] | None = None,
        step_outputs: dict[str, Any] | None = None,
        credentials: DeviceCredentials | None = None,
        secrets: dict[str, str] | None = None,
    ) -> None:
        EgressAllowed.__init__(self)
        SecretRefs.__init__(self, secrets or {})
        self.workspaces = workspaces
        self.attachments = attachments or {}
        self.step_outputs = step_outputs or {}
        self.credentials = credentials or DeviceCredentials()
        self.uploaded: list[tuple[str, bytes]] = []

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=True,
            shared_workspace_root=self.workspaces.root,
            shared_workspace_volume="",
            docker_host=DOCKER_HOST,
            docker_network=DOCKER_NETWORK,
        )

    async def fetch_run_attachments(self, run_id: str) -> list[dict]:
        return [{"filename": name, "content": text} for name, text in self.attachments.items()]

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, Any]:
        return self.step_outputs

    async def fetch_run_artifacts(self, run_id: str) -> list[dict]:
        return []

    async def resolve_device_credentials(self, device: dict[str, Any]) -> DeviceCredentials:
        return self.credentials

    async def upload_binary_artifact(
        self, run_id: str, name: str, file_path: str, **kwargs: Any
    ) -> bool:
        self.uploaded.append((name, Path(file_path).read_bytes()))
        return True
