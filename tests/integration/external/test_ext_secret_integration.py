# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``secret.write`` against a real OpenBao or Vault dev server.

``scripts/run_integration_external.py openbao`` (or ``vault``) starts the server and
sets ``HEGEMONY_IT_VAULT_ADDR`` and ``HEGEMONY_IT_VAULT_TOKEN``.

The step never talks to a secret backend itself: it calls the platform's secret
store services (``read_secret``, ``write_secret``, ``delete_secret``) and its
resolver. :class:`VaultStore` stands in for the platform and keeps each secret
where the platform keeps it on its default backend: the KV v2 engine at
``secret/``, under ``orgs/<organization>/secrets/<path>``, replaced by deleting
every version and writing the new one (apps/api/services/step_secrets.py in the
platform). Every check reads the server directly, not through the step.
"""

from __future__ import annotations

import base64
import os
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from hegemony_step_sdk import ContainerRuntime, SecretWriteResult
from hegemony_steps_secret.write import WriteSecretHandler
from tests.integration.external.live import context, env, everything, needs

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_VAULT_ADDR",
        "HEGEMONY_IT_VAULT_TOKEN",
        how="run scripts/run_integration_external.py openbao (or vault)",
    ),
]

ORG_ROOT = "orgs/acme/secrets"
SCHEME = "vault"
CERT = (
    "-----BEGIN CERTIFICATE-----\nMIIBitTESTcertificateBODY0001\nMIIBitTESTcertificateBODY0002\n"
    "-----END CERTIFICATE-----\n"
)
KEY = "-----BEGIN TEST KEY-----\nMIIEitTESTkeyBODY0003\n-----END TEST KEY-----\n"


class Vault:
    """The server's KV v2 engine at ``secret/``, read and written over its HTTP API."""

    def __init__(self) -> None:
        self.client = httpx.Client(
            base_url=env("HEGEMONY_IT_VAULT_ADDR"),
            headers={"X-Vault-Token": env("HEGEMONY_IT_VAULT_TOKEN")},
            timeout=10,
            trust_env=False,
        )

    def read(self, folder: str) -> dict[str, str] | None:
        response = self.client.get(f"/v1/secret/data/{folder}")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()["data"]["data"]

    def write(self, folder: str, values: dict[str, str]) -> None:
        self.client.post(f"/v1/secret/data/{folder}", json={"data": values}).raise_for_status()

    def delete(self, folder: str) -> None:
        """Delete the secret with every version, as the platform does."""
        self.client.delete(f"/v1/secret/metadata/{folder}").raise_for_status()

    def delete_tree(self, folder: str) -> None:
        """Delete every secret under ``folder``: LIST names a sub-folder, not its secrets."""
        listed = self.client.request("LIST", f"/v1/secret/metadata/{folder}")
        if listed.status_code != 200:
            return
        for key in listed.json()["data"]["keys"]:
            if key.endswith("/"):
                self.delete_tree(f"{folder}/{key.rstrip('/')}")
            else:
                self.delete(f"{folder}/{key}")

    def versions(self, folder: str) -> int:
        response = self.client.get(f"/v1/secret/metadata/{folder}")
        response.raise_for_status()
        return len(response.json()["data"]["versions"])


class VaultStore:
    """The platform's secret store services for one organization, on a real server."""

    def __init__(self, vault: Vault, shared_root: Path) -> None:
        self.vault = vault
        self.shared_root = shared_root
        self.calls: list[tuple[str, str]] = []

    @staticmethod
    def folder(path: str) -> str:
        return f"{ORG_ROOT}/{path}"

    async def read_secret(self, path: str) -> dict[str, str] | None:
        self.calls.append(("read", path))
        return self.vault.read(self.folder(path))

    async def write_secret(
        self, path: str, values: dict[str, str], *, merge: bool = False
    ) -> SecretWriteResult:
        self.calls.append(("write", path))
        folder = self.folder(path)
        previous = self.vault.read(folder)
        final = {**(previous or {}), **values} if merge else dict(values)
        # Delete every version, then write: no earlier value stays in the history.
        self.vault.delete(folder)
        self.vault.write(folder, final)
        return SecretWriteResult(
            path=path,
            reference=f"{SCHEME}://{folder}",
            keys=tuple(sorted(final)),
            created=previous is None,
        )

    async def delete_secret(self, path: str) -> bool:
        self.calls.append(("delete", path))
        folder = self.folder(path)
        existed = self.vault.read(folder) is not None
        self.vault.delete(folder)
        return existed

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        """``{{ secret('vault://<folder>/<key>') }}`` or the bare reference: the key's value."""
        text = (ref or "").strip()
        if text.startswith("{{ secret('") and text.endswith("') }}"):
            text = text[len("{{ secret('") : -len("') }}")]
        prefix = f"{SCHEME}://"
        if not text.startswith(prefix):
            return ""
        folder, _, key = text[len(prefix) :].rpartition("/")
        return (self.vault.read(folder) or {}).get(key, "")

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=True,
            shared_workspace_root=str(self.shared_root),
            shared_workspace_volume="hegemony-shared",
            # The daemon the runner script started its services on.
            docker_host=env("HEGEMONY_IT_DOCKER_HOST") or "unix:///var/run/docker.sock",
        )


@pytest.fixture
def vault():
    server = Vault()
    yield server
    server.client.close()


@pytest.fixture
def prefix(vault):
    """A path prefix of the test's own; every secret under it is removed afterwards."""
    name = f"it-{uuid.uuid4().hex[:10]}"
    yield name
    vault.delete_tree(f"{ORG_ROOT}/{name}")


@pytest.fixture
def run_id() -> str:
    return f"it-run-{uuid.uuid4().hex[:8]}"


@pytest.fixture
def store(vault, tmp_path, run_id) -> VaultStore:
    (tmp_path / run_id).mkdir()
    return VaultStore(vault, tmp_path)


async def _write(store: VaultStore, run_id: str, config: dict[str, Any], **extra: Any):
    ctx = context(config, store, run_id=run_id, shared_workspace=True, **extra)
    result = await WriteSecretHandler().execute(ctx)
    return result


async def test_values_and_references_are_stored_and_replace_the_keys_there(
    store, vault, prefix, run_id
):
    vault.write(f"{ORG_ROOT}/{prefix}/db", {"password": "it-db-password-9a1"})
    path = f"{prefix}/app"
    first = await _write(
        store,
        run_id,
        {
            "path": path,
            "values": {
                "user": "netops",
                "password": f"vault://{ORG_ROOT}/{prefix}/db/password",
                "old": "goes-away",
            },
        },
    )
    assert first.success, first.error
    assert vault.read(f"{ORG_ROOT}/{path}") == {
        "user": "netops",
        "password": "it-db-password-9a1",
        "old": "goes-away",
    }
    assert first.output["created"] is True
    assert first.output["reference"] == f"vault://{ORG_ROOT}/{path}"
    assert first.output["keys"] == ["old", "password", "user"]
    assert "it-db-password-9a1" not in everything(first)

    second = await _write(store, run_id, {"path": path, "values": {"user": "netops2"}})
    assert second.success, second.error
    # Keep other keys is off: the secret holds exactly what the step wrote.
    assert vault.read(f"{ORG_ROOT}/{path}") == {"user": "netops2"}
    assert second.output["created"] is False
    # Replaced without leaving the earlier value in the engine's history.
    assert vault.versions(f"{ORG_ROOT}/{path}") == 1

    # A later step reads a key through the reference the step put in its output.
    read_back = await store.resolve_secret_ref(
        "{{ secret('" + second.output["reference"] + "/user') }}", source="test"
    )
    assert read_back == "netops2"


async def test_merge_keeps_the_keys_the_step_does_not_write(store, vault, prefix, run_id):
    path = f"{prefix}/merged"
    vault.write(f"{ORG_ROOT}/{path}", {"kept": "1", "replaced": "old"})
    result = await _write(
        store, run_id, {"path": path, "values": {"replaced": "new"}, "merge": True}
    )
    assert result.success, result.error
    assert vault.read(f"{ORG_ROOT}/{path}") == {"kept": "1", "replaced": "new"}
    assert result.output["keys"] == ["kept", "replaced"]


async def test_files_from_the_workspace_are_stored_and_their_copies_removed(
    store, vault, prefix, run_id, tmp_path
):
    out = tmp_path / run_id / "out"
    out.mkdir()
    (out / "cert.pem").write_text(CERT)
    (out / "key.pem").write_text(KEY)
    path = f"{prefix}/certs/web"
    result = await _write(
        store,
        run_id,
        {"path": path, "files": {"cert": "/shared/out/cert.pem", "key": "out/key.pem"}},
    )
    assert result.success, result.error
    stored = vault.read(f"{ORG_ROOT}/{path}")
    assert stored is not None
    assert base64.b64decode(stored["cert"]).decode() == CERT
    assert base64.b64decode(stored["key"]).decode() == KEY
    assert os.listdir(out) == []
    # Line by line: everything() is JSON, which escapes the files' newlines.
    shown = everything(result)
    assert not [line for line in (CERT + KEY).splitlines() if line in shown]

    (out / "cert.pem").write_text(CERT)
    text = await _write(
        store,
        run_id,
        {"path": path, "files": {"cert": "out/cert.pem"}, "encoding": "text"},
    )
    assert text.success, text.error
    assert vault.read(f"{ORG_ROOT}/{path}") == {"cert": CERT}


async def test_keep_previous_copies_the_old_keys_once_even_when_run_again(
    store, vault, prefix, run_id
):
    path, previous = f"{prefix}/live", f"{prefix}/previous"
    vault.write(f"{ORG_ROOT}/{path}", {"token": "old-token"})
    config = {"path": path, "values": {"token": "new-token"}, "keep_previous_at": previous}

    first = await _write(store, run_id, config)
    assert first.success, first.error
    assert vault.read(f"{ORG_ROOT}/{path}") == {"token": "new-token"}
    assert vault.read(f"{ORG_ROOT}/{previous}") == {"token": "old-token"}
    assert first.output["previous_path"] == previous

    # A retry after a failure must not copy the new keys over the saved old ones.
    again = await _write(store, run_id, config, attempt=2)
    assert again.success, again.error
    assert vault.read(f"{ORG_ROOT}/{previous}") == {"token": "old-token"}


async def test_swap_exchanges_the_keys_of_two_secrets(store, vault, prefix, run_id):
    blue, green = f"{prefix}/blue", f"{prefix}/green"
    vault.write(f"{ORG_ROOT}/{blue}", {"cert": "blue-cert", "key": "blue-key"})
    vault.write(f"{ORG_ROOT}/{green}", {"cert": "green-cert"})
    result = await _write(store, run_id, {"operation": "swap", "path": blue, "swap_with": green})
    assert result.success, result.error
    assert vault.read(f"{ORG_ROOT}/{blue}") == {"cert": "green-cert"}
    assert vault.read(f"{ORG_ROOT}/{green}") == {"cert": "blue-cert", "key": "blue-key"}
    assert result.output["swapped_with"] == green


async def test_a_swap_with_a_missing_secret_changes_nothing(store, vault, prefix, run_id):
    blue = f"{prefix}/blue"
    vault.write(f"{ORG_ROOT}/{blue}", {"cert": "blue-cert"})
    result = await _write(
        store, run_id, {"operation": "swap", "path": blue, "swap_with": f"{prefix}/none"}
    )
    assert not result.success
    assert vault.read(f"{ORG_ROOT}/{blue}") == {"cert": "blue-cert"}
    assert vault.read(f"{ORG_ROOT}/{prefix}/none") is None


async def test_delete_removes_the_secret_and_a_missing_one_follows_missing_ok(
    store, vault, prefix, run_id
):
    path = f"{prefix}/gone"
    vault.write(f"{ORG_ROOT}/{path}", {"k": "v"})
    deleted = await _write(store, run_id, {"operation": "delete", "path": path})
    assert deleted.success, deleted.error
    assert deleted.output["deleted"] is True
    assert vault.read(f"{ORG_ROOT}/{path}") is None
    assert vault.client.get(f"/v1/secret/metadata/{ORG_ROOT}/{path}").status_code == 404

    absent = await _write(store, run_id, {"operation": "delete", "path": path})
    assert absent.success, absent.error
    assert absent.output["deleted"] is False

    strict = await _write(store, run_id, {"operation": "delete", "path": path, "missing_ok": False})
    assert not strict.success


async def test_a_reference_that_resolves_to_nothing_writes_nothing(store, vault, prefix, run_id):
    path = f"{prefix}/never"
    result = await _write(
        store,
        run_id,
        {"path": path, "values": {"a": "1", "b": f"vault://{ORG_ROOT}/{prefix}/missing/key"}},
    )
    assert not result.success
    assert vault.read(f"{ORG_ROOT}/{path}") is None
    assert ("write", path) not in store.calls
