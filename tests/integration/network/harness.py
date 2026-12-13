# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What the network-step integration tests share: the lab and a small test host.

``scripts/run_device_integration.py`` starts the lab containers and describes
them in ``HEGEMONY_IT_*`` variables; :class:`Netlab` and :class:`NetconfLab`
read them. Without them the test modules skip, so a plain ``pytest`` run needs
no Docker.

The host side is kept as small as the handlers allow. ``services.connect``
builds the real transport wheel (netmiko, scrapli or asyncssh) for the lab's
SSH port, ``open_shell`` and ``open_netconf`` open real asyncssh sessions as the
worker does, and the host-key verifier is the in-memory one of
``tests/ssh_fakes.py``. Everything the handler sends crosses a real SSH
connection to a real server.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import subprocess
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, cast

import asyncssh

from hegemony_probe_net import ALL_PROBES
from hegemony_step_sdk import (
    DeviceConnectionSpec,
    FileDownload,
    HandlerContext,
    HandlerServices,
    ShellResult,
)
from tests.ssh_fakes import FakeVerifier, checks_off


def _env(name: str) -> str:
    return os.environ.get(f"HEGEMONY_IT_{name}", "")


def _port(name: str) -> int:
    value = _env(name)
    return int(value) if value else 0


@dataclass(frozen=True)
class Netlab:
    """The router-and-server container (tests/integration/network/netlab)."""

    container: str = field(default_factory=lambda: _env("NETLAB_CONTAINER"))
    host: str = field(default_factory=lambda: _env("NETLAB_HOST") or "127.0.0.1")
    #: The container's own address on its Docker network (real ports, DNS on 53).
    address: str = field(default_factory=lambda: _env("NETLAB_ADDRESS"))
    ssh_port: int = field(default_factory=lambda: _port("NETLAB_SSH_PORT"))
    snmp_port: int = field(default_factory=lambda: _port("NETLAB_SNMP_PORT"))
    socks_port: int = field(default_factory=lambda: _port("NETLAB_SOCKS_PORT"))
    http_port: int = field(default_factory=lambda: _port("NETLAB_HTTP_PORT"))
    tls_port: int = field(default_factory=lambda: _port("NETLAB_TLS_PORT"))
    cli_password: str = field(default_factory=lambda: _env("NETLAB_CLI_PASSWORD"))
    shell_password: str = field(default_factory=lambda: _env("NETLAB_SHELL_PASSWORD"))
    snmp_community: str = field(default_factory=lambda: _env("NETLAB_SNMP_COMMUNITY"))
    snmp_user: str = field(default_factory=lambda: _env("NETLAB_SNMP_USER"))
    snmp_auth_key: str = field(default_factory=lambda: _env("NETLAB_SNMP_AUTH_KEY"))
    snmp_priv_key: str = field(default_factory=lambda: _env("NETLAB_SNMP_PRIV_KEY"))
    #: The CA that signed the TLS server's certificate, and that certificate.
    ca_file: str = field(default_factory=lambda: _env("NETLAB_CA"))
    cert_file: str = field(default_factory=lambda: _env("NETLAB_CERT"))

    #: The CLI user logs in to FRRouting's vtysh; the shell user to bash.
    cli_user = "admin"
    shell_user = "ops"
    #: The name the run gives the container (``--hostname``), so vtysh's too.
    hostname = "netlab"

    @property
    def available(self) -> bool:
        return bool(self.container and self.ssh_port and self.cli_password)

    def exec(self, *command: str, check: bool = True) -> str:
        """Run ``command`` in the lab container and return its stdout."""
        result = subprocess.run(
            ["docker", "exec", self.container, *command],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if check and result.returncode != 0:
            shown = " ".join(command)[:200]
            raise AssertionError(
                f"{shown} failed in {self.container} ({result.returncode}): "
                f"{(result.stderr or result.stdout)[-500:]}"
            )
        return result.stdout

    def vtysh(self, *lines: str) -> str:
        """Run vtysh commands in the container, in order, as the router's console would."""
        return self.exec("vtysh", "-c", "\n".join(lines))

    def running_config(self) -> str:
        return self.vtysh("show running-config")

    def host_keys(self) -> set[str]:
        """``<type> <base64>`` of each SSH host key the container's sshd serves."""
        listing = self.exec("sh", "-c", "cat /etc/ssh/ssh_host_*_key.pub")
        return {" ".join(line.split()[:2]) for line in listing.splitlines() if line.strip()}


@dataclass(frozen=True)
class NetconfLab:
    """The netopeer2 NETCONF server container."""

    container: str = field(default_factory=lambda: _env("NETCONF_CONTAINER"))
    host: str = field(default_factory=lambda: _env("NETCONF_HOST") or "127.0.0.1")
    port: int = field(default_factory=lambda: _port("NETCONF_PORT"))
    username: str = field(default_factory=lambda: _env("NETCONF_USERNAME"))
    password: str = field(default_factory=lambda: _env("NETCONF_PASSWORD"))

    @property
    def available(self) -> bool:
        return bool(self.container and self.port and self.username)

    def exec(self, *command: str) -> str:
        result = subprocess.run(
            ["docker", "exec", self.container, *command],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise AssertionError(f"{command} failed in {self.container}: {result.stderr[-500:]}")
        return result.stdout

    def load(self, datastore: str, module: str, xml: str) -> None:
        """Replace ``module``'s data in ``datastore`` with ``xml``, behind NETCONF's back."""
        result = subprocess.run(
            [
                "docker", "exec", "-i", self.container, "sysrepocfg", "--import",
                f"--datastore={datastore}", f"--module={module}", "--format=xml",
            ],
            input=xml,
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )  # fmt: skip
        if result.returncode != 0:
            raise AssertionError(f"sysrepocfg --import failed: {result.stderr[-500:]}")

    def datastore(self, datastore: str, module: str) -> str:
        """One module's data in ``datastore`` as XML, read with sysrepo's own tool."""
        return self.exec("sysrepocfg", "--export", f"--datastore={datastore}", f"--module={module}")


def marker(prefix: str = "it") -> str:
    """A value no earlier test wrote: each test reads back its own change."""
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def device(name: str = "netlab", *, platform: str = "ios-xe", host: str = "") -> dict[str, Any]:
    return {
        "id": f"dev-{name}",
        "name": name,
        "mgmt_host": host or "127.0.0.1",
        "platform": platform,
    }


@dataclass
class Recorded:
    """What a step emitted while it ran: progress messages and output chunks."""

    progress: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def log(self) -> str:
        return "".join(message for message, _ in self.progress)


def context(
    config: dict[str, Any],
    services: Any,
    *,
    devices: list[dict[str, Any]] | None = None,
    ips: list[str] | None = None,
    recorded: Recorded | None = None,
    run_id: str | None = None,
    step_run_id: str | None = None,
    step_id: str = "step-it",
    timeout_seconds: int = 300,
    shared_workspace: bool = False,
) -> HandlerContext:
    """The context the worker builds for one step run.

    Steps of one run share ``run_id``; each step run has its own ``step_run_id``.
    """
    recorded = recorded if recorded is not None else Recorded()

    async def _emit(message: str, device_id: Any, attrs: dict[str, Any]) -> bool:
        recorded.progress.append((message, attrs))
        return True

    run = uuid.uuid4().hex[:12]
    return HandlerContext(
        run_id=run_id or f"run-{run}",
        flow_id="flow-it",
        step_run_id=step_run_id or f"sr-{run}",
        step_id=step_id,
        config=config,
        target_roles=["primary"] if devices else [],
        target_devices_by_role={"primary": devices} if devices else {},
        step_target_ips=ips or [],
        timeout_seconds=timeout_seconds,
        shared_workspace=shared_workspace,
        services=cast(HandlerServices, services),
        _emit_progress=_emit,
    )


class EgressAllowed:
    """The egress gate of a flow without an egress policy: everything may go out."""

    def __init__(self) -> None:
        self.egress: list[tuple[str, Any, Any, str]] = []

    async def enforce_egress(self, host, port=None, *, proto=None, kind="connection"):
        self.egress.append((host, port, proto, kind))


class SecretRefs:
    """Resolves ``vault://it/<name>`` references from a fixed table."""

    def __init__(self, secrets: dict[str, str]) -> None:
        self.secrets = secrets
        self.resolved: list[str] = []

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        if ref is None:
            return None
        self.resolved.append(source)
        for name, value in self.secrets.items():
            if f"vault://it/{name}" in ref:
                return value
        return ref


class ProbeServices(EgressAllowed, SecretRefs):
    """``run_probe`` through the probe wheel's registry, as the worker runs checks."""

    def __init__(self, secrets: dict[str, str] | None = None) -> None:
        EgressAllowed.__init__(self)
        SecretRefs.__init__(self, secrets or {})
        self.probes = {probe.probe_id: probe() for probe in ALL_PROBES}
        self.probed: list[tuple[str, str, dict[str, Any]]] = []

    async def run_probe(self, check_type: str, address: str, options: dict[str, Any]) -> Any:
        self.probed.append((check_type, address, dict(options)))
        return await self.probes[check_type].execute(address, options)

    async def trusted_ca_certificates(self) -> str:
        return ""


class CliServices(EgressAllowed):
    """``services.connect``: a real transport wheel aimed at the lab's SSH port.

    ``transport_class`` is the wheel's transport (netmiko's ``SSHTransport``,
    ``ScrapliTransport`` or ``AsyncSSHTransport``); the device dict decides the
    platform as on the platform. ``verifier`` is the host's host-key verifier.
    """

    def __init__(
        self,
        transport_class: type,
        *,
        port: int,
        username: str,
        password: str,
        verifier: FakeVerifier | None = None,
    ) -> None:
        super().__init__()
        self.transport_class = transport_class
        self.port = port
        self.username = username
        self.password = password
        self.verifier = verifier if verifier is not None else checks_off()
        self.connects = 0

    def connect(
        self,
        device: dict[str, Any],
        *,
        platform: str | None = None,
        connect_timeout: float | None = None,
        command_timeout: float | None = None,
        step_run_id: str | None = None,
        **_: Any,
    ) -> Any:
        self.connects += 1
        spec = DeviceConnectionSpec(
            host=device["mgmt_host"],
            port=self.port,
            username=self.username,
            password=self.password,
            platform=platform or device.get("platform") or "ios-xe",
            connect_timeout=connect_timeout or 15.0,
            command_timeout=command_timeout or 30.0,
        )
        return self.transport_class(spec, step_run_id=step_run_id, host_key_verifier=self.verifier)


class AsyncsshShell:
    """``ShellTransport`` over an asyncssh exec channel, as the worker's open_shell is."""

    def __init__(self, connection: asyncssh.SSHClientConnection) -> None:
        self._connection = connection

    async def run(self, command: str, *, timeout: float | None = None) -> ShellResult:
        completed = await asyncio.wait_for(self._connection.run(command, check=False), timeout)
        exit_code = completed.exit_status if completed.exit_status is not None else -1
        stdout = completed.stdout if isinstance(completed.stdout, str) else ""
        stderr = completed.stderr if isinstance(completed.stderr, str) else ""
        return ShellResult(command=command, exit_code=exit_code, stdout=stdout, stderr=stderr)

    async def close(self) -> None:
        self._connection.close()
        with contextlib.suppress(Exception):
            await self._connection.wait_closed()


async def _ssh_connect(
    host: str, port: int, username: str, password: str, timeout: float | None
) -> asyncssh.SSHClientConnection:
    # known_hosts=None: the tests of host-key policy go through the transports;
    # these sessions only serve the handlers that sit on top of them.
    return await asyncssh.connect(
        host,
        port=port,
        username=username,
        password=password,
        known_hosts=None,
        connect_timeout=timeout or 15.0,
        client_keys=None,
        agent_path=None,
    )


class ShellServices(EgressAllowed):
    """``open_shell`` and ``open_file_download`` for the shell steps.

    A file "in the repository" is a file the lab's HTTP server serves from
    /srv/www: :meth:`publish` puts it there, and the download link points at
    it as the container itself reaches it (127.0.0.1:8080).
    """

    def __init__(self, lab: Netlab) -> None:
        super().__init__()
        self.lab = lab
        self.shells = 0
        self.files: dict[str, tuple[str, bytes]] = {}

    async def open_shell(self, device: dict[str, Any], **kwargs: Any) -> AsyncsshShell:
        self.shells += 1
        connection = await _ssh_connect(
            device["mgmt_host"],
            self.lab.ssh_port,
            self.lab.shell_user,
            self.lab.shell_password,
            kwargs.get("connect_timeout"),
        )
        return AsyncsshShell(connection)

    def publish(self, filename: str, content: bytes) -> str:
        """Serve ``content`` from the lab's HTTP server; returns the file id."""
        file_id = str(uuid.uuid4())
        path = f"/srv/www/{file_id}"
        subprocess.run(
            ["docker", "exec", "-i", self.lab.container, "sh", "-c", f"cat > {path}"],
            input=content,
            check=True,
            timeout=30,
        )
        self.files[file_id] = (filename, content)
        return file_id

    @contextlib.asynccontextmanager
    async def open_file_download(
        self,
        file_id: str | None = None,
        *,
        repository: str | None = None,
        path: str | None = None,
        ttl_seconds: int = 600,
    ) -> AsyncIterator[FileDownload]:
        assert file_id in self.files, f"unknown file {file_id}"
        filename, content = self.files[file_id]
        url = f"http://127.0.0.1:8080/{file_id}"
        yield FileDownload(
            file_id=file_id,
            filename=filename,
            size_bytes=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            md5=hashlib.md5(content, usedforsecurity=False).hexdigest(),
            url=url,
            worker_url=url,
            expires_at="2099-01-01T00:00:00+00:00",
        )


class AsyncsshNetconfChannel:
    """``NetconfChannel`` over an asyncssh ``netconf`` subsystem, as the worker's is."""

    def __init__(self, connection: asyncssh.SSHClientConnection, process: Any) -> None:
        self._connection = connection
        self._process = process
        self.disconnect_reason = ""

    async def write(self, data: bytes) -> None:
        self._process.stdin.write(data)
        await self._process.stdin.drain()

    async def read(self, max_bytes: int = 65536) -> bytes:
        try:
            return await self._process.stdout.read(max_bytes)
        except (asyncssh.Error, ConnectionError, EOFError) as exc:
            self.disconnect_reason = str(exc) or type(exc).__name__
            return b""

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            self._process.close()
        self._connection.close()
        with contextlib.suppress(Exception):
            await self._connection.wait_closed()


class NetconfServices(EgressAllowed):
    """``open_netconf`` to the netopeer2 container; counts the sessions opened."""

    def __init__(self, lab: NetconfLab) -> None:
        super().__init__()
        self.lab = lab
        self.sessions = 0
        self.attachments: list[dict[str, Any]] = []
        self.step_outputs: dict[str, Any] = {}

    async def open_netconf(
        self, device: dict[str, Any], *, port: int = 830, connect_timeout=None, **_: Any
    ) -> AsyncsshNetconfChannel:
        self.sessions += 1
        connection = await _ssh_connect(
            self.lab.host, self.lab.port, self.lab.username, self.lab.password, connect_timeout
        )
        process = await connection.create_process(
            subsystem="netconf", encoding=None, stderr=asyncssh.DEVNULL
        )
        return AsyncsshNetconfChannel(connection, process)

    async def fetch_run_step_outputs(self, run_id: str) -> dict:
        return self.step_outputs

    async def fetch_run_attachments(self, run_id: str) -> list[dict]:
        return self.attachments
