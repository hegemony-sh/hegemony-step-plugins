# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Platform services injected into step handlers at execution time.

An out-of-tree handler never imports the platform's SSH transport, template
resolver, notification pipeline, or settings. Instead the host binds a
:class:`HandlerServices` implementation onto ``HandlerContext.services`` and the
handler calls these methods; device access, secret resolution, and internal-API
access stay inside the platform.

This mirrors ``hegemony_notification_sdk.NotificationServices``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from .probes import ProbeResult

if TYPE_CHECKING:
    import httpx

    from .transports import DeviceCredentials


class CommandResult(Protocol):
    """One executed device command (structurally satisfied by the host's SSHResult)."""

    command: str
    output: str
    exit_code: int
    error: str | None
    latency_ms: float


class Transport(Protocol):
    """Device I/O surface returned by :meth:`HandlerServices.connect`.

    Structurally satisfied by the host's SSH transport today; future transports
    (scrapli, netmiko variants) and platform drivers implement the same surface,
    so handlers never name a concrete transport class.
    """

    async def execute_command(self, command: str) -> CommandResult: ...

    async def execute_commands(self, commands: list[str]) -> Sequence[CommandResult]: ...

    async def execute_command_timing(
        self,
        command: str,
        *,
        read_timeout: float = 120.0,
        delay_factor: int = 2,
        expect: list[str] | None = None,
        answers: dict[str, str] | None = None,
        wait_for_patterns: list[str] | None = None,
    ) -> CommandResult: ...

    async def scp_put(
        self,
        *,
        local_path: str,
        dest_fs: str,
        dest_filename: str,
        overwrite: bool = False,
    ) -> dict: ...

    async def http_transfer(
        self,
        *,
        url: str,
        dest_fs: str,
        dest_filename: str,
        timeout_seconds: int = 3600,
    ) -> dict: ...


@dataclass(frozen=True, slots=True)
class ShellResult:
    """Result of one exec-channel command on a remote host."""

    command: str
    exit_code: int
    stdout: str
    stderr: str


class ShellTransport(Protocol):
    """Remote shell-execution surface returned by :meth:`HandlerServices.open_shell`.

    Exec-channel semantics (meaningful exit codes, separate stdout/stderr) —
    distinct from :class:`Transport`'s interactive network-CLI channel. SSH
    today; WinRM slots in behind the same surface (transport comes from
    ``device.access_config``, never from handler ids or config).

    A host may also set a ``remote_os`` string attribute: ``"windows"`` when
    commands run in cmd.exe on a Windows host (WinRM), so a handler composes
    its command lines for cmd.exe. It is optional, so it is not part of this
    protocol; handlers read it with ``getattr``, and a transport without it
    runs a POSIX login shell.
    """

    async def run(self, command: str, *, timeout: float | None = None) -> ShellResult:
        """Run one command on the remote host and capture its result."""

    async def close(self) -> None:
        """Close the underlying connection (idempotent)."""


#: The NETCONF over SSH port (RFC 6242, section 3).
DEFAULT_NETCONF_PORT = 830


class NetconfChannel(Protocol):
    """The byte stream of one NETCONF session, returned by :meth:`HandlerServices.open_netconf`.

    An SSH session to the device with the ``netconf`` subsystem started
    (RFC 6242). The channel carries bytes only: the handler speaks NETCONF
    itself (the hello exchange, message framing, RPCs), so the protocol is
    the step wheel's, and the host only opens the hardened SSH connection
    (egress policy, host-key trust, jump host, credentials).

    A host may also set a ``disconnect_reason`` string attribute (why the
    device ended the session, such as an SSH disconnect message); it is
    optional, so it is not part of this protocol, and handlers read it with
    ``getattr``.
    """

    async def write(self, data: bytes) -> None:
        """Send ``data`` to the device."""

    async def read(self, max_bytes: int = 65536) -> bytes:
        """Receive up to ``max_bytes``; ``b""`` once the device closed the session."""

    async def close(self) -> None:
        """Close the session and its SSH connection (idempotent)."""


#: The NAPALM getters a step may read, by name without the ``get_`` prefix.
#: Read-only, and none of them returns credentials: ``get_users`` (password
#: hashes and SSH keys) and ``get_snmp_information`` (community strings) are
#: left out on purpose, and getters that need arguments (``get_route_to``)
#: are not offered. A host refuses any other name, reads ``config`` with
#: NAPALM's own sanitizing (passwords, keys and community strings masked) and
#: drops credential fields such as ``authentication_key`` from every result.
NAPALM_GETTERS: frozenset[str] = frozenset(
    {
        "arp_table",
        "bgp_config",
        "bgp_neighbors",
        "bgp_neighbors_detail",
        "config",
        "environment",
        "facts",
        "interfaces",
        "interfaces_counters",
        "interfaces_ip",
        "ipv6_neighbors_table",
        "lldp_neighbors",
        "lldp_neighbors_detail",
        "mac_address_table",
        "network_instances",
        "ntp_peers",
        "ntp_servers",
        "ntp_stats",
        "optics",
        "vlans",
    }
)


class NapalmSession(Protocol):
    """One NAPALM driver session to a device, returned by :meth:`HandlerServices.open_napalm`.

    NAPALM gives the same data shape and the same configuration workflow
    (load a candidate, compare, commit or discard, roll back) on every
    platform it supports. The host opens the session over its hardened SSH
    connection (egress policy, host-key trust, jump host, credentials), so
    the step wheel never sees a credential. Every method runs the driver's
    blocking call off the event loop.

    ``driver`` names the NAPALM driver the host chose from the device's
    platform (``ios``, ``eos``, ``nxos_ssh``). A driver that cannot do an
    operation raises ``NotImplementedError`` with the reason.
    """

    driver: str

    async def get(self, getter: str) -> Any:
        """The result of one getter in :data:`NAPALM_GETTERS` (``facts`` calls ``get_facts``)."""

    async def load_config(self, config: str, *, replace: bool = False) -> None:
        """Load ``config`` as the candidate: merged into the running one, or replacing it."""

    async def compare_config(self) -> str:
        """The difference between the running configuration and the loaded candidate."""

    async def discard_config(self) -> None:
        """Drop the loaded candidate; the running configuration is unchanged."""

    async def commit_config(self, *, message: str = "", revert_in: int | None = None) -> None:
        """Make the candidate the running configuration.

        With ``revert_in`` seconds the device rolls the change back by itself
        unless :meth:`confirm_commit` is called in time.
        """

    async def has_pending_commit(self) -> bool:
        """Whether a commit made with ``revert_in`` still waits for its confirmation."""

    async def confirm_commit(self) -> None:
        """Confirm a commit made with ``revert_in``, so it stays."""

    async def cancel_pending_commit(self) -> None:
        """Undo a commit made with ``revert_in`` now, before its timer does.

        It only ever cancels that pending commit: when none is pending any
        more (the timer fired), it changes nothing. Unlike :meth:`rollback`,
        it never falls back to restoring a configuration saved at commit
        time, which can drop changes made before the commit.
        """

    async def rollback(self) -> None:
        """Return to the configuration before the last commit."""

    async def close(self) -> None:
        """Close the session and its SSH connection (idempotent)."""


@dataclass(frozen=True, slots=True)
class ImageCache:
    """The platform registry a step may keep copies of the images it pulls in.

    Served inside :class:`ContainerRuntime` when the platform runs its own
    registry. A step with ``cache_image`` on (the default) looks for a copy of
    its image under ``namespace`` first, then under each of ``read_namespaces``,
    and pulls from upstream only when none holds the image's current digest;
    the copy it then saves goes under ``namespace`` alone. The host writes the
    registry's login (a short-lived step token) into the step's Docker
    configuration (``ContainerRuntime.docker_config_dir``), so the daemon's
    pulls and the handler's pushes authenticate with it and the handler's own
    HTTP calls to ``api_url`` reuse it.
    """

    # Host name image references use for the platform registry, as the
    # sandbox daemon pulls from it (``registry.hegemony.internal``).
    registry: str
    # Base URL the handler reaches the registry's HTTP API at from the worker
    # (``http://registry.hegemony.internal``); scheme included, no path.
    api_url: str
    # Repository prefix the step reads first and writes its copies under
    # (``orgs/acme``). Copies live at ``<namespace>/<upstream host>/<repo>``.
    namespace: str
    # Read-only prefixes consulted after ``namespace``, in order (``global``).
    read_namespaces: tuple[str, ...] = ()


#: :attr:`ImageBuild.network` values: the network a build's ``RUN``
#: instructions get. ``default`` is the sandbox daemon's default network.
BUILD_NETWORK_DEFAULT = "default"
BUILD_NETWORK_NONE = "none"


@dataclass(frozen=True, slots=True)
class ImageBuild:
    """How a step that builds an image names it, where it may push it, and its build's network.

    Served inside :class:`ContainerRuntime` to handlers that declare
    ``builds_images`` (``container.build``). An image the step names without
    a registry host goes under ``<registry>/<namespace>/<name>:<tag>``. With
    ``push`` the platform runs its registry and granted the step push access
    to its organization's image names: the host writes the step's registry
    login (a short-lived token whose grant covers those names) into the step's
    Docker configuration (``ContainerRuntime.docker_config_dir``), which the
    build's push reads. Without it the platform runs no registry, and the
    image is built into the sandbox daemon only, under the name it would have
    there. An image named with its own registry host (``ghcr.io/acme/tool``)
    is pushed to that registry with the organization's login for the host
    from the same Docker configuration, and only when ``external_push`` says
    the step may.
    """

    # Host name image references use for the platform registry
    # (``registry.hegemony.internal``), also when the platform runs none: the
    # images built into the sandbox then carry the name they would have there.
    registry: str
    # Repository prefix the image goes under (``orgs/acme``). The name the
    # step gives goes after it; a first segment shaped like a registry host
    # (a dot, or ``localhost``) is reserved for cached copies and refused.
    namespace: str
    # The network the build's RUN instructions get: ``default`` when the flow's
    # egress policy for the step is open (open mode, no deny rules), ``none``
    # otherwise. The host decides; the handler only applies it. Fail closed:
    # anything but ``default`` builds without network.
    network: str = BUILD_NETWORK_NONE
    # Whether the platform registry takes the image: False when the platform
    # runs none, and the image stays in the sandbox daemon, unpushed. True by
    # default because a host older than the field serves this value only with
    # a push grant.
    push: bool = True
    # Whether the step may push to a registry other than the platform's (an
    # image named with its own registry host). The sandbox daemon pushes it,
    # outside the egress policy the step's containers are held to, so a host
    # allows it only when that policy lets the step reach the network (as for
    # ``network``). Fail closed: a host older than the field allows none.
    external_push: bool = False


@dataclass(frozen=True, slots=True)
class ContainerRuntime:
    """The platform's container-execution environment served to the run_container handler."""

    docker_bin: str
    shared_workspaces_enabled: bool
    shared_workspace_root: str
    shared_workspace_volume: str
    # The sandbox Docker daemon every flow container runs on (e.g.
    # ``tcp://dind:2375``, or an explicit ``unix:///path/to/docker.sock``).
    # Required and non-empty: ``container.run`` refuses an empty value or a bare
    # ``unix://`` rather than inheriting the worker's own environment, which
    # would reach the worker's Docker daemon instead of the sandbox. The handler
    # points ``DOCKER_HOST`` at this daemon on every docker invocation it spawns
    # — per invocation, never process-wide, and never in the ``docker create``
    # argv (selection is environment, not arguments).
    docker_host: str
    # Files larger than this are skipped when harvesting generated artifacts.
    artifact_max_file_size_bytes: int = 52_428_800
    # Docker network to attach the step container to (``--network``), used by
    # the platform's egress-policy enforcement: the worker provisions a
    # policy-scoped network on the sandbox daemon and names it here (``none``
    # for deny-all). Empty means no policy network — default networking.
    # An explicit config-level ``network_mode`` (admin host access) wins.
    docker_network: str = ""
    # Hardware address the container must take on ``docker_network``
    # (``--mac-address``). The worker derives it from the step run's own id so
    # it can scope this step's egress packet counters to this container alone;
    # a policy network is shared by every step under the policy, so counters
    # written against the subnet belong to all of them at once. Empty means let
    # Docker choose one — the step runs identically, and its egress report
    # covers the whole policy network instead of just itself.
    docker_mac: str = ""
    # Directory holding the Docker configuration (``config.json``) for this
    # step: the run organization's logins for external container registries,
    # written by the host before the step and removed when it ends. The
    # handler points ``DOCKER_CONFIG`` at it on every docker invocation, so
    # both pull paths (Engine API and the ``docker pull`` fallback) find the
    # login for the image's host. Empty means the worker's own configuration
    # applies, as before: pulls run anonymously unless it says otherwise.
    docker_config_dir: str = ""
    # The platform registry a step may cache its image in (see
    # :class:`ImageCache`). None means the platform has no registry: images
    # are pulled from their own registry every time, as before, and a step's
    # ``cache_image`` option has no effect.
    image_cache: ImageCache | None = None
    # How a step that builds an image names it and where it may push it (see
    # :class:`ImageBuild`). None means the step may not build: the handler
    # does not declare ``builds_images``, the host could not grant the step
    # access to the platform registry it runs, or the host predates builds
    # without a registry (it served the value only with one). A building
    # handler fails then.
    image_build: ImageBuild | None = None


@dataclass(frozen=True, slots=True)
class StateBackendAccess:
    """How a step container reaches one platform-managed Terraform/OpenTofu state.

    Served by :meth:`HandlerServices.open_state_backend` for the tools' ``http``
    backend: the addresses and methods map one-to-one onto its ``TF_HTTP_*``
    settings. ``password`` is a short-lived token limited to this state and this
    step; the host registers it for redaction and revokes it when the context
    exits (and again when the run ends). ``extra_hosts`` maps host names in the
    addresses to IP addresses the container must be given (``--add-host``),
    because a sandbox container may not resolve the platform's service names.
    """

    address: str
    lock_address: str
    unlock_address: str
    username: str
    password: str = field(repr=False)
    lock_method: str = "POST"
    unlock_method: str = "DELETE"
    extra_hosts: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SourceLink:
    """A download link a step's container fetches one pinned source file by.

    ``path`` is the file's path relative to its source's folder. ``url`` is on
    the address step containers reach the platform at; its token is the only
    credential, registered for redaction by the host.
    """

    path: str
    url: str = field(repr=False)
    sha256: str = ""
    size_bytes: int = 0
    expires_at: str = ""
    file_id: str = ""


@dataclass(frozen=True, slots=True)
class SourceLinks:
    """The links for one file-repository source, from :meth:`HandlerServices.open_source_links`.

    ``extra_hosts`` maps host names in the links to addresses the container
    must be given (``--add-host``).
    """

    links: list[SourceLink]
    extra_hosts: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class FileDownload:
    """A short-lived download link to one file-repository file.

    Served by :meth:`HandlerServices.open_file_download` so a step can have a
    target (a network device, a server) fetch the file by itself. The link is
    a plain ``GET`` with no query string and no redirect, and the file name is
    its last path segment: the token in its path is the only credential. The
    host registers that token for redaction and revokes it when the context
    exits; it expires on its own at ``expires_at`` and stops working soon
    after the run ends. A transfer that started before then runs to its end.

    ``url`` is the link on the address targets reach the platform at, or
    ``""`` when the deployment names none (``HEGEMONY_API_EXTERNAL_URL``): a
    step that hands the link to a target fails with a clear message then.
    ``worker_url`` is the same link as the worker process itself reaches it,
    for a handler that fetches the file onto the worker.

    ``repository`` (the file repository's name), ``repository_id``, ``path``
    (folder and file name, no leading slash), ``folder``, ``content_type``,
    ``sha512`` and ``metadata`` (the stored file's metadata) describe where
    the file lives. A host older than these fields leaves them at their
    defaults: empty text, None and an empty dict.

    ``tags`` (a ``key=value`` map of text) and ``attributes`` (a JSON object)
    are what the platform stores about the file besides its place; since
    SDK 1.1. ``metadata`` is the attributes' older name, and a host that
    knows ``attributes`` sends the same object in both. A host older than
    these two fields leaves them empty: a handler that needs the attributes
    falls back to ``metadata`` then.
    """

    file_id: str
    filename: str
    size_bytes: int
    # Lowercase hex digests of the stored file. ``md5`` is None for a file
    # stored without one.
    sha256: str
    url: str = field(repr=False)
    worker_url: str = field(repr=False)
    # ISO 8601, with a UTC offset.
    expires_at: str
    md5: str | None = None
    repository: str = ""
    repository_id: str = ""
    path: str = ""
    folder: str = ""
    content_type: str | None = None
    sha512: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SecretWriteResult:
    """What :meth:`HandlerServices.write_secret` stored, never the values themselves.

    ``path`` is the path the step asked for, relative to the run organization's
    secret root (``certs/web``). ``reference`` is how a later step reads the
    secret back, without the key segment: append ``/<key>`` and use it as a
    bare reference or inside ``{{ secret('...') }}``
    (``vault://orgs/acme/secrets/certs/web`` + ``/cert``). ``keys`` names every
    key the secret holds after the write, sorted: the keys written, plus the
    keys kept when the write merged. ``created`` is True when no secret existed
    at the path before the write.
    """

    path: str
    reference: str
    keys: tuple[str, ...]
    created: bool


@runtime_checkable
class HandlerServices(Protocol):
    """Host facilities injected into ``HandlerContext.services``.

    Handlers must reach platform functionality only through this interface
    (never by importing host modules), so handler code lives out-of-tree behind
    a stable ABI. The worker binds it host-side.
    """

    def connect(
        self,
        device: dict[str, Any],
        *,
        platform: str | None = None,
        connect_timeout: float | None = None,
        command_timeout: float | None = None,
        step_run_id: str | None = None,
    ) -> Transport:
        """Open a device transport, resolving credentials from ``device.access_config``.

        ``platform``/timeout arguments override the transport defaults only when
        given; ``step_run_id`` opts the connection into cancellation tracking.
        """

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        """Resolve a single ``{{ secret/env/file(...) }}`` reference (or pass ``None`` through)."""

    async def resolve_device_credentials(self, device: dict[str, Any]) -> DeviceCredentials:
        """Resolve ``device.access_config`` into login material for an external tool.

        For handlers that hand credentials to a tool running in a step container
        (an Ansible inventory, say) instead of dialling the device through
        :meth:`connect`. The host resolves the references in the run's org and
        registers every secret value for redaction before returning.

        Raises ``ValueError`` when the device's references are missing or
        malformed (no username, neither a password nor a private key, a broken
        jump-host block).
        """

    # --- Secret store writes -------------------------------------------------
    #
    # Backend-neutral access to the run organization's own secret store, for
    # handlers declaring ``writes_secrets`` (``secret.write``). The contract
    # below binds the HOST; it is shared by all three methods:
    #
    # - ``path`` is relative to the run organization's own secret root:
    #   slash-separated segments, no leading slash, no ``..`` segment, no
    #   ``scheme://``. The host builds the backend path from it (for example
    #   ``orgs/<org>/secrets/<path>`` on the organization's writable backend);
    #   a handler never names a backend, a scheme, or another organization.
    # - The host refuses, with ``PermissionError``: a handler that does not
    #   declare ``writes_secrets``; an organization whose admins have not
    #   enabled secret writes by steps; a path outside the prefixes the
    #   organization allows steps to write (an admin setting); a path that
    #   would land in another organization's namespace or in the platform's
    #   shared organization; and, for writes and deletes, a backend marked
    #   read-only. Reads follow the same path rules, so a step reads back only
    #   what it may write.
    # - A malformed path (or, for writes, malformed values) raises
    #   ``ValueError``; a store that cannot be reached or is not configured
    #   (no writable backend, backend error) raises ``RuntimeError``. Messages
    #   name paths and key names, never values.
    # - Every value read or written is registered for redaction from the
    #   step's output, events, and artifacts before the call returns, and
    #   before the host emits anything about it.
    # - Every call records an audit event naming the run, the step, the
    #   path and, for writes, the key names (never values).
    # - A write or delete that raises may still have been applied (the
    #   backend stored the values and then timed out, or the audit event
    #   failed afterwards). A caller that needs to know what the store holds
    #   after an error reads it back with ``read_secret``.
    # - On a store that keeps versions (a KV v2 engine, say), a replaced or
    #   deleted secret's old values must not stay readable through the
    #   store's history: the host destroys the versions it replaces or
    #   deletes, or keeps at most one version. ``read_secret`` treats a
    #   secret whose latest version is deleted (soft-deleted) as absent.
    # - Hosts older than this SDK version lack these methods. A handler checks
    #   ``getattr(services, "write_secret", None)`` (and the others it uses)
    #   before calling, and fails with a clear message when they are missing.
    #   A host that has them but does not support secret writes raises
    #   ``NotImplementedError`` (the default here), which a handler reports
    #   the same way.

    async def read_secret(self, path: str) -> dict[str, str] | None:
        """Read every key of the secret at ``path`` in the run organization's store.

        Returns ``{key: value}``, or None when no secret exists at ``path``.
        On a store that keeps versions, a secret whose latest version is
        deleted (soft-deleted) does not exist: None, never an older version.
        The values are registered for redaction before this returns. Only for
        handlers declaring ``writes_secrets``; the path rules and errors are
        those of :meth:`write_secret` (a read-only backend is not refused).

        Raises ``PermissionError`` (refused), ``ValueError`` (malformed path)
        or ``RuntimeError`` (store unavailable). Hosts without support raise
        ``NotImplementedError``; a platform older than this method has no
        such attribute at all, so look it up with ``getattr``.
        """
        raise NotImplementedError

    async def write_secret(
        self, path: str, values: Mapping[str, str], *, merge: bool = False
    ) -> SecretWriteResult:
        """Store ``values`` as the keys of the secret at ``path`` in the run organization's store.

        ``path`` is relative to the organization's own secret root
        (``certs/web``: slash-separated segments, no leading slash, no ``..``,
        no scheme); the host builds the backend path. ``values`` maps key
        names to string values and holds at least one key. With ``merge``
        False the secret holds exactly ``values`` afterwards: keys it had
        that are not in ``values`` are removed. With ``merge`` True the keys
        in ``values`` are set and every other key the secret holds is kept
        (the host reads and writes the secret; that is not atomic against
        another writer of the same path).

        The host registers every value for redaction before anything is
        emitted, refuses a handler without ``writes_secrets``, an
        organization without step secret writes enabled, a path outside the
        organization's allowed prefixes, another organization's namespace,
        the platform's shared organization and a read-only backend, and
        records an audit event naming the run and step, the path and the key
        names. Returns what was stored as a :class:`SecretWriteResult`,
        which carries the reference later steps read the keys through and
        never the values.

        On a store that keeps versions, the values this write replaces must
        not stay readable through the store's history: the host destroys the
        version it replaces, or keeps at most one.

        Raises ``PermissionError`` (refused), ``ValueError`` (malformed path,
        no keys, an invalid key name, a non-string value) or ``RuntimeError``
        (store unavailable). A call that raised may still have stored the
        values (the backend committed and then timed out, or the audit event
        failed afterwards): read the secret back to learn what it holds.
        Hosts without support raise ``NotImplementedError``; a platform older
        than this method has no such attribute at all, so look it up with
        ``getattr`` and fail clearly.
        """
        raise NotImplementedError

    async def delete_secret(self, path: str) -> bool:
        """Delete the secret at ``path`` in the run organization's store, every key of it.

        Returns True when a secret was deleted, False when none existed at
        ``path``. On a store that keeps versions, every version is destroyed,
        not only marked deleted, so no old value stays readable through the
        store's history. Only for handlers declaring ``writes_secrets``; the
        path rules, refusals (a read-only backend included), audit event and
        errors are those of :meth:`write_secret`, and like a write, a delete
        that raised may still have been applied: read the path back to learn
        whether the secret is gone. Hosts without support raise
        ``NotImplementedError``; a platform older than this method has no
        such attribute at all, so look it up with ``getattr``.
        """
        raise NotImplementedError

    async def sync_inventory(
        self, provider: str, *, max_age_seconds: int | None = None
    ) -> Mapping[str, Any]:
        """Sync one of the run organization's inventory providers now.

        For handlers declaring ``syncs_inventory`` (``inventory.sync``), so a
        flow can see what its source of truth holds right now (a device a
        previous step just created there). ``provider`` is the provider's id
        (``netbox:primary``) or its name (``primary``); the host finds only
        the run organization's own providers. With ``max_age_seconds``, no
        sync runs when the provider's last sync succeeded no longer ago than
        that.

        Returns a mapping with ``status``: ``ok``, ``partial`` (devices and
        sites synced, some other object type failed) or ``error`` for a sync
        that ran; ``fresh`` when none ran because the last one is recent
        enough; ``busy`` when none ran because another sync of the provider
        is running (ask again later). Also ``provider_id``,
        ``provider_name``, ``provider_type`` and ``last_sync_at`` (ISO 8601,
        when the provider's last sync ended), and for a sync that ran
        ``history_id``, ``started_at``, ``finished_at``, ``duration_ms``,
        ``counts`` (``items_added``, ``items_updated``, ``items_unchanged``,
        ``items_stale``, ``items_restored`` and the same for ``sites_``) and
        ``error_message``. These key names are the contract between host and
        handler: a host may add keys, but never renames or removes one.

        The call returns when the sync has ended, which can take as long as
        the host's sync deadline. The host refuses, with
        ``PermissionError``, a handler without ``syncs_inventory`` and a
        provider an administrator has not opened to flows; raises
        ``LookupError`` for a provider the organization does not have,
        ``ValueError`` for a malformed request or a name several providers
        share, and ``RuntimeError`` when it cannot be reached, the provider
        is disabled, or the step or run has ended. Each sync is audited with
        the run and step as the actor. Hosts without support raise
        ``NotImplementedError``; a platform older than this method has no
        such attribute at all, so look it up with ``getattr``.
        """
        raise NotImplementedError

    def open_state_backend(
        self, name: str, *, ttl_seconds: int, hold_until_apply: bool = False
    ) -> AbstractAsyncContextManager[StateBackendAccess]:
        """Open access to the run org's managed state ``name`` for this step's container.

        Only for handlers declaring ``platform_api_access``. The state is created
        on first write. Access lasts at most ``ttl_seconds`` and is revoked when
        the context exits. Raises ``RuntimeError`` when the platform cannot serve
        managed state (no encryption key configured, API unreachable).

        With ``hold_until_apply``, the lock the step's tool takes also holds the
        state for the run until the run applies or ends: meanwhile only the run's
        own steps can lock or write it. A platform older than this parameter
        raises ``TypeError``; pass it only when set.
        """

    async def release_state_hold(self, name: str, *, taken_by: str | None = None) -> bool:
        """End this run's hold on the managed state ``name`` early.

        For a hold taken with ``open_state_backend(..., hold_until_apply=True)``
        that no apply will end, e.g. when there is nothing to apply. ``name``
        is the state name given to ``open_state_backend``. A hold records the
        step whose lock took it: with ``taken_by`` (a step id of this run),
        the host ends the hold only when that step took it, and leaves alone
        a hold another step took, which another plan may still need. Returns
        True if a hold was released, False otherwise (the run held none,
        another step took it, or the host could not end it, which it logs).
        Hosts without support raise ``NotImplementedError``; a platform older
        than this method has no such attribute at all, so look it up with
        ``getattr``. A platform older than ``taken_by`` raises ``TypeError``
        when it is passed.
        """
        raise NotImplementedError

    def open_file_download(
        self,
        file_id: str | None = None,
        *,
        repository: str | None = None,
        path: str | None = None,
        ttl_seconds: int = 600,
    ) -> AbstractAsyncContextManager[FileDownload]:
        """Open a short-lived download link to one file-repository file.

        For a step that stages a file on a target: the step hands
        :attr:`FileDownload.url` to the target, which downloads the file from
        the platform by itself (``Transport.http_transfer``, a ``curl`` on a
        server). Name the file in one of two ways:

        - ``file_id``: the stored file's id, as a step field marked
          ``x_widget: repository-file-select`` stores it (name such a field
          ``file_ids``: the platform refuses to delete a file a flow lists
          there).
        - ``repository`` and ``path``: the file repository's name and the
          file's path in it (folder and file name, no leading slash), as a
          :class:`~hegemony_step_sdk.FileRef` gives them. The repository is
          looked up in the run's organization first, then in the shared
          organization. Two files with the same path are refused as
          ambiguous.

        A platform older than ``repository`` and ``path`` raises
        ``TypeError`` when they are passed.

        The host finds only files the run's organization may read: its own
        and those the platform's shared organization publishes. The link
        opens that one file, may be used to start a download for
        ``ttl_seconds`` (the host caps it; ask again for each target rather
        than for longer), and is revoked when the context exits. The host
        registers the link's token for redaction and records an audit event
        naming the run, the step and the file.

        Raises ``LookupError`` for a file the organization does not have,
        ``ValueError`` for a malformed ``file_id``, ``repository``, ``path``
        or ``ttl_seconds`` or an ambiguous path, and
        ``RuntimeError`` when the host cannot be reached or the step or run
        has ended. Hosts without support raise ``NotImplementedError``; a
        platform older than this method has no such attribute at all, so
        look it up with ``getattr``.
        """
        raise NotImplementedError

    async def trusted_ca_certificates(self) -> str:
        """PEM text of the run organization's trusted CA certificates.

        Administrators keep this list per organization (Settings, Trusted
        CAs) for private CAs the worker's system store does not hold. A
        handler that verifies TLS adds these certificates to the system store
        (see :mod:`hegemony_step_sdk.trust`); a ``ca_bundle`` the step sets
        replaces both, as before.

        The list is the run organization's own: the organization the run
        belongs to, which for a flow shared from the platform's shared
        organization is the organization that runs it. The shared
        organization's list never applies to another organization's run, and
        two organizations' lists are never combined. Returns ``""`` when the
        organization trusts no extra CA. The certificates are public, so
        nothing is registered for redaction.

        Raises ``RuntimeError`` when the list cannot be loaded. Hosts without
        support raise ``NotImplementedError``; a platform older than this
        method has no such attribute at all. Use
        :func:`hegemony_step_sdk.trust.org_trusted_ca_pem`, which treats both
        as "no extra CA".
        """
        raise NotImplementedError

    def validate_secret_ref(
        self, ref: Any, *, field_name: str, required: bool = False
    ) -> str | None:
        """Validate a reference string without resolving it; returns the normalized ref."""

    async def render_template(self, template: str) -> str:
        """Render a full Jinja template with the platform's resolver."""

    def contains_template(self, value: str) -> bool:
        """Whether ``value`` contains Jinja template syntax."""

    def open_api_client(self, *, timeout: float = 30.0) -> httpx.AsyncClient:
        """Build an ``httpx.AsyncClient`` scoped to the internal API (base URL + auth).

        Caller owns the client lifecycle (use ``async with``). Not for handler
        code: internal paths are not part of the plugin contract, and a worker
        outside the platform's network (an edge worker) will refuse most of
        them. Use the named methods instead (:meth:`fetch_run_artifacts` and
        the others here); for a notification destination and a run event, the
        functions of :mod:`hegemony_step_sdk.run_access`.
        """

    async def dispatch_notification(
        self,
        *,
        destination_type: str,
        destination_config: dict[str, Any],
        title: str,
        body: str,
    ) -> None:
        """Send a notification through the host's provider registry (raises on failure)."""

    async def format_run_notification(
        self,
        event: str,
        *,
        run_context: dict[str, Any],
        overrides: dict[str, str] | None = None,
        steps: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        """Render a notification ``(title, body)`` with the host's notification renderer.

        ``overrides`` replace the shared default templates for this send; templates
        get the full notification context (run.*, event, ui_base_url, step outputs,
        secret()/env() helpers) in a single just-in-time pass.
        """

    async def create_child_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a child flow run; returns the creation response (``run_id``, …)."""

    async def fetch_run(self, run_id: str) -> dict[str, Any]:
        """Fetch a compact run status payload (``status``, ``error_message``, …)."""

    async def fetch_run_outputs(self, run_id: str) -> dict[str, Any]:
        """Fetch evaluated flow outputs for a terminal run."""

    async def cancel_run(self, run_id: str) -> bool:
        """Best-effort cancellation of a run; returns whether the API accepted it."""

    # The step's own run and organization: what any worker may reach, an edge
    # worker included. Handlers call them through hegemony_step_sdk.run_access,
    # which also serves hosts from before these methods.

    async def fetch_notification_destination(self, destination_id: str) -> dict[str, Any] | None:
        """A notification destination of the run's organization, None when there is none.

        The mapping holds ``id``, ``name``, ``type`` and ``config_json``.
        """

    async def report_external_approval_check(
        self, approval_id: str, report: dict[str, Any]
    ) -> str | None:
        """Report one check of an externally decided approval; return its status.

        For ``flow.approval_watch``. ``report`` holds ``ref``, ``url``,
        ``checked_at``, ``error``, ``error_permanent`` and ``verdict``; the
        platform records it on the approval of the step's own run and, on a
        verdict, decides the approval. Returns the approval's status after
        the report (``"PENDING"`` while it waits), or None when the approval
        no longer exists.
        """

    async def emit_run_event(
        self,
        message: str,
        *,
        kind: str = "log",
        attrs: dict[str, Any] | None = None,
        phase: str = "",
    ) -> None:
        """Record an event on the executing step's own run, attributed to the step."""

    def container_runtime(self) -> ContainerRuntime:
        """Describe the platform's container-execution environment (docker binary, workspaces).

        For a handler declaring ``builds_images`` the runtime also carries
        :attr:`ContainerRuntime.image_build`: how the step names what it builds
        and where it may push it.
        """

    async def open_shell(
        self,
        device: dict[str, Any],
        *,
        connect_timeout: float | None = None,
        allow_legacy_ssh: bool = False,
    ) -> ShellTransport:
        """Open a remote shell-execution channel to ``device``.

        Credentials come from ``device.access_config`` (``ssh`` today; a
        ``winrm`` section selects the WinRM transport once the host implements
        it). Caller owns the transport lifecycle (``close()`` in a finally).

        The host applies the SSH policy of :mod:`hegemony_step_sdk.ssh` to the
        device and its jump host; ``allow_legacy_ssh`` is the step's explicit
        opt-in to weak algorithms and small keys (:class:`SshSecurityConfig`).
        Callers pass it only when it is on, so older hosts keep working.
        """

    async def open_netconf(
        self,
        device: dict[str, Any],
        *,
        port: int = DEFAULT_NETCONF_PORT,
        connect_timeout: float | None = None,
        allow_legacy_ssh: bool = False,
    ) -> NetconfChannel:
        """Open a NETCONF session's byte stream to ``device`` on ``port``.

        The host connects as :meth:`open_shell` does, with the SSH
        credentials of ``device.access_config.ssh``, the flow's egress policy,
        the organization's trusted host keys (checked for ``host:port``) and
        the device's jump host, then starts the ``netconf`` subsystem.
        ``allow_legacy_ssh`` is the step's opt-in to weak SSH algorithms, as
        for :meth:`open_shell`. Caller owns the channel (``close()`` in a
        finally).

        Hosts older than this method lack it: a handler checks
        ``getattr(services, "open_netconf", None)`` and fails with a clear
        message when it is missing. A host that has it but cannot serve
        NETCONF raises ``NotImplementedError``.
        """
        raise NotImplementedError

    async def open_napalm(
        self,
        device: dict[str, Any],
        *,
        connect_timeout: float | None = None,
        command_timeout: float | None = None,
        allow_legacy_ssh: bool = False,
    ) -> NapalmSession:
        """Open a NAPALM driver session to ``device``.

        The host connects as :meth:`connect` does, with the SSH credentials
        of ``device.access_config.ssh``, the flow's egress policy, the
        organization's trusted host keys and the device's jump host, and
        picks the NAPALM driver from the device's platform. ``allow_legacy_ssh``
        is the step's opt-in to weak SSH algorithms, as for :meth:`open_shell`.
        Caller owns the session (``close()`` in a finally).

        Hosts older than this method lack it: a handler checks
        ``getattr(services, "open_napalm", None)`` and fails with a clear
        message when it is missing. A host that has it but cannot serve NAPALM
        (the wheel is not installed, or the device's platform has no driver
        it supports) raises ``NotImplementedError``.
        """
        raise NotImplementedError

    async def run_probe(
        self,
        check_type: str,
        address: str,
        options: dict[str, Any],
    ) -> ProbeResult:
        """Run a registered probe (``tcp_connect``/``icmp_ping``/``http_health``/
        ``dns_resolve``/…) against ``address``.

        The probe implementation comes from the host's ``hegemony.probes``
        registry — the same probes the background monitor uses — so one-shot
        ``probe.*`` handlers share a single implementation with monitors.
        Raises ``KeyError`` if ``check_type`` is not registered.
        """

    async def enforce_egress(
        self,
        host: str,
        port: int | None = None,
        *,
        proto: str | None = None,
        kind: str = "connection",
    ) -> None:
        """Refuse ``host``[:``port``] if the flow's egress policy forbids it.

        ``run_probe`` and ``open_shell`` already gate what they dial. A handler
        that opens its own socket — an httpx client, a raw connection — is
        outside that seam, so the policy would not see its target at all. Call
        this immediately before dialling.

        Raises the host's egress-denial error when the policy forbids the
        target; returns None when the policy permits it or none is in force.
        Hosts that implement no policy make this a no-op.
        """

    def is_check_registered(self, check_id: str) -> bool:
        """Whether ``check_id`` is a known, registered probe/check type.

        Backs ``monitor.*`` config validation without the handler importing the
        host probe registry.
        """

    async def start_monitor(
        self,
        config: dict[str, Any],
        resolved_targets: list[dict[str, Any]],
        *,
        run_id: str,
        step_id: str | None,
        step_run_id: str | None,
        phase: str | None,
    ) -> str:
        """Start a background connectivity monitor and return its db id.

        The host owns the monitor machinery (``MonitorManager`` + the engine's
        until-join / run-cleanup semantics stay host forever); the ``monitor.*``
        handler shells assemble ``config`` and the resolved target dicts
        (``{instance_id, selector_index, selector_type, role, device_id,
        address}``) and hand them here. Raises on failure.
        """

    async def stop_monitor(self, monitor_id: str, *, reason: str = "step_requested") -> bool:
        """Stop a running background monitor; returns whether one was stopped."""

    async def fetch_run_attachments(self, run_id: str) -> list[dict]:
        """Fetch the attachments resolved for a run (``filename``/``content`` dicts)."""

    async def fetch_run_sources(self, run_id: str) -> list[dict]:
        """The sources the run pinned when it started.

        One dict per source: ``id``, ``kind`` (``git`` or ``file``),
        ``repository``, ``ref`` and ``path`` as the steps name them,
        ``resolved_ref``, ``commit_sha``, ``size_bytes``, ``sha256`` and
        ``file_count``; a file-repository source also lists its pinned
        ``files`` and says whether it has an archive (``archived``). Use :func:`hegemony_step_sdk.stage_sources`
        rather than calling this directly.
        """

    def open_source_links(
        self, files: list[dict[str, Any]], *, ttl_seconds: int = 3600
    ) -> AbstractAsyncContextManager[SourceLinks]:
        """Download links for one file-repository source's pinned files, for the container.

        ``files`` are the source's pinned files as :meth:`fetch_run_sources`
        lists them (``id``, ``path``, ``sha256``). The host issues one link per
        file on the address step containers reach the platform at, fails when
        a file changed since the run started, opens that address in the
        step's egress policy, and revokes the links when the context exits.
        Use :func:`hegemony_step_sdk.open_source_links` rather than calling
        this directly. A platform older than this method has no such
        attribute: look it up with ``getattr``.
        """
        raise NotImplementedError

    async def download_run_source(self, run_id: str, source_id: str, dest: Path) -> str:
        """Download a pinned source's tar archive to ``dest``; return its SHA-256.

        The host checks the archive against the checksum it recorded and raises
        when they differ.
        """

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, dict[str, Any]]:
        """Fetch completed step outputs for a run, keyed by step id."""

    async def fetch_run_artifacts(self, run_id: str) -> list[dict]:
        """Fetch the evidence artifacts produced during a run."""

    async def upload_binary_artifact(
        self,
        run_id: str,
        name: str,
        file_path: str,
        *,
        step_run_id: str | None = None,
        step_id: str | None = None,
        phase: str | None = None,
        content_type: str | None = None,
        kind: str = "downloadable_file",
        target_role: str | None = None,
        device_id: str | None = None,
    ) -> bool:
        """Stream a file to run artifact storage; best-effort, returns success."""
