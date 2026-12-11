# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Netmiko device transport (network-CLI over SSH).

The ``netmiko`` implementation of the SDK ``Transport`` I/O surface, registered
under the ``hegemony.device_transports`` entry-point group. The host constructs
it from a resolved :class:`DeviceConnectionSpec` and injects its cancellation
registry, so this wheel never touches the platform's secret pipeline or
settings.
"""

import asyncio
import contextlib
import logging
import os
import re
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Coroutine, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from functools import partial
from typing import Any, TypeVar, cast

from hegemony_step_sdk import (
    ConnectionCancellationRegistry,
    DeviceConnectionSpec,
    HostKeyRejectedError,
    HostKeyVerifier,
    SshAlgorithmRecorder,
    SshAlgorithms,
    TransportOutputSink,
)
from hegemony_step_sdk.cli_prompts import (
    CliPrompt,
    CliPromptError,
    PromptDialogue,
    last_line,
    prompts_for,
    waiting_at,
)
from hegemony_step_sdk.ssh import (
    MIN_DH_GROUP_BITS,
    hop_allows_legacy,
    is_weak_ssh_public_key,
    negotiation_failure_detail,
    validate_ssh_public_key,
)
from hegemony_transport_support.ssh import (
    configure_paramiko,
    paramiko_algorithm_lists,
)

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import (
        NetmikoAuthenticationException,
        NetmikoTimeoutException,
        ReadTimeout,
    )
except ImportError:
    # Netmiko unavailable - provide stubs for type checking
    ConnectHandler: Any = None
    NetmikoAuthenticationException: type[Exception] = Exception
    NetmikoTimeoutException: type[Exception] = Exception
    ReadTimeout: type[Exception] = TimeoutError

try:
    # Netmiko's own SSH library: the jump-host hop, the host-key checks and
    # the record of what each hop agreed on.
    import paramiko
except ImportError:
    paramiko: Any = None

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

#: SSH_MSG_KEXINIT (RFC 4253 §12): paramiko hands its parser the message without it.
_MSG_KEXINIT = 20

#: How long the executor thread waits for the host's verifier, which runs on
#: the event loop the transport was called from.
_VERIFIER_TIMEOUT_SECONDS = 60.0


def _known_hosts_name(host: str, port: int) -> str:
    """The name paramiko looks a host's keys up under: ``[host]:port`` off port 22."""
    return host if port == 22 else f"[{host}]:{port}"


def _key_line(key: Any) -> str:
    """``<type> <base64>`` of a paramiko public key."""
    return f"{key.get_name()} {key.get_base64()}"


def _paramiko_keys(host: str, port: int, keys: tuple[str, ...]) -> list[Any]:
    """The trusted keys of ``host:port``, parsed by paramiko."""
    parsed = []
    for line in keys:
        entry = paramiko.hostkeys.HostKeyEntry.from_line(f"{_known_hosts_name(host, port)} {line}")
        if entry is None or entry.key is None:
            raise ValueError(f"a trusted SSH host key of {host}:{port} cannot be read")
        parsed.append(entry.key)
    return parsed


def _set_host_keys(client: Any, host: str, port: int, keys: tuple[str, ...] | None) -> None:
    """Make a paramiko client accept only ``keys`` from ``host:port``; None accepts any."""
    if keys is None:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return
    host_keys = client.get_host_keys()
    for key in _paramiko_keys(host, port, keys):
        host_keys.add(_known_hosts_name(host, port), key.get_name(), key)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())


def _write_known_hosts(host: str, port: int, keys: tuple[str, ...]) -> str:
    """A private known_hosts file holding ``keys`` for ``host:port``; returns its path.

    netmiko builds its paramiko client itself and takes host keys only from a
    file (``alt_key_file``).
    """
    _paramiko_keys(host, port, keys)  # a key paramiko would skip fails here, by name
    fd, path = tempfile.mkstemp(prefix="hegemony-known-hosts-")
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.writelines(f"{_known_hosts_name(host, port)} {line}\n" for line in keys)
    return path


def _bad_host_key(exc: BaseException | None) -> Any | None:
    """The paramiko ``BadHostKeyException`` behind ``exc``, if any.

    netmiko re-raises paramiko's SSH errors as its own timeout error, so the
    host-key failure is looked for along the exception chain.
    """
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, paramiko.BadHostKeyException):
            return exc
        exc = exc.__cause__ or exc.__context__
    return None


def _presented_key(sock: Any, timeout: float, *, allow_legacy: bool = False) -> str:
    """The key the host at the end of ``sock`` presents: a key exchange, no login."""
    try:
        transport = _KexinitKeepingTransport(sock, allow_legacy=allow_legacy)
        try:
            transport.start_client(timeout=timeout)
            return _key_line(transport.get_remote_server_key())
        finally:
            transport.close()
    finally:
        with contextlib.suppress(Exception):
            sock.close()


if paramiko is not None:
    from paramiko.kex_gex import KexGexSHA256

    class _BoundedKexGexSHA256(KexGexSHA256):
        """Group exchange that refuses a server group below ``MIN_DH_GROUP_BITS``.

        Paramiko asks for 2048 bits but accepts any group from 1024 bits up.
        The check runs on the server's group, before the client computes its
        share, so a small group ends the connection before any credential.
        """

        def _parse_kexdh_gex_group(self, m: Any) -> None:
            bits = m.get_mpint().bit_length()
            if bits < MIN_DH_GROUP_BITS:
                raise paramiko.SSHException(
                    f"server offered a {bits}-bit Diffie-Hellman group; "
                    f"at least {MIN_DH_GROUP_BITS} bits are required"
                )
            m.rewind()
            super()._parse_kexdh_gex_group(m)

    #: Paramiko's group exchanges with the minimum enforced, by name.
    _BOUNDED_GROUP_EXCHANGE = {KexGexSHA256.name: _BoundedKexGexSHA256}

    class _KexinitKeepingTransport(paramiko.Transport):
        """A paramiko transport that keeps both KEXINIT messages of its first key exchange.

        paramiko keeps no record of the key exchange it agreed on, and clears
        both messages once the new keys are in use; the agreement follows from
        them (:meth:`SshAlgorithms.from_kexinit`). paramiko sets them as plain
        attributes, so these properties see each assignment.
        """

        def __init__(
            self,
            *args: Any,
            allow_legacy: bool = False,
            skip_rejected_keys: bool = False,
            **kwargs: Any,
        ) -> None:
            if not allow_legacy:
                disabled = dict(kwargs.get("disabled_algorithms") or {})
                for kind in ("pubkeys", "keys"):
                    disabled[kind] = list(disabled.get(kind, [])) + ["ssh-rsa", "ssh-dss"]
                kwargs["disabled_algorithms"] = disabled
            super().__init__(*args, **kwargs)
            self._allow_legacy = allow_legacy
            self._skip_rejected_keys = skip_rejected_keys
            configure_paramiko(self, allow_legacy, _BOUNDED_GROUP_EXCHANGE)

        def start_client(self, *args: Any, **kwargs: Any) -> None:
            """Complete key exchange and close the connection if its key is rejected."""
            super().start_client(*args, **kwargs)
            if not self._allow_legacy:
                try:
                    validate_ssh_public_key(_key_line(self.get_remote_server_key()))
                except ValueError:
                    self.close()
                    raise

        def auth_publickey(self, username: str, key: Any, *args: Any, **kwargs: Any) -> Any:
            """Validate identities before offering them; skip only discovered weak keys."""
            if not self._allow_legacy:
                try:
                    validate_ssh_public_key(_key_line(key))
                except ValueError as exc:
                    if self._skip_rejected_keys:
                        logger.warning(
                            "Skipping SSH login identity %s %s: %s",
                            key.get_name(),
                            key.fingerprint,
                            exc,
                        )
                        # SSHClient catches SSHException and tries the next credential.
                        raise paramiko.AuthenticationException(str(exc)) from exc
                    raise
            return super().auth_publickey(username, key, *args, **kwargs)

        client_kexinit = b""
        server_kexinit = b""

        def _parse_kex_init(self, m: Any) -> None:
            """Keep the server's KEXINIT and name both sides' lists when nothing matches.

            paramiko records the server's message only once it agreed on every
            algorithm, and its error names just the kind that failed.
            """
            if not self.server_kexinit:
                self.server_kexinit = bytes([_MSG_KEXINIT]) + m.get_remainder()
            try:
                super()._parse_kex_init(m)
            except paramiko.IncompatiblePeer as exc:
                detail = self._negotiation_detail()
                if not detail:
                    raise
                raise paramiko.IncompatiblePeer(f"{exc}: {detail}") from exc

        def _negotiation_detail(self) -> str:
            """What each side offered for the kinds the key exchange found no match in."""
            try:
                with_legacy = None if self._allow_legacy else _offered_algorithms(True)
                return negotiation_failure_detail(
                    self.client_kexinit,
                    self.server_kexinit,
                    with_legacy=with_legacy,
                    legacy_allowed=self._allow_legacy,
                )
            except Exception:  # noqa: BLE001 - the detail is extra; keep paramiko's error
                logger.debug("could not describe the SSH negotiation failure", exc_info=True)
                return ""

        @property
        def local_kex_init(self) -> bytes | None:
            return self.__dict__.get("_local_kex_init")

        @local_kex_init.setter
        def local_kex_init(self, message: bytes | None) -> None:
            self.__dict__["_local_kex_init"] = message
            if message is not None and not self.client_kexinit:
                self.client_kexinit = message

        @property
        def remote_kex_init(self) -> bytes | None:
            return self.__dict__.get("_remote_kex_init")

        @remote_kex_init.setter
        def remote_kex_init(self, message: bytes | None) -> None:
            self.__dict__["_remote_kex_init"] = message
            if message is not None and not self.server_kexinit:
                self.server_kexinit = message


def _incompatible_peer(exc: BaseException) -> BaseException | None:
    """The algorithm mismatch behind ``exc``, if it is one.

    netmiko reports every paramiko ``SSHException`` while connecting as a
    ``NetmikoTimeoutException``; a key exchange that agreed on nothing is not a
    timeout, and its own message names what each side offered.
    """
    incompatible = getattr(paramiko, "IncompatiblePeer", None)
    if not isinstance(incompatible, type):
        return None
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, incompatible):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def _keep_kexinit(connection: Any, *, allow_legacy: bool = False) -> None:
    """Have netmiko ``connection``, not yet open, keep both KEXINIT messages.

    netmiko builds its paramiko client in ``_build_ssh_client`` and connects
    it straight after; the client built here connects through a
    :class:`_KexinitKeepingTransport` which also enforces the SSH policy.
    Refuse unsupported versions rather than connecting without that policy.
    """
    build = getattr(connection, "_build_ssh_client", None)
    if not callable(build):
        raise RuntimeError("this Netmiko version cannot install the SSH security policy")

    def build_keeping_kexinit() -> Any:
        client = build()
        client.connect = partial(
            client.connect,
            transport_factory=partial(_KexinitKeepingTransport, allow_legacy=allow_legacy),
        )
        return client

    connection._build_ssh_client = build_keeping_kexinit


def _agreed_algorithms(client: Any) -> SshAlgorithms | None:
    """What the key exchange of a paramiko client agreed on, if its transport kept it."""
    transport = client.get_transport() if client is not None else None
    client_kexinit = getattr(transport, "client_kexinit", b"")
    server_kexinit = getattr(transport, "server_kexinit", b"")
    if not isinstance(client_kexinit, bytes) or not isinstance(server_kexinit, bytes):
        return None
    if not client_kexinit or not server_kexinit:
        return None
    agreed = SshAlgorithms.from_kexinit(client_kexinit, server_kexinit)
    try:
        line = _key_line(cast(Any, transport).get_remote_server_key())
    except Exception:  # noqa: BLE001 - the key's strength is extra; keep what was agreed
        logger.debug("could not read the SSH host key to classify it", exc_info=True)
        return agreed
    return replace(agreed, weak_host_key=is_weak_ssh_public_key(line))


def _offered_algorithms(allow_legacy: bool) -> dict[str, tuple[str, ...]]:
    """What a connection offers, by kind: a transport set up the same way, unconnected."""
    if paramiko is None:
        raise RuntimeError("paramiko is not installed")
    ours, theirs = socket.socketpair()
    try:
        transport = _KexinitKeepingTransport(ours, allow_legacy=allow_legacy)
        try:
            return paramiko_algorithm_lists(transport)
        finally:
            transport.close()
    finally:
        theirs.close()
        ours.close()


class _NullCancellationRegistry:
    """No-op cancellation registry used when the host tracks no cancellation."""

    def register(self, key: str | None, connection: Any) -> None:  # noqa: D102
        pass

    def unregister(self, key: str | None, connection: Any) -> None:  # noqa: D102
        pass

    def is_cancelled(self, key: str | None) -> bool:  # noqa: D102
        return False


_NULL_CANCELLATION = _NullCancellationRegistry()

# Common Cisco IOS-XE error patterns in command output
CISCO_ERROR_PATTERNS = [
    "% Invalid input detected",
    "% Incomplete command",
    "% Ambiguous command",
    "% Unknown command",
    "% Bad IP address",
    "% Invalid range",
    "% Permission denied",
    "% Access denied",
    "% Authorization failed",
    "% This command is not authorized",
    "% Error in authentication",
    "% Interface does not exist",
    "Command rejected",
    "Command authorization failed",
    "Invalid input:",
    "Translating",  # DNS lookup for invalid command
]


def _detect_cli_error(output: str) -> str | None:
    """Detect CLI error patterns in command output.

    Returns the error message if an error pattern is found, None otherwise.
    """
    if not output:
        return None

    for pattern in CISCO_ERROR_PATTERNS:
        if pattern in output:
            # Extract a meaningful error snippet (first line with the pattern)
            for line in output.splitlines():
                if pattern in line:
                    return line.strip()
            return pattern
    return None


#: Attribute under which the bastion client rides its device connection, so
#: every existing disconnect path tears the hop down with the session.
_JUMP_CLIENT_ATTR = "_hegemony_jump_client"


def _safe_disconnect(connection) -> None:
    """Safely disconnect a Netmiko connection, suppressing all errors.

    Netmiko's disconnect() and Paramiko's close() can raise decode errors
    when reading from a closed connection. We use socket-level shutdown
    to forcefully close without triggering any reads. A jump-host client
    riding the connection is closed with it — but only *after* the device
    session it carries. The device socket is a direct-tcpip channel of the
    bastion transport, so closing the bastion first pulls that channel out
    from under the shutdown below and leaves the device session to be reaped
    by the peer's timeout rather than closed cleanly.
    """
    if not connection:
        return

    bastion = getattr(connection, _JUMP_CLIENT_ATTR, None)

    try:
        # Get the underlying socket and shut it down forcefully
        # This prevents any read attempts that could trigger decode errors
        transport = getattr(connection, "remote_conn_pre", None)
        if transport is not None:
            sock = getattr(transport, "sock", None)
            if sock is not None:
                # Ignore shutdown errors - socket may already be closed or in error state
                with contextlib.suppress(Exception):
                    sock.shutdown(socket.SHUT_RDWR)
                with contextlib.suppress(Exception):
                    sock.close()

            # Stop the transport thread
            with contextlib.suppress(Exception):
                transport.close()

        # Close the channel if it exists
        channel = getattr(connection, "remote_conn", None)
        if channel is not None:
            with contextlib.suppress(Exception):
                channel.close()

    except Exception:
        # Final catch-all
        pass
    finally:
        # Last: the hop the device session rode on.
        if bastion is not None:
            with contextlib.suppress(Exception):
                bastion.close()


class _LoginHandoff:
    """Hands a login that runs in a thread to its caller, or marks it abandoned.

    The caller may be cancelled while the thread still logs in. Exactly one
    side then closes the connection: the thread, when the caller gave up
    first, or the caller, when the login finished first.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._abandoned = False
        self._delivered: Any = None

    def deliver(self, connection: Any) -> bool:
        """Offer the connection; False when the caller has already given up."""
        with self._lock:
            if self._abandoned:
                return False
            self._delivered = connection
            return True

    def abandon(self) -> Any:
        """Give up; the connection already delivered, which the caller must close."""
        with self._lock:
            self._abandoned = True
            delivered, self._delivered = self._delivered, None
            return delivered


@dataclass
class SSHResult:
    """Result from SSH command execution."""

    command: str
    output: str
    exit_code: int
    error: str | None = None
    latency_ms: float = 0.0
    #: The device closed the session while this command ran (a reload).
    disconnected: bool = False


@dataclass
class WatchResult:
    """What ``watch_output`` read from one device (``hegemony_step_sdk.CliWatchResult``)."""

    setup: list[SSHResult]
    output: str = ""
    disconnected: bool = False
    cancelled: bool = False
    stopped: bool = False
    error: str | None = None
    elapsed_seconds: float = 0.0


#: Pause between two reads of a quiet watched session.
_WATCH_POLL_SECONDS = 0.25


# Map inventory platform strings to Netmiko device_type values.
PLATFORM_TO_NETMIKO = {
    "ios-xe": "cisco_ios",
    "ios-xr": "cisco_xr",
    "eos": "arista_eos",
    "junos": "juniper_junos",
}


#: Lines that open a config block. Only ``end`` closes one: ``exit`` inside a
#: block leaves a sub-mode on the device and is sent like any config line.
_CONFIG_ENTER_COMMANDS = ("configure terminal", "conf t", "config t")

#: Error of a result for a command not run because an earlier one failed.
_SKIPPED_ERROR = "Skipped: earlier command failed"

#: Error of a result for a command not run because the run was cancelled.
_CANCELLED_ERROR = "Skipped: the run was cancelled"

#: Config lines that start free text (a banner, a macro body, a certificate's
#: hex), which the device takes without a prompt after each line. netmiko
#: waits for the echo and the prompt after every line it checks, so, like
#: netmiko's own ``bypass_commands`` for a banner, a block holding one is
#: sent without those checks: each line then waits for the channel to go
#: quiet instead.
_FREE_TEXT_ENTRY = re.compile(
    r"^\s*(?:banner|macro\s+name|crypto\s+(?:pki|ca)\s+certificate\s+chain)\s",
    re.IGNORECASE,
)


def _is_mode_wrapper(command: str) -> bool:
    """'configure terminal' / 'end': the transport switches modes itself."""
    command_lower = command.strip().lower()
    return command_lower in _CONFIG_ENTER_COMMANDS or command_lower == "end"


def _is_save_command(command_lower: str) -> bool:
    """'write ...' / 'copy run ...': always run at privilege-exec."""
    return command_lower.startswith("write") or command_lower.startswith("copy run")


#: Output that ends a ``copy <url> <fs>`` dialogue, whether it worked or not.
#: "nknown command" is a platform without this copy command ("% Unknown
#: command" on FRR, "unknown command." on Junos): the answer is final, so do
#: not wait out the timeout.
_COPY_DONE_MARKERS = (
    "bytes copied",
    "%Error",
    "Error opening",
    "Invalid",
    "not found",
    "timed out",
    "refused",
    "Could not",
    "Incomplete command",
    "nknown command",
    "Broken pipe",
)

#: Output that means the copy failed.
_COPY_ERROR_MARKERS = (
    "%Error",
    "Error opening",
    "Error reading",
    "Invalid",
    "not found",
    "refused",
    "Could not",
    "Broken pipe",
    "timed out",
)


def _copy_answer(output: str, url: str, dest_fs: str, dest_filename: str) -> str:
    """The device's own words in a copy dialogue: ``output`` without the inputs it echoes.

    The device repeats the URL and the file name (the command echo,
    "Destination filename [<name>]?", "Accessing <url>..."), so a name like
    ``Invalid-image.bin`` must not read as the device's "Invalid".

    The URL holds "://", so it is never part of the device's own words and is
    removed everywhere. The file name is removed only where it is echoed
    (``<fs><name>`` and ``[<name>]``): a name like ``bytes`` must not cut
    "bytes copied" out of the device's answer.
    """
    echoes = [f"copy {url} {dest_fs}{dest_filename}", url]
    if dest_filename:
        if dest_fs:
            echoes.append(f"{dest_fs}{dest_filename}")
        echoes.append(f"[{dest_filename}]")
    for echoed in echoes:
        if echoed:
            output = output.replace(echoed, "")
    return output


#: What IOS asks before a copy to startup-config, unless 'file prompt quiet'
#: is set: the destination file name, then on some platforms a confirmation
#: to overwrite it. Enter takes the answer the device offers.
_COPY_QUESTION = r"(?:Destination filename \[[^\]\n]*\]\?|\[confirm\])"

#: How often a command answering prompts reads the session.
_PROMPT_POLL_SECONDS = 0.2

#: A copy to startup-config asks at most these two questions.
_MAX_COPY_ANSWERS = 2


#: The questions a copy to startup-config asks, answered with Enter as the
#: built-in dialogue does, after any the step lists itself.
_STARTUP_COPY_PROMPTS = (
    CliPrompt(expect=r"Destination filename \[[^\]\n]*\]\?"),
    CliPrompt(expect=r"\[confirm\]"),
)

#: Error of a result for a command not run because an earlier one may have left
#: the device at a question: its text would be taken as the answer.
_LEFT_WAITING_ERROR = "Skipped: an earlier command may have left the device waiting at a question"
_CLOSED_ERROR = "Skipped: the device closed the session"


class _SessionClosed(Exception):
    """The device closed the session while a command ran; ``output`` is what it sent first."""

    def __init__(self, output: str) -> None:
        super().__init__("The device closed the session")
        self.output = output


def _session_open(connection: Any) -> bool:
    """Whether the SSH session is still open, from paramiko's own state.

    A session the device closed cleanly reads as silence rather than an
    error, so a command that ran into silence asks here. Nothing is written
    to the device: a probe byte could reach one that waits at a question. A
    session that went silent without closing (the network dropped it)
    counts as open, since nothing proves it closed.
    """
    channel = getattr(connection, "remote_conn", None)
    if channel is None:
        return True
    # Only real booleans count: anything else proves nothing.
    if getattr(channel, "closed", None) is True or getattr(channel, "eof_received", None) is True:
        return False
    transport = getattr(channel, "transport", None)
    is_active = getattr(transport, "is_active", None)
    if callable(is_active):
        try:
            return is_active() is not False
        except Exception:  # noqa: BLE001 - a check that cannot run proves nothing
            return True
    return True


def _closed_result(command: str, output: str, latency_ms: float) -> SSHResult:
    """The result of a command during which the device closed the session.

    ``disconnected`` stops the commands after it either way. A device error
    in what it printed first keeps it a failed command (exit code 1), which
    the step never accepts as an allowed disconnect; otherwise exit code -1.
    """
    cli_error = _detect_cli_error(output) if command.strip() else None
    return SSHResult(
        command=command,
        output=output,
        exit_code=1 if cli_error else -1,
        error=cli_error or "The device closed the session",
        latency_ms=latency_ms,
        disconnected=True,
    )


def _is_startup_copy(command: str) -> bool:
    """'copy <source> startup-config', the destination in any abbreviation."""
    words = command.lower().split()
    if len(words) != 3 or words[0] != "copy":
        return False
    destination = words[2].removeprefix("nvram:")
    return len(destination) >= 3 and "startup-config".startswith(destination)


def _plan_config_set(commands: list[str]) -> list[tuple[bool, list[int]]]:
    """Split a config command set into ordered steps of command indexes.

    A step is ``(True, indexes)`` for a config block, sent in one stay in
    config mode, or ``(False, [index])`` for one command run at
    privilege-exec. A block opens at 'configure terminal' and closes only at
    'end'; both wrappers belong to their block. A save command inside a block
    splits it and runs between the two halves. Running the steps in turn
    keeps the order the commands were written in.
    """
    steps: list[tuple[bool, list[int]]] = []
    block: list[int] | None = None
    in_config = False
    for idx, cmd in enumerate(commands):
        cmd_lower = cmd.strip().lower()
        if cmd_lower in _CONFIG_ENTER_COMMANDS:
            in_config = True
        if cmd_lower == "end" and not in_config:
            # Nothing to close: a block of one wrapper, which sends nothing.
            steps.append((True, [idx]))
        elif in_config and not _is_save_command(cmd_lower):
            if block is None:
                block = []
                steps.append((True, block))
            block.append(idx)
            if cmd_lower == "end":
                in_config = False
                block = None
        else:
            block = None
            steps.append((False, [idx]))
    return steps


def _skipped(command: str, reason: str) -> SSHResult:
    """Result for a command not run, with ``reason`` as its error."""
    return SSHResult(command=command, output="", exit_code=-1, error=reason)


def _next_prompt(
    output: str, start: int, answers: dict[str, str], answered: set[str]
) -> tuple[str | None, str, int]:
    """The first prompt in ``output`` from ``start`` that is not answered yet.

    Matches ignore case. Returns ``(prompt, answer, resume)``: the prompt and
    its answer, or None and "" when none is there, and where the next scan
    starts. That is just past the prompt found, so a second question in the
    same output is found next; or, when none was found, the last characters
    of ``output`` that could begin a prompt, so a prompt that one read cut in
    two is found once the rest arrives. The prompt found joins ``answered``.
    """
    output_lower = output.lower()
    found: tuple[int, str, str] | None = None
    for prompt, answer in answers.items():
        key = prompt.lower()
        if not key or key in answered:
            continue
        index = output_lower.find(key, start)
        if index >= 0 and (found is None or index < found[0]):
            found = (index, prompt, answer)
    if found is None:
        longest = max((len(prompt) for prompt in answers), default=1)
        return None, "", max(start, len(output_lower) - longest + 1)
    index, prompt, answer = found
    answered.add(prompt.lower())
    return prompt, answer, index + len(prompt)


class SSHTransport:
    """SSH transport client for network device CLI access using Netmiko."""

    #: check_type-style id claimed under the hegemony.device_transports group.
    transport_id = "netmiko"

    #: Feature flag the host checks before passing ``output_sink`` (Phase B
    #: live streaming): hosts that predate sinks never pass the kwarg, and
    #: hosts that support them skip wheels without this attribute.
    supports_output_sink = True

    #: Feature flag the host checks before passing ``host_key_verifier``, as
    #: for the output sink.
    supports_host_key_verifier = True
    _allow_legacy_ssh = False
    #: The connection spec, for each hop's inventory legacy flag.
    _spec: DeviceConnectionSpec | None = None

    def configure_ssh_security(self, *, allow_legacy: bool = False) -> None:
        """Set the step's policy before executing commands; applies to both SSH hops.

        A hop the inventory allows legacy SSH for keeps that without it.
        """
        if not isinstance(allow_legacy, bool):
            raise ValueError("allow_legacy must be a boolean")
        self._allow_legacy_ssh = allow_legacy

    #: Feature flag: ``configure_cli_prompts`` answers the questions a step lists.
    supports_cli_prompts = True
    _cli_prompts: tuple[CliPrompt, ...] = ()
    #: Set when a command may have left the device at a question.
    _left_waiting = False

    def configure_cli_prompts(self, prompts: Sequence[CliPrompt]) -> None:
        """Set the questions the step's commands may ask, and what to answer."""
        self._cli_prompts = tuple(prompts)

    #: Feature flag: a result is ``disconnected`` when the device closed the
    #: session while that exec command ran, such as on a reload.
    supports_disconnect_reports = True
    #: Whether the running exec command was written to the device.
    _command_sent = False

    def _legacy(self, *, jump_host: bool) -> bool:
        """Whether a hop may use legacy SSH: the step setting, or that hop's inventory flag."""
        return hop_allows_legacy(
            self._spec, jump_host=jump_host, step_setting=self._allow_legacy_ssh
        )

    #: Feature flag the host checks before passing ``ssh_algorithm_recorder``.
    supports_ssh_algorithm_recorder = True

    @staticmethod
    def ssh_algorithm_lists(allow_legacy: bool = False) -> dict[str, tuple[str, ...]]:
        """What this transport offers, by kind, with or without ``allow_legacy_ssh``.

        The exact lists its connections and its bastion hop use, read from a
        Paramiko transport set up the same way on an unconnected socket.
        """
        return _offered_algorithms(allow_legacy)

    def __init__(
        self,
        spec: DeviceConnectionSpec,
        *,
        cancellation_registry: ConnectionCancellationRegistry | None = None,
        step_run_id: str | None = None,
        output_sink: TransportOutputSink | None = None,
        host_key_verifier: HostKeyVerifier | None = None,
        ssh_algorithm_recorder: SshAlgorithmRecorder | None = None,
    ):
        """Initialize the netmiko transport from a resolved connection spec.

        Args:
            spec: Fully-resolved connection parameters (credentials already
                resolved by the host).
            cancellation_registry: Host registry used to force-close live
                connections on cancellation; a no-op registry is used when None.
            step_run_id: Key under which connections register for cancellation.
            output_sink: Optional host-built sink for live output streaming.
                Netmiko runs in an executor thread, so chunks are pushed via
                the sink's thread-safe entry point. Only timing-mode commands
                stream (``send_command`` is prompt-based and yields no partial
                output).
            host_key_verifier: The host's SSH host-key trust. Each hop accepts
                only the keys it names. Without one the transport refuses to
                connect; it never connects unchecked on its own. A verifier that
                answers None for a host (checks switched off) is the opt-out.
                Netmiko runs in an executor thread, so the verifier is called
                on the event loop the transport's async methods run on.
            ssh_algorithm_recorder: The host's record of what each hop's key
                exchange agreed on, told once the hop is logged in. Called
                from the executor thread netmiko runs in.
        """
        if ConnectHandler is None:
            raise ImportError(
                "netmiko is required for the netmiko transport. Install with: pip install netmiko"
            )

        self._spec = spec
        self.host = spec.host
        self.port = spec.port
        self.step_run_id = step_run_id
        self._cancellation_registry: ConnectionCancellationRegistry = (
            cancellation_registry if cancellation_registry is not None else _NULL_CANCELLATION
        )
        self._output_sink = output_sink
        #: Duck-typed flag handlers read to skip duplicate completed-output
        #: emissions for paths this transport streams live.
        self.streams_timing_output = output_sink is not None
        #: Likewise for what ``watch_output`` reads.
        self.streams_watch_output = output_sink is not None

        self.username = spec.username or None
        self.password = spec.password
        self.secret = spec.enable_secret

        # Validate username is provided (fail fast)
        if not self.username:
            raise ValueError("SSH username required (device access_config.ssh.username_ref)")

        self.platform = spec.platform
        self.device_type = PLATFORM_TO_NETMIKO.get(spec.platform, "cisco_ios")
        self.connect_timeout = spec.connect_timeout
        self.command_timeout = spec.command_timeout
        self.jump_host = spec.jump_host
        self._host_key_verifier = host_key_verifier
        self._ssh_algorithm_recorder = ssh_algorithm_recorder
        #: The event loop of the latest async call, for the verifier.
        self._loop: asyncio.AbstractEventLoop | None = None

    async def _run_in_thread(self, func: Callable[[], _T]) -> _T:
        """Run blocking netmiko code in the default executor."""
        loop = asyncio.get_running_loop()
        self._loop = loop
        return await loop.run_in_executor(None, func)

    def _from_loop(self, coroutine: Coroutine[Any, Any, _T]) -> _T:
        """Run a verifier coroutine on the caller's event loop; wait in this thread.

        The async methods record their loop before they hand the blocking work
        to an executor thread. Called directly, outside them, the coroutine
        runs on a loop of its own here.
        """
        loop = self._loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not None and (loop is None or loop is running):
            # Waiting here would block the very loop the coroutine needs.
            coroutine.close()
            raise RuntimeError(
                "the SSH host-key check cannot wait for the verifier on the event loop "
                "it runs on; netmiko connects in an executor thread"
            )
        if loop is None or loop.is_closed():
            return asyncio.run(coroutine)
        future = asyncio.run_coroutine_threadsafe(coroutine, loop)
        try:
            return future.result(timeout=_VERIFIER_TIMEOUT_SECONDS)
        except BaseException:
            future.cancel()
            raise

    def _hop_keys(
        self,
        host: str,
        port: int,
        *,
        dial: Callable[[float], Any],
        timeout: float,
        allow_legacy: bool,
    ) -> tuple[str, ...] | None:
        """The keys hop ``host:port`` may present; None connects without a check.

        On first contact the key the host presents is fetched over a fresh
        ``dial(timeout)`` stream without logging in, and recorded through the
        verifier, so the login that follows accepts only that key and no
        credential is sent before it is recorded. Without a verifier the hop is
        refused before it is dialled.
        """
        verifier = self._host_key_verifier
        if verifier is None:
            raise HostKeyRejectedError(
                f"refusing to connect to {host}:{port}: no SSH host-key verifier was given, "
                "so the key the host presents cannot be checked"
            )
        keys = self._from_loop(verifier.trusted_keys(host, port))
        if keys is None or keys:
            return keys
        presented = _presented_key(dial(timeout), timeout, allow_legacy=allow_legacy)
        self._from_loop(verifier.learn(host, port, presented))
        return (presented,)

    def _refusal(
        self, exc: BaseException, host: str, port: int, keys: tuple[str, ...] | None
    ) -> HostKeyRejectedError | None:
        """The error to raise when ``exc`` is hop ``host:port`` failing its key check.

        paramiko compares the key the host presents with the trusted ones and
        raises ``BadHostKeyException``, which carries the presented key.
        """
        verifier = self._host_key_verifier
        if verifier is None or keys is None:
            return None
        bad = _bad_host_key(exc)
        if bad is None:
            return None
        return self._from_loop(verifier.rejected(host, port, _key_line(bad.key)))

    def _record_algorithms(self, client: Any, host: str, port: int) -> None:
        """Tell the host what hop ``host:port`` agreed on; never fails the connection."""
        recorder = self._ssh_algorithm_recorder
        if recorder is None:
            return
        try:
            algorithms = _agreed_algorithms(client)
            if algorithms is not None:
                recorder.record(host, port, algorithms)
        except Exception:  # noqa: BLE001 - the record is evidence, not a condition
            logger.debug("could not record the SSH algorithms of %s:%s", host, port, exc_info=True)

    def _dial_device(self, bastion: Any, timeout: float) -> Any:
        """A fresh stream to the device: a socket, or a channel of the bastion."""
        if bastion is None:
            return socket.create_connection((self.host, self.port), timeout=timeout)
        transport = bastion.get_transport()
        if transport is None:
            raise OSError("bastion SSH transport unavailable")
        return transport.open_channel(
            "direct-tcpip", (self.host, self.port), ("127.0.0.1", 0), timeout=timeout
        )

    def _stream_from_thread(self, text: Any) -> None:
        """Push a session chunk to the live-output sink (executor thread)."""
        if self._output_sink is None or not text:
            return
        try:
            self._output_sink.push_from_thread(str(text))
        except Exception:  # noqa: BLE001 - streaming must never fail the command
            logger.debug("output sink push failed", exc_info=True)

    def _stream_flush_from_thread(self) -> None:
        """Drain any buffered live output at the end of a streamed command."""
        if self._output_sink is None:
            return
        try:
            self._output_sink.flush_from_thread()
        except Exception:  # noqa: BLE001 - best-effort tail flush
            logger.debug("output sink flush failed", exc_info=True)

    @staticmethod
    def _load_jump_private_key(pem: str):
        """Parse a PEM private key for the bastion login (any paramiko type)."""
        import io

        for key_cls in (
            paramiko.Ed25519Key,
            paramiko.ECDSAKey,
            paramiko.RSAKey,
        ):
            with contextlib.suppress(Exception):
                return key_cls.from_private_key(io.StringIO(pem))
        raise ValueError("unsupported jump-host private key format")

    def _open_jump_channel(self):
        """SSH session #1 to the bastion plus a direct-tcpip channel to the device.

        Only bastion credentials are presented here (design-dind-sandbox.md
        §11.1); the device session runs inside the returned channel with device
        credentials only. The bastion's host key is checked like the device's.
        """
        jump = self.jump_host
        assert jump is not None
        if paramiko is None:  # pragma: no cover - netmiko always brings paramiko
            raise ImportError("paramiko is required for jump-host support")
        logger.info(f"Connecting to jump host {jump.host}:{jump.port} as {jump.username}")
        keys = self._hop_keys(
            jump.host,
            jump.port,
            dial=lambda timeout: socket.create_connection((jump.host, jump.port), timeout=timeout),
            timeout=self.connect_timeout,
            allow_legacy=self._legacy(jump_host=True),
        )
        client = paramiko.SSHClient()
        _set_host_keys(client, jump.host, jump.port, keys)
        started = time.perf_counter()
        # When the inventory supplies a key, present exactly that one and
        # nothing else — an agent or an on-disk key silently substituting for
        # the configured credential is the opposite of what was asked for.
        # With no key configured, fall back to the agent and the default
        # identities, matching what the asyncssh transport does by omitting
        # client_keys: otherwise a bastion reachable only by agent key cannot
        # be reached at all from this transport.
        explicit_key = self._load_jump_private_key(jump.private_key) if jump.private_key else None
        try:
            try:
                client.connect(
                    jump.host,
                    port=jump.port,
                    username=jump.username or None,
                    password=jump.password or None,
                    pkey=explicit_key,
                    allow_agent=explicit_key is None,
                    look_for_keys=explicit_key is None,
                    timeout=self.connect_timeout,
                    transport_factory=partial(
                        _KexinitKeepingTransport,
                        allow_legacy=self._legacy(jump_host=True),
                        skip_rejected_keys=explicit_key is None,
                    ),
                )
            except Exception as exc:
                refusal = self._refusal(exc, jump.host, jump.port, keys)
                if refusal is None:
                    raise
                raise refusal from exc
            self._record_algorithms(client, jump.host, jump.port)
            transport = client.get_transport()
            if transport is None:
                raise OSError("bastion SSH transport unavailable")
            channel = transport.open_channel(
                "direct-tcpip",
                (self.host, self.port),
                ("127.0.0.1", 0),
                timeout=self._remaining_connect_budget(started),
            )
        except BaseException:
            with contextlib.suppress(Exception):
                client.close()
            raise
        return client, channel, self._remaining_connect_budget(started)

    def _remaining_connect_budget(self, started: float) -> float:
        """What is left of ``connect_timeout`` since ``started``, floored.

        ``connect_timeout`` is one budget for reaching the device, not a
        per-hop allowance: charging it separately to the bastion login, the
        direct-tcpip channel and the device login lets a slow bastion stretch
        a 30 s setting into 90 s of real waiting. The floor keeps a bastion
        that ate the whole budget surfacing as a device-connect timeout rather
        than an immediate zero-timeout failure that hides which hop was slow.
        """
        return max(self.connect_timeout - (time.perf_counter() - started), 1.0)

    def _connect_device(self):
        """Open the netmiko connection, via the bastion channel when one is set.

        The bastion client rides the returned connection under
        ``_JUMP_CLIENT_ATTR`` so ``_safe_disconnect`` tears the hop down with
        the session — call sites stay hop-agnostic.
        """
        assert ConnectHandler is not None  # Validated in __init__
        bastion = None
        device_timeout = None
        if self.jump_host is not None:
            bastion, channel, device_timeout = self._open_jump_channel()
        known_hosts_file = None
        try:
            keys = self._hop_keys(
                self.host,
                self.port,
                dial=partial(self._dial_device, bastion),
                timeout=self.connect_timeout if device_timeout is None else device_timeout,
                allow_legacy=self._legacy(jump_host=False),
            )
            params = self._get_connection_params(connect_timeout=device_timeout)
            if bastion is not None:
                params["sock"] = channel
            if keys is not None:
                # Only the trusted keys, from a file of their own: no system or
                # user known_hosts, and an unknown key is refused, not added.
                known_hosts_file = _write_known_hosts(self.host, self.port, keys)
                params.update(
                    ssh_strict=True,
                    system_host_keys=False,
                    alt_host_keys=True,
                    alt_key_file=known_hosts_file,
                )
            try:
                # Opened in two steps, so the paramiko client netmiko builds
                # keeps what the key exchange agreed on.
                connection: Any = ConnectHandler(**params, auto_connect=False)
                _keep_kexinit(connection, allow_legacy=self._legacy(jump_host=False))
                connection._open()
            except Exception as exc:
                refusal = self._refusal(exc, self.host, self.port, keys)
                if refusal is not None:
                    raise refusal from exc
                incompatible = _incompatible_peer(exc)
                if incompatible is not None:
                    raise incompatible from exc
                raise
        except BaseException:
            if bastion is not None:
                with contextlib.suppress(Exception):
                    bastion.close()
            raise
        finally:
            if known_hosts_file is not None:
                with contextlib.suppress(OSError):
                    os.unlink(known_hosts_file)
        if bastion is not None:
            setattr(connection, _JUMP_CLIENT_ATTR, bastion)
        self._record_algorithms(getattr(connection, "remote_conn_pre", None), self.host, self.port)
        return connection

    def _get_connection_params(self, *, connect_timeout: float | None = None) -> dict[str, Any]:
        """Get Netmiko connection parameters."""
        timeout = self.connect_timeout if connect_timeout is None else connect_timeout
        params = {
            "device_type": self.device_type,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "password": self.password,
            "timeout": timeout,
            # The TCP connect itself; netmiko's own default is 10 s.
            "conn_timeout": timeout,
            "global_delay_factor": 1,
            "fast_cli": True,
        }
        if self.secret:
            params["secret"] = self.secret
        return params

    def _is_config_command_set(self, commands: list[str]) -> bool:
        """
        Check if commands are a configuration command set.

        A config command set starts with 'configure terminal' (or 'conf t' /
        'config t'); see ``_plan_config_set`` for how it is run. The first
        non-blank command decides, so a leading blank line does not turn
        configuration mode off.
        """
        first_cmd = next((cmd.strip().lower() for cmd in commands if cmd.strip()), "")
        return first_cmd in _CONFIG_ENTER_COMMANDS

    def _skip_reason(self) -> str:
        """Why the commands after a failure are not run.

        Cancelling the run closes the session, so the command running then
        fails; the rest are skipped because of the cancellation, not that
        failure.
        """
        if self._cancellation_registry.is_cancelled(self.step_run_id):
            return _CANCELLED_ERROR
        return _SKIPPED_ERROR

    def _run_exec_command(self, connection, command: str) -> SSHResult:
        """Run one command at privilege-exec; a CLI error pattern gives exit code 1."""
        start = time.perf_counter()
        # Only a session that closes after the command went out can be the
        # command's doing (a reload); one that closed before it is not.
        self._command_sent = False
        try:
            if not command.strip():
                connection.write_channel("\n")
                raw_output = connection.read_channel()
            elif prompts := prompts_for(command, self._cli_prompts):
                if _is_startup_copy(command):
                    # The flow's entries first; the copy's own questions still answered.
                    prompts = [*prompts, *_STARTUP_COPY_PROMPTS]
                raw_output = self._send_with_prompts(connection, command, prompts)
            elif _is_startup_copy(command):
                raw_output = self._send_startup_copy(connection, command)
            else:
                # send_command drops what it read when it raises, so a device
                # error printed before the session closed would be lost: a
                # close here is never reported as the command's disconnect.
                # A command that may end the session goes through the prompt
                # path (a prompts entry whose pattern matches it), which keeps
                # all of its output.
                self._command_sent = False
                raw_output = connection.send_command(
                    command,
                    read_timeout=self.command_timeout,
                    strip_prompt=True,
                    strip_command=True,
                )
        except Exception as e:
            latency_ms = (time.perf_counter() - start) * 1000
            # Every close the prompt path can attribute to the command raises
            # _SessionClosed with the output read so far; any other error,
            # also on a session that closed meanwhile, stays a failure.
            closed = self._command_sent and isinstance(e, _SessionClosed)
            # Cancelling the run closes the session too; that is no reload.
            if closed and not self._cancellation_registry.is_cancelled(self.step_run_id):
                logger.warning(f"{self.host} closed the session during a command")
                return _closed_result(command, getattr(e, "output", ""), latency_ms)
            logger.error(f"Command on {self.host} failed: {type(e).__name__}")
            error = self._exception_error(e)
            if isinstance(e, (ReadTimeout, CliPromptError)):
                # The device may still be waiting at a question.
                self._left_waiting = True
            if isinstance(e, ReadTimeout):
                # The device may be waiting at a question the step did not list.
                error += "; if the command asks a question, list it under prompts"
            return SSHResult(
                command=command,
                output="",
                exit_code=-1,
                error=error,
                latency_ms=latency_ms,
            )
        latency_ms = (time.perf_counter() - start) * 1000

        # Ensure output is always a string
        output: str
        if raw_output is None:
            output = ""
            logger.warning(f"Command on {self.host} returned no output (connection issue?)")
        else:
            output = str(raw_output)

        # Check for CLI error patterns in output
        cli_error = None if not command.strip() else _detect_cli_error(output)
        if cli_error:
            logger.warning(f"Command on {self.host} returned a CLI error")
            return SSHResult(
                command=command,
                output=output,
                exit_code=1,  # Non-zero for CLI error
                error=cli_error,
                latency_ms=latency_ms,
            )
        logger.info(f"Command on {self.host} completed in {latency_ms:.0f}ms")
        return SSHResult(command=command, output=output, exit_code=0, latency_ms=latency_ms)

    def _send_with_prompts(self, connection, command: str, prompts: Sequence[CliPrompt]) -> str:
        """Run ``command``, answering the questions ``prompts`` list, until the prompt returns.

        The session is read here rather than by send_command, so the output is
        kept: a question nobody listed fails the command with the line the
        device is waiting at. ``command_timeout`` bounds each wait, from the
        command or an answer to the next question or the prompt. The output
        keeps neither the command echo nor the trailing prompt.
        """
        prompt = connection.find_prompt().strip()
        dialogue = PromptDialogue(prompts)
        connection.write_channel(command + connection.RETURN)
        self._command_sent = True
        output = ""
        # Where the output after the latest answer starts: the question just
        # answered is not read as a new one.
        since_answer = 0
        deadline = time.monotonic() + self.command_timeout
        while True:
            if self._cancellation_registry.is_cancelled(self.step_run_id):
                raise CliPromptError("The step was cancelled while the command ran")
            expired = time.monotonic() >= deadline
            try:
                chunk = connection.read_channel()
            except (OSError, EOFError) as exc:
                # A read error is the device closing the session only when
                # the session is closed; otherwise it fails the command.
                if not _session_open(connection):
                    raise _SessionClosed(output) from exc
                raise
            if not chunk and not _session_open(connection):
                raise _SessionClosed(output)
            if chunk:
                output += chunk
                recent = output[since_answer:]
                if last_line(recent) == prompt:
                    break
                answer = None if expired else dialogue.answer_for(recent)
                if answer is not None:
                    try:
                        connection.write_channel(answer + connection.RETURN)
                    except Exception as exc:
                        # Keep what the device printed, a device error included.
                        if not _session_open(connection):
                            raise _SessionClosed(output) from exc
                        raise
                    since_answer = len(output)
                    deadline = time.monotonic() + self.command_timeout
                    continue
            if expired or time.monotonic() >= deadline:
                raise CliPromptError(
                    f"Timed out after {self.command_timeout:g} seconds; {waiting_at(output)} "
                    "(list that question under prompts if the command should answer it)"
                )
            time.sleep(_PROMPT_POLL_SECONDS)
        lines = output.rstrip().splitlines()
        if lines and lines[0].strip() == command.strip():
            lines.pop(0)
        if lines and lines[-1].strip() == prompt:
            lines.pop()
        return "\n".join(lines)

    def _send_startup_copy(self, connection, command: str) -> str:
        """Run a copy to startup-config, answering its questions with Enter.

        Waiting for the prompt alone, as send_command does, runs into the
        command timeout while the device asks for the destination file name,
        so each read also stops at the questions such a copy asks. The output
        keeps neither the command echo nor the trailing prompt, like
        send_command's.
        """
        prompt = connection.find_prompt()
        expect = f"{re.escape(prompt)}|{_COPY_QUESTION}"
        question_at_end = re.compile(rf"{_COPY_QUESTION}\s*\Z")
        chunk = str(
            connection.send_command(
                command,
                expect_string=expect,
                read_timeout=self.command_timeout,
                strip_prompt=False,
                strip_command=True,
            )
        )
        output = chunk
        answers = 0
        while question_at_end.search(chunk):
            if answers == _MAX_COPY_ANSWERS:
                raise RuntimeError("The device kept asking questions about the copy")
            answers += 1
            chunk = str(
                connection.send_command(
                    "",
                    expect_string=expect,
                    read_timeout=self.command_timeout,
                    strip_prompt=False,
                    strip_command=False,
                    cmd_verify=False,
                )
            )
            output += chunk
        lines = output.rstrip().splitlines()
        if lines and lines[-1].strip() == prompt.strip():
            lines.pop()
        return "\n".join(lines)

    def _run_config_block(self, connection, block: list[str]) -> list[SSHResult]:
        """Send one config block a line at a time; one result per line.

        Each line is its own send_config_set, so the device's answer to it
        is checked before the next line goes out: at the first line the
        device rejects the block stops, and every line after it is recorded
        as skipped, not sent. The first call enters config mode and the last
        one leaves it, as a single config set would, so the mode wrappers
        are not sent and get an empty result.
        """
        sent = [idx for idx, cmd in enumerate(block) if not _is_mode_wrapper(cmd)]
        if not sent:
            return [SSHResult(command=cmd, output="", exit_code=0) for cmd in block]
        cmd_verify = not any(_FREE_TEXT_ENTRY.match(block[idx]) for idx in sent)

        results: list[SSHResult] = []
        transcript = ""
        last_run: SSHResult | None = None
        skip_reason: str | None = None
        line_number = 0
        block_start = time.perf_counter()
        for idx, cmd in enumerate(block):
            if skip_reason is not None:
                results.append(_skipped(cmd, skip_reason))
                continue
            if _is_mode_wrapper(cmd):
                results.append(SSHResult(command=cmd, output="", exit_code=0))
                continue
            line_number += 1
            mode_options: dict[str, bool] = {}
            if idx != sent[0]:
                mode_options["enter_config_mode"] = False
            if idx != sent[-1]:
                mode_options["exit_config_mode"] = False
            start = time.perf_counter()
            try:
                output = connection.send_config_set(
                    [cmd],
                    read_timeout=self.command_timeout,
                    cmd_verify=cmd_verify,
                    **mode_options,
                )
            except Exception as e:
                latency_ms = (time.perf_counter() - start) * 1000
                logger.error(
                    f"Config line {line_number} of {len(sent)} on {self.host} failed: "
                    f"{type(e).__name__}"
                )
                last_run = SSHResult(
                    command=cmd,
                    output="",
                    exit_code=-1,
                    error=self._exception_error(e),
                    latency_ms=latency_ms,
                )
                results.append(last_run)
                skip_reason = self._skip_reason()
                continue
            latency_ms = (time.perf_counter() - start) * 1000
            output = "" if output is None else str(output)
            transcript += output
            config_error = _detect_cli_error(output)
            last_run = SSHResult(
                command=cmd,
                output="",
                exit_code=1 if config_error else 0,
                error=config_error,
                latency_ms=latency_ms,
            )
            results.append(last_run)
            if config_error:
                logger.warning(
                    f"Config line {line_number} of {len(sent)} on {self.host} returned a CLI error"
                )
                skip_reason = self._skip_reason()
        if skip_reason is None:
            block_ms = (time.perf_counter() - block_start) * 1000
            logger.info(f"Config block of {len(sent)} lines ran on {self.host} in {block_ms:.0f}ms")

        # The block's whole session transcript goes on exactly one result,
        # the last line that ran, as the transcript of a single config set
        # did: the handler joins the outputs into one evidence artifact.
        if last_run is not None:
            last_run.output = transcript
        return results

    def _exception_error(self, error: Exception) -> str:
        """The error text of a command that raised ``error``.

        netmiko's ReadTimeout names the pattern it waited for, and for a
        command's echo that is the command itself, regex-escaped: a secret in
        it would then no longer match the host's redaction of secret values.
        """
        if isinstance(error, ReadTimeout):
            return f"Timed out after {self.command_timeout:g} seconds reading the device's answer"
        return str(error)

    def _execute_commands_sync(self, commands: list[str]) -> list[SSHResult]:
        """
        Execute commands synchronously using Netmiko.

        This runs in a thread pool to avoid blocking the event loop.
        Automatically detects config mode vs show commands and uses
        appropriate Netmiko methods.
        """
        results: list[SSHResult] = []
        held = self._held
        connection = held
        self._left_waiting = False

        try:
            if held is None:
                connection = self._login()

            if self._is_config_command_set(commands):
                # Config blocks and exec commands run in the order written.
                # After the first failure nothing more runs, so a save
                # command never stores a half-applied change.
                skip_reason: str | None = None
                for is_config, indexes in _plan_config_set(commands):
                    step = [commands[idx] for idx in indexes]
                    if skip_reason is not None:
                        results.extend(_skipped(cmd, skip_reason) for cmd in step)
                        continue
                    if is_config:
                        step_results = self._run_config_block(connection, step)
                    else:
                        step_results = [self._run_exec_command(connection, step[0])]
                    results.extend(step_results)
                    if any(r.exit_code != 0 for r in step_results):
                        skip_reason = self._skip_reason()
            else:
                # Execute show/exec commands individually. After a command that
                # may have left the device at a question, the next one would be
                # taken as the answer, so the rest are not sent.
                self._left_waiting = False
                for index, command in enumerate(commands):
                    results.append(self._run_exec_command(connection, command))
                    if results[-1].disconnected:
                        results.extend(
                            _skipped(cmd, _CLOSED_ERROR) for cmd in commands[index + 1 :]
                        )
                        break
                    if self._left_waiting:
                        results.extend(
                            _skipped(cmd, _LEFT_WAITING_ERROR) for cmd in commands[index + 1 :]
                        )
                        break

        except NetmikoAuthenticationException as e:
            logger.error(f"Authentication failed to {self.host}: {e}")
            for command in commands:
                results.append(
                    SSHResult(
                        command=command,
                        output="",
                        exit_code=-1,
                        error=f"Authentication failed: {e}",
                        latency_ms=0.0,
                    )
                )
        except NetmikoTimeoutException as e:
            logger.error(f"Connection timeout to {self.host}: {e}")
            for command in commands:
                results.append(
                    SSHResult(
                        command=command,
                        output="",
                        exit_code=-1,
                        error=f"Connection timeout: {e}",
                        latency_ms=0.0,
                    )
                )
        except Exception as e:
            logger.error(f"SSH connection to {self.host}:{self.port} failed: {e}")
            for command in commands:
                results.append(
                    SSHResult(
                        command=command,
                        output="",
                        exit_code=-1,
                        error=f"SSH connection failed: {e}",
                        latency_ms=0.0,
                    )
                )
        finally:
            if held is None:
                self._logout(connection)
            elif self._left_waiting or not _session_open(held):
                # The device closed the held session, or may wait at a
                # question the next command would answer: the next caller
                # sees session_open False and opens a new one.
                self._drop_held()

        return results

    def _login(self):
        """Connect, register for cancellation and enter enable mode; the connection."""
        logger.info(f"Connecting to {self.host}:{self.port} as {self.username}")
        connect_start = time.perf_counter()
        connection = self._connect_device()
        connect_time = (time.perf_counter() - connect_start) * 1000
        logger.info(f"Connected to {self.host} in {connect_time:.0f}ms")
        # Register connection for cancellation support
        if self.step_run_id:
            self._cancellation_registry.register(self.step_run_id, connection)
        try:
            # Enter enable mode if we have a secret
            if self.secret:
                connection.enable()
        except BaseException:
            self._logout(connection)
            raise
        return connection

    def _logout(self, connection) -> None:
        """Unregister ``connection`` from cancellation, then close it."""
        if self.step_run_id and connection:
            self._cancellation_registry.unregister(self.step_run_id, connection)
        _safe_disconnect(connection)

    def _drop_held(self) -> None:
        """Close the held session, if any, and forget it."""
        held, self._held = self._held, None
        if held is not None:
            self._logout(held)

    #: Feature flag: ``open_session`` keeps one login for later
    #: ``execute_commands`` calls, as ``wait_for`` steps poll on.
    supports_held_session = True
    #: The connection ``open_session`` holds; None while none is held.
    _held: Any = None

    async def open_session(self) -> None:
        """Log in now and keep the session for later ``execute_commands`` calls.

        Those calls then run on it instead of logging in each time. A session
        already held is closed first. Raises the login's error when it fails
        (refused, timed out, authentication, host key).
        """
        await self.close_session()
        handoff = _LoginHandoff()

        def login() -> Any:
            connection = self._login()
            if not handoff.deliver(connection):
                # The caller was cancelled while this ran; nobody holds it.
                self._logout(connection)
            return connection

        try:
            self._held = await self._run_in_thread(login)
        except asyncio.CancelledError:
            # The login thread runs on. Whichever side comes second closes
            # its connection, also when the event loop is shutting down.
            orphan = handoff.abandon()
            if orphan is not None:
                self._logout(orphan)
            raise

    @property
    def session_open(self) -> bool:
        """Whether a held session exists and the device has not closed it.

        Read from the SSH library's state only; nothing is sent. A session
        that went silent without closing still counts as open.
        """
        return self._held is not None and _session_open(self._held)

    async def close_session(self) -> None:
        """Close the held session, if any (idempotent)."""
        if self._held is not None:
            await self._run_in_thread(self._drop_held)

    #: Feature flag: ``watch_output`` follows what the device prints
    #: (``hegemony_step_sdk.CliWatchTransport``, for ``netcli.watch``).
    supports_cli_watch = True

    def _watch_sync(
        self,
        commands: list[str],
        duration_seconds: float,
        keepalive_seconds: float,
        stop: threading.Event,
        on_output: Callable[[str], bool] | None = None,
    ) -> WatchResult:
        """Run the setup commands, then read the channel until the watch is over."""
        held = self._held
        connection = held
        outcome = WatchResult(setup=[])
        try:
            if held is None:
                connection = self._login()
            self._left_waiting = False
            for command in commands:
                if not command.strip():
                    continue
                if stop.is_set() or self._cancellation_registry.is_cancelled(self.step_run_id):
                    # Cancelled while an earlier command ran: send nothing more.
                    outcome.cancelled = True
                    return outcome
                result = self._run_exec_command(connection, command)
                outcome.setup.append(result)
                if result.exit_code != 0:
                    outcome.disconnected = result.disconnected
                    # Cancelling closes the session, which fails the command.
                    outcome.cancelled = stop.is_set() or self._cancellation_registry.is_cancelled(
                        self.step_run_id
                    )
                    return outcome
            # Everything the device sends from here on is the watch's, also a
            # log message already waiting: nothing is read and thrown away.
            parts: list[str] = []
            started = time.monotonic()
            deadline = started + duration_seconds
            next_keepalive = started + keepalive_seconds if keepalive_seconds > 0 else None
            try:
                while True:
                    if stop.is_set() or self._cancellation_registry.is_cancelled(self.step_run_id):
                        outcome.cancelled = True
                        break
                    chunk = connection.read_channel()
                    if chunk:
                        parts.append(str(chunk))
                        self._stream_from_thread(chunk)
                        if on_output is not None and on_output(str(chunk)):
                            outcome.stopped = True
                            break
                    elif not _session_open(connection):
                        # A cancel closes the session too: report it as a cancel.
                        if self._cancellation_registry.is_cancelled(self.step_run_id):
                            outcome.cancelled = True
                        else:
                            outcome.disconnected = True
                        break
                    now = time.monotonic()
                    if now >= deadline:
                        break
                    if next_keepalive is not None and now >= next_keepalive:
                        connection.write_channel("\n")
                        next_keepalive = now + keepalive_seconds
                    if not chunk:
                        stop.wait(min(_WATCH_POLL_SECONDS, max(deadline - now, 0.0)))
            finally:
                # A read or keepalive that fails part way keeps what came before it.
                outcome.elapsed_seconds = time.monotonic() - started
                outcome.output = "".join(parts)
            self._stream_flush_from_thread()
        except NetmikoAuthenticationException as e:
            outcome.error = f"Authentication failed: {e}"
        except NetmikoTimeoutException as e:
            outcome.error = f"Connection timeout: {e}"
        except Exception as e:  # noqa: BLE001 - reported in the result
            if stop.is_set() or self._cancellation_registry.is_cancelled(self.step_run_id):
                # A cancel closes the session, which fails the read or keepalive.
                outcome.cancelled = True
            elif connection is not None and not _session_open(connection):
                outcome.disconnected = True
            else:
                outcome.error = f"SSH connection failed: {e}"
        finally:
            if held is None:
                self._logout(connection)
            elif self._left_waiting or not _session_open(held):
                self._drop_held()
        return outcome

    async def watch_output(
        self,
        commands: list[str],
        *,
        duration_seconds: float,
        keepalive_seconds: float = 0,
        on_output: Callable[[str], bool] | None = None,
    ) -> WatchResult:
        """Run ``commands`` at the exec prompt, then read what the device prints.

        See ``hegemony_step_sdk.CliWatchTransport.watch_output``; ``on_output``
        is called from the reading thread. The reads run in a thread of their own, outside the shared executor; cancelling
        the call tells that thread to stop at its next read.
        """
        stop = threading.Event()
        loop = asyncio.get_running_loop()
        self._loop = loop
        # A watch holds its thread for the whole duration. In the event loop's
        # shared executor, a few watches would take every thread, and the
        # commands of the change being watched could not run until they end.
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="netmiko-watch")
        try:
            return await loop.run_in_executor(
                pool,
                partial(
                    self._watch_sync,
                    commands,
                    duration_seconds,
                    keepalive_seconds,
                    stop,
                    on_output,
                ),
            )
        except asyncio.CancelledError:
            stop.set()
            raise
        finally:
            pool.shutdown(wait=False)

    def _scp_put_sync(
        self,
        *,
        local_path: str,
        dest_fs: str,
        dest_filename: str,
        overwrite: bool = False,
    ) -> dict:
        """
        Transfer file to device using SCP (sync version for thread pool).

        Uses Netmiko's file_transfer functionality.
        """
        from netmiko import file_transfer

        connection = None
        start_time = time.perf_counter()

        try:
            logger.info(f"SCP upload to {self.host}: {local_path} -> {dest_fs}{dest_filename}")
            connection = self._connect_device()

            # Register connection for cancellation support
            if self.step_run_id:
                self._cancellation_registry.register(self.step_run_id, connection)

            # Enter enable mode if we have a secret
            if self.secret:
                connection.enable()

            # Perform file transfer
            transfer_result = file_transfer(
                connection,
                source_file=local_path,
                dest_file=dest_filename,
                file_system=dest_fs,
                direction="put",
                overwrite_file=overwrite,
            )

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            return {
                "transferred": transfer_result.get("file_transferred", False),
                "verified": transfer_result.get("file_verified", False),
                "exists": transfer_result.get("file_exists", False),
                "elapsed_ms": elapsed_ms,
            }

        except Exception as e:
            logger.error(f"SCP transfer to {self.host} failed: {e}")
            raise
        finally:
            # Unregister from cancellation registry before disconnect
            if self.step_run_id and connection:
                self._cancellation_registry.unregister(self.step_run_id, connection)
            _safe_disconnect(connection)

    async def scp_put(
        self,
        *,
        local_path: str,
        dest_fs: str,
        dest_filename: str,
        overwrite: bool = False,
    ) -> dict:
        """
        Transfer file to device using SCP.

        Args:
            local_path: Path to local file
            dest_fs: Destination filesystem (e.g., 'flash:', 'bootflash:')
            dest_filename: Filename on device
            overwrite: Whether to overwrite if exists

        Returns:
            Dict with: transferred, verified, exists, elapsed_ms
        """
        result = await self._run_in_thread(
            partial(
                self._scp_put_sync,
                local_path=local_path,
                dest_fs=dest_fs,
                dest_filename=dest_filename,
                overwrite=overwrite,
            ),
        )
        return result

    def _http_transfer_sync(
        self,
        *,
        url: str,
        dest_fs: str,
        dest_filename: str,
        timeout_seconds: int = 3600,
    ) -> dict:
        """
        Transfer file to device using HTTP/HTTPS copy command (sync version).

        Device pulls the file directly from the URL using:
            copy https://url flash:filename

        This is preferred over SCP as it doesn't require SCP server config on the device.

        Args:
            url: Presigned HTTP/HTTPS URL to the file
            dest_fs: Destination filesystem (e.g., 'flash:', 'bootflash:')
            dest_filename: Filename on device
            timeout_seconds: Maximum time to wait for transfer completion

        Returns:
            Dict with: transferred, output, elapsed_ms
        """
        connection = None
        start_time = time.perf_counter()

        try:
            logger.info(f"HTTP transfer to {self.host}: {dest_fs}{dest_filename}")
            connection = self._connect_device()

            # Register connection for cancellation support
            if self.step_run_id:
                self._cancellation_registry.register(self.step_run_id, connection)

            # Enter enable mode if we have a secret
            if self.secret:
                connection.enable()

            # Build the copy command
            # Format: copy http://url flash:filename
            #
            # NOTE: On Cisco IOS a '?' in the command line opens the help, so a
            # URL with a query string (a presigned object-store URL) cannot be
            # typed as it is. Callers pass a URL without one: the platform's
            # download links (HandlerServices.open_file_download) carry their
            # token in the path and answer with the file, not with a redirect.
            copy_cmd = f"copy {url} {dest_fs}{dest_filename}"

            # Written to the channel directly: the copy asks questions before
            # it starts, which the loop below answers.
            connection.write_channel(copy_cmd + "\n")
            time.sleep(1)  # Give device time to process

            # Read initial output
            output = connection.read_channel()

            # Handle potential prompts:
            # - "Destination filename [...]?" - just press enter
            # - "Overwrite? [confirm]" - send 'y' or '\n'
            # - VRF selection - device specific

            # Wait for prompts or progress, handle them
            max_wait = timeout_seconds  # Use caller-provided timeout
            poll_interval = 2
            waited = 0
            dest_filename_handled = False
            overwrite_handled = False

            while waited < max_wait:
                # Check for cancellation first - exit immediately if cancelled
                if self._cancellation_registry.is_cancelled(self.step_run_id):
                    logger.info(f"HTTP transfer cancelled for step {self.step_run_id}")
                    return {
                        "transferred": False,
                        "output": output + "\n[CANCELLED]",
                        "elapsed_ms": (time.perf_counter() - start_time) * 1000,
                    }

                # Check for completion/error indicators FIRST (before prompt handling)
                # This ensures we exit the loop when transfer completes or fails.
                # Not in the raw output: the device echoes the URL and the name.
                # Complete lines only: a read can end inside an echoed URL, whose
                # partial text would not be removed and could hold a marker.
                complete = output[: output.rfind("\n") + 1]
                answer = _copy_answer(complete, url, dest_fs, dest_filename)
                if any(marker in answer for marker in _COPY_DONE_MARKERS):
                    break

                # Check for destination filename prompt (only handle once)
                if "Destination filename" in output and not dest_filename_handled:
                    logger.debug("Handling destination filename prompt")
                    connection.write_channel("\n")
                    time.sleep(1)
                    output += connection.read_channel()
                    dest_filename_handled = True
                    continue

                # Check for overwrite prompt (only handle once)
                # Check recent output only to avoid infinite loops
                recent_output = output[-500:] if len(output) > 500 else output
                if not overwrite_handled and (
                    "Overwrite?" in recent_output or "[confirm]" in recent_output.lower()
                ):
                    logger.debug("Handling overwrite/confirm prompt")
                    connection.write_channel("\n")
                    time.sleep(1)
                    output += connection.read_channel()
                    overwrite_handled = True
                    continue

                # Read more output
                time.sleep(poll_interval)
                waited += poll_interval
                more_output = connection.read_channel()
                if more_output:
                    output += more_output
                    # Log progress (last 100 chars, strip sensitive data)
                    progress = more_output[-100:] if len(more_output) > 100 else more_output
                    if "!" in progress:  # Progress indicator
                        logger.debug("HTTP transfer in progress...")

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            # Check for errors first (more specific matches)
            answer = _copy_answer(output, url, dest_fs, dest_filename)
            has_error = any(marker in answer for marker in _COPY_ERROR_MARKERS)

            if has_error:
                # Not the output: the device echoes the copy command and its URL.
                logger.error(f"HTTP transfer to {self.host} failed")
                return {
                    "transferred": False,
                    "output": output,
                    "elapsed_ms": elapsed_ms,
                }

            # Check for success indicators
            # "bytes copied" is the definitive success indicator for IOS copy
            transferred = "bytes copied" in answer.lower()

            return {
                "transferred": transferred,
                "output": output,
                "elapsed_ms": elapsed_ms,
            }

        except Exception as e:
            logger.error(f"HTTP transfer to {self.host} failed: {type(e).__name__}")
            raise
        finally:
            # Unregister from cancellation registry before disconnect
            if self.step_run_id and connection:
                self._cancellation_registry.unregister(self.step_run_id, connection)
            _safe_disconnect(connection)

    async def http_transfer(
        self,
        *,
        url: str,
        dest_fs: str,
        dest_filename: str,
        timeout_seconds: int = 3600,
    ) -> dict:
        """
        Transfer file to device using HTTP/HTTPS copy command.

        Device pulls the file directly from the URL. This is preferred over SCP
        as it doesn't require SCP server configuration on the device.

        Args:
            url: Presigned HTTP/HTTPS URL to the file
            dest_fs: Destination filesystem (e.g., 'flash:', 'bootflash:')
            dest_filename: Filename on device
            timeout_seconds: Maximum time to wait for transfer completion

        Returns:
            Dict with: transferred, output, elapsed_ms
        """
        result = await self._run_in_thread(
            partial(
                self._http_transfer_sync,
                url=url,
                dest_fs=dest_fs,
                dest_filename=dest_filename,
                timeout_seconds=timeout_seconds,
            ),
        )
        return result

    def _execute_command_timing_sync(
        self,
        command: str,
        *,
        read_timeout: float = 120.0,
        delay_factor: int = 2,
        expect: list[str] | None = None,
        answers: dict[str, str] | None = None,
        wait_for_patterns: list[str] | None = None,
    ) -> SSHResult:
        """
        Execute a command using timing mode (sync version for thread pool).

        Uses send_command_timing for commands that may prompt or run long.
        Automatically handles known prompts with configured answers.

        Args:
            wait_for_patterns: If provided, keep reading until one of these patterns
                appears in output OR read_timeout is reached. Critical for long-running
                commands like IOS-XE install that have long pauses between output.
        """
        connection = None
        start_time = time.perf_counter()
        combined_output = ""

        try:
            logger.info(f"Executing timing command on {self.host}")
            connection = self._connect_device()

            # Register connection for cancellation support
            if self.step_run_id:
                self._cancellation_registry.register(self.step_run_id, connection)

            # Enter enable mode if we have a secret
            if self.secret:
                connection.enable()

            # Command boundary marker for the live view (same exposure as the
            # Phase A events' attrs.command labelling).
            self._stream_from_thread(f"$ {command}\n")

            # Initial command send using timing mode
            # delay_factor controls how long to wait between read attempts - higher values
            # wait longer before deciding the command is done (critical for install commands)
            raw_output = connection.send_command_timing(
                command,
                delay_factor=delay_factor,
                read_timeout=read_timeout,
            )
            # Ensure output is always a string
            if raw_output is None:
                logger.warning(f"Command on {self.host} returned no output (connection issue?)")
            else:
                combined_output += str(raw_output)
                self._stream_from_thread(raw_output)

            # Prompts answered so far, lower-cased. Both phases below share
            # it: a question already in the first output is answered once,
            # not again when waiting for patterns starts.
            answered_prompts: set[str] = set()

            # Handle prompts if answers provided (case-insensitive matching)
            # Track which prompts have been answered to avoid repeating
            if answers:
                max_prompt_iterations = 10
                iterations = 0

                while iterations < max_prompt_iterations:
                    # Check for cancellation
                    if self._cancellation_registry.is_cancelled(self.step_run_id):
                        logger.info(f"Command cancelled for step {self.step_run_id}")
                        combined_output += "\n[CANCELLED]"
                        break

                    iterations += 1
                    prompt_matched = False

                    # Check against combined_output with case-insensitive matching
                    output_lower = combined_output.lower()
                    for prompt_pattern, answer in answers.items():
                        # Skip prompts we've already answered
                        if prompt_pattern.lower() in answered_prompts:
                            continue
                        if prompt_pattern.lower() in output_lower:
                            logger.info(f"Matched prompt '{prompt_pattern}', sending answer")
                            answered_prompts.add(prompt_pattern.lower())
                            raw_answer_output = connection.send_command_timing(
                                answer,
                                delay_factor=1,
                                read_timeout=read_timeout,
                            )
                            # Ensure answer output is always a string
                            combined_output += (
                                str(raw_answer_output) if raw_answer_output is not None else ""
                            )
                            self._stream_from_thread(raw_answer_output)
                            prompt_matched = True
                            break

                    if not prompt_matched:
                        # No more prompts to answer
                        break

            # If wait_for_patterns specified, keep reading until pattern found or timeout
            # This is critical for long-running commands like IOS-XE install that have
            # long pauses (30-60+ seconds) between output chunks
            if wait_for_patterns:
                logger.info(f"Waiting for patterns: {wait_for_patterns}")
                logger.info(f"Initial output: {len(combined_output)} chars")
                pattern_found = False
                read_interval = 2.0  # Check every 2 seconds
                last_log_time = time.perf_counter()
                log_interval = 30.0  # Log progress every 30 seconds
                # Track position in output up to which we've processed prompts
                prompt_check_start_pos = 0

                # Check for prompts in initial output BEFORE entering the loop
                # Prompts may already be present from send_command_timing;
                # the ones the answers loop above answered are skipped.
                while answers:
                    prompt, answer, prompt_check_start_pos = _next_prompt(
                        combined_output, prompt_check_start_pos, answers, answered_prompts
                    )
                    if prompt is None:
                        break
                    logger.info(f"Matched prompt '{prompt}' in initial output, sending answer")
                    connection.write_channel(answer + "\n")
                    time.sleep(0.5)

                while (time.perf_counter() - start_time) < read_timeout:
                    # Check for cancellation at start of each iteration
                    if self._cancellation_registry.is_cancelled(self.step_run_id):
                        logger.info(f"Wait for patterns cancelled for step {self.step_run_id}")
                        combined_output += "\n[CANCELLED]"
                        break

                    # Check if any pattern already in output
                    for pattern in wait_for_patterns:
                        if pattern.lower() in combined_output.lower():
                            logger.info(f"Found expected pattern: {pattern}")
                            pattern_found = True
                            break

                    if pattern_found:
                        break

                    # Read more from channel
                    time.sleep(read_interval)
                    try:
                        more_output = connection.read_channel()
                        if more_output:
                            logger.debug(f"Read additional output: {len(more_output)} chars")
                            combined_output += more_output
                            self._stream_from_thread(more_output)

                            # Handle prompts that appear during long-running commands
                            # This is critical for IOS-XE install which prompts mid-execution
                            # IMPORTANT: Only check NEW output to avoid re-answering old prompts
                            while answers:
                                # Only output not scanned yet (see _next_prompt)
                                prompt, answer, prompt_check_start_pos = _next_prompt(
                                    combined_output,
                                    prompt_check_start_pos,
                                    answers,
                                    answered_prompts,
                                )
                                if prompt is None:
                                    break
                                logger.info(
                                    f"Matched prompt '{prompt}' in new output, sending answer"
                                )
                                connection.write_channel(answer + "\n")
                                time.sleep(0.5)  # Brief pause after answering

                        # Log progress periodically so we can see what's happening
                        current_time = time.perf_counter()
                        if current_time - last_log_time > log_interval:
                            elapsed = int(current_time - start_time)
                            logger.info(
                                f"Still waiting for patterns after {elapsed}s. "
                                f"Output length: {len(combined_output)}"
                            )
                            last_log_time = current_time

                    except Exception as read_err:
                        logger.warning(f"Error reading channel: {read_err}")
                        # Connection may have dropped (e.g., reboot) - that's expected
                        break

                if not pattern_found:
                    logger.warning(
                        f"Timeout waiting for patterns after {read_timeout}s. "
                        f"Output length: {len(combined_output)}"
                    )

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            # Check for CLI error patterns
            cli_error = _detect_cli_error(combined_output)
            if cli_error:
                return SSHResult(
                    command=command,
                    output=combined_output,
                    exit_code=1,
                    error=cli_error,
                    latency_ms=elapsed_ms,
                )

            return SSHResult(
                command=command,
                output=combined_output,
                exit_code=0,
                latency_ms=elapsed_ms,
            )

        except NetmikoAuthenticationException as e:
            # Named as execute_commands names it, so a refused login reads as one.
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            logger.error(f"Authentication failed to {self.host}: {e}")
            return SSHResult(
                command=command,
                output=combined_output,
                exit_code=-1,
                error=f"Authentication failed: {e}",
                latency_ms=elapsed_ms,
            )
        except Exception as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            logger.error(f"Timing command failed on {self.host}: {type(e).__name__}")
            return SSHResult(
                command=command,
                output=combined_output,
                exit_code=-1,
                error=str(e),
                latency_ms=elapsed_ms,
            )
        finally:
            self._stream_flush_from_thread()
            # Unregister from cancellation registry before disconnect
            if self.step_run_id and connection:
                self._cancellation_registry.unregister(self.step_run_id, connection)
            _safe_disconnect(connection)

    async def execute_command_timing(
        self,
        command: str,
        *,
        read_timeout: float = 120.0,
        delay_factor: int = 2,
        expect: list[str] | None = None,
        answers: dict[str, str] | None = None,
        wait_for_patterns: list[str] | None = None,
    ) -> SSHResult:
        """
        Execute a command using timing mode for interactive/long-running commands.

        Uses send_command_timing which doesn't wait for a prompt pattern.
        Suitable for upgrade commands that may prompt or trigger reboot.

        Args:
            command: CLI command to execute
            read_timeout: Time to wait for output
            delay_factor: Multiplier for inter-read delays (higher = wait longer
                before deciding command is done). For install commands that have
                long pauses between output, use 20-60.
            expect: Optional list of expected patterns (for logging)
            answers: Map of prompt patterns to answers (auto-reply to known prompts)
            wait_for_patterns: If provided, keep reading from channel until one of
                these patterns appears OR read_timeout is reached. Use for long-running
                commands like 'install add file ... activate commit' that output status
                over several minutes.

        Returns:
            SSHResult with combined output
        """
        result = await self._run_in_thread(
            partial(
                self._execute_command_timing_sync,
                command,
                read_timeout=read_timeout,
                delay_factor=delay_factor,
                expect=expect,
                answers=answers,
                wait_for_patterns=wait_for_patterns,
            ),
        )
        return result

    async def execute_command(self, command: str) -> SSHResult:
        """
        Execute a single CLI command via SSH.

        Args:
            command: CLI command to execute

        Returns:
            SSHResult with command output
        """
        results = await self.execute_commands([command])
        return (
            results[0]
            if results
            else SSHResult(
                command=command,
                output="",
                exit_code=-1,
                error="No result returned",
            )
        )

    async def execute_commands(self, commands: list[str]) -> list[SSHResult]:
        """
        Execute multiple CLI commands via SSH.

        Opens a single SSH session and executes all commands sequentially.
        Uses Netmiko for proper Cisco CLI handling (prompts, enable mode, etc.)

        Args:
            commands: List of CLI commands to execute

        Returns:
            List of SSHResult for each command
        """
        if not commands:
            return []

        # Run blocking Netmiko code in thread pool
        results = await self._run_in_thread(partial(self._execute_commands_sync, commands))
        return results
