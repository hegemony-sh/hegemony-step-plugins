# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Phase B live streaming: transport output sinks and handler dedup.

Pins the transport side of mid-command streaming — the feature-detected
``output_sink`` constructor kwarg, the ``$ command`` boundary marker, chunk
pushes from the timing-mode read loops (async push for scrapli/asyncssh,
thread-marshalled for netmiko), the end-of-command flush, best-effort
semantics (a broken sink never fails the command) — and the handler-side
``streams_*_output`` flags that suppress the Phase A completed-output
emissions a streaming transport would duplicate.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

from hegemony_step_sdk import DeviceConnectionSpec, HandlerContext, HandlerServices
from tests.ssh_fakes import checks_off


class _FakeSink:
    """Recording TransportOutputSink double (both entry-point families)."""

    def __init__(self):
        self.pushed: list[str] = []
        self.thread_pushed: list[str] = []
        self.flushes = 0
        self.thread_flushes = 0

    async def push(self, text: str, *, stream: str = "stdout") -> None:
        self.pushed.append(text)

    def push_from_thread(self, text: str, *, stream: str = "stdout") -> None:
        self.thread_pushed.append(text)

    async def flush(self) -> None:
        self.flushes += 1

    def flush_from_thread(self, timeout: float = 5.0) -> None:
        self.thread_flushes += 1


class _BrokenSink(_FakeSink):
    """A sink whose every entry point raises — streaming must stay best-effort."""

    async def push(self, text: str, *, stream: str = "stdout") -> None:
        raise RuntimeError("sink broken")

    def push_from_thread(self, text: str, *, stream: str = "stdout") -> None:
        raise RuntimeError("sink broken")

    async def flush(self) -> None:
        raise RuntimeError("sink broken")

    def flush_from_thread(self, timeout: float = 5.0) -> None:
        raise RuntimeError("sink broken")


_SPEC = DeviceConnectionSpec(host="10.0.0.1", username="admin", password="pw")


# ── Scrapli ──────────────────────────────────────────────────────────────────


def _scrapli_connection() -> MagicMock:
    connection = MagicMock()
    connection.open = AsyncMock()
    connection.close = AsyncMock()
    connection.channel.write = MagicMock()
    return connection


def test_scrapli_advertises_sink_support():
    from hegemony_transport_scrapli.transport import ScrapliTransport

    assert ScrapliTransport.supports_output_sink is True
    assert ScrapliTransport(_SPEC).streams_timing_output is False
    assert ScrapliTransport(_SPEC, output_sink=_FakeSink()).streams_timing_output is True


async def test_scrapli_timing_streams_marker_and_chunks():
    import hegemony_transport_scrapli.transport as transport_module
    from hegemony_transport_scrapli.transport import ScrapliTransport

    sink = _FakeSink()
    transport = ScrapliTransport(_SPEC, output_sink=sink, host_key_verifier=checks_off())
    connection = _scrapli_connection()
    connection.channel.read = AsyncMock(
        side_effect=[b"copying...", TimeoutError(), b"1234 bytes copied"]
    )

    with patch.object(transport_module, "AsyncScrapli", return_value=connection):
        result = await transport.execute_command_timing(
            "copy tftp: flash:", read_timeout=30.0, wait_for_patterns=["bytes copied"]
        )

    assert result.exit_code == 0
    assert sink.pushed == ["$ copy tftp: flash:\n", "copying...", "1234 bytes copied"]
    assert sink.flushes == 1


async def test_scrapli_broken_sink_never_fails_the_command():
    import hegemony_transport_scrapli.transport as transport_module
    from hegemony_transport_scrapli.transport import ScrapliTransport

    transport = ScrapliTransport(_SPEC, output_sink=_BrokenSink(), host_key_verifier=checks_off())
    connection = _scrapli_connection()
    connection.channel.read = AsyncMock(
        side_effect=[b"done", TimeoutError(), TimeoutError(), TimeoutError()]
    )

    with patch.object(transport_module, "AsyncScrapli", return_value=connection):
        result = await transport.execute_command_timing("reload in 5", read_timeout=30.0)

    assert result.exit_code == 0
    assert result.output == "done"


# ── AsyncSSH ─────────────────────────────────────────────────────────────────


def test_asyncssh_advertises_sink_support():
    from hegemony_transport_asyncssh.transport import AsyncSSHTransport

    assert AsyncSSHTransport.supports_output_sink is True
    assert AsyncSSHTransport(_SPEC).streams_timing_output is False
    assert AsyncSSHTransport(_SPEC, output_sink=_FakeSink()).streams_timing_output is True


def _pty_process(chunks: list[bytes], exit_status: int = 0) -> SimpleNamespace:
    reads = iter(chunks)

    async def _read(_n: int) -> bytes:
        return next(reads, b"")

    return SimpleNamespace(
        stdout=SimpleNamespace(read=_read),
        stdin=SimpleNamespace(write=MagicMock()),
        exit_status=exit_status,
        terminate=MagicMock(),
    )


async def test_asyncssh_timing_streams_marker_and_chunks():
    from hegemony_transport_asyncssh.transport import AsyncSSHTransport

    sink = _FakeSink()
    transport = AsyncSSHTransport(_SPEC, output_sink=sink)
    process = _pty_process([b"hello ", b"world"])
    connection = MagicMock()
    connection.create_process = AsyncMock(return_value=process)
    connection.close = MagicMock()
    connection.wait_closed = AsyncMock()

    with patch.object(transport, "_connect", AsyncMock(return_value=connection)):
        result = await transport.execute_command_timing("uname -a", read_timeout=30.0)

    assert result.exit_code == 0
    assert result.output == "hello world"
    assert sink.pushed == ["$ uname -a\n", "hello ", "world"]
    assert sink.flushes == 1


async def test_asyncssh_exec_path_stays_buffered():
    """Exec channels batch config-like commands — they must never stream."""
    from hegemony_transport_asyncssh.transport import AsyncSSHTransport

    sink = _FakeSink()
    transport = AsyncSSHTransport(_SPEC, output_sink=sink)
    connection = MagicMock()
    connection.run = AsyncMock(return_value=SimpleNamespace(exit_status=0, stdout="out", stderr=""))
    connection.close = MagicMock()
    connection.wait_closed = AsyncMock()

    with patch.object(transport, "_connect", AsyncMock(return_value=connection)):
        results = await transport.execute_commands(["show version"])

    assert results[0].exit_code == 0
    assert sink.pushed == []
    assert sink.thread_pushed == []


# ── Netmiko ──────────────────────────────────────────────────────────────────


def test_netmiko_advertises_sink_support():
    import hegemony_transport_netmiko.transport as transport_module
    from hegemony_transport_netmiko.transport import SSHTransport

    assert SSHTransport.supports_output_sink is True
    with patch.object(transport_module, "ConnectHandler", MagicMock()):
        assert SSHTransport(_SPEC).streams_timing_output is False
        assert SSHTransport(_SPEC, output_sink=_FakeSink()).streams_timing_output is True


async def test_netmiko_timing_streams_via_thread_marshalling():
    import hegemony_transport_netmiko.transport as transport_module
    from hegemony_transport_netmiko.transport import SSHTransport

    sink = _FakeSink()
    connection = MagicMock()
    connection.send_command_timing.return_value = "Install completed"

    with (
        patch.object(transport_module, "ConnectHandler", return_value=connection),
        patch.object(transport_module, "_safe_disconnect"),
    ):
        transport = SSHTransport(_SPEC, output_sink=sink, host_key_verifier=checks_off())
        result = await transport.execute_command_timing("install add file x", read_timeout=30.0)

    assert result.exit_code == 0
    # Netmiko runs in an executor thread: chunks arrive via push_from_thread.
    assert sink.thread_pushed == ["$ install add file x\n", "Install completed"]
    assert sink.thread_flushes == 1
    assert sink.pushed == []


async def test_netmiko_broken_sink_never_fails_the_command():
    import hegemony_transport_netmiko.transport as transport_module
    from hegemony_transport_netmiko.transport import SSHTransport

    connection = MagicMock()
    connection.send_command_timing.return_value = "ok"

    with (
        patch.object(transport_module, "ConnectHandler", return_value=connection),
        patch.object(transport_module, "_safe_disconnect"),
    ):
        transport = SSHTransport(_SPEC, output_sink=_BrokenSink(), host_key_verifier=checks_off())
        result = await transport.execute_command_timing("show version", read_timeout=30.0)

    assert result.exit_code == 0
    assert result.output == "ok"


# ── Handler dedup: streams_*_output suppresses Phase A emissions ─────────────

DEVICE_UUID = str(uuid4())
DEVICE = {"id": DEVICE_UUID, "name": "sw1", "mgmt_host": "192.0.2.1", "platform": "ios-xe"}


def _ctx(recorder: list, **overrides) -> HandlerContext:
    async def _record(message, device_id, attrs):
        recorder.append((message, device_id, attrs))
        return True

    defaults: dict[str, Any] = dict(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={},
        _emit_progress=_record,
    )
    defaults.update(overrides)
    return HandlerContext(**defaults)


def _output_events(events):
    return [e for e in events if e[2] and e[2].get("milestone") == "output"]


async def test_shell_execute_skips_emission_when_transport_streams():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    class _ShellTransport:
        streams_exec_output = True

        async def run(self, command, *, timeout=None):
            return SimpleNamespace(command=command, exit_code=0, stdout="listing", stderr="warn")

        async def close(self):
            return None

    class _Services:
        async def open_shell(self, device, **kwargs):
            return _ShellTransport()

    events = []
    ctx = _ctx(
        events,
        config={"commands": ["ls /var"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=cast(HandlerServices, _Services()),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is True
    # The transport streamed live — re-emitting would duplicate every command.
    assert _output_events(events) == []
    # The transcript still lands in evidence artifacts.
    assert any(e.get("kind") == "cli_output" for e in result.evidence)


def _windows_services(runs: list[str]):
    class _WindowsShell:
        remote_os = "windows"

        async def run(self, command, *, timeout=None):
            runs.append(command)
            return SimpleNamespace(command=command, exit_code=0, stdout="ok", stderr="")

        async def close(self):
            return None

    class _Services:
        async def open_shell(self, device, **kwargs):
            return _WindowsShell()

    return cast(HandlerServices, _Services())


async def test_shell_execute_on_windows_encodes_powershell_lines():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    runs: list[str] = []
    ctx = _ctx(
        [],
        config={"commands": ["Get-Service W32Time"], "shell": "pwsh", "env": {"A": "1"}},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=_windows_services(runs),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is True
    assert runs[0].startswith("pwsh -NoProfile -NonInteractive -EncodedCommand ")


async def test_shell_execute_on_windows_refuses_env_for_cmd_before_running():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    runs: list[str] = []
    ctx = _ctx(
        [],
        config={"commands": ["echo %A%"], "env": {"A": "x & del *"}},
        config_source={"commands": ["echo %A%"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=_windows_services(runs),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is False
    assert "cannot take Environment Variables safely" in (result.error or "")
    assert runs == []


async def test_shell_execute_on_windows_refuses_a_cmd_line_that_had_a_value():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    runs: list[str] = []
    ctx = _ctx(
        [],
        # The value rendered with POSIX quotes, which cmd.exe ignores: the
        # second line would run "del *".
        config={"commands": ["hostname", "echo 'x & del *'"]},
        config_source={"commands": ["hostname", "echo {{ inputs.name | quote }}"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=_windows_services(runs),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is False
    assert "commands line 2 has a {{ }} value, and the host runs Windows" in (result.error or "")
    # Refused before the first line went out.
    assert runs == []


async def test_shell_execute_on_windows_runs_cmd_lines_written_without_values():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    runs: list[str] = []
    ctx = _ctx(
        [],
        config={"commands": ["hostname", "ipconfig /all"]},
        config_source={"commands": ["hostname", "ipconfig /all"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=_windows_services(runs),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is True
    assert runs == ["hostname", "ipconfig /all"]


async def test_shell_execute_on_windows_refuses_cmd_lines_a_host_cannot_show_as_written():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    runs: list[str] = []
    ctx = _ctx(
        [],
        # A platform from before config_source sends only the rendered lines.
        config={"commands": ["hostname"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=_windows_services(runs),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is False
    assert "cannot be checked for {{ }} values: upgrade the platform" in (result.error or "")
    assert runs == []


async def test_shell_execute_checks_cmd_lines_only_on_windows():
    from hegemony_steps_shell.execute import ShellExecuteHandler

    class _PosixShell:
        async def run(self, command, *, timeout=None):
            runs.append(command)
            return SimpleNamespace(command=command, exit_code=0, stdout="ok", stderr="")

        async def close(self):
            return None

    class _Services:
        async def open_shell(self, device, **kwargs):
            return _PosixShell()

    runs: list[str] = []
    ctx = _ctx(
        [],
        config={"commands": ["echo 'x & del *'"]},
        config_source={"commands": ["echo {{ inputs.name | quote }}"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": [DEVICE]},
        services=cast(HandlerServices, _Services()),
    )
    result = await ShellExecuteHandler().execute(ctx)
    assert result.success is True
    assert runs == ["echo 'x & del *'"]


def test_shell_steps_ask_for_their_command_lines_as_written():
    from hegemony_steps_shell.execute import ShellExecuteHandler
    from hegemony_steps_shell.wait_for import ShellWaitForHandler

    assert ShellExecuteHandler.config_source_keys == frozenset({"commands"})
    assert ShellWaitForHandler.config_source_keys == frozenset({"command"})
