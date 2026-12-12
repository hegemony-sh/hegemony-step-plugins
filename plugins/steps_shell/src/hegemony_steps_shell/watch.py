# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ShellWatchHandler: follow a host's output for a while, such as ``tail -F``.

Runs one long command (``tail -F /var/log/syslog``, ``journalctl -f``) on
every target host at the same time, for a set duration, and checks what it
printed against optional patterns. The command is wrapped in the host's
``timeout`` tool, so it ends on the host when the duration is up and the
transport returns everything it printed: stopping it from the worker side
would lose the captured output.
"""

from __future__ import annotations

import asyncio
import logging
import math
import shlex
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Literal, Self

from pydantic import ConfigDict, Field, field_validator, model_validator

from hegemony_step_sdk import (
    DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS,
    MAX_CHAIN_OUTPUT_CHARS,
    MAX_PARALLEL_DEVICES_LIMIT,
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    OutputField,
    StepKind,
    command_label,
    for_each_target_device,
)
from hegemony_step_sdk.ssh import SshSecurityConfig

from . import linewatch
from .execute import _open_shell, command_template_errors
from .waiting import is_permanent, safe_reason

logger = logging.getLogger(__name__)

#: Seconds ``timeout`` waits after its TERM signal before it sends KILL.
KILL_AFTER_SECONDS = 5

#: Extra time the worker gives the command past its duration (login, the
#: KILL grace, the last output reaching the worker) before it gives up.
RUN_GRACE_SECONDS = 30

#: Longest login the step allows.
MAX_CONNECT_TIMEOUT_SECONDS = 120

#: Exit codes that mean ``timeout`` ended the command at the duration:
#: GNU coreutils returns 124, BusyBox the signal status (TERM 143, KILL 137).
_DURATION_EXIT_CODES = frozenset({124, 137, 143})


class ShellWatchConfig(SshSecurityConfig):
    """Config for ``shell.watch``."""

    model_config = ConfigDict(extra="allow")

    command: str = Field(
        default="",
        min_length=1,
        validate_default=True,
        title="Command",
        description=(
            "The command to follow, such as 'tail -F /var/log/syslog' or "
            "'journalctl -f -u nginx'. It runs until Duration is up. In a "
            "pipeline, give grep --line-buffered so lines arrive as they come. "
            "A {{ }} value must end with | quote and stand outside quotes, as "
            "in shell.execute."
        ),
        json_schema_extra={"x_placeholder": "tail -F /var/log/syslog", "x_col_span": 2},
    )
    shell: Literal["sh", "bash"] = Field(
        default="sh",
        title="Interpreter",
        description="The shell that runs the command (sh -c or bash -c). Defaults to sh.",
        json_schema_extra={"x_option_labels": {"sh": "sh -c", "bash": "bash -c"}},
    )
    duration_seconds: int = Field(
        default=300,
        ge=1,
        le=86_400,
        title="Duration (sec)",
        description=(
            "How long to watch, in seconds. The command is stopped on the host "
            "when it is up. Defaults to 300. The step's timeout is raised to "
            "cover it."
        ),
    )
    fail_pattern: str = Field(
        default="",
        title="Fail Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). A host fails when any "
            "line it printed matches, such as 'ERROR|Out of memory'. Start it "
            "with (?i) to ignore case."
        ),
        json_schema_extra={"x_placeholder": "(?i)error|panic", "x_col_span": 2},
    )
    expect_pattern: str = Field(
        default="",
        title="Expect Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). A host fails unless at "
            "least one line it printed matches, such as 'Started nginx'."
        ),
        json_schema_extra={"x_placeholder": "Started nginx", "x_col_span": 2},
    )
    stop_pattern: str = Field(
        default="",
        title="Stop Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). The watch ends early, as "
            "soon as a line matches, such as 'Started nginx' when the change is "
            "done once the service is up. The other patterns still apply."
        ),
        json_schema_extra={"x_placeholder": "Started nginx", "x_col_span": 2},
    )
    stop_on_fail: bool = Field(
        default=False,
        title="Stop at the first Fail Pattern match",
        description=(
            "End the host's watch at once when a line matches Fail Pattern, "
            "instead of watching until Duration is up. Defaults to off."
        ),
    )
    reconnect: bool = Field(
        default=False,
        title="Reconnect when the connection is lost",
        description=(
            "When the connection to the host is lost before Duration is up, such as "
            "when it reboots, log in again and run the command again until Duration "
            "is up. The host then passes unless it is not back in time. What it "
            "prints while it is away is not seen, and a command such as tail -F "
            "prints its last lines again. Defaults to off: a lost connection fails "
            "the host."
        ),
    )
    reconnect_interval_seconds: int = Field(
        default=15,
        ge=1,
        le=600,
        title="Reconnect Interval (sec)",
        description=(
            "With Reconnect on, how long to wait before each new login attempt, in "
            "seconds. Defaults to 15."
        ),
    )
    connect_timeout_seconds: int = Field(
        default=10,
        ge=1,
        le=MAX_CONNECT_TIMEOUT_SECONDS,
        title="Connect Timeout (sec)",
        description="Time limit for the login to each host, in seconds. Defaults to 10.",
    )

    @field_validator("command")
    @classmethod
    def _command_is_not_blank(cls, command: str) -> str:
        if not command.strip():
            raise ValueError("command must not be blank")
        return command

    @model_validator(mode="after")
    def _patterns_compile(self) -> Self:
        linewatch.compile_pattern(self.fail_pattern, "fail_pattern")
        linewatch.compile_pattern(self.expect_pattern, "expect_pattern")
        linewatch.compile_pattern(self.stop_pattern, "stop_pattern")
        return self


async def _pause(seconds: float) -> None:
    """Wait between reconnect attempts (a seam for tests)."""
    await asyncio.sleep(seconds)


async def _close(transport: Any) -> None:
    try:
        await transport.close()
    except Exception:  # noqa: BLE001 - closing is best-effort
        logger.debug("shell transport close failed", exc_info=True)


def build_watch_command(command: str, *, shell: str, duration_seconds: int) -> str:
    """The remote command line: ``command`` under the host's ``timeout`` tool."""
    return f"timeout -k {KILL_AFTER_SECONDS} {duration_seconds} {shell} -c {shlex.quote(command)}"


def _device_keys(watches: list[_HostWatch]) -> list[str]:
    """One key per host: its name, or ``name (id)`` for a name used twice.

    Inventory names are unique per site only, so two targets can share one;
    a key still taken (a host named like that) gets a counter.
    """
    names = Counter(watch.name for watch in watches)
    keys: list[str] = []
    taken: set[str] = set()
    for watch in watches:
        key = base = watch.name if names[watch.name] == 1 else f"{watch.name} ({watch.device_id})"
        number = 2
        while key in taken:
            key, number = f"{base} #{number}", number + 1
        taken.add(key)
        keys.append(key)
    return keys


#: What the step puts in its output, for the flow editor's variable picker.
_OUTPUT_FIELDS = (
    OutputField("passed", "Whether every host watched to the end and passed the patterns", "bool"),
    OutputField(
        "devices",
        "Each host's result by name: ended, exit_code, reconnects, "
        "disconnected_seconds, lines, fail_matches, expect_matched, expect_match, "
        "stop_match and error",
        "object",
    ),
    OutputField("stdout", "The end of the combined output of every host", "string"),
)


@dataclass
class _HostWatch:
    """One host's result, merged in device order after the fan-out."""

    name: str
    device_id: Any = None
    ended: str | None = None
    exit_code: int | None = None
    reconnects: int = 0
    disconnected_seconds: int = 0
    checks: dict[str, Any] = field(
        default_factory=lambda: {
            "lines": 0,
            "fail_matches": [],
            "expect_matched": None,
            "expect_match": None,
            "stop_match": None,
        }
    )
    error: str | None = None
    stdout: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def report(self) -> dict[str, Any]:
        return {
            "ended": self.ended,
            "exit_code": self.exit_code,
            "reconnects": self.reconnects,
            "disconnected_seconds": self.disconnected_seconds,
            **self.checks,
            "error": self.error,
        }


class ShellWatchHandler(BaseHandler):
    """Follow a command's output on each host for a set time, checking it against patterns."""

    handler_id = "shell.watch"
    supported_kinds = [StepKind.CHECK]
    display_name = "Watch Shell Output"
    description = "Follow a command such as tail -F on Linux/Unix hosts for a set time."
    category = "Checks"
    targeting = HandlerTargeting(roles=True, ips=False)
    config_model = ShellWatchConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"shell": "sh", "duration_seconds": 300}
    run_timeout_field = "duration_seconds"
    run_timeout_margin_seconds = (
        DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS + MAX_CONNECT_TIMEOUT_SECONDS + RUN_GRACE_SECONDS
    )

    def template_errors(self, config: dict[str, Any]) -> list[str]:
        """Refuse a command whose ``{{ }}`` values would not be single literal words."""
        command = config.get("command")
        if not isinstance(command, str):
            return []
        return command_template_errors([command], config.get("shell", "sh"))

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        started = time.monotonic()
        target_devices = ctx.get_target_devices()
        if not target_devices:
            return HandlerResult(
                success=False,
                error="No target devices configured",
                summary="Missing target device",
            )
        if len(target_devices) > MAX_PARALLEL_DEVICES_LIMIT:
            # Every host is watched at the same time: a host that waited for
            # a free slot would run past the step's timeout.
            return HandlerResult(
                success=False,
                error=(
                    f"shell.watch follows at most {MAX_PARALLEL_DEVICES_LIMIT} hosts at "
                    f"once; {len(target_devices)} are selected"
                ),
                summary="Too many target hosts",
            )
        try:
            config = self.parse_config(ctx.config, ShellWatchConfig)
        except InvalidConfigError as exc:
            return exc.result()
        fail = linewatch.compile_pattern(config.fail_pattern, "fail_pattern")
        expect = linewatch.compile_pattern(config.expect_pattern, "expect_pattern")
        stop = linewatch.compile_pattern(config.stop_pattern, "stop_pattern")

        # A platform that does not raise the step's timeout to the duration
        # gets a shorter watch, so the step still reports before it is cut off.
        room = int(ctx.timeout_seconds) - self.run_timeout_margin_seconds
        duration = min(config.duration_seconds, room)
        if duration < 1:
            return HandlerResult(
                success=False,
                error=(
                    f"the step's timeout ({ctx.timeout_seconds} s) leaves no time to "
                    "watch; raise it or upgrade the platform"
                ),
                summary="Step timeout too short",
            )
        label = command_label(config.command)
        services = ctx.require_services()

        async def _connect(device: dict[str, Any]) -> Any:
            return await _open_shell(
                services,
                device,
                config.allow_legacy_ssh,
                connect_timeout=float(config.connect_timeout_seconds),
            )

        async def _watch(device: dict[str, Any]) -> _HostWatch:
            device_id = device.get("id", device.get("mgmt_host"))
            name = str(device.get("name") or device_id)
            outcome = _HostWatch(name=name, device_id=device_id)
            if not device.get("mgmt_host"):
                outcome.ended = "failed"
                outcome.error = "no mgmt_host configured"
                return outcome

            async def emit(text: str, stream: str = "stdout") -> None:
                await ctx.emit_output(text, stream=stream, device=device, command=config.command)

            try:
                transport: Any = await _connect(device)
            except Exception as exc:  # noqa: BLE001 - reported per host
                # The exception's text may come from the host: only the live
                # log, which the host redacts, gets it.
                outcome.ended = "failed"
                outcome.error = f"could not open a shell connection ({type(exc).__name__})"
                if str(exc):
                    await emit(str(exc) + "\n", "stderr")
                return outcome

            await emit(f"watching for {duration} s: {config.command}\n")
            started_at = linewatch.utc_now()
            began = time.monotonic()
            deadline = began + duration
            # A platform whose shell connection streams hands over each piece
            # as it comes, so a Stop Pattern line ends the watch at once; an
            # older one returns all output at the end, when nothing can stop
            # early, so only Fail Pattern and Expect Pattern apply. One check
            # spans every connection, so a reconnect keeps what came before.
            streaming = getattr(transport, "supports_exec_stream", False) is True
            live = (
                linewatch.LiveLines(
                    fail=fail, expect=expect, stop=stop, stop_on_fail=config.stop_on_fail
                )
                if streaming
                else linewatch.LiveLines(fail=fail, expect=expect)
            )
            stderr_tail = ""
            result: Any = None
            lost: str | None = None  # why the last connection ended early
            down_since: float | None = None
            down_for = 0.0
            lost_after = 0
            stopped_early = False

            def finish(exit_code: int | None) -> str | None:
                """Close the line check, record its results and evidence; its problem."""
                live.close()
                if down_since is not None:
                    nonlocal down_for
                    down_for += time.monotonic() - down_since
                outcome.disconnected_seconds = round(down_for)
                outcome.checks, problem = linewatch.combined([live])
                outcome.evidence.append(
                    {
                        "kind": "cli_output",
                        "name": f"{label} ({name})" if len(target_devices) > 1 else label,
                        "device_id": device_id,
                        "content_text": live.timeline(),
                        "content_json": {
                            "device_id": device_id,
                            "device_name": name,
                            "command": config.command,
                            "duration_seconds": duration,
                            "started_at": started_at,
                            "streamed": streaming,
                            "exit_code": exit_code,
                            "reconnects": outcome.reconnects,
                            "disconnected_seconds": outcome.disconnected_seconds,
                            "ended": outcome.ended,
                            "success": outcome.error is None and problem is None,
                            **outcome.checks,
                            "truncated": live.truncated,
                            "stderr": stderr_tail,
                        },
                    }
                )
                return problem

            try:
                while True:
                    if down_since is not None:
                        # The connection was lost: wait, then log in again.
                        pause = min(config.reconnect_interval_seconds, deadline - time.monotonic())
                        if pause > 0:
                            await _pause(pause)
                        if time.monotonic() >= deadline:
                            break
                        try:
                            transport = await _connect(device)
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - reported below
                            transport = None
                            if is_permanent(exc):
                                outcome.ended = "failed"
                                outcome.error = f"cannot log in again: {safe_reason(exc)}"
                                await emit(f"cannot log in again ({exc or type(exc).__name__})\n")
                                break
                            await emit(
                                f"still not reachable ({type(exc).__name__}); trying again "
                                f"in {config.reconnect_interval_seconds} s\n"
                            )
                            continue
                        down_for += time.monotonic() - down_since
                        down_since = None
                        outcome.reconnects += 1
                        live.mark(f"reconnected (reconnect {outcome.reconnects})")
                    # The first run gets the whole Duration; a reconnect, what is left.
                    seconds = (
                        duration
                        if result is None and lost is None
                        else math.ceil(deadline - time.monotonic())
                    )
                    if seconds < 1:
                        break
                    if outcome.reconnects:
                        await emit(f"reconnected; watching for the remaining {seconds} s\n")
                    remote_command = build_watch_command(
                        config.command, shell=config.shell, duration_seconds=seconds
                    )
                    limit = seconds + KILL_AFTER_SECONDS + RUN_GRACE_SECONDS
                    lost = None
                    assert transport is not None  # a login just worked
                    try:
                        if streaming:
                            result = await transport.run_streaming(
                                remote_command,
                                timeout=limit,
                                on_output=lambda stream, text: live.feed(text, stream),
                            )
                        else:
                            result = await transport.run(remote_command, timeout=limit)
                    except TimeoutError:
                        # Keep what was checked before the command stopped answering.
                        outcome.ended = "failed"
                        outcome.error = "the command did not stop when Duration was up"
                        result = None
                        break
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - a lost connection
                        result = None
                        lost = f"the connection was lost ({type(exc).__name__})"
                        if str(exc):
                            await emit(str(exc) + "\n", "stderr")
                    if result is not None:
                        if not getattr(transport, "streams_exec_output", False):
                            if result.stdout:
                                await emit(result.stdout)
                            if result.stderr:
                                await emit(result.stderr, "stderr")
                        stdout = result.stdout or ""
                        stderr = result.stderr or ""
                        if not streaming:
                            live.feed(stdout)
                            live.feed(stderr, "stderr")
                        # Only the end of the combined output is reported, and
                        # each host's end is enough to build it.
                        outcome.stdout = (outcome.stdout + stdout)[-MAX_CHAIN_OUTPUT_CHARS:]
                        stderr_tail = (stderr_tail + stderr)[-MAX_CHAIN_OUTPUT_CHARS:]
                        # Only a stop asked for while the output came in ended
                        # the command early; a match on a last line, checked once
                        # the command is over, leaves its exit code in charge.
                        stopped_early = streaming and live.should_stop
                        if (
                            config.reconnect
                            and not stopped_early
                            and result.exit_code is not None
                            and result.exit_code < 0
                        ):
                            # Ended without an exit status: the connection went.
                            lost = "the command ended without an exit status"
                    if lost is None:
                        break
                    if not config.reconnect or time.monotonic() >= deadline:
                        break
                    down_since = time.monotonic()
                    lost_after = round(down_since - began - down_for)
                    live.mark("the connection was lost; reconnecting")
                    await emit(
                        f"the connection was lost after {lost_after} s; reconnecting "
                        f"every {config.reconnect_interval_seconds} s\n"
                    )
                    await _close(transport)
                    transport = None
            finally:
                if transport is not None:
                    await _close(transport)

            if outcome.ended is not None:
                # The command did not stop in time, or a new login was refused.
                finish(None)
                return outcome
            if down_since is not None:
                outcome.ended = "disconnected"
                outcome.error = (
                    f"the connection was lost after {lost_after} s and the host was not "
                    "back before Duration was up"
                )
                finish(None)
                return outcome
            if lost is not None:
                outcome.ended = "failed"
                outcome.error = lost
                finish(None)
                return outcome
            assert result is not None
            outcome.exit_code = result.exit_code
            if stopped_early and live.stopped_on_fail:
                outcome.ended = "fail_pattern"
            elif stopped_early:
                # The step ended the command; its exit code says nothing.
                outcome.ended = "stop_pattern"
            elif result.exit_code in _DURATION_EXIT_CODES:
                outcome.ended = "duration"
            elif result.exit_code == 0:
                outcome.ended = "exited"
            else:
                outcome.ended = "failed"
                # The output is in the live log, which the host redacts; the
                # step's error, which it does not, gets the code only.
                outcome.error = f"exit {result.exit_code}"
            problem = finish(result.exit_code)
            if outcome.error is None:
                outcome.error = problem
            return outcome

        watches = await for_each_target_device(
            target_devices, _watch, max_parallel=MAX_PARALLEL_DEVICES_LIMIT
        )

        errors = [f"{watch.name}: {watch.error}" for watch in watches if watch.error]
        passed = not errors
        combined = "\n".join(watch.stdout for watch in watches if watch.stdout)
        hosts = len(target_devices)
        if passed:
            stopped = sum(1 for watch in watches if watch.ended == "stop_pattern")
            summary = f"Watched {label!r} on {hosts} host(s) for up to {duration} s" + (
                f"; {stopped} stopped at a Stop Pattern line" if stopped else ""
            )
        else:
            summary = f"Watch failed on {len(errors)} of {hosts} host(s): {'; '.join(errors)}"
        return HandlerResult(
            success=passed,
            error="; ".join(errors) if errors else None,
            summary=summary,
            metrics={
                "device_count": hosts,
                "duration_seconds": duration,
                "elapsed_seconds": round(time.monotonic() - started),
            },
            evidence=[item for watch in watches for item in watch.evidence],
            output={
                "passed": passed,
                "devices": dict(
                    zip(_device_keys(watches), (watch.report() for watch in watches), strict=True)
                ),
                "stdout": combined[-MAX_CHAIN_OUTPUT_CHARS:],
            },
        )
