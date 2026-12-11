# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""WatchCliHandler: follow what network devices print for a while.

Logs in to every target device at the same time, sends the setup commands
(``terminal monitor`` by default), and then reads what the devices print on
that session for a set duration, such as the log messages a change causes.
The reading is the transport's (``CliWatchTransport.watch_output``); this
module checks the output against optional patterns and reports it.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Self, cast

from pydantic import ConfigDict, Field, field_validator, model_validator

from hegemony_step_sdk import (
    DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS,
    MAX_CHAIN_OUTPUT_CHARS,
    MAX_PARALLEL_DEVICES_LIMIT,
    BaseHandler,
    CliWatchTransport,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    OutputField,
    StepKind,
    for_each_target_device,
)
from hegemony_step_sdk.ssh import SshSecurityConfig, configure_ssh_security

from . import linewatch
from .transcript import command_transcript
from .wait_for import _LOGIN_FAILURES
from .waiting import is_permanent, safe_reason

logger = logging.getLogger(__name__)

#: Limits on the login and on each setup command; the run-timeout margin covers them.
MAX_CONNECT_TIMEOUT_SECONDS = 120
MAX_COMMAND_TIMEOUT_SECONDS = 120
MAX_SETUP_COMMANDS = 10
#: Time the handler gives the transport past all of its own limits.
CALL_GRACE_SECONDS = 30


async def _pause(seconds: float) -> None:
    """Wait between reconnect attempts (a seam for tests)."""
    await asyncio.sleep(seconds)


class WatchCliConfig(SshSecurityConfig):
    """Config for ``netcli.watch``."""

    model_config = ConfigDict(extra="allow")

    commands: list[str] = Field(
        default_factory=lambda: ["terminal monitor"],
        title="Setup Commands (one per line)",
        description=(
            "Exec-mode commands sent before the watch starts, on the same session, "
            "such as 'terminal monitor', which makes a Cisco device send its log "
            "messages to the session. At most 10. Defaults to terminal monitor."
        ),
        json_schema_extra={
            "x_widget": "commands",
            "x_placeholder": "terminal monitor",
            "x_rows": 2,
            "x_col_span": 2,
        },
    )
    duration_seconds: int = Field(
        default=300,
        ge=1,
        le=86_400,
        title="Duration (sec)",
        description=(
            "How long to watch after the setup commands, in seconds. Defaults to "
            "300. The step's timeout is raised to cover it."
        ),
    )
    fail_pattern: str = Field(
        default="",
        title="Fail Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). A device fails when any "
            "line it printed matches, such as '%LINK-3-UPDOWN|%OSPF-5-ADJCHG.*Down'. "
            "Start it with (?i) to ignore case."
        ),
        json_schema_extra={"x_placeholder": r"%LINK-3-UPDOWN", "x_col_span": 2},
    )
    expect_pattern: str = Field(
        default="",
        title="Expect Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). A device fails unless at "
            "least one line it printed matches, such as '%BGP-5-ADJCHANGE.*Up'."
        ),
        json_schema_extra={"x_placeholder": r"%BGP-5-ADJCHANGE.*Up", "x_col_span": 2},
    )
    stop_pattern: str = Field(
        default="",
        title="Stop Pattern (regex)",
        description=(
            "Optional regular expression (Python syntax). The watch ends early, as "
            "soon as a line matches, such as '%BGP-5-ADJCHANGE.*Up' when the change "
            "is done once a neighbor is back. The other patterns still apply."
        ),
        json_schema_extra={"x_placeholder": r"%BGP-5-ADJCHANGE.*Up", "x_col_span": 2},
    )
    stop_on_fail: bool = Field(
        default=False,
        title="Stop at the first Fail Pattern match",
        description=(
            "End the device's watch at once when a line matches Fail Pattern, "
            "instead of watching until Duration is up. Defaults to off."
        ),
    )
    keepalive_seconds: int = Field(
        default=300,
        ge=0,
        le=3600,
        title="Keepalive (sec)",
        description=(
            "Send an empty line this often, so the device's line exec-timeout "
            "does not end a long watch; each makes the device print its prompt. "
            "0 = off. Defaults to 300."
        ),
    )
    reconnect: bool = Field(
        default=False,
        title="Reconnect when the device closes the session",
        description=(
            "When the device closes the session before Duration is up, such as "
            "when it reloads, log in again, send the setup commands again and keep "
            "watching until Duration is up. The device then passes unless it is not "
            "back in time. What it prints while it is away is not seen. Defaults "
            "to off: a closed session fails the device."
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
        description="Time limit for the login to each device, in seconds. Defaults to 10.",
    )
    command_timeout_seconds: int = Field(
        default=30,
        ge=1,
        le=MAX_COMMAND_TIMEOUT_SECONDS,
        title="Command Timeout (sec)",
        description="Time limit for each setup command, in seconds. Defaults to 30.",
    )

    @field_validator("commands")
    @classmethod
    def _few_setup_commands(cls, commands: list[str]) -> list[str]:
        lines = [command for command in commands if command.strip()]
        if len(lines) > MAX_SETUP_COMMANDS:
            raise ValueError(f"at most {MAX_SETUP_COMMANDS} setup commands are allowed")
        return lines

    @model_validator(mode="after")
    def _patterns_compile(self) -> Self:
        linewatch.compile_pattern(self.fail_pattern, "fail_pattern")
        linewatch.compile_pattern(self.expect_pattern, "expect_pattern")
        linewatch.compile_pattern(self.stop_pattern, "stop_pattern")
        return self


def _device_keys(watches: list[_DeviceWatch]) -> list[str]:
    """One key per device: its name, or ``name (id)`` for a name used twice.

    Inventory names are unique per site only, so two targets can share one;
    a key still taken (a device named like that) gets a counter.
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
    OutputField(
        "passed", "Whether every device was watched to the end and passed the patterns", "bool"
    ),
    OutputField(
        "devices",
        "Each device's result by name: ended, elapsed_seconds, reconnects, "
        "disconnected_seconds, lines, fail_matches, expect_matched, expect_match, "
        "stop_match and error",
        "object",
    ),
    OutputField("stdout", "The end of the combined output of every device", "string"),
)


@dataclass
class _DeviceWatch:
    """One device's result, merged in device order after the fan-out."""

    name: str
    device_id: Any = None
    ended: str | None = None
    elapsed_seconds: int = 0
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
    output: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def report(self) -> dict[str, Any]:
        return {
            "ended": self.ended,
            "elapsed_seconds": self.elapsed_seconds,
            "reconnects": self.reconnects,
            "disconnected_seconds": self.disconnected_seconds,
            **self.checks,
            "error": self.error,
        }


class WatchCliHandler(BaseHandler):
    """Follow what each device prints for a set time, checking it against patterns."""

    handler_id = "netcli.watch"
    supported_kinds = [StepKind.CHECK]
    display_name = "Watch CLI Output"
    description = "Follow what devices print (terminal monitor) for a set time."
    category = "Checks"
    targeting = HandlerTargeting(roles=True, ips=False)
    config_model = WatchCliConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"commands": ["terminal monitor"], "duration_seconds": 300}
    run_timeout_field = "duration_seconds"
    run_timeout_margin_seconds = (
        DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS
        + MAX_CONNECT_TIMEOUT_SECONDS
        + MAX_SETUP_COMMANDS * MAX_COMMAND_TIMEOUT_SECONDS
        + CALL_GRACE_SECONDS
    )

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
            # Every device is watched at the same time: one that waited for
            # a free slot would run past the step's timeout.
            return HandlerResult(
                success=False,
                error=(
                    f"netcli.watch follows at most {MAX_PARALLEL_DEVICES_LIMIT} devices at "
                    f"once; {len(target_devices)} are selected"
                ),
                summary="Too many target devices",
            )
        try:
            config = self.parse_config(ctx.config, WatchCliConfig)
        except InvalidConfigError as exc:
            return exc.result()
        fail = linewatch.compile_pattern(config.fail_pattern, "fail_pattern")
        expect = linewatch.compile_pattern(config.expect_pattern, "expect_pattern")
        stop = linewatch.compile_pattern(config.stop_pattern, "stop_pattern")
        commands = [command.strip() for command in config.commands]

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
        label = "watch" + (f" after {commands[-1]}" if commands else "")
        services = ctx.require_services()

        async def _watch(device: dict[str, Any]) -> _DeviceWatch:
            device_id = device.get("id", device.get("mgmt_host"))
            name = str(device.get("name") or device_id)
            outcome = _DeviceWatch(name=name, device_id=device_id)
            if not device.get("mgmt_host"):
                outcome.ended = "failed"
                outcome.error = "no mgmt_host configured"
                return outcome
            try:
                # step_run_id registers the session, so cancelling the run closes it.
                transport = services.connect(
                    device,
                    platform=device.get("platform"),
                    connect_timeout=float(config.connect_timeout_seconds),
                    command_timeout=float(config.command_timeout_seconds),
                    step_run_id=ctx.step_run_id,
                )
                configure_ssh_security(transport, config.allow_legacy_ssh)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - reported as the device's error
                outcome.ended = "failed"
                outcome.error = str(exc) or type(exc).__name__
                return outcome
            if getattr(transport, "supports_cli_watch", False) is not True:
                outcome.ended = "failed"
                outcome.error = (
                    "this device's transport cannot follow output; netcli.watch needs "
                    "the netmiko or scrapli transport"
                )
                return outcome

            await ctx.emit_output(f"watching for {duration} s\n", device=device, command=label)
            watch_started_at = linewatch.utc_now()
            began = time.monotonic()
            deadline = began + duration
            # Checked as the output arrives: a Stop Pattern line (or a Fail
            # Pattern line with stop_on_fail) ends the watch at once. One check
            # spans every session, so a reconnect keeps what was seen before it.
            live = linewatch.LiveLines(
                fail=fail, expect=expect, stop=stop, stop_on_fail=config.stop_on_fail
            )
            # A log message that arrived while a setup command ran lands in
            # that command's output, which comes back only after the watch.
            during_setup = linewatch.LiveLines(fail=fail, expect=expect)
            setup: list[Any] = []
            tail = ""
            # Reconnects log in with a held session, so a refused login is told
            # apart from a device that is still down. Without one, each watch
            # call logs in by itself and says only in its error text.
            held = getattr(transport, "supports_held_session", False) is True
            watcher = cast(CliWatchTransport, transport)
            sessions: Any = transport  # open_session / close_session, with held sessions
            opened = False
            result: Any = None
            down_since: float | None = None
            down_for = 0.0
            watched = 0.0  # time spent reading, summed over the sessions
            closed_after = 0
            gave_up: str | None = None

            async def emit(text: str) -> None:
                await ctx.emit_output(text + "\n", device=device, command=label)

            try:
                while True:
                    if down_since is not None:
                        # The device closed the session: wait, then log in again.
                        pause = min(config.reconnect_interval_seconds, deadline - time.monotonic())
                        if pause > 0:
                            await _pause(pause)
                        if time.monotonic() >= deadline:
                            break
                        if held:
                            try:
                                await sessions.open_session()
                                opened = True
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:  # noqa: BLE001 - reported below
                                if is_permanent(exc):
                                    gave_up = f"cannot log in again: {safe_reason(exc)}"
                                    await emit(f"cannot log in again ({exc or type(exc).__name__})")
                                    break
                                await emit(
                                    f"still not reachable ({type(exc).__name__}); trying again "
                                    f"in {config.reconnect_interval_seconds} s"
                                )
                                continue
                    # The first session gets the whole Duration; a reconnect, what is left.
                    remaining = float(duration) if result is None else deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    call_limit = (
                        remaining
                        + config.connect_timeout_seconds
                        + len(commands) * config.command_timeout_seconds
                        + CALL_GRACE_SECONDS
                    )
                    session_at = linewatch.utc_now()
                    try:
                        result = await asyncio.wait_for(
                            watcher.watch_output(
                                commands,
                                duration_seconds=float(remaining),
                                keepalive_seconds=float(config.keepalive_seconds),
                                on_output=live.feed,
                            ),
                            timeout=call_limit,
                        )
                    except TimeoutError:
                        outcome.ended = "failed"
                        outcome.error = "the watch did not end in time"
                        break
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - reported as the device's error
                        outcome.ended = "failed"
                        outcome.error = f"the watch failed ({type(exc).__name__})"
                        detail = str(exc)
                        if detail:
                            await ctx.emit_output(
                                detail + "\n", stream="stderr", device=device, command=label
                            )
                        break
                    if down_since is not None and not held and not result.setup:
                        # This call logged in by itself, and the login failed.
                        error = result.error or ""
                        if error.startswith("Authentication failed"):
                            gave_up = "cannot log in again: the device refused the login"
                            break
                        if error.startswith(_LOGIN_FAILURES) and not result.cancelled:
                            await emit(
                                "still not reachable; trying again in "
                                f"{config.reconnect_interval_seconds} s"
                            )
                            continue
                    if down_since is not None:
                        down_for += time.monotonic() - down_since
                        down_since = None
                        outcome.reconnects += 1
                        live.mark(f"reconnected (reconnect {outcome.reconnects})")
                        await emit(f"reconnected; watching for the remaining {round(remaining)} s")

                    watched += result.elapsed_seconds or 0.0
                    session_setup = list(result.setup)
                    setup.extend(session_setup)
                    for item in session_setup:
                        await ctx.emit_output(
                            command_transcript(item.command, item.output),
                            device=device,
                            command=item.command,
                        )
                        during_setup.feed((item.output or "") + "\n", at=session_at)
                    output = result.output or ""
                    if output and not getattr(transport, "streams_watch_output", False):
                        await ctx.emit_output(output, device=device, command=label)
                    # Only the end of the combined output is reported; each
                    # device's end is enough to build it.
                    tail = (tail + output)[-MAX_CHAIN_OUTPUT_CHARS:]

                    settled = (
                        result.cancelled
                        or result.error
                        or result.stopped
                        or any(item.exit_code != 0 for item in session_setup)
                    )
                    if (
                        config.reconnect
                        and result.disconnected
                        and not settled
                        and time.monotonic() < deadline
                    ):
                        down_since = time.monotonic()
                        closed_after = round(watched)
                        live.mark("the device closed the session; reconnecting")
                        await emit(
                            f"the device closed the session after {closed_after} s; "
                            f"reconnecting every {config.reconnect_interval_seconds} s"
                        )
                        continue
                    break
            finally:
                if opened:
                    try:
                        await sessions.close_session()
                    except Exception:  # noqa: BLE001 - closing is best-effort
                        logger.debug("closing the held session failed", exc_info=True)

            if down_since is not None:
                down_for += time.monotonic() - down_since
            outcome.output = tail
            outcome.elapsed_seconds = round(watched)
            outcome.disconnected_seconds = round(down_for)
            live.close()
            outcome.checks, problem = linewatch.combined([during_setup, live])
            failed_setup = next((item for item in setup if item.exit_code != 0), None)
            if outcome.ended is not None:
                pass  # the call itself failed or timed out, set above
            elif gave_up is not None:
                outcome.ended = "failed"
                outcome.error = gave_up
            elif down_since is not None:
                outcome.ended = "disconnected"
                outcome.error = (
                    f"the device closed the session after {closed_after} s and was not "
                    "back before Duration was up"
                )
            elif result.cancelled:
                # Checked first: a cancel can also fail the command it cut short.
                outcome.ended = "cancelled"
                outcome.error = "the run was cancelled"
            elif result.error:
                outcome.ended = "failed"
                outcome.error = result.error
            elif failed_setup is not None:
                outcome.ended = "failed"
                outcome.error = f"setup command {failed_setup.command!r} failed" + (
                    f": {failed_setup.error}" if failed_setup.error else ""
                )
            elif result.stopped and live.stopped_on_fail:
                outcome.ended = "fail_pattern"
            elif result.stopped:
                # Only a stop asked for while reading ended the watch early; a
                # match on the last line, checked after the watch, did not.
                outcome.ended = "stop_pattern"
            elif result.disconnected:
                outcome.ended = "disconnected"
                outcome.error = f"the device closed the session after {outcome.elapsed_seconds} s"
            else:
                outcome.ended = "duration"
            if outcome.error is None:
                outcome.error = problem

            transcript = "".join(command_transcript(i.command, i.output) for i in setup)
            outcome.evidence.append(
                {
                    "kind": "cli_output",
                    "name": f"Watch ({name})" if len(target_devices) > 1 else "Watch",
                    "device_id": device_id,
                    "content_text": transcript + live.timeline(),
                    "content_json": {
                        "device_id": device_id,
                        "device_name": name,
                        "commands": commands,
                        "duration_seconds": duration,
                        "elapsed_seconds": outcome.elapsed_seconds,
                        "reconnects": outcome.reconnects,
                        "disconnected_seconds": outcome.disconnected_seconds,
                        "started_at": watch_started_at,
                        "ended": outcome.ended,
                        "success": outcome.error is None,
                        **outcome.checks,
                        "truncated": live.truncated,
                    },
                }
            )
            return outcome

        watches = await for_each_target_device(
            target_devices, _watch, max_parallel=MAX_PARALLEL_DEVICES_LIMIT
        )

        errors = [f"{watch.name}: {watch.error}" for watch in watches if watch.error]
        passed = not errors
        combined = "\n".join(watch.output for watch in watches if watch.output)
        count = len(target_devices)
        if passed:
            stopped = sum(1 for watch in watches if watch.ended == "stop_pattern")
            summary = f"Watched {count} device(s) for up to {duration} s" + (
                f"; {stopped} stopped at a Stop Pattern line" if stopped else ""
            )
        else:
            summary = f"Watch failed on {len(errors)} of {count} device(s): {'; '.join(errors)}"
        return HandlerResult(
            success=passed,
            error="; ".join(errors) if errors else None,
            summary=summary,
            metrics={
                "device_count": count,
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
