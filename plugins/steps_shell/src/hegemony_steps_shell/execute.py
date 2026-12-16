# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ShellExecuteHandler: run shell commands on remote hosts.

The remote-shell paradigm (see CONVENTIONS.md): exec-channel semantics with
meaningful exit codes and separate stdout/stderr — distinct from netcli's
interactive prompt-scraping. The transport (SSH today, WinRM when the host
implements it) is resolved from ``device.access_config`` via
``services.open_shell``; the interpreter is config, never part of the id.
"""

import base64
import logging
import re
import shlex
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import AliasChoices, ConfigDict, Field, field_validator

from hegemony_step_sdk import (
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

from .templates import DYNAMIC_SHELL, PWSH_VALUES, command_template_problem, inserts_values

logger = logging.getLogger(__name__)

#: Interpreters that accept the sh-style ``env``/``-c`` wrapping.
_SH_FAMILY = frozenset({"sh", "bash"})

#: The interpreter choices of ``shell.execute`` and ``shell.wait_for``.
Interpreter = Literal["default", "sh", "bash", "pwsh", "powershell"]

#: How each interpreter choice reads in the step editor.
INTERPRETER_LABELS = {
    "default": "Login shell (as-is; cmd.exe on Windows)",
    "sh": "sh -c",
    "bash": "bash -c",
    "pwsh": "pwsh -NoProfile -Command",
    "powershell": "Windows PowerShell (powershell -EncodedCommand)",
}

#: Interpreters that run PowerShell: values reach them only as ``$env:NAME``.
_POWERSHELLS = frozenset({"pwsh", "powershell"})

#: The longest command line Windows takes (cmd.exe and CreateProcess), less a
#: margin for the interpreter's own name and switches.
WINDOWS_MAX_COMMAND_CHARS = 8000

#: What the optional ``remote_os`` attribute of a shell transport says for a
#: Windows host (WinRM). A transport without it runs a POSIX login shell.
WINDOWS = "windows"


def runs_on_windows(transport: Any) -> bool:
    """Whether ``transport`` reaches a Windows host, so command lines are for cmd.exe."""
    return getattr(transport, "remote_os", None) == WINDOWS


def check_cmd_lines(source: Any, count: int) -> None:
    """Refuse cmd.exe lines that had a ``{{ }}`` value as the author wrote them.

    ``| quote`` is POSIX quoting, which cmd.exe does not read: a value such as
    ``x & del *`` would run a second command. The handler gets the rendered
    lines, so it checks ``source``, the lines as written (``ctx.config_source``,
    one string per line), which must match the ``count`` rendered lines. A
    host too old to send them gets a refusal: the lines cannot be checked.

    Raises ``ValueError`` naming the lines.
    """
    lines = [line for line in source if isinstance(line, str)] if isinstance(source, list) else []
    if not isinstance(source, list) or len(source) != count or len(lines) != count:
        raise ValueError(
            "the host runs Windows, and this Hegemony version does not show shell steps "
            "their command lines as written, so cmd.exe lines cannot be checked for "
            "{{ }} values: upgrade the platform, or set the Interpreter to powershell"
        )
    numbers = [str(number) for number, line in enumerate(lines, start=1) if inserts_values(line)]
    if numbers:
        where = "the command" if count == 1 else f"commands line {', '.join(numbers)}"
        raise ValueError(
            f"{where} has a {{{{ }}}} value, and the host runs Windows: its default shell "
            "(cmd.exe) ignores the POSIX quoting of | quote, so the value could run as a "
            "command. Set the Interpreter to powershell and pass the value through "
            "Environment Variables, read as $env:NAME"
        )


#: An environment variable name: it is written into the command line as is
#: (``export NAME=...``, ``env NAME=...``), so anything else could be syntax.
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")

#: The characters PowerShell reads as a single quote: the ASCII one and the
#: typographic ones (U+2018 to U+201B). Inside a single-quoted string each is
#: written twice to stand for itself.
_PWSH_SINGLE_QUOTES = frozenset("'\u2018\u2019\u201a\u201b")


def pwsh_literal(value: str) -> str:
    """``value`` as a PowerShell single-quoted string: nothing in it is expanded or run."""
    return "'" + "".join(char * 2 if char in _PWSH_SINGLE_QUOTES else char for char in value) + "'"


#: Time the step keeps, before its timeout, to close its sessions and report.
#: A command never runs past it, whatever its own limit, so the step returns
#: the output it has instead of being cancelled with it.
REPORT_MARGIN_SECONDS = 10


def command_timeout(deadline: float, limit: float) -> float | None:
    """The time limit for the next command: ``limit``, cut to what is left before ``deadline``.

    ``deadline`` is a ``time.monotonic()`` value. ``None`` when less than a
    second is left, so the command is not started.
    """
    left = deadline - time.monotonic()
    if left < 1:
        return None
    return min(limit, left)


#: Interpreters whose quoting ``| quote`` (POSIX quoting) matches.
_POSIX_SHELLS = frozenset({"default", "sh", "bash"})


def command_template_errors(commands: Any, shell: Any = "default") -> list[str]:
    """One error per command line that could let a rendered value become shell syntax.

    A rendered value lands in the remote shell's command line, so an input of
    ``x; rm -rf ~`` would run a second command. See :mod:`.templates` for what
    a line must look like: every value ``| quote``-d and standing unquoted.
    ``| quote`` is POSIX quoting, so a ``pwsh`` line takes no values at all:
    PowerShell reads typographic quotes as quotes, and they pass through it.
    ``shell`` is the setting as written, before templates render, so a line
    with values also needs one of the POSIX interpreters written out: a
    template there could render to ``pwsh``.
    """
    if not isinstance(commands, list):
        return []
    shell = "default" if shell is None else shell
    errors: list[str] = []
    for number, command in enumerate(commands, start=1):
        if not isinstance(command, str):
            continue
        if shell not in _POSIX_SHELLS and inserts_values(command):
            problem = PWSH_VALUES if shell in _POWERSHELLS else DYNAMIC_SHELL
            errors.append(f"commands line {number}: {problem}")
            continue
        problem = command_template_problem(command)
        if problem:
            errors.append(f"commands line {number}: {problem}")
    return errors


def _encoded_powershell(program: str, script: str) -> str:
    """``script`` as ``<program> -EncodedCommand``: base64 of its UTF-16LE text.

    The command line then holds only letters, digits, ``+``, ``/`` and ``=``,
    so no shell between the transport and PowerShell (cmd.exe on Windows)
    can read any of the script as its own syntax.
    """
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    line = f"{program} -NoProfile -NonInteractive -EncodedCommand {encoded}"
    if len(line) > WINDOWS_MAX_COMMAND_CHARS:
        raise ValueError(
            f"the PowerShell command is too long for a Windows command line once encoded "
            f"({len(line)} characters, at most {WINDOWS_MAX_COMMAND_CHARS}): split it, or "
            "copy a script to the host and run that"
        )
    return line


def build_command(
    command: str,
    *,
    shell: str = "default",
    env: dict[str, str] | None = None,
    windows: bool = False,
) -> str:
    """Compose the remote command line for the chosen interpreter.

    - ``default``: the command runs as-is in the account's login shell; env
      vars are exported first (``export KEY=VALUE; command``), so ``$KEY``
      works anywhere in the line (POSIX login shells).
    - ``sh``/``bash``: the command is quoted into ``<shell> -c '...'``.
    - ``pwsh``: the command is quoted into ``pwsh -NoProfile -Command '...'``;
      env vars are set inside that command (``$env:KEY = '...'; command``),
      quoted as PowerShell literals, so ``$env:KEY`` works anywhere in it.
    - ``powershell``: Windows PowerShell, with the command and its env vars
      (set as for ``pwsh``) passed as ``-EncodedCommand``.

    ``windows`` is for a host whose commands run in cmd.exe (WinRM): there
    ``pwsh`` is encoded as ``powershell`` is, ``default`` runs the line as-is
    and takes no env vars, and ``sh``/``bash`` are refused.

    Raises ``ValueError`` for unsupported combinations.
    """
    env = env or {}
    if shell in _POWERSHELLS:
        assignments = "".join(
            f"$env:{key} = {pwsh_literal(value)}; " for key, value in sorted(env.items())
        )
        if shell == "powershell" or windows:
            return _encoded_powershell(shell, assignments + command)
        return f"pwsh -NoProfile -Command {shlex.quote(assignments + command)}"

    if windows:
        if shell in _SH_FAMILY:
            raise ValueError(
                f"the host runs Windows, which has no {shell}: set the Interpreter to "
                "default (cmd.exe) or powershell"
            )
        if shell == "default" and env:
            # cmd.exe expands %...% and reads & | ^ < > in a SET line, so a
            # value could not be passed to it as data.
            raise ValueError(
                "the host runs Windows, where the default shell (cmd.exe) cannot take "
                "Environment Variables safely: set the Interpreter to powershell and "
                "read them as $env:NAME"
            )

    pairs = " ".join(f"{key}={shlex.quote(value)}" for key, value in sorted(env.items()))

    if shell in _SH_FAMILY:
        prefix = f"env {pairs} " if pairs else ""
        return f"{prefix}{shell} -c {shlex.quote(command)}"
    if shell == "default":
        # ``env KEY=VALUE command`` would hand the line to env(1) as a program
        # to run: builtins (cd, export) fail, and only the first command of a
        # pipeline or list sees the variables. Exporting them in the login
        # shell that runs the line makes ``$KEY`` work everywhere in it.
        return f"export {pairs}; {command}" if pairs else command
    raise ValueError(f"unsupported shell interpreter: {shell}")


async def _open_shell(
    services: Any,
    device: dict[str, Any],
    allow_legacy_ssh: bool,
    *,
    connect_timeout: float | None = None,
) -> Any:
    """Open the host's shell transport; never silently drop a legacy request.

    The setting is passed only when it is on, so a platform from before it
    still opens secure connections, and refuses a legacy request plainly.
    ``connect_timeout`` is passed only when given.
    """
    options: dict[str, Any] = {}
    if connect_timeout is not None:
        options["connect_timeout"] = connect_timeout
    if not allow_legacy_ssh:
        return await services.open_shell(device, **options)
    try:
        return await services.open_shell(device, allow_legacy_ssh=True, **options)
    except TypeError as exc:
        if "allow_legacy_ssh" not in str(exc):
            raise
        raise ValueError(
            "this Hegemony version does not support the allow_legacy_ssh setting "
            "for shell steps; upgrade the platform or turn the setting off"
        ) from exc


class ShellExecuteConfig(SshSecurityConfig):
    """Config for ``shell.execute``."""

    # A number written as an environment value (PORT: 8080) is its text.
    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    commands: list[str] = Field(
        default_factory=list,
        title="Commands (one per line)",
        description=(
            "Each line runs as its own exec-channel command with its own exit code. "
            "A {{ }} value must end with | quote and stand outside quotes, e.g. "
            "systemctl restart {{ inputs.service | quote }}, or come in through "
            "Environment Variables. With pwsh or powershell, values only come in through "
            "Environment Variables, read as $env:NAME. On a Windows host, default takes no "
            "values at all: use powershell to pass them."
        ),
        json_schema_extra={
            "x_widget": "commands",
            "x_placeholder": "uname -a\ndf -h /var\nsystemctl is-active nginx",
            "x_rows": 3,
            "x_col_span": 2,
        },
    )
    shell: Interpreter = Field(
        default="default",
        title="Interpreter",
        description=(
            "How commands are wrapped on the remote host. On Windows (WinRM) use "
            "default for cmd.exe lines or powershell; sh and bash are refused there"
        ),
        json_schema_extra={"x_option_labels": INTERPRETER_LABELS},
    )
    env: dict[str, str] = Field(
        default_factory=dict,
        title="Environment Variables",
        description=(
            "KEY=VALUE per line, quoted and set for every command, which reads them "
            'as "$KEY" ($env:KEY with pwsh or powershell). The safe way to pass run inputs or step '
            "results. Names are letters, digits and _ (not starting with a digit). "
            "Values appear on the remote command line, so use secrets elsewhere."
        ),
        json_schema_extra={
            "x_widget": "env-vars",
            "x_rows": 3,
            "x_col_span": 2,
            "x_placeholder": "APP_ENV=prod\nRETRIES=3",
        },
    )

    @field_validator("env")
    @classmethod
    def _env_names_are_identifiers(cls, env: dict[str, str]) -> dict[str, str]:
        bad = sorted(name for name in env if not _ENV_NAME_RE.match(name))
        if bad:
            raise ValueError(
                "environment variable names must be letters, digits and _, not starting "
                f"with a digit: {', '.join(repr(name) for name in bad)}"
            )
        return env

    fail_fast: bool = Field(
        default=True,
        title="Stop on first failure",
        description="Skip remaining commands on a device after a non-zero exit code",
    )
    command_timeout_seconds: int = Field(
        default=60,
        ge=1,
        # Steps saved before the rename carry command_timeout_sec.
        validation_alias=AliasChoices("command_timeout_seconds", "command_timeout_sec"),
        title="Per-command timeout (sec)",
        description=(
            "Maximum time in seconds each command may run. The limit applies to "
            "every command individually, not to the step as a whole; a command "
            "that exceeds it fails the device and its remaining commands are "
            "skipped. A command also stops when the step's own timeout is "
            "about to run out. Defaults to 60 seconds."
        ),
        json_schema_extra={"x_legacy_keys": ["command_timeout_sec"]},
    )
    max_parallel_devices: int = Field(
        default=1,
        ge=1,
        le=MAX_PARALLEL_DEVICES_LIMIT,
        title="Max Parallel Devices",
        description="Hosts processed concurrently (1 = sequential)",
    )


@dataclass
class _DeviceOutcome:
    """One host's results, merged in device order after the fan-out.

    Workers collect into these locals instead of shared lists so aggregation
    stays deterministic when hosts run in parallel.
    """

    evidence: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    output_parts: list[str] = field(default_factory=list)
    executed: int = 0
    success: bool = True


#: What the step puts in its output, for the flow editor's variable picker.
_OUTPUT_FIELDS = (
    OutputField("stdout", "Combined standard output of every command on every host", "string"),
)


class ShellExecuteHandler(BaseHandler):
    """Run shell commands on each target host over the device's shell transport."""

    handler_id = "shell.execute"
    supported_kinds = [StepKind.ACTION, StepKind.EXECUTE]
    display_name = "Execute Shell"
    description = "Run shell commands on Linux, Unix and Windows hosts (exit codes, stdout/stderr)."
    category = "Actions"
    targeting = HandlerTargeting(roles=True, ips=False)
    config_model = ShellExecuteConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"shell": "default", "fail_fast": True, "command_timeout_seconds": 60}
    # The lines as written, so a cmd.exe line with a {{ }} value is refused.
    config_source_keys = frozenset({"commands"})

    def template_errors(self, config: dict[str, Any]) -> list[str]:
        """Refuse command lines whose ``{{ }}`` values would not be single literal words."""
        return command_template_errors(config.get("commands"), config.get("shell", "default"))

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        # Commands stop in time for the step to report before its timeout.
        deadline = time.monotonic() + ctx.timeout_seconds - REPORT_MARGIN_SECONDS
        target_devices = ctx.get_target_devices()
        if not target_devices:
            return HandlerResult(
                success=False,
                error="No target devices configured",
                summary="Missing target device",
            )

        try:
            config = self.parse_config(ctx.config, ShellExecuteConfig)
        except InvalidConfigError as exc:
            return exc.result()
        commands = config.commands
        if not commands:
            return HandlerResult(
                success=False,
                error="No commands configured",
                summary="Missing command configuration",
            )

        try:
            composed = [build_command(cmd, shell=config.shell, env=config.env) for cmd in commands]
        except ValueError as exc:
            return HandlerResult(
                success=False,
                error=str(exc),
                summary="Shell configuration error",
            )

        services = ctx.require_services()

        async def _process_device(device: dict[str, Any]) -> _DeviceOutcome:
            outcome = _DeviceOutcome()
            device_id = device.get("id", device.get("mgmt_host"))
            device_name = device.get("name", device_id)
            if not device.get("mgmt_host"):
                outcome.success = False
                outcome.errors.append(f"{device_name}: no mgmt_host configured")
                return outcome

            try:
                transport = await _open_shell(services, device, config.allow_legacy_ssh)
            except Exception as exc:
                outcome.success = False
                outcome.errors.append(f"{device_name}: {exc}")
                outcome.evidence.append(
                    {
                        "kind": "cli_output",
                        "name": f"Error ({device_name})",
                        "device_id": device_id,
                        "content_text": str(exc),
                        "content_json": {
                            "device_id": device_id,
                            "device_name": device_name,
                            "error": str(exc),
                            "success": False,
                        },
                    }
                )
                return outcome

            try:
                lines = composed
                if runs_on_windows(transport):
                    # cmd.exe runs the lines: compose them for it (and refuse
                    # what it cannot run) before the first one goes out.
                    if config.shell == "default":
                        check_cmd_lines(ctx.config_source.get("commands"), len(commands))
                    lines = [
                        build_command(cmd, shell=config.shell, env=config.env, windows=True)
                        for cmd in commands
                    ]
                for original, remote_command in zip(commands, lines, strict=True):
                    timeout = command_timeout(deadline, config.command_timeout_seconds)
                    if timeout is None:
                        outcome.success = False
                        outcome.errors.append(
                            f"{device_name}: the step's timeout ran out before "
                            f"{command_label(original)!r}"
                        )
                        break
                    result = await transport.run(remote_command, timeout=timeout)
                    outcome.executed += 1
                    ok = result.exit_code == 0
                    if result.stdout:
                        outcome.output_parts.append(result.stdout)

                    # Live view: surface each command's output in the Logs tab —
                    # unless the transport already streamed it live (Phase B
                    # sinks set streams_exec_output; emitting again would
                    # duplicate every command's output).
                    if not getattr(transport, "streams_exec_output", False):
                        if result.stdout:
                            await ctx.emit_output(
                                result.stdout, stream="stdout", device=device, command=original
                            )
                        if result.stderr:
                            await ctx.emit_output(
                                result.stderr, stream="stderr", device=device, command=original
                            )

                    command_display = command_label(original)
                    display_name_suffix = (
                        f"{command_display} ({device_name})"
                        if len(target_devices) > 1
                        else command_display
                    )
                    outcome.evidence.append(
                        {
                            "kind": "cli_output",
                            "name": display_name_suffix,
                            "device_id": device_id,
                            "content_text": result.stdout
                            if ok
                            else (result.stderr or result.stdout),
                            "content_json": {
                                "device_id": device_id,
                                "device_name": device_name,
                                "command": original,
                                "exit_code": result.exit_code,
                                "success": ok,
                                "stderr": result.stderr[:MAX_CHAIN_OUTPUT_CHARS],
                            },
                        }
                    )
                    if not ok:
                        outcome.success = False
                        detail = (result.stderr or result.stdout or "").strip().splitlines()
                        first_line = detail[0] if detail else ""
                        outcome.errors.append(
                            f"{device_name}: exit {result.exit_code}"
                            + (f" ({first_line})" if first_line else "")
                        )
                        if config.fail_fast:
                            break
            except Exception as exc:
                outcome.success = False
                outcome.errors.append(f"{device_name}: {exc}")
            finally:
                try:
                    await transport.close()
                except Exception:  # noqa: BLE001 - closing is best-effort
                    logger.debug("shell transport close failed", exc_info=True)
            return outcome

        outcomes = await for_each_target_device(
            target_devices,
            _process_device,
            max_parallel=config.max_parallel_devices,
        )

        all_evidence = [item for outcome in outcomes for item in outcome.evidence]
        device_errors = [error for outcome in outcomes for error in outcome.errors]
        combined_output_parts = [part for outcome in outcomes for part in outcome.output_parts]
        executed = sum(outcome.executed for outcome in outcomes)
        all_success = all(outcome.success for outcome in outcomes)

        if all_success:
            summary = f"Executed {len(commands)} command(s) on {len(target_devices)} host(s)"
        else:
            summary = f"Shell execution failed on some hosts: {'; '.join(device_errors)}"

        combined_output = "\n".join(combined_output_parts)
        return HandlerResult(
            success=all_success,
            error="; ".join(device_errors) if device_errors else None,
            summary=summary,
            metrics={
                "command_count": len(commands),
                "device_count": len(target_devices),
                "total_executions": executed,
            },
            evidence=all_evidence,
            output={"stdout": combined_output[:MAX_CHAIN_OUTPUT_CHARS]},
        )
