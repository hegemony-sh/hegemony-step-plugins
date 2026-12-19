# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``gnmi.set``: change configuration over gNMI as one transaction.

A gNMI Set applies its deletes, then its replaces, then its updates, and the
device applies all of them or none (gNMI specification 3.4.3). The step reads
the touched paths before and after and reports which changed (``changed``),
so the change is visible; a dry run reads them and sends nothing. With a Commit
mode other than direct, the Set is a confirmed commit (``commit``): confirmed
by this step once a second gNMI connection shows the device is still
manageable, or left pending for ``gnmi.commit``.
"""

from __future__ import annotations

import asyncio
import json
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

import grpc
from pydantic import Field, field_validator, model_validator

from hegemony_step_sdk import (
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    OutputField,
    StepKind,
)

from . import messages
from .client import GnmiError, GnmiSession
from .commit import (
    CONFIRM_MARGIN_SECONDS,
    UNCERTAIN_CODES,
    CommitMode,
    commit_extension,
    commit_id_for,
    commit_refused_text,
    send_commit_action,
)
from .common import (
    SECRET_FIELDS,
    DeviceOutcome,
    GnmiConnectionConfig,
    StepUnavailable,
    build_result,
    gnmi_session,
    max_parallel_field,
    no_targets,
    pick_encoding,
    prepare,
    pretty_json,
    run_per_device,
    text_evidence,
    unavailable,
)
from .get import collect_values
from .paths import GnmiPath, PathError, parse_path, split_assignment
from .templates import has_template, path_template_errors, value_template_errors
from .values import encode_value

HANDLER_ID = "gnmi.set"

#: Operations (deletes, replaces and updates together) one step sends.
MAX_OPERATIONS = 200
#: Characters of one value as written.
MAX_VALUE_CHARS = 256 * 1024

SetEncoding = Literal["auto", "json_ietf", "json"]
AUTO_SET_ENCODINGS = ("json_ietf", "json")


@dataclass(frozen=True)
class Assignment:
    path: GnmiPath
    value: Any


def parse_assignment(line: str) -> Assignment:
    """``PATH = JSON`` as written (rendered). Raises ``ValueError``."""
    path_text, value_text = split_assignment(line)
    if len(value_text) > MAX_VALUE_CHARS:
        raise ValueError(f"{path_text}: the value is longer than {MAX_VALUE_CHARS} characters")
    path = parse_path(path_text)
    try:
        value = json.loads(value_text, parse_float=_finite_float, parse_constant=_no_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{path_text}: the value is not JSON ({exc.msg}); write text in double quotes"
        ) from None
    except _NotFinite as exc:
        raise ValueError(f"{path_text}: {exc}") from None
    return Assignment(path=path, value=value)


class _NotFinite(Exception):
    pass


def _finite_float(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise _NotFinite(f"the number {text} is too large for JSON")
    return number


def _no_constant(text: str) -> Any:
    raise _NotFinite(f"{text} is not JSON; write a number, or text in double quotes")


def _lines(values: list[str]) -> list[str]:
    return [
        line.strip()
        for line in values
        if isinstance(line, str) and line.strip() and not line.strip().startswith("#")
    ]


class GnmiSetConfig(GnmiConnectionConfig):
    """Config for ``gnmi.set``."""

    deletes: list[str] = Field(
        default_factory=list,
        title="Delete (one path per line)",
        description="Paths to delete, one per line. Applied first.",
        json_schema_extra={
            "x_group": "Change",
            "x_widget": "commands",
            "x_rows": 2,
            "x_col_span": 2,
            "x_placeholder": "/interfaces/interface[name=Loopback9]",
        },
    )
    replaces: list[str] = Field(
        default_factory=list,
        title="Replace (PATH = JSON, one per line)",
        description=(
            "Paths whose whole content is replaced by the value, one PATH = JSON per line. "
            "Anything under the path the value leaves out is removed. Applied after the "
            "deletes."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_widget": "commands",
            "x_rows": 3,
            "x_col_span": 2,
            "x_placeholder": '/system/ntp/config = {"enabled": true}',
        },
    )
    updates: list[str] = Field(
        default_factory=list,
        title="Update (PATH = JSON, one per line)",
        description=(
            "Paths merged with the value, one PATH = JSON per line; what the value leaves "
            "out stays as it is. Text values are written in double quotes. A value from a "
            "template is written {{ inputs.x | tojson }}. Applied last."
        ),
        json_schema_extra={
            "x_group": "Change",
            "x_widget": "commands",
            "x_rows": 4,
            "x_col_span": 2,
            "x_placeholder": (
                '/interfaces/interface[name=Ethernet1]/config/description = "uplink"'
            ),
        },
    )
    encoding: SetEncoding = Field(
        default="auto",
        title="Encoding",
        description=(
            "How values are sent. Auto takes JSON_IETF (RFC 7951) when the device lists it, "
            "else JSON."
        ),
        json_schema_extra={"x_advanced": True},
    )
    dry_run: bool = Field(
        default=False,
        title="Dry run",
        description=(
            "Connect, read the current values of the paths and show what would be sent, then "
            "stop: nothing is changed. gNMI has no device-side check of a change, so a dry "
            "run cannot tell whether the device would accept it."
        ),
        json_schema_extra={"x_group": "Commit"},
    )
    commit_mode: CommitMode = Field(
        default="direct",
        title="Commit",
        description=(
            "Commit directly: the device applies the change at once. Confirm in this step: a "
            "confirmed commit (gNMI's commit confirmed extension), confirmed once a second "
            "gNMI connection shows the device is still manageable, else cancelled. Confirm in "
            "a later step: a confirmed commit left pending for a gnmi.commit step (or "
            "gnmi.cancel_commit), which the device rolls back after Confirm Timeout. The two "
            "confirmed modes need a device that supports the extension. Defaults to commit "
            "directly."
        ),
        json_schema_extra={
            "x_group": "Commit",
            "x_option_labels": {
                "direct": "Commit directly",
                "check": "Confirm in this step",
                "later": "Confirm in a later step",
            },
        },
    )
    confirm_timeout_seconds: int = Field(
        default=600,
        ge=30,
        le=86400,
        title="Confirm Timeout (sec)",
        description=(
            "How long the device waits for the confirmation before it restores the previous "
            "configuration (30-86400). Defaults to 600."
        ),
        json_schema_extra={
            "x_group": "Commit",
            "x_hide_when": {"field": "commit_mode", "value": "direct"},
        },
    )
    read_back: bool = Field(
        default=True,
        title="Read before and after",
        description=(
            "Read the configuration of every changed path before the change and after it, "
            "and report which paths changed. Off sends the change alone."
        ),
        json_schema_extra={"x_advanced": True},
    )
    max_parallel_devices: int = max_parallel_field(1)

    @field_validator("deletes", "replaces", "updates")
    @classmethod
    def _clean(cls, lines: list[str]) -> list[str]:
        return _lines(lines)

    @model_validator(mode="after")
    def _operations(self) -> GnmiSetConfig:
        total = len(self.deletes) + len(self.replaces) + len(self.updates)
        if total > MAX_OPERATIONS:
            raise ValueError(f"at most {MAX_OPERATIONS} deletes, replaces and updates together")
        for name in ("deletes", "replaces", "updates"):
            for number, line in enumerate(getattr(self, name), 1):
                if has_template(line):
                    continue  # checked as written by template_errors, parsed once rendered
                try:
                    if name == "deletes":
                        parse_path(line)
                    else:
                        parse_assignment(line)
                except ValueError as exc:
                    raise ValueError(f"{name} line {number}: {exc}") from None
        return self


@dataclass(frozen=True)
class SetPlan:
    deletes: tuple[GnmiPath, ...]
    replaces: tuple[Assignment, ...]
    updates: tuple[Assignment, ...]

    @property
    def touched(self) -> list[GnmiPath]:
        seen: dict[str, GnmiPath] = {}
        for path in (
            *self.deletes,
            *(item.path for item in self.replaces),
            *(item.path for item in self.updates),
        ):
            seen.setdefault(str(path), path)
        return list(seen.values())

    def describe(self) -> list[dict[str, Any]]:
        return [
            *({"op": "delete", "path": str(path)} for path in self.deletes),
            *({"op": "replace", "path": str(a.path), "value": a.value} for a in self.replaces),
            *({"op": "update", "path": str(a.path), "value": a.value} for a in self.updates),
        ]


def build_plan(config: GnmiSetConfig) -> SetPlan:
    """The parsed operations of a rendered config. Raises ``ValueError``."""
    return SetPlan(
        deletes=tuple(parse_path(line) for line in config.deletes),
        replaces=tuple(parse_assignment(line) for line in config.replaces),
        updates=tuple(parse_assignment(line) for line in config.updates),
    )


async def read_paths(
    session: GnmiSession, paths: list[GnmiPath], *, encoding: str
) -> tuple[dict[str, Any], list[str]]:
    """The configuration under each path: ``(values by path, paths the device has not)``.

    One Get per path, so a path that does not exist yet (NOT_FOUND) is
    reported as missing instead of failing the others.
    """
    values: dict[str, Any] = {}
    missing: list[str] = []
    for path in paths:
        try:
            response = await session.get(
                [path.to_proto()], data_type="CONFIG", encoding=encoding.upper()
            )
        except GnmiError as exc:
            if exc.code == grpc.StatusCode.NOT_FOUND:
                missing.append(str(path))
                continue
            raise
        found = collect_values(response)
        if not found:
            missing.append(str(path))
        values.update(found)
    return values, missing


def changed_paths(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Paths whose JSON value differs, a path present on one side only included.

    JSON types count: ``true`` and ``1`` differ (Python's ``True == 1`` does
    not), at any depth; the order of an object's keys does not.
    """
    return sorted(
        path
        for path in {*before, *after}
        if (path in before) != (path in after) or not _same_json(before[path], after[path])
    )


def _same_json(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_same_json(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(_same_json, left, right))
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return False
    return left == right


async def _confirm_from_a_new_connection(
    loop: asyncio.AbstractEventLoop,
    started: float,
    timeout: int,
    confirm: Callable[[], Awaitable[None]],
) -> None:
    """Run ``confirm`` within what is left of the rollback duration, less a margin."""
    margin = min(CONFIRM_MARGIN_SECONDS, timeout / 4)
    budget = timeout - margin - (loop.time() - started)
    if budget <= 0:
        raise TimeoutError("the confirmed commit itself used up the confirm timeout")
    try:
        await asyncio.wait_for(confirm(), timeout=budget)
    except TimeoutError:
        raise TimeoutError(
            f"the check did not finish within the confirm timeout of {timeout} s"
        ) from None


async def _cancel(
    session: GnmiSession, commit_id: str, timeout: int, cause: Exception
) -> tuple[bool, str]:
    """Cancel the pending commit after a failed check: (cancelled, the step's wording)."""
    try:
        await send_commit_action(session, commit_id, "cancel")
    except Exception as exc:  # noqa: BLE001 - reported below
        return False, (
            f"after the confirmed commit the check failed ({cause}), and cancelling the commit "
            f"failed too ({exc}). Unless the confirmation reached the device, it restores the "
            f"previous configuration within {timeout} s; check its configuration"
        )
    return True, (
        f"after the confirmed commit the check failed ({cause}); the commit was cancelled and "
        "the device restored the previous configuration"
    )


def _operation_name(number: int) -> str:
    return messages.enum_name("gnmi.UpdateResult.Operation", number).lower()


class GnmiSetHandler(BaseHandler):
    """Change configuration on each device over gNMI, as one transaction per device."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.EXECUTE]
    display_name = "gNMI Set"
    description = (
        "Change configuration on devices over gNMI: delete, replace and update paths as one "
        "transaction, with a dry run and the values before and after."
    )
    category = "Actions"
    targeting = HandlerTargeting(ips=False)
    raw_config_keys = frozenset(SECRET_FIELDS)
    config_model = GnmiSetConfig
    default_config = {"encoding": "auto", "read_back": True, "commit_mode": "direct"}
    output_fields = (
        OutputField(
            "devices",
            "Each device's result by name: ok, error, applied (null when the device's answer "
            "was lost, so the change may have been applied), operations, before and after "
            "(each path's configuration), changed (the paths whose value changed), missing "
            "(paths that did not exist before), and for a confirmed commit commit_id, "
            "confirmed, pending (left for gnmi.commit) and commit_uncertain (the answer was "
            "lost, so the commit may be pending)",
            "object",
        ),
        OutputField("dry_run", "Whether the step only read and sent nothing", "bool"),
        OutputField("truncated", "Output values and texts cut short, as device.key", "list"),
    )

    def template_errors(self, config: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        for name in ("deletes", "replaces", "updates"):
            lines = config.get(name)
            if not isinstance(lines, list):
                continue
            for number, line in enumerate(lines, 1):
                if not isinstance(line, str) or not has_template(line):
                    continue
                where = f"{name} line {number}"
                if name == "deletes":
                    errors += path_template_errors(line.strip(), where)
                    continue
                try:
                    path_text, value_text = split_assignment(line.strip())
                except PathError as exc:
                    errors.append(f"{where}: {exc}")
                    continue
                errors += path_template_errors(path_text, where)
                errors += value_template_errors(value_text, where)
        return errors

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        devices = ctx.get_target_devices()
        if not devices:
            return no_targets()
        try:
            config = self.parse_config(ctx.config, GnmiSetConfig)
        except InvalidConfigError as exc:
            return exc.result()
        try:
            plan = build_plan(config)
        except ValueError as exc:
            return HandlerResult(
                success=False, error=f"Invalid gnmi.set config: {exc}", summary="Config error"
            )
        if not plan.touched:
            return HandlerResult(
                success=False,
                error="Nothing to change: set Delete, Replace or Update",
                summary="Missing operations",
            )
        access = await prepare(ctx, config)
        if isinstance(access, HandlerResult):
            return access
        touched = plan.touched
        operations = plan.describe()

        async def _work(device: dict[str, Any], outcome: DeviceOutcome) -> None:
            outcome.value_keys = ("operations", "before", "after")
            outcome.output = {"applied": False, "operations": operations}
            async with gnmi_session(ctx, device, config, access) as session:
                encoding = pick_encoding(session, config.encoding, choices=AUTO_SET_ENCODINGS)
                outcome.output["encoding"] = encoding
                before: dict[str, Any] | None = None
                if config.read_back or config.dry_run:
                    before, missing = await read_paths(session, touched, encoding=encoding)
                    outcome.output.update(before=before, missing=missing)
                    outcome.evidence.append(
                        text_evidence(
                            device,
                            "gnmi set before",
                            pretty_json(before),
                            command="gnmi get config " + " ".join(map(str, touched)),
                        )
                    )
                if config.dry_run:
                    return
                confirmed = config.commit_mode != "direct"
                commit_id = commit_id_for(ctx, device) if confirmed else ""
                timeout = config.confirm_timeout_seconds
                extensions = (
                    [commit_extension(commit_id, "commit", rollback_seconds=timeout)]
                    if confirmed
                    else []
                )
                if confirmed:
                    outcome.output["commit_id"] = commit_id
                loop = asyncio.get_running_loop()
                # Counted from before the request, so the step's clock runs
                # ahead of the device's rollback timer.
                started = loop.time()
                try:
                    response = await session.set(
                        deletes=[path.to_proto() for path in plan.deletes],
                        replaces=[
                            (item.path.to_proto(), encode_value(item.value, encoding))
                            for item in plan.replaces
                        ],
                        updates=[
                            (item.path.to_proto(), encode_value(item.value, encoding))
                            for item in plan.updates
                        ],
                        extensions=extensions,
                    )
                except GnmiError as exc:
                    if exc.code in UNCERTAIN_CODES:
                        # The answer was lost, not the request: the device may
                        # have applied the change (gRPC allows DEADLINE_EXCEEDED
                        # after a state change), so the outcome is unknown.
                        outcome.output["applied"] = None
                    if not confirmed:
                        if exc.code in UNCERTAIN_CODES:
                            raise GnmiError(
                                f"{exc}; the device may have applied the change anyway: read "
                                "the paths (gnmi.get) before running the step again"
                            ) from None
                        raise
                    if exc.code in UNCERTAIN_CODES:
                        outcome.output["commit_uncertain"] = True
                    raise GnmiError(commit_refused_text(exc, commit_id, timeout)) from None
                outcome.output["applied"] = True
                outcome.output["timestamp"] = response.timestamp or None
                outcome.output["results"] = [_operation_name(item.op) for item in response.response]
                outcome.evidence.append(
                    text_evidence(
                        device,
                        "gnmi set request",
                        pretty_json(operations),
                        command="gnmi set",
                    )
                )
                if config.commit_mode == "later":
                    outcome.output["pending"] = True
                after: dict[str, Any] | None = None
                try:
                    if before is not None:
                        try:
                            after, _ = await read_paths(session, touched, encoding=encoding)
                        except GnmiError as exc:
                            raise GnmiError(
                                f"the change was applied, but reading it back failed: {exc}"
                            ) from None
                    if config.commit_mode == "check":
                        await _confirm_from_a_new_connection(
                            loop, started, timeout, lambda: _confirm(device, commit_id)
                        )
                        outcome.output["confirmed"] = True
                except Exception as exc:
                    if config.commit_mode != "check":
                        raise
                    cancelled, text = await _cancel(session, commit_id, timeout, exc)
                    if cancelled:
                        outcome.output.update(applied=False, cancelled=True)
                    raise GnmiError(text) from None
            if config.commit_mode == "later":
                await ctx.emit_output(
                    f"confirmed commit {commit_id} pending: confirm it with gnmi.commit within "
                    f"{timeout} s, or the device restores the previous configuration\n",
                    device=device,
                    command="gnmi",
                )
            if before is None or after is None:
                return
            outcome.output.update(after=after, changed=changed_paths(before, after))
            outcome.evidence.append(
                text_evidence(
                    device,
                    "gnmi set after",
                    pretty_json(after),
                    command="gnmi get config " + " ".join(map(str, touched)),
                )
            )

        async def _confirm(device: dict[str, Any], commit_id: str) -> None:
            # A second connection, set up from scratch: it shows the change
            # left the device reachable and its gNMI service answering.
            async with gnmi_session(ctx, device, config, access) as second:
                await send_commit_action(second, commit_id, "confirm")

        try:
            outcomes = await run_per_device(
                ctx, devices, _work, max_parallel=config.max_parallel_devices
            )
        except StepUnavailable as exc:
            return unavailable(exc)
        passed = sum(outcome.ok for outcome in outcomes)
        verb = "dry run" if config.dry_run else "applied"
        return build_result(
            outcomes,
            summary=f"gnmi set {verb}: {passed}/{len(outcomes)} devices",
            extra_output={"dry_run": config.dry_run},
        )
