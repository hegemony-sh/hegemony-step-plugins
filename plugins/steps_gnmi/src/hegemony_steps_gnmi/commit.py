# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Confirmed commits over gNMI: ``gnmi.set``'s Commit modes, ``gnmi.commit`` and
``gnmi.cancel_commit``.

gNMI's commit confirmed extension (openconfig ``gnmi_ext.Commit``, the
gnmi-commit-confirmed reference 0.1.0) sends a Set with a commit id and a
rollback duration. The device applies it and restores the previous
configuration unless a Set carrying a confirm for the same id arrives in time;
a cancel restores it at once. While one is pending the device refuses another
commit and any plain Set (FAILED_PRECONDITION).

The id is derived from the run, the step run and the device, as the netconf
steps' persist id is, so a retried step (an activity retry reuses its step
run) names the commit an earlier attempt left pending.
"""

from __future__ import annotations

import hashlib
import secrets
from collections import Counter
from typing import Any, Literal

import grpc
from pydantic import Field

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
from .common import (
    SECRET_FIELDS,
    DeviceOutcome,
    GnmiConnectionConfig,
    StepUnavailable,
    build_result,
    device_label,
    gnmi_session,
    max_parallel_field,
    no_targets,
    prepare,
    run_per_device,
    unavailable,
)

CommitMode = Literal["direct", "check", "later"]
CommitAction = Literal["commit", "confirm", "cancel"]

#: Seconds kept back from the rollback duration so a confirmation sent at the
#: end of the check still reaches the device before it rolls back.
CONFIRM_MARGIN_SECONDS = 10.0

#: gRPC statuses after which a Set may have reached the device: its answer was
#: lost, not refused.
UNCERTAIN_CODES = frozenset(
    {
        grpc.StatusCode.DEADLINE_EXCEEDED,
        grpc.StatusCode.UNAVAILABLE,
        grpc.StatusCode.CANCELLED,
        grpc.StatusCode.UNKNOWN,
        grpc.StatusCode.INTERNAL,
    }
)


def commit_id_for(ctx: HandlerContext, device: dict[str, Any]) -> str:
    """The id of this step's confirmed commit on ``device``; the same on every attempt."""
    if not (ctx.run_id or ctx.step_run_id):
        return "hegemony-" + secrets.token_hex(16)  # no stable identity
    parts = (
        ctx.run_id or "",
        ctx.step_run_id or "",
        str(device.get("id") or ""),
        device_label(device),
        str(device.get("mgmt_host") or ""),
    )
    return "hegemony-" + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def commit_extension(
    commit_id: str, action: CommitAction, *, rollback_seconds: int | None = None
) -> Any:
    """A ``gnmi_ext.Extension`` carrying one Commit action for ``commit_id``."""
    extension = messages.Extension()
    commit = extension.commit
    commit.id = commit_id
    if action == "commit":
        commit.commit.SetInParent()
        if rollback_seconds is not None:
            commit.commit.rollback_duration.seconds = int(rollback_seconds)
    elif action == "confirm":
        commit.confirm.SetInParent()
    else:
        commit.cancel.SetInParent()
    return extension


async def send_commit_action(session: GnmiSession, commit_id: str, action: CommitAction) -> Any:
    """A Set with no operations, only the Commit extension's ``action``."""
    return await session.set(extensions=[commit_extension(commit_id, action)])


def commit_refused_text(exc: GnmiError, commit_id: str, timeout: int) -> str:
    """The step's wording for a confirmed-commit Set that failed."""
    if exc.code in UNCERTAIN_CODES:
        return (
            f"{exc}; the commit may be pending on the device under id {commit_id}: confirm it "
            "(gnmi.commit) or cancel it (gnmi.cancel_commit), or let the device roll it back "
            f"after {timeout} s"
        )
    if exc.code == grpc.StatusCode.FAILED_PRECONDITION:
        return (
            f"{exc}; the device may already hold a pending confirmed commit (an earlier "
            f"attempt of this step uses the same id, {commit_id}): confirm or cancel it, or let "
            "it roll back"
        )
    if exc.code in (grpc.StatusCode.UNIMPLEMENTED, grpc.StatusCode.INVALID_ARGUMENT):
        return (
            f"{exc}; the device may not support gNMI's commit confirmed extension: set Commit "
            "to 'commit directly'"
        )
    return str(exc)


# --- gnmi.commit and gnmi.cancel_commit ----------------------------------------------


class SettleConfig(GnmiConnectionConfig):
    """Config for ``gnmi.commit`` and ``gnmi.cancel_commit``."""

    change_step: str = Field(
        default="",
        title="Change Step",
        description=(
            "The gnmi.set step that left the commit pending (Commit: confirm in a later "
            "step). Its output names each device's commit id."
        ),
        json_schema_extra={"x_widget": "step-select", "x_placeholder": "Select the change step..."},
    )
    max_parallel_devices: int = max_parallel_field(10)


def _device_entries(step_output: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Device name -> that device's entry in a change step's output."""
    output = (
        step_output.get("output") if isinstance(step_output.get("output"), dict) else step_output
    )
    devices = output.get("devices") if isinstance(output, dict) else None
    if not isinstance(devices, dict):
        return {}
    return {str(name): entry for name, entry in devices.items() if isinstance(entry, dict)}


def _entry_for(
    device: dict[str, Any], entries: dict[str, dict[str, Any]], *, shared_name: bool
) -> dict[str, Any] | None:
    """This device's entry, matched exactly; raise when it could be another device's.

    A device with an id matches the entry recorded for that id, never a
    display key; one without matches its name only when no other device can
    share it. A commit id must never be sent to the wrong device.
    """
    name = device_label(device)
    device_id = str(device.get("id") or "")
    if device_id:
        matches = [
            entry for entry in entries.values() if str(entry.get("device_id") or "") == device_id
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise GnmiError(f"step results name the device id {device_id!r} more than once")
    if shared_name or f"{name} #2" in entries:
        raise GnmiError(
            f"several devices are named {name!r}, so this device's result cannot be told "
            "apart; give the devices distinct names or ids"
        )
    entry = entries.get(name)
    recorded = str(entry.get("device_id") or "") if entry is not None else ""
    if entry is not None and recorded != device_id:
        raise GnmiError(
            f"the result for {name!r} was recorded for another device "
            f"(id {recorded or 'none'}), so its commit id is not sent to this one"
        )
    return entry


class _SettleHandler(BaseHandler):
    """Common execution of confirm and cancel."""

    supported_kinds = [StepKind.ACTION, StepKind.EXECUTE]
    category = "Actions"
    targeting = HandlerTargeting(ips=False)
    raw_config_keys = frozenset(SECRET_FIELDS)
    config_model = SettleConfig
    output_fields = (
        OutputField(
            "devices",
            "Each device's result by name: ok, error, commit_id, skipped (nothing was "
            "pending) and confirmed or cancelled",
            "object",
        ),
        OutputField("truncated", "Output values and texts cut short, as device.key", "list"),
    )
    _action: CommitAction = "confirm"
    _done_key = ""

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        devices = ctx.get_target_devices()
        if not devices:
            return no_targets()
        try:
            config = self.parse_config(ctx.config, SettleConfig)
        except InvalidConfigError as exc:
            return exc.result()
        change_step = config.change_step.strip()
        if not change_step:
            return HandlerResult(
                success=False,
                error="'change_step' is required: choose the step that left the commit pending",
                summary="Config validation failed",
            )
        access = await prepare(ctx, config)
        if isinstance(access, HandlerResult):
            return access
        outputs = await ctx.require_services().fetch_run_step_outputs(ctx.run_id)
        step_output = outputs.get(change_step)
        if not isinstance(step_output, dict):
            return HandlerResult(
                success=False,
                error=f"step {change_step!r} has no output in this run",
                summary=f"Nothing to {self._action}",
            )
        entries = _device_entries(step_output)
        names = Counter(device_label(device) for device in devices)

        async def _work(device: dict[str, Any], outcome: DeviceOutcome) -> None:
            entry = _entry_for(device, entries, shared_name=names[device_label(device)] > 1)
            if entry is None:
                raise GnmiError(f"step {change_step!r} has no result for this device")
            # A commit whose answer was lost may be pending under its id too:
            # settle it (the device refuses the id when nothing is pending).
            settleable = entry.get("pending") or entry.get("commit_uncertain")
            commit_id = str(entry.get("commit_id") or "") if settleable else ""
            if not commit_id:
                if entry.get("ok") is False:
                    raise GnmiError(
                        f"step {change_step!r} failed on this device, so no commit is pending"
                    )
                outcome.output = {"skipped": True}  # committed at once, or a dry run
                return
            outcome.output = {"commit_id": commit_id}
            async with gnmi_session(ctx, device, config, access) as session:
                try:
                    await send_commit_action(session, commit_id, self._action)
                except GnmiError as exc:
                    lost = exc.code in UNCERTAIN_CODES
                    raise GnmiError(
                        f"{exc}. "
                        + (
                            f"The device may have taken the {self._action}; check its "
                            "configuration before running the step again"
                            if lost
                            else "The commit may already have been confirmed, cancelled, or "
                            "rolled back when its rollback duration ran out"
                        ),
                        code=exc.code,
                    ) from None
            outcome.output[self._done_key] = True

        try:
            outcomes = await run_per_device(
                ctx, devices, _work, max_parallel=config.max_parallel_devices
            )
        except StepUnavailable as exc:
            return unavailable(exc)
        done = sum(outcome.ok for outcome in outcomes)
        verb = "commit" if self._action == "confirm" else "cancel-commit"
        return build_result(outcomes, summary=f"gnmi {verb}: {done}/{len(outcomes)} devices")


class GnmiCommitHandler(_SettleHandler):
    """Confirm the commit an earlier gnmi.set step left pending."""

    handler_id = "gnmi.commit"
    display_name = "gNMI Confirm Commit"
    description = "Confirm the commit an earlier gNMI Set step left pending."
    _action = "confirm"
    _done_key = "confirmed"


class GnmiCancelCommitHandler(_SettleHandler):
    """Roll back the commit an earlier gnmi.set step left pending."""

    handler_id = "gnmi.cancel_commit"
    display_name = "gNMI Cancel Commit"
    description = "Roll back the commit an earlier gNMI Set step left pending."
    _action = "cancel"
    _done_key = "cancelled"
