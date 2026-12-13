# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``napalm.config``: change configuration with NAPALM's candidate workflow.

Load a candidate (merged into the running configuration, or replacing it),
show the difference, then discard it (dry run, or nothing to change) or
commit it. A commit with Confirm Within set is a confirmed commit: the
device rolls it back by itself unless it is confirmed in time, and the step
confirms it only once a second, new session shows the device can still be
managed.
"""

from __future__ import annotations

import contextlib
from typing import Any, Literal

from pydantic import Field, field_validator

from hegemony_step_sdk import (
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    NapalmSession,
    OutputField,
    StepKind,
)

from .common import (
    DeviceOutcome,
    NapalmConnectionConfig,
    NapalmStepError,
    SessionUnavailable,
    build_result,
    describe_error,
    log_line,
    max_parallel_field,
    napalm_session,
    no_targets,
    run_per_device,
    text_evidence,
    unavailable,
)

HANDLER_ID = "napalm.config"

#: Confirm Within bounds, in seconds. Cisco IOS takes whole minutes only, and
#: Arista EOS writes the timer as HH:MM:SS, so a full 24 h would wrap to 0.
MIN_REVERT_SECONDS = 60
MAX_REVERT_SECONDS = 24 * 3600 - 60
#: NAPALM's Cisco IOS driver refuses a longer timer (the device's limit is 120 min).
IOS_MAX_REVERT_SECONDS = 7200


class NapalmConfigConfig(NapalmConnectionConfig):
    """Config for ``napalm.config``."""

    config: str = Field(
        min_length=1,
        title="Configuration",
        description=(
            "The configuration in the device's own syntax. Templates such as "
            "{{ inputs.service_address }} are filled in before it is sent."
        ),
        json_schema_extra={
            "x_widget": "textarea",
            "x_rows": 10,
            "x_col_span": 2,
            "x_placeholder": "interface Loopback100\n ip address 192.0.2.1 255.255.255.255",
        },
    )
    mode: Literal["merge", "replace"] = Field(
        default="merge",
        title="Mode",
        description=(
            "Merge adds the lines to the running configuration. Replace makes the text the "
            "whole configuration: anything it leaves out is removed. Cisco NX-OS supports "
            "merge only. Defaults to merge."
        ),
        json_schema_extra={
            "x_option_labels": {"merge": "Merge into running", "replace": "Replace running"}
        },
    )
    dry_run: bool = Field(
        default=False,
        title="Dry run",
        description=(
            "Only show the difference, then discard it: nothing on the device changes. "
            "Use it before an approval, and commit in a later step."
        ),
    )
    revert_in_seconds: int = Field(
        default=0,
        ge=0,
        le=MAX_REVERT_SECONDS,
        title="Confirm Within (sec)",
        description=(
            "0 commits at once. Otherwise a confirmed commit: the device rolls the change "
            "back by itself after this long unless the step confirms it, which it does once a "
            "new session shows the device can still be managed. A multiple of 60, from 60 to "
            "86340 (23 h 59 min) on Arista EOS, and to 7200 (2 h) on Cisco IOS, which also "
            "needs the archive feature. Cisco NX-OS does not support it."
        ),
    )
    max_parallel_devices: int = max_parallel_field(1)

    @field_validator("revert_in_seconds")
    @classmethod
    def _whole_minutes(cls, value: int) -> int:
        if value and (value < MIN_REVERT_SECONDS or value % 60):
            raise ValueError("Confirm Within must be 0, or a multiple of 60 of at least 60")
        return value


CHANGE_OUTPUT_FIELDS = (
    OutputField(
        "devices",
        "Each device's result by name: ok, error, driver, diff (cut short when long), "
        "changed, committed and confirmed",
        "object",
    ),
    OutputField("truncated", "Output texts cut short, as device.key", "list"),
)


# NAPALM 5.2 refuses a timed commit while another one is pending, before it
# sends anything: EOS (eos.py) with CommitError, IOS (ios.py) with
# CommandErrorException. Matching the message is crude, but the exception
# types are shared with failures that may have reached the device.
_PENDING_REFUSALS = (
    "Pending commit confirm already in process",
    "Configuration session already in progress",
)


def _refused_for_another_pending(exc: BaseException) -> bool:
    """Whether NAPALM refused a timed commit because another one is pending."""
    text = str(exc)
    return any(marker in text for marker in _PENDING_REFUSALS)


class NapalmConfigHandler(BaseHandler):
    """Change each device's configuration with NAPALM: diff, then commit or discard."""

    handler_id = HANDLER_ID
    supported_kinds = [StepKind.ACTION, StepKind.EXECUTE]
    display_name = "NAPALM Config"
    description = (
        "Change device configuration with NAPALM: merge or replace, diff, dry run and "
        "confirmed commit."
    )
    category = "Actions"
    targeting = HandlerTargeting(ips=False)
    config_model = NapalmConfigConfig
    default_config = {"mode": "merge", "dry_run": False, "revert_in_seconds": 0}
    output_fields = CHANGE_OUTPUT_FIELDS

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        devices = ctx.get_target_devices()
        if not devices:
            return no_targets()
        try:
            config = self.parse_config(ctx.config, NapalmConfigConfig)
        except InvalidConfigError as exc:
            return exc.result()

        async def _work(device: dict[str, Any], outcome: DeviceOutcome) -> None:
            outcome.text_keys = ("diff",)
            outcome.output.update(changed=False, committed=False, confirmed=False)
            async with napalm_session(ctx, device, config) as session:
                outcome.output["driver"] = session.driver
                await self._change(ctx, device, config, session, outcome)

        try:
            outcomes = await run_per_device(
                ctx, devices, _work, max_parallel=config.max_parallel_devices
            )
        except SessionUnavailable as exc:
            return unavailable(exc)
        passed = sum(outcome.ok for outcome in outcomes)
        if config.dry_run:
            changed = sum(bool(outcome.output.get("changed")) for outcome in outcomes)
            tail = f"{changed} would change"
        else:
            # Only a change that stayed: a commit the device rolled back, or
            # one a failed device leaves to its rollback timer, is not one.
            changed = sum(
                outcome.ok and bool(outcome.output.get("committed")) for outcome in outcomes
            )
            timed_out = sum(
                not outcome.ok
                and bool(outcome.output.get("committed"))
                and not outcome.output.get("rolled_back")
                for outcome in outcomes
            )
            tail = f"{changed} changed"
            if timed_out:
                tail += f", {timed_out} left to the device's rollback timer"
        return build_result(
            outcomes,
            summary=f"napalm config {config.mode}: {passed}/{len(outcomes)} devices ok, {tail}",
        )

    async def _change(
        self,
        ctx: HandlerContext,
        device: dict[str, Any],
        config: NapalmConfigConfig,
        session: NapalmSession,
        outcome: DeviceOutcome,
    ) -> None:
        if session.driver == "ios" and config.revert_in_seconds > IOS_MAX_REVERT_SECONDS:
            # Caught here, before anything is loaded: NAPALM would refuse it
            # only at the commit.
            raise ValueError(
                f"Cisco IOS takes Confirm Within up to {IOS_MAX_REVERT_SECONDS} seconds (2 h), "
                f"not {config.revert_in_seconds}; nothing was loaded"
            )
        loaded = False
        try:
            await log_line(ctx, device, f"load {config.mode} candidate")
            loaded = True
            await session.load_config(config.config, replace=config.mode == "replace")
            await log_line(ctx, device, "compare_config")
            diff = (await session.compare_config()).strip()
        except BaseException:
            if loaded:
                with contextlib.suppress(Exception):
                    await session.discard_config()
            raise
        outcome.output["diff"] = diff
        outcome.output["changed"] = bool(diff)
        outcome.evidence.append(
            text_evidence(device, "napalm diff", diff or "(no difference)", command="napalm diff")
        )
        if config.dry_run or not diff:
            await log_line(ctx, device, "discard_config")
            await session.discard_config()
            return
        if not config.revert_in_seconds:
            await log_line(ctx, device, "commit_config")
            await session.commit_config()
            outcome.output["committed"] = True
            return
        await self._confirmed_commit(ctx, device, config, session, outcome)

    async def _confirmed_commit(
        self,
        ctx: HandlerContext,
        device: dict[str, Any],
        config: NapalmConfigConfig,
        session: NapalmSession,
        outcome: DeviceOutcome,
    ) -> None:
        revert_in = config.revert_in_seconds
        # NAPALM refuses a timed commit while another confirmed change is
        # pending, and the recovery below would then take that change for
        # this one: on IOS it reverts it at once. So a pending change found
        # after a failed commit must be this step's own: check first, and
        # leave another run's or a person's change alone.
        # A state it cannot read stops the commit too: the recovery could not
        # tell this step's change from another one.
        try:
            pending = await session.has_pending_commit()
        except Exception as exc:
            await log_line(ctx, device, "cannot tell whether a change is pending; discard_config")
            with contextlib.suppress(Exception):
                await session.discard_config()
            raise NapalmStepError(
                "cannot tell whether another confirmed change is pending on the device "
                f"({describe_error(exc)}); nothing was committed"
            ) from exc
        if pending:
            await log_line(ctx, device, "another confirmed change is pending; discard_config")
            await session.discard_config()
            raise NapalmStepError(
                "another confirmed change is pending on the device; nothing was committed. "
                "Confirm or cancel it, or wait for its timer, then run the step again"
            )
        await log_line(ctx, device, f"commit_config (rolls back in {revert_in} s unless confirmed)")
        try:
            await session.commit_config(revert_in=revert_in)
        except Exception as exc:
            if _refused_for_another_pending(exc):
                # Another change went pending after the check above. The
                # driver refused before sending anything, so that change is
                # not this step's: leave it alone.
                await log_line(ctx, device, "another confirmed change is pending; discard_config")
                with contextlib.suppress(Exception):
                    await session.discard_config()
                raise NapalmStepError(
                    "another confirmed change went pending on the device just before the "
                    "commit; nothing was committed. Confirm or cancel it, or wait for its "
                    "timer, then run the step again"
                ) from exc
            # Accepted window, IOS only: if another change goes pending after
            # the check above and NAPALM's own check inside commit_config then
            # fails with something other than the refusal, the recovery
            # below cancels that change too, since `configure revert now` is
            # device-wide and IOS cannot say whose change is pending. EOS
            # aborts only this step's named session. Leaving every unclear
            # failure to the device timer instead would keep this step's own
            # change applied for up to 2 hours after a reply timeout.
            # The device may have applied it and started its timer before
            # the call failed (a reply that timed out, say).
            left = await self._after_failed_commit(ctx, device, session, outcome, revert_in)
            raise NapalmStepError(f"the commit failed ({describe_error(exc)}); {left}") from exc
        outcome.output["committed"] = True
        try:
            # The proof the change left the device manageable: a new login.
            async with napalm_session(ctx, device, config) as check:
                await check.get("facts")
        except Exception as exc:  # noqa: BLE001 - reported, and the change undone
            undone = await self._undo_pending(ctx, device, session, outcome, revert_in)
            raise NapalmStepError(
                f"a new session after the commit failed ({describe_error(exc)}); {undone}"
            ) from exc
        await log_line(ctx, device, "confirm_commit")
        await session.confirm_commit()
        outcome.output["confirmed"] = True

    async def _after_failed_commit(
        self,
        ctx: HandlerContext,
        device: dict[str, Any],
        session: NapalmSession,
        outcome: DeviceOutcome,
        revert_in: int,
    ) -> str:
        """What a confirmed commit that raised left on the device, cancelled if pending."""
        try:
            pending = await session.has_pending_commit()
        except Exception:  # noqa: BLE001 - unknown: leave it to the device's timer
            await log_line(ctx, device, "cannot tell whether the commit is pending")
            return (
                "whether the device applied it is unknown; if it did, "
                f"the device rolls it back within {revert_in} s at the latest"
            )
        if not pending:
            return "no commit is pending on the device"
        outcome.output["committed"] = True
        return await self._cancel(ctx, device, session, outcome, revert_in, "the commit failed")

    async def _undo_pending(
        self,
        ctx: HandlerContext,
        device: dict[str, Any],
        session: NapalmSession,
        outcome: DeviceOutcome,
        revert_in: int,
    ) -> str:
        """Cancel a confirmed commit while it is still pending; how it ended.

        Once the device's timer has fired it has already put the old
        configuration back. NAPALM's rollback() would then restore what the
        driver saved at commit time instead (on EOS, the startup
        configuration), which can drop unsaved changes made before this
        step, and the timer can fire between any check and that call. So the
        step only cancels the pending commit, which changes nothing once the
        timer has fired.
        """
        try:
            pending = await session.has_pending_commit()
        except Exception:  # noqa: BLE001 - unknown: leave it to the device's timer
            await log_line(ctx, device, "cannot tell whether the commit is pending")
            # "At the latest": closing an EOS session aborts a pending one.
            return f"the device rolls it back within {revert_in} s at the latest"
        if not pending:
            await log_line(ctx, device, "the device already rolled the commit back")
            outcome.output["rolled_back"] = True
            return "the device already rolled it back"
        return await self._cancel(
            ctx, device, session, outcome, revert_in, "no new session after the commit"
        )

    async def _cancel(
        self,
        ctx: HandlerContext,
        device: dict[str, Any],
        session: NapalmSession,
        outcome: DeviceOutcome,
        revert_in: int,
        reason: str,
    ) -> str:
        """Cancel the pending commit; how it ended."""
        await log_line(ctx, device, f"{reason}; cancelling it")
        try:
            await session.cancel_pending_commit()
        except Exception:  # noqa: BLE001 - the device's own timer still runs
            return f"the device rolls it back within {revert_in} s, if it has not already"
        outcome.output["rolled_back"] = True
        return "rolled back now"
