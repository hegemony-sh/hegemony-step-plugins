# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``tf.apply``: apply exactly the plan a ``tf.plan`` step saved in this run.

Nothing about the configuration is repeated: the apply runs in the plan step's
working directory with the same image (by digest), so the lock file, providers, backend
settings, and variables are the ones that were planned (and, typically,
approved). The saved plan lies in the run's shared workspace, which every
container step of the run can write, so the apply takes a private copy and
refuses it unless it has the digest tf.plan recorded. The tool itself refuses
the saved plan if the state changed since it was made. Only provider
credentials, which are never stored in a plan, are given again.
"""

from __future__ import annotations

import shlex
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from hegemony_step_sdk import (
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    OutputField,
    StepKind,
)
from hegemony_steps_container.runner import (
    KILL_AFTER_SECONDS,
    OUTPUT_DIR,
    ContainerJob,
    ContainerJobResult,
    StagedFile,
    container_config_from,
    run_container_job,
)

from .common import (
    BINARIES,
    IMAGE_ID_RE,
    KEEP_DIR,
    PLAN_FILE,
    PLAN_TEXT_MISSING_NOTE,
    RUN_SCRIPT,
    SHA256_RE,
    TF_ROOT,
    Engine,
    LockTimeout,
    StateMode,
    TfContainerConfig,
    collect_failure,
    common_errors,
    container_timeout,
    lock_conflict_error,
    managed_state_access,
    managed_timeout_errors,
    public_outputs,
    release_state_hold,
    script_header,
    secret_environment,
    shared_workspace_mounted,
    tool_deadline,
    tool_env,
    tool_kill_after,
    tool_version,
    tool_version_line,
    trusted_ca_job,
    workdir_for,
)

OUTPUTS_FILE = f"{OUTPUT_DIR}/outputs.json"
#: What became of the state when the tool could not save it: "recovered" (saved
#: again from errored.tfstate) or "kept" (only in the kept artifact).
ERRORED_STATE_FILE = f"{OUTPUT_DIR}/errored-state"
#: The artifact an unsaved state is kept as (gzip, so it is uploaded as a file
#: and never rewritten by redaction).
ERRORED_STATE_ARTIFACT = "errored.tfstate.gz"
#: Exit code the run script uses when the saved plan is gone.
EXIT_NO_PLAN = 4
#: Exit code the run script uses when the saved plan is not the one tf.plan made.
EXIT_PLAN_CHANGED = 5
#: The private copy of the saved plan that is checked and applied, and its check file.
APPLIED_PLAN_FILE = f"{TF_ROOT}/plan.tfplan"
APPLIED_PLAN_SUM_FILE = f"{TF_ROOT}/plan.sha256"
#: Waits before each further attempt to save errored.tfstate (the first is immediate).
SAVE_RETRY_WAITS = (10, 30)
STALE_PLAN_MARKER = "Saved plan is stale"


class TfApplyConfig(TfContainerConfig):
    """Config for ``tf.apply``."""

    plan_step: str = Field(
        min_length=1,
        title="Plan step",
        description="The tf.plan step whose saved plan to apply. It must have run in this run.",
        json_schema_extra={
            "x_group": "Plan",
            "x_widget": "step-select",
            "x_step_handler_filter": "tf.plan",
        },
    )
    state_encryption_key: str = Field(
        default="",
        title="State encryption key",
        description=(
            "OpenTofu only: the same secret reference the plan step used, needed to read "
            "the encrypted plan and write encrypted state."
        ),
        json_schema_extra={"x_advanced": True, "x_col_span": 2},
    )
    lock_timeout: LockTimeout = "300s"


def build_apply_script(
    engine: str,
    workdir: str,
    lock_timeout: str,
    plan_sha256: str,
    *,
    deadline: int | None = None,
    kill_after: int = KILL_AFTER_SECONDS,
) -> str:
    """Apply the saved plan in the plan step's working directory.

    The plan is copied out of the shared workspace first, and only that copy
    is applied, once ``sha256sum -c`` finds it has ``plan_sha256`` (exit
    :data:`EXIT_PLAN_CHANGED` otherwise).

    When the tool changed resources but could not save the resulting state
    (the backend was unreachable, refused the write, or the token ended), it
    leaves the state in ``errored.tfstate``. That directory is deleted with the
    run, so the script saves the state again (``state push``, retried), and if
    that fails too keeps it as a run artifact instead of losing it.

    With a ``deadline`` (a Unix time), the apply and the output read get
    SIGTERM then, and SIGKILL ``kill_after`` seconds later. Saving the errored
    state again is not bounded: it is what a stopped
    apply leaves to save, its retries are bounded, and the step's state access
    outlives the deadline for it.
    """
    tf = BINARIES[engine]
    run = "" if deadline is None else "bounded "
    if not SHA256_RE.fullmatch(plan_sha256):
        raise ValueError("plan_sha256 must be 64 hex digits")
    apply = [
        tf,
        "apply",
        "-input=false",
        "-no-color",
        f"-lock-timeout={lock_timeout}",
        APPLIED_PLAN_FILE,
    ]
    # Without the lock: when the apply's own unlock failed too, this step still
    # holds the lock, and the platform lets the holder write without its ID.
    push = f"{tf} state push -lock=false errored.tfstate"
    quoted_workdir = shlex.quote(workdir)
    retry = [
        f"    for wait in 0 {' '.join(str(wait) for wait in SAVE_RETRY_WAITS)}; do",
        '      if [ "$wait" -gt 0 ]; then sleep "$wait"; fi',
        f"      if {push}; then saved=yes; break; fi",
        "    done",
    ]
    return (
        "\n".join(
            [
                *script_header(deadline, kill_after),
                tool_version_line(tf, run),
                f"if [ ! -f {quoted_workdir}/{PLAN_FILE} ]; then",
                f"  echo {shlex.quote(NO_PLAN_MESSAGE)} >&2",
                f"  exit {EXIT_NO_PLAN}",
                "fi",
                f"cd {quoted_workdir}",
                f"cp {PLAN_FILE} {APPLIED_PLAN_FILE}",
                f"printf '%s  %s\\n' {plan_sha256} {APPLIED_PLAN_FILE} > {APPLIED_PLAN_SUM_FILE}",
                f"if ! sha256sum -c {APPLIED_PLAN_SUM_FILE} > /dev/null 2>&1; then",
                f"  echo {shlex.quote(PLAN_CHANGED_MESSAGE)} >&2",
                f"  exit {EXIT_PLAN_CHANGED}",
                "fi",
                "set +e",
                run + " ".join(shlex.quote(part) for part in apply),
                "code=$?",
                "set -e",
                'if [ "$code" -ne 0 ]; then',
                "  if [ -f errored.tfstate ]; then",
                "    saved=no",
                *retry,
                '    if [ "$saved" = yes ]; then',
                f"      printf recovered > {ERRORED_STATE_FILE}",
                "    else",
                f"      mkdir -p {KEEP_DIR}",
                f"      gzip -c errored.tfstate > {KEEP_DIR}/{ERRORED_STATE_ARTIFACT}",
                f"      printf kept > {ERRORED_STATE_FILE}",
                "    fi",
                "  fi",
                '  exit "$code"',
                "fi",
                # The apply succeeded: a failure to read the outputs must not
                # turn it into a failed step (a retry would refuse the plan).
                f"if ! {run}{tf} output -json > {OUTPUTS_FILE}; then rm -f {OUTPUTS_FILE}; fi",
            ]
        )
        + "\n"
    )


NO_PLAN_MESSAGE = (
    "The saved plan is gone: the run's shared workspace was removed (for example "
    "cleaned up after a worker restart while the run waited). Plan again."
)
PLAN_CHANGED_MESSAGE = (
    "The saved plan changed since tf.plan made it, so it is not the plan that was "
    "reviewed or approved; something else in the run wrote it. Plan again."
)


class PlanHandoff(BaseModel):
    """What tf.apply reads from its plan step's output (the rest is ignored)."""

    model_config = ConfigDict(extra="ignore")

    engine: Engine
    image: str = Field(min_length=1)
    image_digest: str = ""
    # The plan's image ID; the apply runs only an image with it. None from an
    # older tf.plan, which did not record it; read_plan_handoff refuses one
    # that is recorded but empty or malformed.
    image_id: str | None = None
    # Whether the plan step kept a copy of its image in the platform registry;
    # the apply follows it (a plan from an older tf.plan reads as the default).
    cache_image: bool = True
    state: StateMode
    state_name: str = ""
    # Whether the run still holds the managed state for this plan's apply.
    state_held: bool = False
    # The saved plan's digest when tf.plan made it (see read_plan_handoff).
    plan_sha256: str = Field(pattern=SHA256_RE.pattern)
    working_dir: str
    apply_ready: bool
    has_changes: bool
    # The version the plan's tool reported ("" from an older tf.plan, or unknown).
    tool_version: str = ""
    outputs: dict[str, Any] = Field(default_factory=dict)
    sensitive_outputs: list[str] = Field(default_factory=list)


def read_plan_handoff(plan_step: str, output: dict[str, Any]) -> PlanHandoff | str:
    """The plan step's handoff, or why it cannot be applied.

    Any step's output can be named here, so its shape is checked, and the
    working directory must be the one ``tf.plan`` uses for that step: an
    output cannot send the apply into another directory.
    """
    if output.get("handler") != "tf.plan":
        return (
            f"step {plan_step!r} is not a tf.plan step, or its plan was made by an "
            "older version of tf.plan: point Plan step at a tf.plan step and plan again"
        )
    if "plan_sha256" not in output:
        return (
            f"the plan of step {plan_step!r} was made by an older version of tf.plan, "
            "which did not record the saved plan's digest: plan again"
        )
    # A tf.plan that records the field but could not read the ID would turn
    # the apply's image check off; only an older tf.plan, without the field,
    # applies unchecked.
    if "image_id" in output and not (
        isinstance(output["image_id"], str) and IMAGE_ID_RE.fullmatch(output["image_id"])
    ):
        return (
            f"the plan of step {plan_step!r} could not record its image's ID, so the "
            "apply cannot check it runs the image that made the plan: plan again"
        )
    try:
        handoff = PlanHandoff.model_validate(output)
    except ValidationError as exc:
        fields = ", ".join(
            f"{'.'.join(str(part) for part in error['loc'])} ({error['msg']})"
            for error in exc.errors()
        )
        return f"plan step {plan_step!r} reports an unusable plan: {fields}"
    expected = workdir_for(plan_step)
    if handoff.apply_ready and handoff.working_dir != expected:
        return (
            f"plan step {plan_step!r} reports the working directory "
            f"{handoff.working_dir!r}, not {expected!r}"
        )
    return handoff


#: What the step puts in its output, for the flow editor's variable picker.
_OUTPUT_FIELDS = (
    OutputField("applied", "Whether a plan was applied (false when it had no changes)", "bool"),
    OutputField(
        "tool_version",
        "Version of the tool that applied, such as 1.12.6; the plan's when nothing was "
        "applied (empty when the tool did not report it)",
        "string",
    ),
    OutputField("outputs", "Non-sensitive output values after the apply", "object"),
    OutputField("sensitive_outputs", "Names of sensitive outputs", "list"),
)


class TfApplyHandler(BaseHandler):
    """Apply the plan a tf.plan step saved earlier in the run."""

    handler_id = "tf.apply"
    supported_kinds = [StepKind.ACTION, StepKind.EXECUTE]
    display_name = "OpenTofu/Terraform Apply"
    description = "Apply exactly the plan a tf.plan step saved earlier in the run."
    category = "Actions"
    targeting = HandlerTargeting(roles=False, ips=False)
    container_backed = True
    platform_api_access = True
    # The plan lives in /shared/tf/<node id>; apply finds it by node id.
    node_scoped_state = True
    # Secret references reach the handler as written (see resolve_secret_values).
    raw_config_keys = frozenset({"secret_env", "state_encryption_key"})
    default_timeout_seconds = 3600
    config_model = TfApplyConfig
    output_fields = _OUTPUT_FIELDS
    default_config = {"timeout_seconds": 3600}
    run_timeout_field = "timeout_seconds"

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        errors = super().validate_config(config)
        if errors:
            return errors
        # The plan step decides whether the state is managed, so this step's
        # own timeout must always fit managed state access.
        return common_errors(config) + managed_timeout_errors(config.get("timeout_seconds"))

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        errors = self.validate_config(ctx.config)
        if errors:
            return HandlerResult(
                success=False,
                error=f"Invalid tf.apply config: {'; '.join(errors)}",
                summary="Config validation failed",
            )
        config = TfApplyConfig.model_validate(ctx.config)
        plan_step = config.plan_step.strip()

        outputs = await ctx.require_services().fetch_run_step_outputs(ctx.run_id)
        plan = outputs.get(plan_step) or {}
        plan_output = plan.get("output") if isinstance(plan.get("output"), dict) else {}
        if not plan_output or not plan.get("success"):
            return self._refuse(
                f"plan step {plan_step!r} has not completed successfully in this run"
            )
        handoff = read_plan_handoff(plan_step, plan_output)
        if isinstance(handoff, str):
            return self._refuse(handoff)
        # Nothing to apply needs no saved plan, so no shared workspace either.
        if not handoff.has_changes:
            summary = "Nothing to apply: the plan has no changes"
            if handoff.state_held and handoff.state == "managed" and handoff.state_name.strip():
                # No apply will end the plan's hold on the state: end it here.
                summary += await release_state_hold(
                    ctx, handoff.state_name.strip(), taken_by=plan_step
                )
            return HandlerResult(
                success=True,
                summary=summary,
                # No container ran, so this is the only metric there is.
                metrics={"tool_version": handoff.tool_version},
                # The state is as the plan found it, and so are its outputs.
                output={
                    "applied": False,
                    # No tool ran here: the version the plan was made with.
                    "tool_version": handoff.tool_version,
                    "outputs": handoff.outputs,
                    "sensitive_outputs": handoff.sensitive_outputs,
                },
            )
        if not handoff.apply_ready:
            return self._refuse(
                f"plan step {plan_step!r} ran without a shared workspace, so its saved plan "
                "is gone: give it shared (or explicit) execution affinity on a worker with "
                "shared workspaces enabled"
            )
        if not shared_workspace_mounted(ctx):
            return self._refuse(
                "this apply step has no shared workspace: give it shared (or explicit) "
                "execution affinity on a worker with shared workspaces enabled, so it runs "
                "in the plan's working directory on the same worker"
            )

        state_name: str | None = None
        if handoff.state == "managed":
            state_name = handoff.state_name.strip()
            if not state_name:
                return self._refuse(f"plan step {plan_step!r} reports managed state with no name")

        engine = handoff.engine
        # The plan's image by digest: the same tool version, which a saved
        # plan requires, even if the image's tag moved since.
        image = handoff.image_digest.strip() or handoff.image.strip()
        workdir = handoff.working_dir
        timeout = await container_timeout(ctx, config)
        try:
            # The saved plan names the backend but not its address or credentials:
            # managed state access is opened again for this step.
            async with managed_state_access(ctx, state_name, timeout) as access:
                env_files = await secret_environment(
                    ctx, config.secret_env, config.state_encryption_key, access
                )
                trust_files, job_config = await trusted_ca_job(
                    ctx, {**ctx.config, "timeout_seconds": timeout}, config.trusted_cas
                )
                job = ContainerJob(
                    config={
                        **container_config_from(
                            job_config,
                            image=image,
                            command=[f"exec sh {RUN_SCRIPT}"],
                            entrypoint="/bin/sh",
                            env=tool_env(),
                        ),
                        # An unsaved state is kept here and harvested as an artifact.
                        "new_artifacts_path": KEEP_DIR,
                        "cache_image": handoff.cache_image,
                    },
                    files=[
                        *env_files,
                        *trust_files,
                        _script_file(
                            engine,
                            workdir,
                            config.lock_timeout.strip(),
                            handoff.plan_sha256,
                            tool_deadline(timeout, config.stop_grace_seconds),
                            tool_kill_after(timeout, config.stop_grace_seconds),
                        ),
                    ],
                    collect=[OUTPUT_DIR],
                    handler_id=self.handler_id,
                    extra_hosts=dict(access.extra_hosts) if access else {},
                    stop_grace_seconds=config.stop_grace_seconds,
                    # The image the plan ran, whatever registry serves it now.
                    expected_image_id=handoff.image_id or "",
                )
                outcome = await run_container_job(ctx, job)
        except (ValueError, RuntimeError) as exc:
            return self._refuse(str(exc))
        if isinstance(outcome, HandlerResult):
            return outcome
        return self._result(
            engine, image, plan_output, outcome, state_name, config.lock_timeout.strip()
        )

    @staticmethod
    def _refuse(message: str) -> HandlerResult:
        return HandlerResult(success=False, error=message, summary="Cannot apply the plan")

    def _result(
        self,
        engine: str,
        image: str,
        plan_output: dict[str, Any],
        outcome: ContainerJobResult,
        state_name: str | None = None,
        lock_timeout: str = "",
    ) -> HandlerResult:
        tool = BINARIES[engine]
        metrics = {
            "exit_code": outcome.exit_code,
            "duration_seconds": outcome.duration_seconds,
            "tool_version": tool_version(outcome),
            "image": image,
            "image_digest": outcome.image_digest,
            "image_id": outcome.image_id,
            "image_local_id": outcome.image_local_id,
            "image_served": outcome.image_served,
            "image_source": outcome.image_source,
            "image_cached": outcome.image_cached,
        }
        if outcome.exit_code != 0:
            return HandlerResult(
                success=False,
                summary=f"{tool} apply failed",
                error=apply_failure(tool, outcome, state_name, lock_timeout),
                metrics=metrics,
                evidence=list(outcome.evidence),
            )
        planned = plan_output.get("summary") or "the saved plan"
        summary = f"Applied: {planned.removeprefix('Plan: ').removesuffix(PLAN_TEXT_MISSING_NOTE)}"
        raw_outputs = outcome.collected.get(OUTPUTS_FILE)
        if raw_outputs is None:
            copy_failure = collect_failure(outcome, OUTPUTS_FILE)
            summary += (
                f" (its outputs could not be copied out of the container: {copy_failure})"
                if copy_failure
                else " (its outputs could not be read)"
            )
        values, sensitive = public_outputs(raw_outputs)
        return HandlerResult(
            success=True,
            summary=summary,
            metrics=metrics,
            evidence=list(outcome.evidence),
            output={
                "applied": True,
                "tool_version": metrics["tool_version"],
                "outputs": values,
                "sensitive_outputs": sensitive,
            },
        )


def apply_failure(
    tool: str, outcome: ContainerJobResult, state_name: str | None, lock_timeout: str = ""
) -> str:
    """The step error for a failed apply, naming what happened to the state."""
    where = f"managed state {state_name!r}" if state_name else "the state backend"
    errored = (outcome.collected.get(ERRORED_STATE_FILE) or b"").decode("utf-8", "replace")
    if outcome.exit_code == EXIT_NO_PLAN:
        return NO_PLAN_MESSAGE
    if outcome.exit_code == EXIT_PLAN_CHANGED:
        return PLAN_CHANGED_MESSAGE
    if errored.strip() == "kept":
        return (
            f"{tool} apply changed resources but could not save the resulting state to "
            f"{where}, and saving it again failed too. The state is kept as the run "
            f"artifact {ERRORED_STATE_ARTIFACT}: it holds the state in clear (secrets "
            f"included), so download it, save it with `{tool} "
            "state push`, then delete the artifact. Plan again only after that; see the "
            "container output for the original error."
        )
    if errored.strip() == "recovered":
        return (
            f"{tool} apply failed, and the tool could not save the resulting state at "
            f"first; the step saved it to {where} afterwards. See the container output "
            "for the error, then plan again."
        )
    locked = lock_conflict_error(tool, lock_timeout, outcome.stdout, outcome.stderr)
    if locked:
        return locked
    if STALE_PLAN_MARKER in outcome.stdout or STALE_PLAN_MARKER in outcome.stderr:
        return f"{tool} refused the saved plan: the state changed since it was made. Plan again."
    return f"{tool} apply exited with code {outcome.exit_code}; see the container output"


def _script_file(
    engine: str, workdir: str, lock_timeout: str, plan_sha256: str, deadline: int, kill_after: int
) -> StagedFile:
    script = build_apply_script(
        engine, workdir, lock_timeout, plan_sha256, deadline=deadline, kill_after=kill_after
    )
    return StagedFile(RUN_SCRIPT, script, mode=0o755)
