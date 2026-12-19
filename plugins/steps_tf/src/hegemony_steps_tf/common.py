# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What ``tf.plan`` and ``tf.apply`` share: engines, images, files, scripts.

OpenTofu and Terraform read the same ``.tf`` files and share plan/apply
semantics, so one namespace serves both; the engine is a config field.

A saved plan can only be applied by the same tool version, in the same working
directory (same lock file, providers installed). So the plan step keeps its
working directory in the run's shared workspace, ``/shared/tf/<plan step id>``,
and the apply step runs in it with the image the plan used.
"""

from __future__ import annotations

import json
import logging
import posixpath
import re
import shlex
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field

from hegemony_step_sdk import (
    GitSource,
    HandlerContext,
    StateBackendAccess,
    resolve_under_sources,
)
from hegemony_step_sdk.trust import CONTAINER_CA_BUNDLE, org_trusted_ca_pem
from hegemony_steps_container.run import RunContainerHandler, with_trusted_cas
from hegemony_steps_container.runner import (
    KILL_AFTER_SECONDS,
    MAX_STOP_GRACE_SECONDS,
    OUTPUT_DIR,
    ContainerExecutionConfig,
    StagedFile,
    container_config_from,
    deadline_shell_lines,
    report_timeout_cut,
    resolve_secret_values,
    secret_map_errors,
    step_container_timeout,
)

logger = logging.getLogger(__name__)

Engine = Literal["opentofu", "terraform"]
StateMode = Literal["managed", "backend", "ephemeral"]

DEFAULT_LOCK_TIMEOUT = "300s"


def _normal_lock_timeout(value: object) -> object:
    """Blank means the default, and surrounding spaces are not part of the value."""
    if value is None:
        return DEFAULT_LOCK_TIMEOUT
    if isinstance(value, str):
        return value.strip() or DEFAULT_LOCK_TIMEOUT
    return value


LockTimeout = Annotated[
    str,
    BeforeValidator(_normal_lock_timeout),
    Field(
        title="Lock timeout",
        description="How long to wait for the state lock (-lock-timeout), e.g. 300s or 5m.",
        json_schema_extra={"x_advanced": True},
    ),
]

#: Default images. OpenTofu's docs ask for the binary to be copied into your own
#: image rather than their image run directly: ours is built from
#: images/opentofu-runner, pins the OpenTofu version there, and names this
#: release's minor version (scripts/set_version.py moves it). HashiCorp's image
#: is used as published, at an exact version. Both run as root, so they can
#: write the run's shared workspace, and have a POSIX sh with ``timeout``.
#: tf.plan records the image's digest and tf.apply runs that.
DEFAULT_IMAGES: dict[str, str] = {
    "opentofu": "ghcr.io/hegemony-sh/opentofu-runner:0.72",
    "terraform": "hashicorp/terraform:1.16.4",
}
BINARIES: dict[str, str] = {"opentofu": "tofu", "terraform": "terraform"}
#: The OpenTofu series the runner image is also published for, as
#: ``<default image>-tofu<series>`` (images/opentofu-runner/variants.json;
#: tests/test_release_versions.py keeps the two equal). "default" is the plain
#: tag, whose series a minor release of the plugins may move; a named series
#: stays until a minor release stops publishing it.
OpenTofuVersion = Literal["default", "1.12", "1.13"]
#: The tools as their own output names them, for text a person reads.
TOOL_NAMES: dict[str, str] = {"opentofu": "OpenTofu", "terraform": "Terraform"}

ATTACHMENTS_ROOT = "/attachments"
SHARED_ROOT = "/shared"
TF_ROOT = "/hegemony/tf"
RUN_SCRIPT = f"{TF_ROOT}/run.sh"
SECRET_ENV_FILE = f"{TF_ROOT}/secret.env"
BACKEND_OVERRIDE_FILE = f"{TF_ROOT}/zz_hegemony_backend_override.tf"
BACKEND_CONFIG_FILE = f"{TF_ROOT}/backend.hcl"
VARS_FILE = f"{TF_ROOT}/vars.tfvars.json"
SECRET_VARS_FILE = f"{TF_ROOT}/secret-vars.tfvars.json"
PLAN_FILE = "plan.tfplan"
#: ``version -json`` of the tool the step ran, read back as ``tool_version``:
#: the image's tag names a plugin release, not the tool inside.
TOOL_VERSION_FILE = f"{OUTPUT_DIR}/tool-version.json"
#: A saved plan's digest as tf.plan records it: ``sha256sum``'s 64 hex digits.
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
#: An image ID as `docker image inspect --format {{.Id}}` prints it.
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
#: Appended to a plan's summary when its readable plan could not be kept.
PLAN_TEXT_MISSING_NOTE = " (the readable plan could not be collected)"
#: Harvested as downloadable run artifacts after the container exits (the
#: runner's new-artifacts folder), for files that must outlive the run workspace.
KEEP_DIR = "/hegemony/keep"

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_BACKEND_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
#: One address per line. Keyed instances need quotes and may hold spaces
#: (aws_instance.web["blue"]); every argument is shell-quoted anyway.
_ADDRESS_RE = re.compile(r"^[^\x00-\x1f\x7f]+$")

#: Non-sensitive outputs larger than this are left out of the step output.
MAX_OUTPUT_VALUE_BYTES = 16 * 1024

#: pbkdf2 key provider minimum (OpenTofu refuses shorter passphrases).
MIN_ENCRYPTION_PASSPHRASE = 16

#: Managed state names, as the platform accepts them.
STATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
#: Backend overrides: ``*_override.tf`` replaces any backend (or cloud) block,
#: and works when the configuration declares none.
HTTP_BACKEND_OVERRIDE = 'terraform {\n  backend "http" {}\n}\n'
LOCAL_BACKEND_OVERRIDE = 'terraform {\n  backend "local" {}\n}\n'
#: How long state access outlives the step's own timeout (image pull, cleanup).
STATE_ACCESS_MARGIN_SECONDS = 600
#: The longest state access the platform grants (its run tokens' maximum life).
MAX_STATE_ACCESS_SECONDS = 86400
#: The longest step timeout that state access can cover, margin included.
MAX_MANAGED_STATE_TIMEOUT = MAX_STATE_ACCESS_SECONDS - STATE_ACCESS_MARGIN_SECONDS


#: Default time a tool gets to stop cleanly after SIGTERM (see ``stop_grace_seconds``).
DEFAULT_STOP_GRACE_SECONDS = 120


class TfContainerConfig(ContainerExecutionConfig):
    """Fields both steps share: provider credentials, the image override, stopping."""

    stop_grace_seconds: int = Field(
        default=DEFAULT_STOP_GRACE_SECONDS,
        ge=0,
        le=MAX_STOP_GRACE_SECONDS,
        title="Stop grace period (seconds)",
        description=(
            "How long the tool gets to stop cleanly when the step is cancelled or reaches "
            "its timeout: it receives SIGTERM, lets the changes in progress finish, saves "
            "the state and releases the lock, and is killed only after this time. At a "
            "timeout the time comes out of the step's timeout (at most half of it). 0 "
            "stops the tool at once."
        ),
        json_schema_extra={"x_advanced": True},
    )

    secret_env: dict[str, str] = Field(
        default_factory=dict,
        title="Secret environment",
        description=(
            "NAME=secret reference, one per line, exported to the tool's process only "
            "(provider credentials such as AWS_SECRET_ACCESS_KEY). A reference is a "
            "{{ secret('...') }} template or a bare reference such as "
            "vault://orgs/acme/secrets/aws/key. Values are redacted from output and "
            "never appear in the container's metadata."
        ),
        json_schema_extra={
            "x_group": "Variables",
            "x_widget": "env-vars",
            "x_placeholder": "AWS_SECRET_ACCESS_KEY=vault://orgs/acme/secrets/aws/secret-key",
            "x_rows": 2,
            "x_col_span": 2,
        },
    )

    trusted_cas: bool = Field(
        default=False,
        title="Trust the organization's CAs",
        description=(
            "Let the tool and its providers trust the organization's CAs (Settings, "
            "Trusted CAs) next to the worker's system trust store, for a private module or "
            "provider registry, a provider mirror or a provider API behind an internal CA. "
            f"The combined bundle is a read-only file, {CONTAINER_CA_BUNDLE}, and "
            "SSL_CERT_FILE points at it; it replaces the image's own trust store, so it "
            "is off by default. A variable set in Environment Variables wins. No effect "
            "when the organization trusts no extra CA."
        ),
        json_schema_extra={"x_advanced": True, "x_col_span": 2},
    )


async def trusted_ca_job(
    ctx: HandlerContext, config: dict[str, Any], trusted_cas: bool
) -> tuple[list[StagedFile], dict[str, Any]]:
    """The CA files to stage, and ``config`` with the variables that point at them.

    Unchanged when ``trusted_cas`` is off or the organization trusts no extra
    CA. Raises ``RuntimeError`` when the CAs cannot be loaded: the tool would
    otherwise verify against less than the organization trusts.
    """
    if not trusted_cas:
        return [], config
    try:
        org_pem = await org_trusted_ca_pem(ctx.services)
    except RuntimeError as exc:
        raise RuntimeError(f"Could not load the organization's trusted CAs: {exc}") from exc
    if org_pem is None:
        return [], config
    files, config = with_trusted_cas(config, org_pem)
    # Git ignores SSL_CERT_FILE when it fetches ``git::https://`` modules.
    env = dict(config["env"])
    env.setdefault("GIT_SSL_CAINFO", CONTAINER_CA_BUNDLE)
    return files, {**config, "env": env}


def default_image(engine: str, opentofu_version: str = "default") -> str:
    """The image a step runs when it sets none: the engine's, at the OpenTofu series asked for."""
    image = DEFAULT_IMAGES.get(engine, DEFAULT_IMAGES["opentofu"])
    if engine == "opentofu" and opentofu_version != "default":
        return f"{image}-tofu{opentofu_version}"
    return image


def step_image(config: dict[str, Any]) -> str:
    """The image a plan step's raw config names: its own, else the default for its engine."""
    engine = str(config.get("engine") or "opentofu")
    version = str(config.get("opentofu_version") or "default")
    return str(config.get("image") or "").strip() or default_image(engine, version)


def opentofu_version_errors(config: dict[str, Any]) -> list[str]:
    """A named OpenTofu series next to a setting that already decides the tool."""
    if str(config.get("opentofu_version") or "default") == "default":
        return []
    if str(config.get("engine") or "opentofu") != "opentofu":
        return ["'opentofu_version' needs the opentofu engine"]
    if str(config.get("image") or "").strip():
        return ["set 'image' or 'opentofu_version', not both: the image decides the version"]
    return []


def workdir_for(step_id: str) -> str:
    """The plan step's working directory inside the run's shared workspace."""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", step_id) or "plan"
    if not safe.strip("."):
        # "." and ".." would name /shared/tf or /shared itself, which the plan
        # script empties first.
        safe = "_" + safe
    return f"{SHARED_ROOT}/tf/{safe}"


def shared_workspace_mounted(ctx: HandlerContext) -> bool:
    """Whether the run's shared workspace is mounted into this step's container.

    The runner mounts it only for a step with shared (or explicit) execution
    affinity on a worker with shared workspaces enabled. Without it, a plan's
    working directory disappears with its container.
    """
    if not ctx.shared_workspace:
        return False
    return bool(ctx.require_services().container_runtime().shared_workspaces_enabled)


def relative_path_error(
    field_name: str,
    value: object,
    *,
    allow_empty: bool = False,
    sources: list[GitSource] | None = None,
) -> str | None:
    """Why ``value`` is not a usable path, or ``None``.

    A relative path names a flow attachment; an absolute one must lie inside
    the mount of one of the step's Git ``sources``.
    """
    if not isinstance(value, str) or not value.strip():
        return (
            None
            if allow_empty and value in ("", None)
            else f"'{field_name}' must be a relative path"
        )
    path = value.strip()
    if "\\" in path or "\0" in path:
        return f"'{field_name}' must be a relative path among the flow attachments"
    if ".." in path.split("/"):
        return f"'{field_name}' must not contain '..'"
    if path.startswith("/") and resolve_under_sources(path, sources or []) is None:
        return (
            f"'{field_name}' must be a relative path among the flow attachments, "
            "or an absolute path inside one of the step's Git sources"
        )
    return None


def env_map_errors(field_name: str, value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"'{field_name}' must be an object of NAME=value"]
    errors = []
    for name, raw in value.items():
        if not isinstance(name, str) or not _ENV_NAME_RE.match(name):
            errors.append(f"'{field_name}' name {name!r} is not a valid environment variable")
        elif name.startswith("HEGEMONY_") or name.startswith("TF_HTTP_"):
            errors.append(f"'{field_name}' name {name!r} is reserved")
        elif not isinstance(raw, str) or not raw.strip():
            errors.append(f"'{field_name}.{name}' must be a non-empty string")
    return errors


def variable_map_errors(field_name: str, value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"'{field_name}' must be an object of NAME=value"]
    return [
        f"'{field_name}' name {name!r} is not a valid variable name"
        for name in value
        if not isinstance(name, str) or not _VAR_NAME_RE.match(name)
    ]


def address_list_errors(field_name: str, value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        return [f"'{field_name}' must be a list of resource addresses"]
    return [
        f"'{field_name}[{index}]' must be one resource address on one line"
        for index, item in enumerate(value)
        if not isinstance(item, str) or not _ADDRESS_RE.match(item.strip())
    ]


_TEMPLATE_RE = re.compile(r"\{\{|\{%")


def state_name_errors(value: object, *, allow_templates: bool = True) -> list[str]:
    """Why ``value`` cannot name the managed state, or ``[]``.

    With ``allow_templates`` (saving a flow), a name that still holds a
    template, such as ``net-{{ inputs.site }}``, is accepted: the step checks
    the rendered name before it touches any state.
    """
    if allow_templates and isinstance(value, str) and _TEMPLATE_RE.search(value):
        return []
    if isinstance(value, str) and _TEMPLATE_RE.search(value):
        return ["'state_name' still contains a template; it was not rendered"]
    if not isinstance(value, str) or not STATE_NAME_RE.match(value.strip()):
        return [
            "'state_name' is required for managed state: 1-128 letters, digits, '.', '_' "
            "or '-', starting with a letter or digit"
        ]
    return []


def state_backend_env(access: StateBackendAccess) -> dict[str, str]:
    """The ``http`` backend settings, for the sourced env file (never container env)."""
    return {
        "TF_HTTP_ADDRESS": access.address,
        "TF_HTTP_LOCK_ADDRESS": access.lock_address,
        "TF_HTTP_UNLOCK_ADDRESS": access.unlock_address,
        "TF_HTTP_LOCK_METHOD": access.lock_method,
        "TF_HTTP_UNLOCK_METHOD": access.unlock_method,
        "TF_HTTP_USERNAME": access.username,
        "TF_HTTP_PASSWORD": access.password,
    }


async def container_timeout(ctx: HandlerContext, config: ContainerExecutionConfig) -> int:
    """How long the step's container may run, resolved once for the container and its state access.

    The step's own ``timeout_seconds`` when it sets one, else the step timeout the
    host resolved (the step's policy, the flow's default, the handler's default),
    which is what the runner falls back to; never longer than the step timeout
    (see :func:`step_container_timeout`), and a cut is reported in the step's
    events.
    """
    timeout = step_container_timeout(ctx, config.timeout_seconds)
    await report_timeout_cut(ctx, config.timeout_seconds, timeout)
    return timeout


@asynccontextmanager
async def managed_state_access(
    ctx: HandlerContext,
    name: str | None,
    timeout_seconds: int,
    *,
    hold_until_apply: bool = False,
) -> AsyncIterator[StateBackendAccess | None]:
    """Access to the platform-managed state ``name`` for one step (None: not managed).

    ``timeout_seconds`` is the container's own (see :func:`container_timeout`).
    ``hold_until_apply``: the step's lock also holds the state for the run
    until the run applies or ends (tf.plan's "Hold the state until apply").
    """
    if not name:
        yield None
        return
    ttl = timeout_seconds + STATE_ACCESS_MARGIN_SECONDS
    if ttl > MAX_STATE_ACCESS_SECONDS:
        # The step's own timeout is validated (managed_timeout_errors); one from its
        # policy or the flow is not, and the platform refuses a longer grant.
        ttl = MAX_STATE_ACCESS_SECONDS
        message = (
            f"Managed state access for {name!r} is limited to {MAX_STATE_ACCESS_SECONDS} s; "
            f"the step may run for {timeout_seconds} s, and state access ends first"
        )
        logger.warning(message, extra={"run_id": ctx.run_id, "step_run_id": ctx.step_run_id})
        await ctx.emit_progress(message)
    services = ctx.require_services()
    if hold_until_apply:
        try:
            manager = services.open_state_backend(name, ttl_seconds=ttl, hold_until_apply=True)
        except TypeError as exc:
            raise RuntimeError(HOLD_UNSUPPORTED_MESSAGE) from exc
    else:
        # Without the keyword, so a platform that predates the hold still works.
        manager = services.open_state_backend(name, ttl_seconds=ttl)
    async with manager as access:
        yield access


#: The step's error on a platform too old to hold a state until apply.
HOLD_UNSUPPORTED_MESSAGE = (
    "This platform cannot hold a managed state until apply; upgrade Hegemony, or turn off "
    "'Hold the state until apply'"
)
#: Appended to the summary when a hold no apply will end could not be ended.
HOLD_KEPT_NOTE = " (the run holds the state until it ends: this platform cannot end it sooner)"
HOLD_NOT_ENDED_NOTE = (
    " (the platform did not end the run's hold on the state, which may last until the run ends)"
)


async def release_state_hold(
    ctx: HandlerContext, name: str, *, taken_by: str, reason: str = "there is nothing to apply"
) -> str:
    """End the run's hold on managed state ``name`` if step ``taken_by`` took it.

    For a plan with nothing to apply, or one that failed (``reason`` says
    which in the step's events): no apply will end the hold that plan's lock
    took. A hold another plan of the run took is left alone, for that plan's
    apply. Returns "" when the hold was ended, else a note for the step's
    summary: the hold may then last until the run ends, which never fails
    the step.
    """
    release = getattr(ctx.require_services(), "release_state_hold", None)
    if release is None:
        return HOLD_KEPT_NOTE
    try:
        try:
            pending = release(name, taken_by=taken_by)
        except TypeError:
            # A platform older than taken_by would end the run's hold whichever
            # plan took it: keep it until the run ends instead.
            return HOLD_KEPT_NOTE
        released = bool(await pending)
    except NotImplementedError:
        return HOLD_KEPT_NOTE
    except Exception as exc:  # noqa: BLE001 - the step itself succeeded
        logger.warning(
            "Could not end the run's hold on managed state %r: %s",
            name,
            exc,
            extra={"run_id": ctx.run_id, "step_run_id": ctx.step_run_id},
        )
        released = False
    if not released:
        return HOLD_NOT_ENDED_NOTE
    await ctx.emit_progress(f"Ended the run's hold on managed state {name!r}: {reason}")
    return ""


def managed_timeout_errors(value: object) -> list[str]:
    """A step timeout longer than managed state access can last."""
    try:
        seconds = int(str(value))
    except (TypeError, ValueError):
        return []
    if seconds > MAX_MANAGED_STATE_TIMEOUT:
        return [
            f"'timeout_seconds' must be at most {MAX_MANAGED_STATE_TIMEOUT} with managed "
            f"state: state access lasts at most {MAX_STATE_ACCESS_SECONDS} s, including a "
            f"{STATE_ACCESS_MARGIN_SECONDS} s margin"
        ]
    return []


def secret_env_errors(value: object) -> list[str]:
    return secret_map_errors("secret_env", value) + env_map_errors("secret_env", value)


def lock_timeout_errors(value: object) -> list[str]:
    lock_timeout = str(_normal_lock_timeout(value))
    if not lock_timeout[:-1].isdigit() or lock_timeout[-1] not in "sm":
        return ["'lock_timeout' must look like 300s or 5m"]
    return []


def common_errors(config: dict[str, Any]) -> list[str]:
    """Checks shared by both steps: lock timeout, credentials, the container half."""
    errors = lock_timeout_errors(config.get("lock_timeout"))
    errors += secret_env_errors(config.get("secret_env"))
    errors.extend(
        RunContainerHandler().validate_config(
            container_config_from(config, image=step_image(config), command=[])
        )
    )
    return errors


async def secret_environment(
    ctx: HandlerContext,
    secret_env: dict[str, str],
    encryption_key: str,
    access: StateBackendAccess | None = None,
) -> list[StagedFile]:
    """The sourced env file: provider credentials, managed-state access, TF_ENCRYPTION."""
    values = await resolve_secret_values(ctx, secret_env, source="tf.secret_env")
    if access is not None:
        values.update(state_backend_env(access))
    if encryption_key.strip():
        resolved = await resolve_secret_values(
            ctx, {"key": encryption_key}, source="tf.state_encryption_key"
        )
        passphrase = resolved["key"]
        if len(passphrase) < MIN_ENCRYPTION_PASSPHRASE:
            raise ValueError(
                f"the state encryption key must be at least {MIN_ENCRYPTION_PASSPHRASE} characters"
            )
        values["TF_ENCRYPTION"] = encryption_hcl(passphrase)
    return [secret_env_file(values)] if values else []


def typed_variable(value: str) -> Any:
    """A variable value as JSON when it is a JSON list, object, ``true`` or ``false``.

    Anything else, numbers included, stays the string: the tool converts a
    string to a number variable on its own. Lets a flow pass ``["r1","r2"]``
    to a ``list(string)`` variable.
    """
    stripped = value.strip()
    if stripped[:1] in {"[", "{"} or stripped in {"true", "false"}:
        try:
            return json.loads(stripped)
        except ValueError:
            return value
    return value


def public_outputs(raw: bytes | None) -> tuple[dict[str, Any], list[str]]:
    """Non-sensitive output values, and the names of the sensitive ones.

    ``output -json`` prints sensitive values in clear, so they are dropped here
    and never leave the worker.
    """
    if not raw:
        return {}, []
    try:
        data = json.loads(raw)
    except ValueError:
        return {}, []
    values: dict[str, Any] = {}
    sensitive: list[str] = []
    for name, item in data.items() if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        if item.get("sensitive"):
            sensitive.append(name)
        elif len(json.dumps(item.get("value"), default=str)) <= MAX_OUTPUT_VALUE_BYTES:
            values[name] = item.get("value")
    return values, sorted(sensitive)


def hcl_string(value: str) -> str:
    """A quoted HCL string literal with template sequences escaped."""
    return json.dumps(value).replace("${", "$${").replace("%{", "%%{")


def backend_config_file(values: dict[str, str]) -> StagedFile:
    lines = [f"{key} = {hcl_string(value)}" for key, value in sorted(values.items())]
    return StagedFile(BACKEND_CONFIG_FILE, "\n".join(lines) + "\n")


def backend_config_errors(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, dict):
        return ["'backend_config' must be an object of KEY=value"]
    return [
        f"'backend_config' key {key!r} is not a valid backend setting name"
        for key in value
        if not isinstance(key, str) or not _BACKEND_KEY_RE.match(key)
    ]


def encryption_hcl(passphrase: str) -> str:
    """``TF_ENCRYPTION`` for OpenTofu: state and saved plans encrypted, enforced."""
    return (
        'key_provider "pbkdf2" "hegemony" { passphrase = ' + hcl_string(passphrase) + " }\n"
        'method "aes_gcm" "hegemony" { keys = key_provider.pbkdf2.hegemony }\n'
        "state { method = method.aes_gcm.hegemony\n  enforced = true\n}\n"
        "plan { method = method.aes_gcm.hegemony\n  enforced = true\n}\n"
        "remote_state_data_sources { default { method = method.aes_gcm.hegemony } }\n"
    )


def secret_env_file(values: dict[str, str]) -> StagedFile:
    """Shell ``export`` lines sourced by the run script (never container env)."""
    lines = [f"export {name}={shlex.quote(value)}" for name, value in sorted(values.items())]
    return StagedFile(SECRET_ENV_FILE, "\n".join(lines) + "\n")


#: How both tools start the error for a state lock they could not take.
LOCK_ERROR_MARKER = "Error acquiring the state lock"
#: A holder line of the "Lock Info:" block the tools print after it.
_LOCK_INFO_LINE_RE = re.compile(r"^[\s│|]*(Who|Info):[ \t]*(\S.*?)\s*$", re.MULTILINE)


def lock_conflict_error(tool: str, lock_timeout: str, stdout: str, stderr: str) -> str | None:
    """The step error for a state lock held by someone else, naming the holder.

    The holder is whatever the tool printed from the lock: ``Who`` (user and
    host of the holding process) and ``Info`` (the platform fills it with the
    holding run and step for managed state).
    """
    for text in (stderr, stdout):
        start = text.find(LOCK_ERROR_MARKER)
        if start < 0:
            continue
        holder: dict[str, str] = {}
        for key, value in _LOCK_INFO_LINE_RE.findall(text[start : start + 4000]):
            holder.setdefault(key, value[:200])
        details = ", ".join(f"{key}: {holder[key]}" for key in ("Info", "Who") if key in holder)
        return (
            f"{tool} could not acquire the state lock within {lock_timeout or '300s'}"
            + (f"; it is held by {details}" if details else "")
            + "; see the container output"
        )
    return None


def collect_failure(outcome: Any, path: str) -> str | None:
    """Why ``path`` was not copied out of the container, when the copy failed.

    None means the copy worked (or was not tried) and the step simply did not
    write the file. The runner reports a failed collect root or a file over
    its budget in ``collect_errors``.
    """
    errors: dict[str, str] = getattr(outcome, "collect_errors", None) or {}
    probe = path
    while probe and probe != "/":
        if probe in errors:
            return errors[probe]
        probe = posixpath.dirname(probe)
    return None


def tool_env() -> dict[str, str]:
    """Environment for either tool: non-interactive, no telemetry, no color."""
    return {
        "TF_IN_AUTOMATION": "1",
        "TF_INPUT": "0",
        "CHECKPOINT_DISABLE": "1",
    }


#: A version as either tool prints it: 1.12.6, 1.13.0-rc1, 1.16.4+ent.
_TOOL_VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]{1,40})?")


def tool_version_line(tool: str, run: str = "") -> str:
    """The run script's line that records the tool's version (``run``: "bounded " or "").

    Never fails the script: an image whose tool has no ``version -json``
    leaves no file, and the step reports an empty version.
    """
    return (
        f"if ! {run}{tool} version -json > {TOOL_VERSION_FILE} 2>/dev/null; "
        f"then rm -f {TOOL_VERSION_FILE}; fi"
    )


def tool_version(outcome: Any) -> str:
    """The version the tool reported (:data:`TOOL_VERSION_FILE`), or "" when unknown.

    Both tools print ``{"terraform_version": "X.Y.Z", ...}``. Never a guess:
    anything that is not a version is dropped.
    """
    raw = (getattr(outcome, "collected", None) or {}).get(TOOL_VERSION_FILE)
    if not raw:
        return ""
    try:
        data = json.loads(raw)
    except ValueError:
        return ""
    version = data.get("terraform_version") if isinstance(data, dict) else None
    if not isinstance(version, str):
        return ""
    version = version.strip().removeprefix("v")
    return version if _TOOL_VERSION_RE.fullmatch(version) else ""


def script_header(deadline: int | None = None, kill_after: int = KILL_AFTER_SECONDS) -> list[str]:
    """The run script's start; with a ``deadline``, it defines ``bounded`` too.

    ``bounded`` kills the tool ``kill_after`` seconds after its SIGTERM at the
    deadline (see ``tool_kill_after``).
    """
    lines = [
        "#!/bin/sh",
        "# Generated by the tf step.",
        "set -eu",
        "umask 077",
        f"if [ -f {SECRET_ENV_FILE} ]; then . {SECRET_ENV_FILE}; fi",
        f"mkdir -p {OUTPUT_DIR}",
    ]
    if deadline is not None:
        lines += deadline_shell_lines(deadline, kill_after)
    return lines


def reserved_stop_grace(timeout: int, stop_grace_seconds: int) -> int:
    """The part of the step's timeout kept for the tool to stop in.

    The stop grace period, capped at half the timeout.
    """
    return min(max(stop_grace_seconds, 0), timeout // 2)


def tool_deadline(timeout: int, stop_grace_seconds: int) -> int:
    """The Unix time the run script sends the tool SIGTERM (see ``deadline_shell_lines``).

    The step's timeout less the reserved stop grace (``reserved_stop_grace``),
    so a tool that stops cleanly in its grace period still ends within the step's
    time, and its container is not killed by the worker's own timeout.
    """
    return step_deadline(timeout - reserved_stop_grace(timeout, stop_grace_seconds))


def tool_kill_after(timeout: int, stop_grace_seconds: int) -> int:
    """Seconds between the run script's SIGTERM to the tool and its SIGKILL.

    The whole reserved stop grace, so the kill never cuts it short, and at
    least ``KILL_AFTER_SECONDS``. With a grace that long, the kill comes at the
    step's timeout, well before the platform frees the step's state lock.
    """
    return max(KILL_AFTER_SECONDS, reserved_stop_grace(timeout, stop_grace_seconds))


def step_deadline(timeout: int) -> int:
    """The Unix time the step's container is stopped at by the worker.

    The run script stops the tool itself then (see ``deadline_shell_lines``),
    so a worker that died cannot leave it running past its state access.
    """
    return int(time.time()) + int(timeout)
