# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""FileDownloadHandler: each target downloads a file-repository file by itself.

The file is named by a file reference (``file``: repository name and path,
picked in the editor or taken from a run input) or, in older flows, by its
id (``file_ids``). The step asks the host for a short-lived download link to
the file (``services.open_file_download``) and has the target fetch it over HTTP(S)
through the device transport's ``http_transfer``: a ``copy <url> <fs>`` on a
network device, a ``curl`` on a server. The link is asked for anew for each
target right before its transfer and ended right after it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from pydantic import ConfigDict, Field, field_validator

from hegemony_step_sdk import (
    MAX_CHAIN_OUTPUT_CHARS,
    MAX_PARALLEL_DEVICES_LIMIT,
    BaseHandler,
    FileDownload,
    FileRef,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    OutputField,
    StepKind,
    for_each_target_device,
    max_parallel_from_config,
    parse_file_ref,
)
from hegemony_step_sdk.ssh import SshSecurityConfig, configure_ssh_security

logger = logging.getLogger(__name__)

_DEFAULT_TRANSFER_TIMEOUT_SECONDS = 3600
#: How long a target has to start its download once the link exists. The link
#: is asked for right before the transfer, so this only has to cover the
#: connection to the target; a transfer under way is not cut off at its end.
_LINK_TTL_SECONDS = 600
#: The same, when targets download in parallel. A transport may run its
#: blocking work on a shared thread pool, so a target's transfer can wait
#: behind others after its link was issued: the wait counts against the link.
#: An hour is the most a host grants; the link is still ended right after the
#: target's transfer.
_PARALLEL_LINK_TTL_SECONDS = 3600
#: What a link is replaced with wherever the step reports text a target echoed.
_LINK_PLACEHOLDER = "<download link>"


class FileDownloadConfig(SshSecurityConfig):
    """Config for ``netcli.file_download``."""

    model_config = ConfigDict(extra="allow")

    # A file reference ({"repository": ..., "path": ...}), a list of one, or
    # a template such as "{{ inputs.firmware }}". Listed in
    # native_config_keys, so a run input arrives as the reference itself.
    file: dict[str, Any] | list[Any] | str | None = Field(
        default=None,
        title="File",
        description=(
            "The file each target downloads. Pick a file from a file repository, or "
            "reference a run-form field such as {{ inputs.firmware }}."
        ),
        json_schema_extra={"x_widget": "repository-file-ref", "x_col_span": 2},
    )
    # Named file_ids on purpose: the platform refuses to delete a stored file
    # that a flow lists under this key. Kept for flows saved before ``file``.
    file_ids: list[str] = Field(
        default_factory=list,
        title="File by id (legacy)",
        description=(
            "The file each target downloads, by its id, as older flows store it. "
            "Leave empty when File is set."
        ),
        json_schema_extra={
            "x_widget": "repository-file-select",
            "x_multiple": False,
            "x_file_type_filter": "file",
            "x_col_span": 2,
            "x_advanced": True,
        },
    )
    dest_fs: str = Field(
        default="flash:",
        title="Destination",
        description=(
            "Where the file goes on the target: a device filesystem with its "
            "colon (flash:, bootflash:), or a directory on a server (/var/tmp). "
            'Defaults to "flash:".'
        ),
        json_schema_extra={"x_placeholder": "flash:"},
    )
    dest_filename: str = Field(
        default="",
        title="Destination Filename",
        description="File name on the target. Leave empty to keep the stored file's name.",
        json_schema_extra={
            "x_empty_text": "The stored file's name",
            "x_placeholder": "cat9k_iosxe.17.09.05.SPA.bin",
        },
    )
    transfer_timeout_seconds: int = Field(
        _DEFAULT_TRANSFER_TIMEOUT_SECONDS,
        ge=60,
        le=86400,
        title="Transfer timeout (seconds)",
        description=(
            "How long one target's download may take before it fails. The step "
            "timeout must still cover every target. Defaults to one hour."
        ),
    )
    max_parallel_devices: int = Field(
        default=1,
        ge=1,
        le=MAX_PARALLEL_DEVICES_LIMIT,
        title="Max Parallel Devices",
        description="Targets downloading concurrently (1 = sequential)",
    )

    @field_validator("file_ids", mode="before")
    @classmethod
    def _single_file_id(cls, value: Any) -> Any:
        # One id given as text, as a rendered template gives it, is a list of one.
        return [value] if isinstance(value, str) else value


@dataclass
class _DeviceOutcome:
    """One target's result, merged in device order after the fan-out."""

    evidence: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    success: bool = True
    transferred: bool = False
    file: dict[str, Any] | None = None


def _has_control_characters(value: str) -> bool:
    """Whether ``value`` holds a character a command line must not carry.

    The destination goes into the command a target runs (``copy <link>
    <fs><name>`` typed on a network device's CLI). A line break or another
    control character in it would end that command and start another, so a
    value from a run input or a stored file's name could run commands of its
    own on the device. Printable characters only: no CR, LF, ESC or other
    control character, and no Unicode line or paragraph separator.
    """
    return any(not character.isprintable() for character in value)


def _is_plain_file_name(value: str) -> bool:
    """Whether ``value`` names a file and nothing else: no directory part.

    The file goes under Destination. A name with a separator would put it
    elsewhere: on a server the transport joins the two as a path, so
    ``/etc/hosts`` or ``../x`` would leave the destination directory while the
    step reports the destination it was given. A directory belongs in
    Destination.
    """
    return bool(value) and "/" not in value and "\\" not in value and value not in (".", "..")


_QUESTION_MARK_REASON = "which a network device's command line reads as a request for help"
_NOT_A_PLAIN_NAME = (
    "must be a file name without a directory part (no slash); put the directory in Destination"
)
_NO_DOWNLOAD_LINKS = (
    "This Hegemony version cannot issue download links for file "
    "repository files; upgrade the platform to use this step"
)
_NO_REPOSITORY_PATHS = (
    "This Hegemony version cannot open files by repository and path; "
    "upgrade the platform or use a file id"
)


def _is_unset(value: Any) -> bool:
    """Whether a file setting is empty (absent, blank text, an empty list or dict)."""
    if value is None:
        return True
    if isinstance(value, str):
        # An empty list or object rendered as text (an older platform passes
        # the setting on as text) is as empty as the value itself.
        return value.strip() in ("", "[]", "{}")
    if isinstance(value, (list, tuple, dict)):
        return not value
    return False


def _file_details(download: FileDownload) -> dict[str, Any]:
    """What the step reports about the downloaded file (never the link)."""
    return {
        "file_id": download.file_id,
        "filename": download.filename,
        "size_bytes": download.size_bytes,
        "sha256": download.sha256,
        "md5": download.md5,
        # getattr: a host older than these fields builds an older FileDownload.
        "repository": getattr(download, "repository", ""),
        "repository_id": getattr(download, "repository_id", ""),
        "path": getattr(download, "path", ""),
        "folder": getattr(download, "folder", ""),
        "content_type": getattr(download, "content_type", None),
        "sha512": getattr(download, "sha512", None),
        "metadata": dict(getattr(download, "metadata", None) or {}),
        # SDK 1.1. A host older than them leaves them empty; its metadata is
        # the attributes then.
        "tags": dict(getattr(download, "tags", None) or {}),
        "attributes": dict(
            getattr(download, "attributes", None) or getattr(download, "metadata", None) or {}
        ),
    }


def _file_ref_of(file_info: dict[str, Any] | None) -> dict[str, str] | None:
    """The reference a later step can take for the file the host named, or None."""
    if not file_info or not file_info.get("repository") or not file_info.get("path"):
        return None
    return {"repository": file_info["repository"], "path": file_info["path"]}


def _file_output(file_info: dict[str, Any], ref: FileRef | None) -> dict[str, Any]:
    """The step output's file keys, ``file`` being a reference a later step can take.

    The host's answer wins; without one (no target got a link) the configured
    reference fills in. What neither knows (a host older than these fields,
    given a file id) is None.
    """
    repository = file_info.get("repository") or (ref.repository if ref else "")
    path = file_info.get("path") or (ref.path if ref else "")
    known = bool(file_info.get("repository"))
    return {
        "repository": repository or None,
        "repository_id": file_info.get("repository_id") or None,
        "path": path or None,
        # "" is the repository root, so it is kept when the host named the file.
        "folder": file_info.get("folder", "") if known else None,
        "content_type": file_info.get("content_type"),
        "sha512": file_info.get("sha512"),
        "metadata": file_info.get("metadata") or {},
        "tags": file_info.get("tags") or {},
        "attributes": file_info.get("attributes") or {},
        "file": {"repository": repository, "path": path} if repository and path else None,
    }


def _without_link(text: str, url: str) -> str:
    """``text`` with the download link taken out (a device echoes the copy command).

    The host redacts the link's token from everything a step reports; this
    keeps the rest of the address out too, and does not depend on the host.
    """
    if not url:
        return text
    return text.replace(url, _LINK_PLACEHOLDER)


#: What the step puts in its output, for the flow editor's variable picker.
_OUTPUT_FIELDS = (
    OutputField("filename", "Name of the stored file", "string"),
    OutputField("file_id", "Id of the stored file", "string"),
    OutputField("dest_fs", "File system the file went to on each device", "string"),
    OutputField("dest_filename", "File name on each device", "string"),
    OutputField("size_bytes", "Size of the stored file in bytes", "int"),
    OutputField("sha256", "SHA-256 of the stored file", "string"),
    OutputField("md5", "MD5 of the stored file (null if not stored)", "string"),
    OutputField("sha512", "SHA-512 of the stored file (null if not stored)", "string"),
    OutputField("content_type", "Content type of the stored file", "string"),
    OutputField("metadata", "Attributes of the file (the older name of attributes)", "object"),
    OutputField("tags", "Key=value tags of the file", "object"),
    OutputField("attributes", "Attributes of the file", "object"),
    OutputField("transferred_count", "Devices that completed the download", "int"),
    OutputField("repository", "Name of the file repository", "string"),
    OutputField("repository_id", "Id of the file repository", "string"),
    OutputField("path", "Path of the file in the repository (folder and name)", "string"),
    OutputField("folder", "Folder of the file (empty for the repository root)", "string"),
    OutputField(
        "file",
        "File reference to the same file, for another download step's File",
        "object",
    ),
)


class FileDownloadHandler(BaseHandler):
    """Handler that has each target download one file-repository file."""

    handler_id = "netcli.file_download"
    supported_kinds = [StepKind.ACTION]
    display_name = "Download File to Device"
    description = (
        "Have each target network device download a file-repository file "
        "over HTTP(S), through a short-lived link."
    )
    category = "Actions"
    targeting = HandlerTargeting(roles=True, ips=False)
    config_model = FileDownloadConfig
    output_fields = _OUTPUT_FIELDS
    # "{{ inputs.firmware }}" reaches the handler as the file reference itself.
    native_config_keys = frozenset({"file"})
    # A software image over a slow link takes a while, and every target has
    # its own Transfer timeout within the step's.
    default_timeout_seconds = 7200

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        """Stage the configured file on every target device."""
        target_devices = ctx.get_target_devices()
        if not target_devices:
            return HandlerResult(
                success=False,
                error="No target devices configured",
                summary="Missing target device",
            )

        raw_file = ctx.config.get("file")
        raw_ids = ctx.config.get("file_ids") or []
        if isinstance(raw_ids, str):
            raw_ids = [raw_ids]
        file_ids = [str(item).strip() for item in raw_ids if str(item).strip()]
        ref: FileRef | None = None
        file_id = ""
        if not _is_unset(raw_file):
            if file_ids:
                return HandlerResult(
                    success=False,
                    error="Set either File or File by id (legacy), not both",
                    summary="Conflicting file settings",
                )
            try:
                ref = parse_file_ref(raw_file)
            except ValueError as exc:
                return HandlerResult(success=False, error=str(exc), summary="Invalid file")
        elif len(file_ids) != 1:
            return HandlerResult(
                success=False,
                error=(
                    "Select exactly one file repository file"
                    if file_ids
                    else "No file repository file selected"
                ),
                summary="Missing file",
            )
        else:
            file_id = file_ids[0]
        named_file: dict[str, Any] = (
            {"repository": ref.repository, "path": ref.path} if ref else {"file_id": file_id}
        )

        services = ctx.require_services()
        open_file_download = getattr(services, "open_file_download", None)
        if open_file_download is None:
            return HandlerResult(
                success=False,
                error=_NO_DOWNLOAD_LINKS,
                summary="Download links not supported",
            )

        dest_fs = str(ctx.config.get("dest_fs") or "flash:").strip()
        dest_filename_config = str(ctx.config.get("dest_filename") or "").strip()
        transfer_timeout = int(
            ctx.config.get("transfer_timeout_seconds") or _DEFAULT_TRANSFER_TIMEOUT_SECONDS
        )
        for label, value in (
            ("Destination", dest_fs),
            ("Destination Filename", dest_filename_config),
        ):
            if _has_control_characters(value):
                return HandlerResult(
                    success=False,
                    error=f"{label} contains a line break or another control character",
                    summary="Invalid destination",
                )
            if "?" in value:
                return HandlerResult(
                    success=False,
                    error=f"{label} contains a question mark, {_QUESTION_MARK_REASON}",
                    summary="Invalid destination",
                )
        if dest_filename_config and not _is_plain_file_name(dest_filename_config):
            return HandlerResult(
                success=False,
                error=f"Destination Filename {_NOT_A_PLAIN_NAME}",
                summary="Invalid destination",
            )
        many = len(target_devices) > 1
        max_parallel = max_parallel_from_config(ctx.config)
        link_ttl = _PARALLEL_LINK_TTL_SECONDS if max_parallel > 1 else _LINK_TTL_SECONDS

        async def _process_device(device: dict) -> _DeviceOutcome:
            outcome = _DeviceOutcome()
            device_id = device.get("id", device.get("mgmt_host"))
            device_name = device.get("name", device_id)
            artifact_name = f"File download ({device_name})" if many else "File download"

            def _fail(message: str, **details: Any) -> _DeviceOutcome:
                outcome.success = False
                outcome.errors.append(f"{device_name}: {message}")
                outcome.evidence.append(
                    {
                        "kind": "cli_output",
                        "name": f"Error ({device_name})",
                        "device_id": device_id,
                        "content_text": message,
                        "content_json": {
                            "device_id": device_id,
                            "device_name": device_name,
                            **named_file,
                            "error": message,
                            "success": False,
                            **details,
                        },
                    }
                )
                return outcome

            if not device.get("mgmt_host"):
                return _fail("no mgmt_host configured")

            url = ""
            link_opened = False
            try:
                # A link of its own for each target, asked for right before its
                # transfer: a slow target earlier in the list cannot use up the
                # time a later one has to start.
                if ref is None:
                    link = open_file_download(file_id, ttl_seconds=link_ttl)
                else:
                    try:
                        link = open_file_download(
                            repository=ref.repository, path=ref.path, ttl_seconds=link_ttl
                        )
                    except TypeError:
                        # A host older than repository and path refuses them.
                        return _fail(_NO_REPOSITORY_PATHS)
                async with link as download:
                    link_opened = True
                    url = download.url
                    outcome.file = _file_details(download)
                    if not url:
                        return _fail(
                            "the platform has no address targets can reach it at; an "
                            "administrator sets HEGEMONY_API_EXTERNAL_URL"
                        )
                    dest_filename = dest_filename_config or download.filename
                    if _has_control_characters(dest_filename):
                        # The stored file's own name, used as it is: refused
                        # before any connection, as the configured one is.
                        return _fail(
                            "the stored file's name contains a line break or another "
                            "control character; set Destination Filename"
                        )
                    if "?" in dest_filename:
                        return _fail(
                            "the stored file's name contains a question mark, "
                            f"{_QUESTION_MARK_REASON}; set Destination Filename"
                        )
                    if not _is_plain_file_name(dest_filename):
                        return _fail(
                            "the stored file's name has a directory part; set Destination Filename"
                        )
                    # step_run_id registers the session, so cancelling the run
                    # closes it.
                    transport = services.connect(
                        device,
                        platform=device.get("platform"),
                        step_run_id=ctx.step_run_id,
                    )
                    configure_ssh_security(transport, ctx.config.get("allow_legacy_ssh", False))
                    result = await transport.http_transfer(
                        url=url,
                        dest_fs=dest_fs,
                        dest_filename=dest_filename,
                        timeout_seconds=transfer_timeout,
                    )
            except NotImplementedError as exc:
                if not link_opened:
                    # The host has the service but does not implement it (the
                    # SDK's default): no transport was asked anything yet.
                    return _fail(_NO_DOWNLOAD_LINKS)
                detail = str(exc) or "its transport cannot have the device download a file"
                return _fail(_without_link(detail, url))
            except Exception as exc:  # noqa: BLE001 - one device's failure, reported
                return _fail(_without_link(str(exc) or type(exc).__name__, url))

            output = _without_link(str(result.get("output") or ""), url)
            transferred = bool(result.get("transferred"))
            if output:
                await ctx.emit_output(output, device=device, command="file download")
            outcome.transferred = transferred
            outcome.evidence.append(
                {
                    "kind": "cli_output",
                    "name": artifact_name,
                    "device_id": device_id,
                    "content_text": output or ("File transferred" if transferred else ""),
                    "content_json": {
                        "device_id": device_id,
                        "device_name": device_name,
                        **(outcome.file or {}),
                        "file": _file_ref_of(outcome.file) or (ref.as_dict() if ref else None),
                        "dest_fs": dest_fs,
                        "dest_filename": dest_filename,
                        "success": transferred,
                        "elapsed_ms": result.get("elapsed_ms"),
                    },
                }
            )
            if not transferred:
                outcome.success = False
                outcome.errors.append(f"{device_name}: the device did not complete the download")
            return outcome

        outcomes = await for_each_target_device(
            target_devices,
            _process_device,
            max_parallel=max_parallel,
        )

        errors = [error for outcome in outcomes for error in outcome.errors]
        all_success = all(outcome.success for outcome in outcomes)
        # Each target opens its own link, so a path is looked up once per
        # target. Should the path name another file part way through (the
        # file was moved or replaced), the targets hold different files: the
        # step fails rather than report one file for all of them.
        got_ids = sorted(
            {str(o.file["file_id"]) for o in outcomes if o.file and o.file.get("file_id")}
        )
        if len(got_ids) > 1:
            all_success = False
            errors.append(
                f"the devices did not all get the same file: {', '.join(got_ids)}; "
                "the file at that path changed during the step"
            )
        transferred_count = sum(1 for outcome in outcomes if outcome.transferred)
        file_info = next((outcome.file for outcome in outcomes if outcome.file), None) or {}
        filename = str(file_info.get("filename") or "")
        dest_name = dest_filename_config or filename

        if all_success:
            summary = f"{filename or 'File'} downloaded by {transferred_count} device(s)"
        else:
            summary = f"File download failed on some devices: {'; '.join(errors)}"

        return HandlerResult(
            success=all_success,
            error="; ".join(errors)[:MAX_CHAIN_OUTPUT_CHARS] if errors else None,
            summary=summary[:MAX_CHAIN_OUTPUT_CHARS],
            metrics={
                "device_count": len(target_devices),
                "transferred_count": transferred_count,
                "size_bytes": file_info.get("size_bytes"),
            },
            evidence=[item for outcome in outcomes for item in outcome.evidence],
            output={
                "file_id": file_id or file_info.get("file_id") or None,
                "filename": filename,
                "dest_fs": dest_fs,
                "dest_filename": dest_name,
                "size_bytes": file_info.get("size_bytes"),
                "sha256": file_info.get("sha256"),
                "md5": file_info.get("md5"),
                "transferred_count": transferred_count,
                **_file_output(file_info, ref),
            },
        )
