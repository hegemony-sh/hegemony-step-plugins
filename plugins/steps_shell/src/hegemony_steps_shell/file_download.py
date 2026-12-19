# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ShellFileDownloadHandler: each host downloads a file-repository file by itself.

The server counterpart of ``netcli.file_download``. A Linux/Unix host fetches
the file with curl; a Windows host (WinRM) with PowerShell. The file is named by
a file reference (``file``: repository name and path, picked in the editor or
taken from a run input) or, in older flows, by its id (``file_ids``). The step
asks the platform for a short-lived download link (``services.open_file_download``),
has the host fetch it over the device's shell transport, and
checks the SHA-256 on the host before the file takes its place. The file never
passes through the worker. Each host gets a link of its own, issued right
before its download and ended right after it.
"""

from __future__ import annotations

import logging
import re
import secrets
import shlex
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
    InvalidConfigError,
    OutputField,
    StepKind,
    for_each_target_device,
    parse_file_ref,
)
from hegemony_step_sdk.ssh import SshSecurityConfig

from .execute import _encoded_powershell, _open_shell, pwsh_literal, runs_on_windows

logger = logging.getLogger(__name__)

_DEFAULT_TRANSFER_TIMEOUT_SECONDS = 3600
#: How long a host has to start its download once the link exists. The link is
#: asked for after the connection is open, so this only has to cover the start
#: of the transfer; a transfer under way is not cut off at its end.
_LINK_TTL_SECONDS = 600
#: Time the checksum and the final move get on the host.
_FINISH_TIMEOUT_SECONDS = 600
#: Time the transport gets beyond curl's own limit to return curl's answer.
_RUN_MARGIN_SECONDS = 15
#: What a link is replaced with wherever the step reports text a host printed.
_LINK_PLACEHOLDER = "<download link>"
#: Suffix of the file while it downloads (after a few random characters, so
#: every transfer has a staging file of its own). It becomes the destination
#: file only once it is complete (and verified), so a broken download never
#: looks done.
_PARTIAL_SUFFIX = ".part"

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


class ShellFileDownloadConfig(SshSecurityConfig):
    """Config for ``shell.file_download``."""

    model_config = ConfigDict(extra="allow")

    # A file reference ({"repository": ..., "path": ...}), a list of one, or
    # a template such as "{{ inputs.package }}". Listed in
    # native_config_keys, so a run input arrives as the reference itself.
    file: dict[str, Any] | list[Any] | str | None = Field(
        default=None,
        title="File",
        description=(
            "The file each host downloads. Pick a file from a file repository, or "
            "reference a run-form field such as {{ inputs.package }}."
        ),
        json_schema_extra={"x_widget": "repository-file-ref", "x_col_span": 2},
    )
    # Named file_ids on purpose: the platform refuses to delete a stored file
    # that a flow lists under this key. Kept for flows saved before ``file``.
    file_ids: list[str] = Field(
        default_factory=list,
        title="File by id (legacy)",
        description=(
            "The file each host downloads, by its id, as older flows store it. "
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
    dest_dir: str = Field(
        default="/var/tmp",
        title="Destination Directory",
        description=(
            "Directory on the host the file goes into, as an absolute path. It must "
            'exist and the login account must be able to write to it. Defaults to "/var/tmp"; '
            "on a Windows host use a Windows path such as C:\\Windows\\Temp."
        ),
        json_schema_extra={"x_placeholder": "/var/tmp"},
    )
    dest_filename: str = Field(
        default="",
        title="Destination Filename",
        description="File name on the host. Leave empty to keep the stored file's name.",
        json_schema_extra={
            "x_empty_text": "The stored file's name",
            "x_placeholder": "app-release-1.4.2.tar.gz",
        },
    )
    verify_checksum: bool = Field(
        default=True,
        title="Verify checksum",
        description=(
            "Compare the downloaded file's SHA-256 with the stored file's before it "
            "takes its place (needs sha256sum on the host, or PowerShell 4 or later on "
            "Windows). On by default."
        ),
    )
    transfer_timeout_seconds: int = Field(
        _DEFAULT_TRANSFER_TIMEOUT_SECONDS,
        ge=60,
        le=86400,
        title="Transfer timeout (seconds)",
        description=(
            "How long one host's download may take before it fails. The step "
            "timeout must still cover every host. Defaults to one hour."
        ),
    )
    max_parallel_devices: int = Field(
        default=1,
        ge=1,
        le=MAX_PARALLEL_DEVICES_LIMIT,
        title="Max Parallel Devices",
        description="Hosts downloading concurrently (1 = sequential)",
    )

    @field_validator("file_ids", mode="before")
    @classmethod
    def _single_file_id(cls, value: Any) -> Any:
        # One id given as text, as a rendered template gives it, is a list of one.
        return [value] if isinstance(value, str) else value


@dataclass
class _DeviceOutcome:
    """One host's result, merged in device order after the fan-out."""

    evidence: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    success: bool = True
    transferred: bool = False
    verified: bool = False
    file: dict[str, Any] | None = None
    #: Where the file went on this host (its path style is the host's).
    dest_path: str = ""


def _has_control_characters(value: str) -> bool:
    """Whether ``value`` holds a line break or another non-printable character.

    Every value is quoted into the command the host runs, so none can become
    shell syntax; a control character in a path is refused all the same,
    because no real directory or file name needs one and a terminal or a log
    that shows it can be misled by it.
    """
    return any(not character.isprintable() for character in value)


def _is_plain_file_name(value: str) -> bool:
    """Whether ``value`` names a file and nothing else: no directory part."""
    return bool(value) and "/" not in value and value not in (".", "..")


def _without_link(text: str, url: str) -> str:
    """``text`` with the download link taken out.

    The host redacts the link's token from everything a step reports; this
    keeps the rest of the address out too, and does not depend on the host.
    """
    if not url:
        return text
    return text.replace(url, _LINK_PLACEHOLDER)


def download_command(url: str, partial_path: str, timeout_seconds: int) -> str:
    """The curl line that fetches ``url`` into ``partial_path``.

    ``-f`` makes an HTTP error a failure instead of a saved error page;
    ``-sS`` drops the progress meter and keeps error messages. No ``-L``: a
    download link answers with the file, so a redirect is not followed.
    """
    return (
        f"curl -fsS --max-time {int(timeout_seconds)} "
        f"-o {shlex.quote(partial_path)} {shlex.quote(url)}"
    )


#: A Windows absolute directory: a drive (``C:\\...``) or a share (``\\\\server\\share``).
_WINDOWS_ABSOLUTE_RE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)")
#: Characters Windows does not allow in a file name (``:`` would name a stream).
_WINDOWS_NAME_FORBIDDEN = frozenset('<>:"/\\|?*')
#: Device names Windows reserves. A name such as ``nul.txt`` opens the device
#: too, so the part before the first dot is what counts, in any case.
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }
)


def _is_windows_absolute(value: str) -> bool:
    return bool(_WINDOWS_ABSOLUTE_RE.match(value))


class _PosixHost:
    """The commands a Linux/Unix host runs: curl, sha256sum, mv, in its login shell."""

    windows = False
    checksum_hint = "install sha256sum or turn Verify checksum off"

    def is_absolute(self, directory: str) -> bool:
        return directory.startswith("/")

    def join(self, directory: str, name: str) -> str:
        return f"{directory.rstrip('/')}/{name}"

    def is_plain_name(self, name: str) -> bool:
        return _is_plain_file_name(name)

    def is_directory(self, path: str) -> str:
        return f"test -d {shlex.quote(path)}"

    def download(self, url: str, partial_path: str, timeout_seconds: int) -> str:
        return download_command(url, partial_path, timeout_seconds)

    def sha256(self, path: str) -> str:
        # Read from standard input: given a file name with a backslash,
        # sha256sum escapes the name and marks the line with a leading
        # backslash, which is not part of the digest.
        return f"sha256sum < {shlex.quote(path)}"

    def move(self, source: str, dest: str) -> str:
        return f"mv -f {shlex.quote(source)} {shlex.quote(dest)}"

    def is_file(self, path: str) -> str:
        return f"test -f {shlex.quote(path)}"

    def remove(self, path: str) -> str:
        return f"rm -f {shlex.quote(path)}"


def windows_script(body: str) -> str:
    """``body`` as one Windows PowerShell command line (``-EncodedCommand``).

    Every value in ``body`` is a PowerShell literal, and the encoding leaves
    nothing for cmd.exe to read. An error prints its message alone on
    standard error (not PowerShell's serialized error record) and exits 1.
    """
    return _encoded_powershell(
        "powershell",
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
        f"try {{ {body} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}",
    )


def windows_download_script(url: str, partial_path: str, timeout_seconds: int) -> str:
    """The PowerShell that streams ``url`` into a new file at ``partial_path``.

    .NET's HttpWebRequest, not Invoke-WebRequest: its ``-OutFile`` reads ``[``
    and ``]`` in a name as wildcards, and Windows PowerShell's progress bar
    slows a large download down. A redirect is not followed, and an HTTP
    error status fails the download, as with curl's ``-f``. ``CreateNew``
    refuses to write into a file that is already there.
    """
    milliseconds = int(timeout_seconds) * 1000
    return windows_script(
        "[Net.ServicePointManager]::SecurityProtocol = "
        "[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; "
        f"$request = [Net.HttpWebRequest]::Create({pwsh_literal(url)}); "
        "$request.AllowAutoRedirect = $false; "
        f"$request.Timeout = {milliseconds}; $request.ReadWriteTimeout = {milliseconds}; "
        "$response = $request.GetResponse(); "
        "try { "
        "if ([int]$response.StatusCode -ne 200) { "
        "throw ('the platform answered HTTP ' + [int]$response.StatusCode) }; "
        f"$out = [IO.File]::Open({pwsh_literal(partial_path)}, 'CreateNew', 'Write'); "
        "try { $response.GetResponseStream().CopyTo($out) } finally { $out.Dispose() } "
        "} finally { $response.Dispose() }"
    )


class _WindowsHost:
    """The commands a Windows host (WinRM) runs: PowerShell, encoded."""

    windows = True
    checksum_hint = "it needs PowerShell 4 or later (Get-FileHash), or turn Verify checksum off"

    def is_absolute(self, directory: str) -> bool:
        return _is_windows_absolute(directory)

    def join(self, directory: str, name: str) -> str:
        return f"{directory.rstrip('/').rstrip(chr(92))}\\{name}"

    def is_plain_name(self, name: str) -> bool:
        # Windows drops a trailing dot or space, so the file would get
        # another name than the one the step reports; a reserved device name
        # would send the download to the device.
        return (
            bool(name)
            and name not in (".", "..")
            and not name.endswith((".", " "))
            and not any(character in _WINDOWS_NAME_FORBIDDEN for character in name)
            and name.split(".", 1)[0].rstrip(" ").upper() not in _WINDOWS_RESERVED_NAMES
        )

    def is_directory(self, path: str) -> str:
        return windows_script(
            f"if (Test-Path -LiteralPath {pwsh_literal(path)} -PathType Container) "
            "{ exit 0 }; exit 1"
        )

    def download(self, url: str, partial_path: str, timeout_seconds: int) -> str:
        return windows_download_script(url, partial_path, timeout_seconds)

    def sha256(self, path: str) -> str:
        return windows_script(
            f"(Get-FileHash -LiteralPath {pwsh_literal(path)} -Algorithm SHA256).Hash.ToLower()"
        )

    def move(self, source: str, dest: str) -> str:
        # .NET, not Move-Item: given a directory of that name, Move-Item puts
        # the file inside it, and File.Move fails. Replace swaps an existing
        # file in one step; its "no backup" is [NullString]::Value, because
        # PowerShell hands $null to a .NET string as "", which it refuses.
        return windows_script(
            f"$source = {pwsh_literal(source)}; $dest = {pwsh_literal(dest)}; "
            "if (Test-Path -LiteralPath $dest -PathType Leaf) "
            "{ [IO.File]::Replace($source, $dest, [NullString]::Value) } "
            "else { [IO.File]::Move($source, $dest) }"
        )

    def is_file(self, path: str) -> str:
        return windows_script(
            f"if (Test-Path -LiteralPath {pwsh_literal(path)} -PathType Leaf) {{ exit 0 }}; exit 1"
        )

    def remove(self, path: str) -> str:
        # Asked first: a Remove-Item that finds nothing would end the script
        # with a failure, and a missing file is what cleanup wants.
        literal = pwsh_literal(path)
        return windows_script(
            f"if (Test-Path -LiteralPath {literal}) {{ Remove-Item -LiteralPath {literal} -Force }}"
        )


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0] if lines else ""


#: What the step puts in its output, for the flow editor's variable picker.
_OUTPUT_FIELDS = (
    OutputField("filename", "Name of the stored file", "string"),
    OutputField("file_id", "Id of the stored file", "string"),
    OutputField("dest_dir", "Directory the file went to on each host", "string"),
    OutputField("dest_filename", "File name on each host", "string"),
    OutputField("dest_path", "Full path of the file on each host", "string"),
    OutputField("size_bytes", "Size of the stored file in bytes", "int"),
    OutputField("sha256", "SHA-256 of the stored file", "string"),
    OutputField("md5", "MD5 of the stored file (null if not stored)", "string"),
    OutputField("sha512", "SHA-512 of the stored file (null if not stored)", "string"),
    OutputField("content_type", "Content type of the stored file", "string"),
    OutputField("metadata", "Attributes of the file (the older name of attributes)", "object"),
    OutputField("tags", "Key=value tags of the file", "object"),
    OutputField("attributes", "Attributes of the file", "object"),
    OutputField("transferred_count", "Hosts that completed the download", "int"),
    OutputField("repository", "Name of the file repository", "string"),
    OutputField("repository_id", "Id of the file repository", "string"),
    OutputField("path", "Path of the file in the repository (folder and name)", "string"),
    OutputField("folder", "Folder of the file (empty for the repository root)", "string"),
    OutputField(
        "file",
        "File reference to the same file, for another download step's File",
        "object",
    ),
    OutputField("verified", "Whether every host's copy passed the checksum check", "bool"),
)


class ShellFileDownloadHandler(BaseHandler):
    """Handler that has each Linux/Unix or Windows host download one file-repository file."""

    handler_id = "shell.file_download"
    supported_kinds = [StepKind.ACTION]
    display_name = "Download File to Host"
    description = (
        "Have each Linux/Unix or Windows host download a file-repository file "
        "through a short-lived link, and verify its checksum."
    )
    category = "Actions"
    targeting = HandlerTargeting(roles=True, ips=False)
    config_model = ShellFileDownloadConfig
    output_fields = _OUTPUT_FIELDS
    # "{{ inputs.package }}" reaches the handler as the file reference itself.
    native_config_keys = frozenset({"file"})
    default_config = {"dest_dir": "/var/tmp", "verify_checksum": True}
    # A large file over a slow link takes a while, and every host has its own
    # Transfer timeout within the step's.
    default_timeout_seconds = 7200

    async def execute(self, ctx: HandlerContext) -> HandlerResult:
        """Stage the configured file on every target host."""
        target_devices = ctx.get_target_devices()
        if not target_devices:
            return HandlerResult(
                success=False,
                error="No target devices configured",
                summary="Missing target device",
            )
        try:
            config = self.parse_config(ctx.config, ShellFileDownloadConfig)
        except InvalidConfigError as exc:
            return exc.result()

        file_ids = [item.strip() for item in config.file_ids if item.strip()]
        ref: FileRef | None = None
        file_id = ""
        if not _is_unset(config.file):
            if file_ids:
                return HandlerResult(
                    success=False,
                    error="Set either File or File by id (legacy), not both",
                    summary="Conflicting file settings",
                )
            try:
                ref = parse_file_ref(config.file)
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

        dest_dir = config.dest_dir.strip()
        dest_filename_config = config.dest_filename.strip()
        for label, value in (
            ("Destination Directory", dest_dir),
            ("Destination Filename", dest_filename_config),
        ):
            if _has_control_characters(value):
                return HandlerResult(
                    success=False,
                    error=f"{label} contains a line break or another control character",
                    summary="Invalid destination",
                )
        if not dest_dir.startswith("/") and not _is_windows_absolute(dest_dir):
            return HandlerResult(
                success=False,
                error=(
                    "Destination Directory must be an absolute path (starting with /, "
                    "or C:\\ on a Windows host)"
                ),
                summary="Invalid destination",
            )
        if dest_filename_config and not _is_plain_file_name(dest_filename_config):
            return HandlerResult(
                success=False,
                error=(
                    "Destination Filename must be a file name without a directory part "
                    "(no slash); put the directory in Destination Directory"
                ),
                summary="Invalid destination",
            )
        many = len(target_devices) > 1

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

            # The connection first, the link second: the link's time is then
            # not spent waiting for a host that is slow to answer.
            try:
                transport = await _open_shell(services, device, config.allow_legacy_ssh)
            except Exception as exc:  # noqa: BLE001 - one host's failure, reported
                return _fail(str(exc) or type(exc).__name__)

            host: _PosixHost | _WindowsHost = (
                _WindowsHost() if runs_on_windows(transport) else _PosixHost()
            )
            url = ""
            link_opened = False
            dest_path = ""
            #: The staging file, once the download may have made it.
            staged: str | None = None

            async def _discard() -> None:
                """Remove the staging file; never hides the failure that led here."""
                if staged is None:
                    return
                try:
                    await transport.run(host.remove(staged), timeout=_FINISH_TIMEOUT_SECONDS)
                except Exception:  # noqa: BLE001 - cleanup is best-effort
                    logger.debug("staging file cleanup failed", exc_info=True)

            try:
                if not host.is_absolute(dest_dir):
                    return _fail(
                        (
                            f"the host runs Windows, and {dest_dir} is not a Windows path: "
                            "set Destination Directory to one such as C:\\Windows\\Temp"
                        )
                        if host.windows
                        else f"{dest_dir} is a Windows path, and the host does not run Windows"
                    )
                if dest_filename_config and not host.is_plain_name(dest_filename_config):
                    return _fail(
                        f"{dest_filename_config} is not a file name Windows allows; "
                        "set another Destination Filename"
                    )
                if ref is None:
                    link = open_file_download(file_id, ttl_seconds=_LINK_TTL_SECONDS)
                else:
                    try:
                        link = open_file_download(
                            repository=ref.repository,
                            path=ref.path,
                            ttl_seconds=_LINK_TTL_SECONDS,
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
                            "the platform has no address hosts can reach it at; an "
                            "administrator sets HEGEMONY_API_EXTERNAL_URL"
                        )
                    dest_filename = dest_filename_config or download.filename
                    if _has_control_characters(dest_filename):
                        return _fail(
                            "the stored file's name contains a line break or another "
                            "control character; set Destination Filename"
                        )
                    if not host.is_plain_name(dest_filename):
                        return _fail(
                            "the stored file's name has a directory part"
                            + (" or a character Windows does not allow" if host.windows else "")
                            + "; set Destination Filename"
                        )
                    dest_path = host.join(dest_dir, dest_filename)
                    # mv would put the file inside a directory of that name and
                    # still succeed, so the step would report a file that is
                    # not there. Asked before anything is downloaded.
                    is_directory = await transport.run(
                        host.is_directory(dest_path), timeout=_FINISH_TIMEOUT_SECONDS
                    )
                    if is_directory.exit_code == 0:
                        return _fail(
                            f"{dest_path} is a directory on the host; set Destination "
                            "Filename, or name the directory in Destination Directory"
                        )
                    # A name of its own for every transfer: two runs staging the
                    # same file on one host then never write to, verify or
                    # remove each other's download.
                    staged = f"{dest_path}.{secrets.token_hex(4)}{_PARTIAL_SUFFIX}"
                    fetched = await transport.run(
                        host.download(url, staged, config.transfer_timeout_seconds),
                        timeout=config.transfer_timeout_seconds + _RUN_MARGIN_SECONDS,
                    )
                # The link is ended here: what follows needs the host only.
                if fetched.exit_code != 0:
                    await _discard()
                    detail = _without_link(_first_line(fetched.stderr or fetched.stdout), url)
                    what = "the download" if host.windows else "curl"
                    return _fail(
                        f"{what} exited {fetched.exit_code}" + (f" ({detail})" if detail else ""),
                        exit_code=fetched.exit_code,
                    )
                if config.verify_checksum:
                    summed = await transport.run(
                        host.sha256(staged), timeout=_FINISH_TIMEOUT_SECONDS
                    )
                    words = summed.stdout.split()
                    actual = words[0].lower() if summed.exit_code == 0 and words else ""
                    expected = str(download.sha256 or "").lower()
                    if not actual or actual != expected:
                        await _discard()
                        if not actual:
                            reason = _first_line(summed.stderr or summed.stdout)
                            return _fail(
                                "the checksum could not be computed on the host"
                                + (f" ({reason})" if reason else "")
                                + f"; {host.checksum_hint}"
                            )
                        return _fail(
                            "the downloaded file's SHA-256 does not match the stored file's",
                            expected_sha256=expected,
                            actual_sha256=actual,
                        )
                    outcome.verified = True
                moved = await transport.run(
                    host.move(staged, dest_path), timeout=_FINISH_TIMEOUT_SECONDS
                )
                if moved.exit_code != 0:
                    await _discard()
                    reason = _first_line(moved.stderr or moved.stdout)
                    return _fail(
                        "the downloaded file could not be moved into place"
                        + (f" ({reason})" if reason else "")
                    )
                # A directory that appeared under the name since the check above
                # takes the file inside it, and mv still succeeds. Asked again,
                # so that case is reported as the failure it is.
                in_place = await transport.run(
                    host.is_file(dest_path), timeout=_FINISH_TIMEOUT_SECONDS
                )
                if in_place.exit_code != 0:
                    return _fail(
                        f"{dest_path} is not a regular file after the move; a directory "
                        "of that name may have appeared during the download"
                    )
            except NotImplementedError as exc:
                await _discard()
                if not link_opened:
                    # The host platform has the service but does not implement
                    # it (the SDK's default).
                    return _fail(_NO_DOWNLOAD_LINKS)
                return _fail(_without_link(str(exc) or type(exc).__name__, url))
            except Exception as exc:  # noqa: BLE001 - one host's failure, reported
                # A command that raised (a timeout, a dropped session) may have
                # left the staging file: it is removed if the host still answers.
                await _discard()
                return _fail(_without_link(str(exc) or type(exc).__name__, url))
            finally:
                try:
                    await transport.close()
                except Exception:  # noqa: BLE001 - closing is best-effort
                    logger.debug("shell transport close failed", exc_info=True)

            outcome.transferred = True
            outcome.dest_path = dest_path
            text = f"Downloaded to {dest_path}" + (", SHA-256 verified" if outcome.verified else "")
            if not getattr(transport, "streams_exec_output", False):
                await ctx.emit_output(text + "\n", device=device, command="file download")
            outcome.evidence.append(
                {
                    "kind": "cli_output",
                    "name": artifact_name,
                    "device_id": device_id,
                    "content_text": text,
                    "content_json": {
                        "device_id": device_id,
                        "device_name": device_name,
                        **(outcome.file or {}),
                        "file": _file_ref_of(outcome.file) or (ref.as_dict() if ref else None),
                        "dest_dir": dest_dir,
                        "dest_filename": dest_filename,
                        "dest_path": dest_path,
                        "verified": outcome.verified,
                        "success": True,
                    },
                }
            )
            return outcome

        outcomes = await for_each_target_device(
            target_devices,
            _process_device,
            max_parallel=config.max_parallel_devices,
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
                f"the hosts did not all get the same file: {', '.join(got_ids)}; "
                "the file at that path changed during the step"
            )
        transferred_count = sum(1 for outcome in outcomes if outcome.transferred)
        file_info = next((outcome.file for outcome in outcomes if outcome.file), None) or {}
        filename = str(file_info.get("filename") or "")
        dest_name = dest_filename_config or filename
        # A host's own answer carries its path style (C:\\... on Windows);
        # without one, the directory's style decides.
        dest_path_out = next((o.dest_path for o in outcomes if o.dest_path), "")
        if not dest_path_out and dest_name:
            style = _PosixHost() if dest_dir.startswith("/") else _WindowsHost()
            dest_path_out = style.join(dest_dir, dest_name)

        if all_success:
            summary = f"{filename or 'File'} downloaded by {transferred_count} host(s)"
        else:
            summary = f"File download failed on some hosts: {'; '.join(errors)}"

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
                "dest_dir": dest_dir,
                "dest_filename": dest_name,
                "dest_path": dest_path_out,
                "size_bytes": file_info.get("size_bytes"),
                "sha256": file_info.get("sha256"),
                "md5": file_info.get("md5"),
                "verified": config.verify_checksum and all_success,
                "transferred_count": transferred_count,
                **_file_output(file_info, ref),
            },
        )
