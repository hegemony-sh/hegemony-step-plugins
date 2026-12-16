# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Public SDK for Hegemony step-handler plugins.

Dependency-light (pydantic only). Out-of-tree plugin wheels depend on this package
and never import Hegemony app internals. A plugin exposes a ``register(registry)``
callable under the ``hegemony.step_handlers`` entry-point group and registers
:class:`BaseHandler` subclasses; handlers reach every platform facility through
``ctx.services`` (:class:`HandlerServices`).
"""

from __future__ import annotations

from . import run_access
from ._version import SDK_ABI_VERSION, __version__
from .approvals import (
    APPROVAL_PROVIDER_ENTRY_POINT_GROUP,
    ApprovalCheckError,
    ApprovalProviderRegistry,
    ApprovalVerdict,
    ApprovalVerdictState,
    BaseApprovalProvider,
    ExternalApprovalRef,
    load_approval_providers,
    reset_loaded_approval_providers,
)
from .concurrency import (
    MAX_PARALLEL_DEVICES_LIMIT,
    for_each_target_device,
    max_parallel_from_config,
)
from .contract import (
    DEFAULT_DEVICE_PLATFORM,
    DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS,
    MAX_CHAIN_OUTPUT_CHARS,
    OUTPUT_EVENT_CHUNK_CHARS,
    OUTPUT_EVENT_MAX_CHARS,
    OUTPUT_MILESTONE,
    OUTPUT_TRUNCATION_NOTICE,
    BaseHandler,
    HandlerContext,
    HandlerResult,
    HandlerTargeting,
    InvalidConfigError,
    OutputField,
    command_label,
    resolve_target_devices_for_roles,
)
from .enums import StepKind
from .file_refs import FileRef, parse_file_ref
from .probes import (
    PROBE_ENTRY_POINT_GROUP,
    BaseProbe,
    ProbeRegistry,
    ProbeResult,
)
from .registry import StepHandlerRegistry
from .run_access import PlatformRequestError
from .services import (
    BUILD_NETWORK_DEFAULT,
    BUILD_NETWORK_NONE,
    DEFAULT_NETCONF_PORT,
    NAPALM_GETTERS,
    CommandResult,
    ContainerRuntime,
    FileDownload,
    HandlerServices,
    ImageBuild,
    ImageCache,
    NapalmSession,
    NetconfChannel,
    SecretWriteResult,
    ShellResult,
    ShellTransport,
    SourceLink,
    SourceLinks,
    StateBackendAccess,
    Transport,
)
from .sources import (
    DELIVERY_COPY,
    DELIVERY_LINK,
    FILE_SOURCE_KIND,
    GIT_SOURCE_KIND,
    LINKS_FILE,
    SOURCES_ROOT,
    GitSource,
    LinkedSources,
    SourceError,
    StagedSource,
    open_source_links,
    parse_sources,
    remove_staging,
    resolve_under_sources,
    stage_sources,
)
from .transports import (
    DEFAULT_DEVICE_MGMT_PORT,
    TRANSPORT_ENTRY_POINT_GROUP,
    ConnectionCancellationRegistry,
    DeviceConnectionSpec,
    DeviceCredentials,
    HostKeyRejectedError,
    HostKeyVerifier,
    JumpHostSpec,
    SshAlgorithmRecorder,
    SshAlgorithms,
    TransportOutputSink,
    TransportRegistry,
)

#: The entry-point group out-of-tree step-handler plugins register under.
STEP_HANDLER_ENTRY_POINT_GROUP = "hegemony.step_handlers"

__all__ = [
    "DELIVERY_COPY",
    "DELIVERY_LINK",
    "FILE_SOURCE_KIND",
    "GIT_SOURCE_KIND",
    "LINKS_FILE",
    "SOURCES_ROOT",
    "GitSource",
    "LinkedSources",
    "SourceError",
    "StagedSource",
    "open_source_links",
    "parse_sources",
    "remove_staging",
    "resolve_under_sources",
    "stage_sources",
    "load_approval_providers",
    "reset_loaded_approval_providers",
    "APPROVAL_PROVIDER_ENTRY_POINT_GROUP",
    "ApprovalCheckError",
    "ApprovalProviderRegistry",
    "ApprovalVerdict",
    "ApprovalVerdictState",
    "BaseApprovalProvider",
    "ExternalApprovalRef",
    "BUILD_NETWORK_DEFAULT",
    "BUILD_NETWORK_NONE",
    "DEFAULT_DEVICE_MGMT_PORT",
    "DEFAULT_DEVICE_PLATFORM",
    "DEFAULT_RUN_TIMEOUT_MARGIN_SECONDS",
    "MAX_CHAIN_OUTPUT_CHARS",
    "DEFAULT_NETCONF_PORT",
    "MAX_PARALLEL_DEVICES_LIMIT",
    "NAPALM_GETTERS",
    "OUTPUT_EVENT_CHUNK_CHARS",
    "OUTPUT_EVENT_MAX_CHARS",
    "OUTPUT_MILESTONE",
    "OUTPUT_TRUNCATION_NOTICE",
    "PlatformRequestError",
    "PROBE_ENTRY_POINT_GROUP",
    "SDK_ABI_VERSION",
    "STEP_HANDLER_ENTRY_POINT_GROUP",
    "TRANSPORT_ENTRY_POINT_GROUP",
    "BaseHandler",
    "command_label",
    "BaseProbe",
    "CommandResult",
    "ConnectionCancellationRegistry",
    "ContainerRuntime",
    "ImageBuild",
    "ImageCache",
    "NapalmSession",
    "NetconfChannel",
    "DeviceConnectionSpec",
    "DeviceCredentials",
    "FileDownload",
    "FileRef",
    "HandlerContext",
    "HandlerResult",
    "HandlerServices",
    "HandlerTargeting",
    "OutputField",
    "HostKeyRejectedError",
    "HostKeyVerifier",
    "InvalidConfigError",
    "JumpHostSpec",
    "ProbeRegistry",
    "ProbeResult",
    "SecretWriteResult",
    "ShellResult",
    "SshAlgorithmRecorder",
    "SshAlgorithms",
    "ShellTransport",
    "SourceLink",
    "SourceLinks",
    "StateBackendAccess",
    "StepHandlerRegistry",
    "StepKind",
    "Transport",
    "TransportOutputSink",
    "TransportRegistry",
    "__version__",
    "for_each_target_device",
    "max_parallel_from_config",
    "parse_file_ref",
    "resolve_target_devices_for_roles",
    "run_access",
]
