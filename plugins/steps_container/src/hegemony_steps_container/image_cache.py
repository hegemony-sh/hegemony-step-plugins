# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Copies of pulled images in the platform registry (the "Cache image" option).

When the host serves an :class:`~hegemony_step_sdk.ImageCache`, a step whose
``cache_image`` option is on keeps a copy of the image it pulls in the
platform registry, under its organization's namespace, and later runs pull
that copy instead of going back to the image's own registry. The copy is
named after the upstream reference — ``<namespace>/<host>/<repository>`` —
and tagged twice: with the upstream tag, for people, and with
``sha256_<upstream digest>``, the key a later run looks up after asking
upstream which digest the tag points at today. A copy is usually a
single-platform image with a digest of its own, so the upstream digest can
only be found by that tag, never by ``@digest``. Any step of the
organization can push over either tag, so neither vouches for the copy: a
copy is used only once its configuration digest is shown to be the one the
upstream digest names (or its digest is the upstream digest itself), and
never in place of an upstream that cannot be asked.

This module holds the pure parts: reference parsing and copy naming, the
registry HTTP calls (one ``HEAD`` per manifest, with the anonymous, Basic and
Bearer-token flows registries use), and the plan the runner executes. The
docker calls — pulling, tagging, pushing — stay in :mod:`.run`, on the same
daemon environment as every other docker invocation.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TypeVar

import httpx

from hegemony_step_sdk import ImageCache

from .pull_progress import DOCKER_HUB_AUTH_KEYS, RegistryLogin, registry_login

DOCKER_HUB_HOST = "docker.io"
DOCKER_HUB_API_URL = "https://registry-1.docker.io"
_DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})

#: Every manifest kind a registry may answer with, so the digest covers the
#: same document the daemon resolves (an index for a multi-platform image).
MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)

_HTTP_TIMEOUT = httpx.Timeout(connect=5.0, read=20.0, write=10.0, pool=5.0)
_CHALLENGE_PARAM = re.compile(r'(\w+)="([^"]*)"')
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_T = TypeVar("_T")


class RegistryUnavailable(Exception):
    """The registry gave no usable answer: connection failure, timeout, 5xx."""


class RegistryDenied(Exception):
    """The registry refused the request after the login it was offered."""


@dataclass(frozen=True, slots=True)
class ImageReference:
    """An image reference split the way registries address it."""

    # ``docker.io`` for Docker Hub (whatever alias or no host the reference
    # used), otherwise the host as written, port included.
    host: str
    # Repository path inside the registry: ``library/alpine`` on Docker Hub
    # for a one-segment name, otherwise the path as written.
    repo: str
    tag: str | None
    digest: str | None

    @property
    def manifest_reference(self) -> str:
        """What to ask the upstream registry for: the digest when given, else the tag."""
        return self.digest or self.tag or "latest"


def parse_reference(image: str) -> ImageReference:
    """Split ``image`` into host, repository, tag and digest.

    Mirrors the docker CLI's normalization: no host means Docker Hub, a bare
    name on Docker Hub lives under ``library/``, a colon before the last slash
    is a registry port, and a digest wins over a tag when both are present
    (the tag is kept, for naming the copy).
    """
    name, _, digest = image.partition("@")
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        host, path = first, rest
    else:
        host, path = DOCKER_HUB_HOST, name
    if host in _DOCKER_HUB_ALIASES:
        host = DOCKER_HUB_HOST
    tag: str | None = None
    slash = path.rfind("/")
    colon = path.rfind(":")
    if colon > slash:
        path, tag = path[:colon], path[colon + 1 :]
    if host == DOCKER_HUB_HOST and "/" not in path:
        path = f"library/{path}"
    if not digest and tag is None:
        tag = "latest"
    return ImageReference(host=host, repo=path, tag=tag or None, digest=digest or None)


def pin_reference(image: str, digest: str) -> str:
    """``image`` with its tag replaced by ``digest``: what the pull asks for.

    ``alpine:3.20`` becomes ``alpine@sha256:…`` and ``host:5000/x:1`` keeps
    its port. Pulling that reference brings exactly the manifest the upstream
    check named, however the tag moves in between, so a copy filed under the
    digest holds the digest's content.
    """
    name, _, _ = image.partition("@")
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        name = name[:colon]
    return f"{name}@{digest}"


def cache_key_tag(digest: str) -> str:
    """The tag a copy carries for the upstream digest it was made from.

    ``sha256:<hex>`` becomes ``sha256_<hex>``: a tag may not contain a colon,
    and the hex alone is 64 characters, well inside the 128 a tag allows. An
    underscore, not a dash: ``sha256-<hex>`` is the shape the OCI distribution
    spec reserves for its referrers fallback tags (signatures, attestations),
    and a registry that honours it (zot does) keeps such a tag out of its tag
    index, its pull statistics and its retention, so the copy would be
    invisible and never expire.
    """
    algorithm, _, hexdigest = digest.partition(":")
    return f"{algorithm}_{hexdigest}"


@dataclass(frozen=True, slots=True)
class CachePlan:
    """Where a step's image may have a copy, and where its own copy goes."""

    requested: str
    reference: ImageReference
    registry: str
    # Repository of the copy this step writes (``orgs/acme/ghcr.io/x/tool``).
    write_repo: str
    # Repositories to look for a copy in, the writable one first.
    read_repos: tuple[str, ...]

    def copy_reference(self, repo: str, tag: str) -> str:
        """The pullable reference of a copy in ``repo`` under ``tag``."""
        return f"{self.registry}/{repo}:{tag}"


@dataclass(frozen=True, slots=True)
class AcquiredImage:
    """How the step's image got onto the sandbox daemon."""

    # The reference the container runs by: the requested one, or a copy's.
    served: str
    # ``upstream``: pulled from the image's own registry; ``cache``: a copy in
    # the platform registry; ``platform``: an image that lives in the platform
    # registry under its own name (a built image, or a copy named outright).
    source: str
    # True when this step saved a copy to the platform registry.
    cached: bool
    # The manifest digest the pull of ``served`` reported ("" when it reported
    # none): the content this step's own pull brought, which the container
    # then runs by.
    digest: str = ""
    # The image ID a cache check verified, when the pull reported no digest:
    # the container then runs by this ID, so a retag of the copy's tag after
    # the check cannot change what runs. "" otherwise.
    image_id: str = ""
    # What a cache check read of the copy at the reference it runs by: the
    # daemon's ID, the configuration digest and the platform. The step reuses
    # them instead of asking the daemon and the registry a second time. ""
    # when no check read them.
    checked_local_id: str = ""
    checked_config_id: str = ""
    checked_platform: str = ""


def plan_cache(image: str, cache: ImageCache) -> CachePlan | None:
    """How ``image`` maps onto ``cache``, or None when the cache does not apply.

    An image that already lives in the platform registry (its host is the
    cache's registry) is pulled as it is: a copy of a copy would add nothing,
    and ``tf.apply`` reaches its plan's image by exactly such a reference.
    The copy's repository is ``<namespace>/<host>/<repository>``, the host
    with any port written after an underscore.
    """
    reference = parse_reference(image)
    if reference.host == cache.registry:
        return None
    # The platform registry tells a copy's host segment from an organization's
    # own image names by its shape: a dot, or localhost. A registry named
    # without either (``myregistry:5000``) is pulled from and never cached,
    # since the registry would refuse the copy.
    label = reference.host.split(":", 1)[0]
    if "." not in label and label != "localhost":
        return None
    # A repository path component may not contain a colon, so a registry port
    # is written with an underscore (``registry.example.com_5000``).
    path = f"{reference.host.replace(':', '_')}/{reference.repo}"
    write_repo = f"{cache.namespace}/{path}"
    read_repos = (write_repo, *(f"{namespace}/{path}" for namespace in cache.read_namespaces))
    return CachePlan(
        requested=image,
        reference=reference,
        registry=cache.registry,
        write_repo=write_repo,
        read_repos=read_repos,
    )


def is_loopback_registry(host: str) -> bool:
    """Whether ``host`` (port allowed) is a registry on the loopback interface.

    Docker treats such a registry as insecure without configuration (its
    default insecure registry range is 127.0.0.0/8): it tries HTTPS and falls
    back to plain HTTP, and the step's own lookups must reach it the same way
    (:class:`RegistryClient`'s ``plain_http_fallback``). ``localhost`` counts,
    as the daemon resolves it to 127.0.0.1; so does ``[::1]``.
    """
    name = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
    if name.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def upstream_api_url(host: str) -> str:
    """Base URL of the registry API for ``host`` (Docker Hub has its own)."""
    if host == DOCKER_HUB_HOST:
        return DOCKER_HUB_API_URL
    return f"https://{host}"


def login_for(host: str, env: Mapping[str, str]) -> RegistryLogin | None:
    """The step's login for ``host`` from its Docker configuration, if any."""
    return registry_login(None if host == DOCKER_HUB_HOST else host, env)


class RegistryClient:
    """One registry's manifest lookups, with the auth flows registries use.

    ``trust_env`` is True for upstream registries, which a worker may only
    reach through its proxy settings, and False for the platform registry on
    the compose network, which a proxy must never intercept. With
    ``plain_http_fallback`` (a loopback registry, see
    :func:`is_loopback_registry`), an HTTPS base URL that cannot be connected
    to, TLS handshake included, is tried again over plain HTTP, as the daemon
    reaches such a registry; the client then stays on HTTP. Such a registry is
    also reached without a proxy, whatever ``trust_env`` says. ``transport`` is
    the test seam.
    """

    def __init__(
        self,
        base_url: str,
        login: RegistryLogin | None,
        *,
        trust_env: bool,
        transport: httpx.AsyncBaseTransport | None = None,
        plain_http_fallback: bool = False,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._login = login
        self._trust_env = trust_env
        self._transport = transport
        self._plain_http_fallback = plain_http_fallback

    def _client(self) -> httpx.AsyncClient:
        """An HTTP client for one lookup (see the class doc for the loopback case)."""
        # A loopback registry is reached directly, never through a proxy; a
        # token service it names elsewhere keeps the environment's settings.
        direct = (
            {f"all://{httpx.URL(self._base_url).netloc.decode()}": None}
            if self._plain_http_fallback
            else None
        )
        return httpx.AsyncClient(
            timeout=_HTTP_TIMEOUT,
            trust_env=self._trust_env,
            transport=self._transport,
            mounts=direct,
        )

    async def _with_fallback(self, call: Callable[[], Awaitable[_T]]) -> _T:
        """``call()``, once more over plain HTTP if HTTPS cannot connect (see class doc)."""
        try:
            return await call()
        except RegistryUnavailable as exc:
            if not (
                self._plain_http_fallback
                and self._base_url.startswith("https://")
                and isinstance(exc.__cause__, httpx.ConnectError)
            ):
                raise
        self._base_url = "http://" + self._base_url.removeprefix("https://")
        return await call()

    async def manifest_digest(self, repo: str, reference: str) -> str | None:
        """Digest of ``repo:reference`` as the registry serves it, None when absent.

        Answers with one ``HEAD`` (plus the token round trip a Bearer challenge
        asks for); Docker Hub does not count ``HEAD`` requests against its pull
        limits. A registry that omits ``Docker-Content-Digest`` on ``HEAD`` is
        asked with ``GET`` and the digest is computed over the body, which is
        how the digest is defined. Raises :class:`RegistryUnavailable` when the
        registry cannot be used and :class:`RegistryDenied` when it refuses
        the login it was offered.
        """
        return await self._with_fallback(lambda: self._manifest_digest(repo, reference))

    async def _manifest_digest(self, repo: str, reference: str) -> str | None:
        url = f"{self._base_url}/v2/{repo}/manifests/{reference}"
        headers = {"Accept": MANIFEST_ACCEPT}
        try:
            async with self._client() as client:
                response = await client.head(url, headers=headers)
                if response.status_code == 401:
                    authorization = await self._authorize(
                        client, response.headers.get("www-authenticate", ""), repo
                    )
                    if authorization is None:
                        raise RegistryDenied(f"{self._base_url} refused the login for {repo}")
                    headers["Authorization"] = authorization
                    response = await client.head(url, headers=headers)
                if response.status_code == 404:
                    return None
                if response.status_code in (401, 403):
                    raise RegistryDenied(f"{self._base_url} refused access to {repo}")
                if response.status_code != 200:
                    raise RegistryUnavailable(
                        f"{self._base_url} answered HTTP {response.status_code} for {repo}"
                    )
                digest = response.headers.get("docker-content-digest", "").strip()
                if _DIGEST.match(digest):
                    return digest
                response = await client.get(url, headers=headers)
                if response.status_code != 200:
                    raise RegistryUnavailable(
                        f"{self._base_url} answered HTTP {response.status_code} for {repo}"
                    )
                return "sha256:" + hashlib.sha256(response.content).hexdigest()
        except httpx.HTTPError as exc:
            raise RegistryUnavailable(f"{self._base_url}: {exc}"[:200]) from exc

    async def config_digest(self, repo: str, digest: str, platform: str) -> str | None:
        """The config digest of ``repo@digest`` for ``platform`` (``os/arch[/variant]``).

        This is what ``docker image inspect --format {{.Id}}`` reports for the
        image, whichever registry or manifest format serves it, so a copy can
        be checked against the image its digest names. ``digest`` may name an
        index (a multi-platform image): its entry for ``platform`` is read.
        Every manifest is checked against the digest it was asked by. None when
        the registry has no such manifest or the index has no entry for
        ``platform``. Raises :class:`RegistryUnavailable` when the registry
        cannot be used, or answers with content that does not match its digest,
        and :class:`RegistryDenied` when it refuses the login.
        """
        image = await self.platform_image(repo, digest, platform)
        return image[1] if image else None

    async def platform_image(self, repo: str, digest: str, platform: str) -> tuple[str, str] | None:
        """``repo@digest``'s image for ``platform``: its manifest digest and its config digest.

        The manifest digest is ``digest`` itself for a single-platform image,
        and the index entry for ``platform`` when ``digest`` names an index; a
        reference pinned to it names exactly the image whose configuration was
        read, whatever entry a client would pick from the index. Every
        manifest is checked against the digest it was asked by. None, and the
        errors raised, as for :meth:`config_digest`.
        """
        return await self._with_fallback(lambda: self._platform_image(repo, digest, platform))

    async def _platform_image(
        self, repo: str, digest: str, platform: str
    ) -> tuple[str, str] | None:
        headers: dict[str, str] = {"Accept": MANIFEST_ACCEPT}
        try:
            async with self._client() as client:
                manifest = await self._manifest(client, repo, digest, headers)
                if manifest is None:
                    return None
                if isinstance(manifest.get("manifests"), list):
                    entry = _platform_entry(manifest["manifests"], platform)
                    if entry is None:
                        return None
                    digest = entry
                    manifest = await self._manifest(client, repo, digest, headers)
                    if manifest is None:
                        return None
                config = manifest.get("config")
                found = config.get("digest") if isinstance(config, dict) else None
                if isinstance(found, str) and _DIGEST.match(found):
                    return digest, found
                return None
        except httpx.HTTPError as exc:
            raise RegistryUnavailable(f"{self._base_url}: {exc}"[:200]) from exc

    async def _manifest(
        self, client: httpx.AsyncClient, repo: str, digest: str, headers: dict[str, str]
    ) -> dict | None:
        """``repo@digest``'s manifest, its content checked against ``digest``; None when absent.

        Answering a Bearer challenge adds the token to ``headers``, so the next
        request of the same lookup reuses it.
        """
        url = f"{self._base_url}/v2/{repo}/manifests/{digest}"
        response = await client.get(url, headers=headers)
        if response.status_code == 401 and "Authorization" not in headers:
            authorization = await self._authorize(
                client, response.headers.get("www-authenticate", ""), repo
            )
            if authorization is None:
                raise RegistryDenied(f"{self._base_url} refused the login for {repo}")
            headers["Authorization"] = authorization
            response = await client.get(url, headers=headers)
        if response.status_code == 404:
            return None
        if response.status_code in (401, 403):
            raise RegistryDenied(f"{self._base_url} refused access to {repo}")
        if response.status_code != 200:
            raise RegistryUnavailable(
                f"{self._base_url} answered HTTP {response.status_code} for {repo}"
            )
        if "sha256:" + hashlib.sha256(response.content).hexdigest() != digest:
            raise RegistryUnavailable(
                f"{self._base_url} served content for {repo}@{digest} that does not match it"
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise RegistryUnavailable(f"{self._base_url} served an unreadable manifest") from exc
        return body if isinstance(body, dict) else None

    async def _authorize(self, client: httpx.AsyncClient, challenge: str, repo: str) -> str | None:
        """The ``Authorization`` value that answers ``challenge``, or None."""
        scheme, _, params_text = challenge.strip().partition(" ")
        params = dict(_CHALLENGE_PARAM.findall(params_text))
        scheme = scheme.lower()
        if scheme == "basic":
            return self._basic()
        if scheme != "bearer" or not params.get("realm"):
            return None
        query = {}
        if params.get("service"):
            query["service"] = params["service"]
        query["scope"] = params.get("scope") or f"repository:{repo}:pull"
        token_headers = {}
        basic = self._basic()
        if basic:
            token_headers["Authorization"] = basic
        response = await client.get(params["realm"], params=query, headers=token_headers)
        if response.status_code != 200:
            return None
        try:
            body = response.json()
        except ValueError:
            return None
        token = body.get("token") or body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            return None
        return f"Bearer {token}"

    def _basic(self) -> str | None:
        if self._login is None:
            return None
        raw = f"{self._login.username}:{self._login.password}".encode()
        return "Basic " + base64.b64encode(raw).decode("ascii")


# The variant an architecture means when none is named (containerd's platform
# normalisation).
_DEFAULT_VARIANTS = {"amd64": "v1", "arm64": "v8", "arm": "v7"}


def _platform_entry(entries: list, platform: str) -> str | None:
    """The digest of the index entry for ``platform`` (``os/arch[/variant]``), or None.

    Attestations and other entries without a real platform never match. A
    missing variant means the architecture's default, as containerd reads it
    (``v8`` for arm64, ``v7`` for arm): an arm64 image's configuration often
    names no variant while its index entry says ``v8``. Otherwise an entry
    without a variant matches a platform with one only when no entry names
    that variant. An index with more than one entry for the platform answers
    None: the daemon could run another entry than the one checked.

    32-bit ARM without a variant matches nothing: ``docker version`` reports
    no variant for an ARM sandbox, and v6 and v7 images differ, so assuming
    v7 could accept a v7 copy where a pull on a v6 daemon picks v6. A check
    that cannot tell is no verdict, and the copy is refused.
    """
    os_name, _, rest = platform.partition("/")
    arch, _, variant = rest.partition("/")
    if arch == "arm" and not variant:
        return None
    default = _DEFAULT_VARIANTS.get(arch, "")
    wanted = variant or default
    exact: list[str] = []
    loose: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("digest"), str):
            continue
        spec = entry.get("platform")
        if not isinstance(spec, dict):
            continue
        if spec.get("os") != os_name or spec.get("architecture") != arch:
            continue
        if not _DIGEST.match(entry["digest"]):
            continue
        if (spec.get("variant") or default) == wanted:
            exact.append(entry["digest"])
        elif not spec.get("variant"):
            loose.append(entry["digest"])
    # More than one entry for the platform (amd64/v1 and plain amd64 are one
    # platform to containerd): which one the daemon runs is not known, so the
    # entry checked might not be the one that runs. No verdict.
    if exact:
        return exact[0] if len(exact) == 1 else None
    return loose[0] if len(loose) == 1 else None


__all__ = [
    "DOCKER_HUB_AUTH_KEYS",
    "AcquiredImage",
    "CachePlan",
    "ImageReference",
    "RegistryClient",
    "RegistryDenied",
    "RegistryUnavailable",
    "cache_key_tag",
    "is_loopback_registry",
    "login_for",
    "parse_reference",
    "plan_cache",
    "upstream_api_url",
]
