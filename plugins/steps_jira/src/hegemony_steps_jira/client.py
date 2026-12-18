# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What every Jira step (and the Jira approval provider) shares.

A call is sent by ``http.request``'s own client (:meth:`HttpRequestHandler.send`),
as the NetBox steps do, so every safeguard of that step applies to Jira too:
the flow's egress policy on every request, the refused destinations
(loopback, link-local, metadata), no credentials over plain HTTP unless
allowed, the organization's trusted CAs, response size caps, and credentials
scrubbed from everything the step reports. This module adds what is Jira's
own: the REST API v3 paths, HTTP Basic (account email and API token) or a
bearer token, retries of reads while Jira is busy, and error messages taken
from Jira's answer (``errorMessages`` and ``errors``).
"""

from __future__ import annotations

import asyncio
import base64
import email.utils
import json
import math
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import quote, urlencode

import httpx
from pydantic import BaseModel, ConfigDict, Field

from hegemony_step_sdk import HandlerResult, HandlerServices
from hegemony_steps_http.request import (
    HANDLER_ID as HTTP_HANDLER_ID,
    HttpRequestConfig,
    HttpRequestHandler,
    parse_status_spec,
    status_matches,
)
from hegemony_steps_http.security import (
    MIN_SCRUB_LENGTH,
    Scrubber,
    is_bare_secret_ref,
    is_templated,
    resolve_secret_text,
)

MIB = 1024 * 1024
Method = Literal["GET", "POST", "PUT"]
#: The REST API every call uses.
API_ROOT = "rest/api/3/"
#: Largest response a call reads, in bytes.
MAX_RESPONSE_BYTES = 8 * MIB
#: The longest time limit a single request may have.
MAX_REQUEST_TIMEOUT_SECONDS = 120
#: Tries of a read while Jira is busy or unreachable, after the first.
READ_RETRIES = 2
#: Longest wait before a retry, whatever Retry-After asks for.
MAX_RETRY_WAIT_SECONDS = 30
#: A retry wait Jira did not set: back off 1, 2, 4… seconds instead.
_BACKOFF = -1.0
#: Largest value a step puts in its output, in bytes of compact JSON.
MAX_OUTPUT_DATA_BYTES = 64 * 1024
#: Characters of a Jira error message kept in the step's error.
MAX_ERROR_CHARS = 600
#: Requests listed in the step's ``jira`` evidence record; the rest are counted.
MAX_LOGGED_REQUESTS = 200
#: Failed requests whose full evidence the step keeps (the latest ones); the
#: rest are counted. A long ``jira.issue.wait`` may fail thousands of polls.
MAX_FAILURE_EVIDENCE = 5
#: Statuses a read is retried on: Jira is rate limiting or busy.
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
#: Answers no repeat can change: bad request, no access, no such issue.
PERMANENT_STATUSES = frozenset({400, 401, 403, 404, 405, 410})
#: An issue key (``HAPPR-12``) or an issue's numeric id.
ISSUE_KEY_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_]*-[1-9][0-9]{0,17}|[1-9][0-9]{0,17})$")
#: A project key (``HAPPR``).
PROJECT_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,254}$")
_HTTP_CONFIG_ERROR = f"Invalid {HTTP_HANDLER_ID} config: "
_HTTP_FIELDS = {"auth_secret": "api_token", "auth_username": "username"}
_PEM_CERTIFICATE = "-----BEGIN CERTIFICATE-----"


class JiraConnection(BaseModel):
    """The connection settings every Jira step and the approval provider have."""

    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    url: str = Field(
        min_length=1,
        title="Jira URL",
        description=(
            "Address of the Jira site, such as https://acme.atlassian.net, without "
            "/rest/api. Issue links in the output are built from it. May use templates "
            "such as {{ vars.JIRA.url }}."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "https://acme.atlassian.net",
            "x_col_span": 2,
        },
    )
    auth_type: Literal["basic", "bearer"] = Field(
        default="basic",
        title="Authentication",
        description=(
            "How the step signs in. Basic, the default, is Jira Cloud's: the account's "
            "email as Username and an API token. Bearer sends the token as "
            "Authorization: Bearer, for a Jira personal access token."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_option_labels": {
                "basic": "Basic (email and API token)",
                "bearer": "Bearer (personal access token)",
            },
        },
    )
    username: str = Field(
        default="",
        title="Username",
        description=(
            "For Basic: the Jira account's email address (Jira Cloud) or username. "
            "May use templates."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "automation@example.com",
            "x_show_when": {"field": "auth_type", "value": "basic"},
        },
    )
    api_token: str = Field(
        min_length=1,
        title="API Token",
        description=(
            "The API token (Basic) or personal access token (Bearer): a secret reference "
            "such as vault://orgs/acme/secrets/jira/token, a {{ secret('...') }} "
            "template, or literal text. A value resolved from a reference is redacted "
            "from the run's logs; literal text is not, so prefer a reference. Give the "
            "account only the Jira permissions the flow needs."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "vault://orgs/acme/secrets/jira/token",
            "x_col_span": 2,
        },
    )
    allow_insecure_auth: bool = Field(
        default=False,
        title="Allow token over HTTP",
        description=(
            "Send the token to a plain http:// Jira URL. Off by default, because over "
            "HTTP the token travels unencrypted; turn on only for an internal Jira that "
            "offers no HTTPS."
        ),
        json_schema_extra={"x_advanced": True},
    )
    verify_tls: bool = Field(
        default=True,
        title="Verify TLS certificate",
        description=(
            "Validate Jira's certificate on HTTPS. Turn off only for a test Jira with a "
            "self-signed certificate, and prefer CA Bundle. On by default."
        ),
        json_schema_extra={"x_advanced": True},
    )
    ca_bundle: str = Field(
        default="",
        title="CA Bundle",
        description=(
            "PEM certificates to trust for Jira instead of the public certificate "
            "authorities and the organization's trusted CAs: the PEM text, a secret "
            "reference, or a {{ secret('...') }} template. Empty trusts the public "
            "authorities plus the organization's trusted CAs (Settings, Trusted CAs). "
            "Ignored when Verify TLS certificate is off."
        ),
        json_schema_extra={
            "x_empty_text": "Public CAs and the organization's",
            "x_placeholder": "-----BEGIN CERTIFICATE-----",
            "x_show_when": {"field": "verify_tls", "value": True},
            "x_rows": 4,
            "x_col_span": 2,
            "x_advanced": True,
        },
    )
    request_timeout_seconds: int = Field(
        default=30,
        ge=1,
        le=MAX_REQUEST_TIMEOUT_SECONDS,
        title="Request Timeout (sec)",
        description=(
            "Time limit for each request to Jira, in seconds: connecting, sending and "
            "reading the whole response. Each retry gets its own. Defaults to 30; 1 to 120."
        ),
        json_schema_extra={"x_group": "Timing", "x_advanced": True},
    )


#: Config keys that hold secrets: they reach the handler as written.
SECRET_KEYS = frozenset({"api_token", "ca_bundle"})


def connection_errors(config: JiraConnection, *, allow_templates: bool) -> list[str]:
    """Errors in the connection settings a schema cannot express (empty when valid)."""
    errors: list[str] = []

    def unchecked(value: str) -> bool:
        return allow_templates and is_templated(value)

    url = config.url.strip()
    if not unchecked(url):
        error = _base_url_error(url)
        if error:
            errors.append(error)
        elif url.lower().startswith("http://") and not config.allow_insecure_auth:
            errors.append(
                "the token needs an https:// Jira URL: over http:// it travels unencrypted "
                "(turn on 'allow_insecure_auth' for an internal Jira without HTTPS)"
            )
    if not config.api_token.strip():
        errors.append("'api_token' is required")
    username = config.username.strip()
    if config.auth_type == "basic":
        if not username:
            errors.append("'username' is required for basic authentication (the account email)")
        elif not unchecked(username) and ":" in username:
            errors.append("'username' must not contain a colon")
    ca_bundle = config.ca_bundle.strip()
    if (
        config.verify_tls
        and ca_bundle
        and not is_templated(ca_bundle)
        and not is_bare_secret_ref(ca_bundle)
        and _PEM_CERTIFICATE not in ca_bundle
    ):
        errors.append(
            "'ca_bundle' must hold PEM certificates (-----BEGIN CERTIFICATE-----), a secret "
            "reference, or a {{ secret('...') }} template"
        )
    return errors


def _base_url_error(url: str) -> str | None:
    """Why ``url`` is not a Jira site URL, or None."""
    if not url:
        return "'url' is required"
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError) as exc:
        return f"'url' is not a valid URL: {exc}"
    if parsed.scheme not in {"http", "https"}:
        return "'url' must start with http:// or https://"
    if not parsed.host:
        return "'url' has no host"
    if parsed.userinfo:
        return "'url' must not carry credentials (user:password@); use Username and API Token"
    if parsed.query or parsed.fragment:
        return "'url' is Jira's address alone, without a query or fragment"
    if "/rest/" in parsed.path.rstrip("/") + "/":
        return "'url' is Jira's address without /rest/api, such as https://acme.atlassian.net"
    return None


def issue_key_error(field_name: str, value: str, *, allow_templates: bool) -> str | None:
    """Why ``value`` is not an issue key such as HAPPR-12, or None."""
    text = value.strip()
    if not text:
        return f"'{field_name}' is required"
    if allow_templates and is_templated(text):
        return None
    if not ISSUE_KEY_RE.match(text):
        return f"'{field_name}' must be an issue key such as HAPPR-12 (or an issue's numeric id)"
    return None


def status_names_errors(field_name: str, values: list[str]) -> list[str]:
    """Errors in a list of status names (each non-empty)."""
    return [
        f"'{field_name}' item {index} is empty"
        for index, value in enumerate(values, 1)
        if not value.strip()
    ]


def fold(value: Any) -> str:
    """A status or transition name for comparing: case and surrounding space ignored."""
    return str(value or "").strip().casefold()


def json_size(value: Any) -> int:
    """Bytes of ``value`` as compact UTF-8 JSON."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return len(text.encode("utf-8", errors="surrogatepass"))


def fits_output(value: Any) -> bool:
    """Whether ``value`` is small enough for a step's output."""
    return json_size(value) <= MAX_OUTPUT_DATA_BYTES


def parse_jira_time(value: Any) -> datetime | None:
    """A Jira timestamp (``2026-12-11T03:26:03.600+0100``) as an aware datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    for parse in (
        datetime.fromisoformat,
        lambda t: datetime.strptime(t, "%Y-%m-%dT%H:%M:%S.%f%z"),
        lambda t: datetime.strptime(t, "%Y-%m-%dT%H:%M:%S%z"),
    ):
        try:
            parsed = parse(text)
        except ValueError:
            continue
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


@dataclass
class Reply:
    """What Jira answered one call."""

    #: HTTP status of the last response; None when no response came.
    status: int | None
    #: The parsed JSON of the response.
    data: Any = None
    #: Why the call failed (transport, refusal, unexpected status), or None.
    error: str | None = None
    #: The failure may pass by itself (rate limit, Jira busy, network): try again later.
    transient: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def permanent(self) -> bool:
        """A failure that checking again cannot fix (no access, no such issue, bad config)."""
        return not self.ok and not self.transient


@dataclass
class _Totals:
    requests: int = 0
    elapsed_ms: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)
    unlogged: int = 0
    #: Evidence of each failed request kept, one list per request (the latest).
    failures: list[list[dict[str, Any]]] = field(default_factory=list)
    failures_dropped: int = 0

    def keep_failure(self, evidence: list[dict[str, Any]]) -> None:
        """Keep a failed request's evidence, dropping the oldest past the cap."""
        self.failures.append(list(evidence))
        if len(self.failures) > MAX_FAILURE_EVIDENCE:
            self.failures.pop(0)
            self.failures_dropped += 1


class JiraClient:
    """Calls Jira's REST API for one step, with the step's connection settings."""

    def __init__(
        self,
        handler_id: str,
        connection: JiraConnection,
        services: HandlerServices,
        *,
        retries: int = READ_RETRIES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.handler_id = handler_id
        self.connection = connection
        self.services = services
        self.retries = retries
        self._http = HttpRequestHandler(transport=transport)
        self._token = ""
        self.scrub = Scrubber()
        self.totals = _Totals()

    @property
    def site(self) -> str:
        """The Jira site URL without a trailing slash."""
        return self.connection.url.strip().rstrip("/")

    def browse_url(self, key: str) -> str:
        """The link that opens issue ``key`` in Jira's UI."""
        return f"{self.site}/browse/{quote(key, safe='')}"

    async def prepare(self) -> None:
        """Resolve the token (a reference, a template or literal text). Raises ``ValueError``."""
        token = await resolve_secret_text(
            self.services,
            self.connection.api_token,
            field="api_token",
            source=f"{self.handler_id}.api_token",
        )
        token = token.strip()
        if len(token) < MIN_SCRUB_LENGTH:
            raise ValueError("api_token resolved to a value too short to be a Jira token")
        if is_bare_secret_ref(token) or is_templated(token):
            # http.request would read it as a reference again; a Jira token never looks so.
            raise ValueError("api_token resolved to text that is not a Jira token")
        self._token = token
        secrets = [token, f"Bearer {token}"]
        if self.connection.auth_type == "basic":
            basic = base64.b64encode(f"{self.connection.username.strip()}:{token}".encode())
            secrets += [basic.decode(), f"Basic {basic.decode()}"]
        self.scrub = Scrubber(secrets)

    def url(self, path: str, query: dict[str, Any] | None = None) -> str:
        """The URL of ``path`` (relative to ``/rest/api/3/``) with ``query``."""
        url = f"{self.site}/{API_ROOT}{path}"
        if query:
            url += "?" + urlencode(query, doseq=True)
        return url

    async def call(
        self,
        method: Method,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: Any = None,
        expected_status: str = "200-299",
        retry: bool | None = None,
    ) -> Reply:
        """One request to Jira; a read is retried while Jira is busy.

        ``retry`` defaults to retrying GET only: a write that may have reached
        Jira is never sent twice. A search (a POST that only reads) passes
        ``retry=True``.
        """
        retry = method == "GET" if retry is None else retry
        attempts = 1 + (self.retries if retry else 0)
        reply = Reply(status=None)
        for attempt in range(1, attempts + 1):
            reply, wait = await self._once(method, path, query, body, expected_status)
            if attempt == attempts or wait is None:
                break
            await asyncio.sleep(wait if wait >= 0 else min(2 ** (attempt - 1), 8))
        return reply

    async def _once(
        self,
        method: Method,
        path: str,
        query: dict[str, Any] | None,
        body: Any,
        expected_status: str,
    ) -> tuple[Reply, float | None]:
        """Send one request; also how long to wait before a retry (None: do not retry)."""
        basic = self.connection.auth_type == "basic"
        config = HttpRequestConfig(
            url=self.url(path, query),
            method=method,
            headers={"Accept": "application/json"},
            json_body=body,
            auth_type="basic" if basic else "bearer",
            auth_username=self.connection.username.strip() if basic else "",
            auth_secret=self._token,
            allow_insecure_auth=self.connection.allow_insecure_auth,
            # The status is judged here, from Jira's answer.
            expected_status="100-599",
            request_timeout_seconds=self.connection.request_timeout_seconds,
            verify_tls=self.connection.verify_tls,
            ca_bundle=self.connection.ca_bundle,
            max_response_bytes=MAX_RESPONSE_BYTES,
        )
        started = time.perf_counter()
        response = await self._http.send(self.services, config)
        self.totals.elapsed_ms += round((time.perf_counter() - started) * 1000)
        result = response.result
        self.totals.requests += self._log(result.evidence)
        output = result.output or {}
        status = output.get("status")
        if not result.success:
            self.totals.keep_failure(result.evidence)
            error = self._http_error(result.error or "the request failed")
            transient = bool(response.transient)
            return (
                Reply(status=status, error=error, transient=transient),
                (_BACKOFF if transient else None),
            )
        data = self.scrub.tree(response.data)
        if status is not None and status_matches(status, parse_status_spec(expected_status)):
            return Reply(status=status, data=data), None
        self.totals.keep_failure(result.evidence)
        headers = output.get("headers") or {}
        transient = status is not None and (status in RETRY_STATUSES or status >= 500)
        reply = Reply(
            status=status,
            data=data,
            error=self.scrub.text(jira_error(status, data, str(output.get("body") or ""))),
            transient=transient,
        )
        if status in RETRY_STATUSES:
            return reply, _retry_after(headers)
        return reply, None

    def _log(self, evidence: list[dict[str, Any]]) -> int:
        sent = 0
        for record in evidence:
            if record.get("name") != "http_request":
                continue
            content = record.get("content_json")
            requests = content.get("requests") if isinstance(content, dict) else None
            for exchange in requests if isinstance(requests, list) else []:
                sent += 1
                if len(self.totals.log) < MAX_LOGGED_REQUESTS:
                    self.totals.log.append(exchange)
                else:
                    self.totals.unlogged += 1
        return sent

    def _http_error(self, error: str) -> str:
        """``error`` scrubbed; a refused http.request config named by the Jira settings."""
        error = self.scrub.text(error)
        if not error.startswith(_HTTP_CONFIG_ERROR):
            return error
        detail = error[len(_HTTP_CONFIG_ERROR) :]
        for http_field, jira_field in _HTTP_FIELDS.items():
            detail = detail.replace(http_field, jira_field)
        return f"Invalid {self.handler_id} config: {detail}"

    async def get_issue(
        self, key: str, *, fields: list[str], expand: str = "", retry: bool | None = None
    ) -> Reply:
        """``GET /issue/{key}`` with ``fields`` (and ``expand``)."""
        query: dict[str, Any] = {"fields": ",".join(fields)}
        if expand:
            query["expand"] = expand
        return await self.call(
            "GET", f"issue/{quote(key, safe='')}", query=query, expected_status="200", retry=retry
        )

    def result(
        self,
        *,
        success: bool,
        summary: str,
        output: dict[str, Any],
        error: str | None = None,
        metrics: dict[str, Any] | None = None,
        record: dict[str, Any] | None = None,
    ) -> HandlerResult:
        """The step's result, with the requests' evidence and every credential scrubbed."""
        evidence: list[dict[str, Any]] = []
        for failure in self.totals.failures:
            evidence.extend(failure)
        content: dict[str, Any] = {**(record or {}), "requests": list(self.totals.log)}
        if self.totals.unlogged:
            content["requests_not_listed"] = self.totals.unlogged
        if self.totals.failures_dropped:
            content["failed_requests_evidence_dropped"] = self.totals.failures_dropped
        evidence.append({"kind": "transport_meta", "name": "jira", "content_json": content})
        all_metrics = {
            "requests": self.totals.requests,
            "elapsed_ms": self.totals.elapsed_ms,
            **(metrics or {}),
        }
        return HandlerResult(
            success=success,
            summary=self.scrub.text(summary),
            metrics=self.scrub.tree(all_metrics),
            evidence=self.scrub.tree(evidence),
            error=self.scrub.text(error) if error else None,
            output=self.scrub.tree(output),
        )


def _retry_after(headers: dict[str, str]) -> float:
    """Seconds a Retry-After header asks to wait, capped (``_BACKOFF``: none given)."""
    value = next((v for k, v in headers.items() if k.lower() == "retry-after"), "").strip()
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return _BACKOFF
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = when.timestamp() - time.time()
    if not math.isfinite(seconds):
        return _BACKOFF
    return min(max(seconds, 0.0), MAX_RETRY_WAIT_SECONDS)


def _detail(data: Any, body: str) -> str:
    """Jira's own explanation: ``errorMessages`` and the field ``errors``, as one line."""
    parts: list[str] = []
    if isinstance(data, dict):
        messages = data.get("errorMessages")
        if isinstance(messages, list):
            parts += [str(m) for m in messages if m]
        errors = data.get("errors")
        if isinstance(errors, dict):
            parts += [f"{name}: {message}" for name, message in errors.items() if message]
        if not parts and isinstance(data.get("message"), str):
            parts.append(data["message"])
    detail = "; ".join(parts) or " ".join(body.split())[:300] or "no details"
    if len(detail) > MAX_ERROR_CHARS:
        detail = detail[: MAX_ERROR_CHARS - 1] + "…"
    return detail


def jira_error(status: int | None, data: Any, body: str) -> str:
    """A step error from Jira's answer to a request it did not carry out."""
    if status is not None and 300 <= status < 400:
        return (
            f"Jira answered with a redirect (HTTP {status}), which the step does not follow: "
            "set Jira URL to the address Jira serves its API at"
        )
    detail = _detail(data, body)
    if status == 401:
        return (
            f"Jira did not accept the credentials (HTTP 401): {detail}. Check Username, "
            "API Token and Authentication"
        )
    if status == 403:
        return f"the Jira account may not do this (HTTP 403): {detail}"
    if status == 404:
        return f"Jira has no such issue, or the account cannot see it (HTTP 404): {detail}"
    if status == 429:
        return f"Jira is rate limiting the requests (HTTP 429): {detail}"
    return f"Jira refused the request (HTTP {status}): {detail}"


def as_dict(value: Any) -> dict[str, Any]:
    """``value`` when it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def status_of(issue: Any) -> tuple[str, str]:
    """An issue's status name and status category key (``new``, ``indeterminate``, ``done``)."""
    fields = issue.get("fields") if isinstance(issue, dict) else None
    status = fields.get("status") if isinstance(fields, dict) else None
    if not isinstance(status, dict):
        return "", ""
    category = status.get("statusCategory")
    category_key = category.get("key") if isinstance(category, dict) else ""
    return str(status.get("name") or ""), str(category_key or "")


__all__ = [
    "ISSUE_KEY_RE",
    "MAX_OUTPUT_DATA_BYTES",
    "MAX_REQUEST_TIMEOUT_SECONDS",
    "PERMANENT_STATUSES",
    "PROJECT_KEY_RE",
    "as_dict",
    "SECRET_KEYS",
    "JiraClient",
    "JiraConnection",
    "Reply",
    "connection_errors",
    "fits_output",
    "fold",
    "issue_key_error",
    "jira_error",
    "parse_jira_time",
    "status_names_errors",
    "status_of",
]
