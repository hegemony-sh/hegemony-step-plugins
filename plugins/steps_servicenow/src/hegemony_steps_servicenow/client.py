# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What every ServiceNow step (and the ServiceNow approval provider) shares.

A call is sent by ``http.request``'s own client (:meth:`HttpRequestHandler.send`),
as the NetBox and Jira steps do, so every safeguard of that step applies to
ServiceNow too: the flow's egress policy on every request, the refused
destinations (loopback, link-local, metadata), no credentials over plain HTTP
unless allowed, the organization's trusted CAs, response size caps, and
credentials scrubbed from everything the step reports. This module adds what
is ServiceNow's own: the Table API paths (``/api/now/table/...``), HTTP Basic
(user name and password) or an OAuth bearer token, retries of reads while the
instance is busy, error messages taken from ServiceNow's answer
(``error.message`` and ``error.detail``), and identifiers kept out of the
encoded queries (``sysparm_query``) they are put in.

ServiceNow answers a query on a field it does not know, or may not read, with
every record instead of none. So a record found by a query is always checked
against what was asked for before it is used.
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
Method = Literal["GET", "POST", "PATCH"]
#: The Table API every call uses.
API_ROOT = "api/now/table/"
#: The table of change requests.
CHANGE_TABLE = "change_request"
#: The table of approvals, one row per approver of a record.
APPROVER_TABLE = "sysapproval_approver"
#: Largest response a call reads, in bytes.
MAX_RESPONSE_BYTES = 8 * MIB
#: The longest time limit a single request may have.
MAX_REQUEST_TIMEOUT_SECONDS = 120
#: Tries of a read while the instance is busy or unreachable, after the first.
READ_RETRIES = 2
#: Longest wait before a retry, whatever Retry-After asks for.
MAX_RETRY_WAIT_SECONDS = 30
#: A retry wait ServiceNow did not set: back off 1, 2, 4… seconds instead.
_BACKOFF = -1.0
#: Largest value a step puts in its output, in bytes of compact JSON.
MAX_OUTPUT_DATA_BYTES = 64 * 1024
#: Characters of a ServiceNow error message kept in the step's error.
MAX_ERROR_CHARS = 600
#: Requests listed in the step's ``servicenow`` evidence record; the rest are counted.
MAX_LOGGED_REQUESTS = 200
#: Failed requests whose full evidence the step keeps (the latest ones); the
#: rest are counted. A long ``servicenow.change.wait`` may fail thousands of polls.
MAX_FAILURE_EVIDENCE = 5
#: Statuses a read is retried on: the instance is rate limiting or busy.
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
#: A record's sys_id: 32 hexadecimal digits.
SYS_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
#: A record number such as ``CHG0030001``: a prefix of letters, then digits.
NUMBER_RE = re.compile(r"^[A-Za-z]{1,12}[0-9]{1,20}$")
#: A table column name, such as ``assignment_group`` or ``u_custom``.
FIELD_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,79}$")
#: Characters that would change an encoded query a value is put in.
_QUERY_UNSAFE = ("^", "\n", "\r")
#: ServiceNow's own time format, in UTC (``2026-12-12 00:16:22``).
SN_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
_HTTP_CONFIG_ERROR = f"Invalid {HTTP_HANDLER_ID} config: "
_HTTP_FIELDS = {"auth_secret": "password", "auth_username": "username"}
_PEM_CERTIFICATE = "-----BEGIN CERTIFICATE-----"


class ServiceNowConnection(BaseModel):
    """The connection settings every ServiceNow step and the approval provider have."""

    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    url: str = Field(
        min_length=1,
        title="Instance URL",
        description=(
            "Address of the ServiceNow instance, such as https://acme.service-now.com, "
            "without /api. Record links in the output are built from it. May use "
            "templates such as {{ vars.SERVICENOW.url }}."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "https://acme.service-now.com",
            "x_col_span": 2,
        },
    )
    auth_type: Literal["basic", "bearer"] = Field(
        default="basic",
        title="Authentication",
        description=(
            "How the step signs in. Basic, the default, sends a ServiceNow user's name "
            "and password. Bearer sends Password as Authorization: Bearer, for an OAuth "
            "access token."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_option_labels": {
                "basic": "Basic (user name and password)",
                "bearer": "Bearer (OAuth access token)",
            },
        },
    )
    username: str = Field(
        default="",
        title="Username",
        description="For Basic: the ServiceNow user's name (user_name). May use templates.",
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "hegemony.integration",
            "x_show_when": {"field": "auth_type", "value": "basic"},
        },
    )
    password: str = Field(
        min_length=1,
        title="Password or Token",
        description=(
            "The user's password (Basic) or an OAuth access token (Bearer): a secret "
            "reference such as vault://orgs/acme/secrets/servicenow/password, a "
            "{{ secret('...') }} template, or literal text. A value resolved from a "
            "reference is redacted from the run's logs; literal text is not, so prefer "
            "a reference. Give the user only the roles the flow needs, such as itil."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "vault://orgs/acme/secrets/servicenow/password",
            "x_col_span": 2,
        },
    )
    allow_insecure_auth: bool = Field(
        default=False,
        title="Allow password over HTTP",
        description=(
            "Send the password or token to a plain http:// instance URL. Off by default, "
            "because over HTTP it travels unencrypted; turn on only for an internal "
            "instance that offers no HTTPS."
        ),
        json_schema_extra={"x_advanced": True},
    )
    verify_tls: bool = Field(
        default=True,
        title="Verify TLS certificate",
        description=(
            "Validate the instance's certificate on HTTPS. Turn off only for a test "
            "instance with a self-signed certificate, and prefer CA Bundle. On by default."
        ),
        json_schema_extra={"x_advanced": True},
    )
    ca_bundle: str = Field(
        default="",
        title="CA Bundle",
        description=(
            "PEM certificates to trust for the instance instead of the public certificate "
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
            "Time limit for each request to ServiceNow, in seconds: connecting, sending "
            "and reading the whole response. Each retry gets its own. Defaults to 30; "
            "1 to 120."
        ),
        json_schema_extra={"x_group": "Timing", "x_advanced": True},
    )


#: Config keys that hold secrets: they reach the handler as written.
SECRET_KEYS = frozenset({"password", "ca_bundle"})


def connection_errors(config: ServiceNowConnection, *, allow_templates: bool) -> list[str]:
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
                "the password needs an https:// instance URL: over http:// it travels "
                "unencrypted (turn on 'allow_insecure_auth' for an internal instance "
                "without HTTPS)"
            )
    if not config.password.strip():
        errors.append("'password' is required")
    username = config.username.strip()
    if config.auth_type == "basic":
        if not username:
            errors.append("'username' is required for basic authentication")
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
    """Why ``url`` is not an instance URL, or None."""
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
        return "'url' must not carry credentials (user:password@); use Username and Password"
    if parsed.query or parsed.fragment:
        return "'url' is the instance's address alone, without a query or fragment"
    if "/api/" in parsed.path.rstrip("/") + "/":
        return "'url' is the instance's address without /api, such as https://acme.service-now.com"
    return None


def change_ref_error(field_name: str, value: str, *, allow_templates: bool) -> str | None:
    """Why ``value`` is not a change number (CHG0030001) or sys_id, or None."""
    text = value.strip()
    if not text:
        return f"'{field_name}' is required"
    if allow_templates and is_templated(text):
        return None
    if any(char in text for char in _QUERY_UNSAFE):
        return (
            f"'{field_name}' must not contain ^ or a line break: ServiceNow would read "
            "them as more query conditions"
        )
    if not (SYS_ID_RE.fullmatch(text) or NUMBER_RE.fullmatch(text)):
        return (
            f"'{field_name}' must be a change number such as CHG0030001 or a sys_id "
            "(32 hexadecimal digits)"
        )
    return None


def query_value(value: str) -> str:
    """``value`` for an encoded query; raises ``ValueError`` when it would change the query."""
    if not value or any(char in value for char in _QUERY_UNSAFE) or "=" in value:
        raise ValueError(f"{value!r} cannot be put in a ServiceNow query")
    return value


def field_names_errors(field_name: str, names: Any) -> list[str]:
    """Errors in a list (or the keys of a map) of table column names."""
    return [
        f"'{field_name}' item {index} must be a field name such as assignment_group"
        for index, name in enumerate(names, 1)
        if not FIELD_NAME_RE.fullmatch(str(name))
    ]


def names_errors(field_name: str, values: list[str]) -> list[str]:
    """Errors in a list of state or approval names (each non-empty)."""
    return [
        f"'{field_name}' item {index} is empty"
        for index, value in enumerate(values, 1)
        if not value.strip()
    ]


def fold(value: Any) -> str:
    """A state or approval name for comparing: case and surrounding space ignored."""
    return str(value or "").strip().casefold()


def json_size(value: Any) -> int:
    """Bytes of ``value`` as compact UTF-8 JSON."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return len(text.encode("utf-8", errors="surrogatepass"))


def fits_output(value: Any) -> bool:
    """Whether ``value`` is small enough for a step's output."""
    return json_size(value) <= MAX_OUTPUT_DATA_BYTES


def parse_sn_time(value: Any) -> datetime | None:
    """A ServiceNow time value (``2026-12-12 00:16:22``, UTC) as an aware datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.strptime(value.strip(), SN_TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def sn_time_text(value: str) -> str:
    """A time setting as ServiceNow's UTC text; raises ``ValueError`` when it is not a time.

    Takes ServiceNow's own form (``2026-12-20 01:00:00``, read as UTC) or ISO 8601
    (``2026-12-20T02:00:00+01:00``); a time without an offset is UTC.
    """
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(
            f"{text!r} is not a time such as 2026-12-20 01:00:00 (UTC) or 2026-12-20T02:00:00+01:00"
        ) from None
    try:
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(UTC)
        return parsed.strftime(SN_TIME_FORMAT)
    except (OverflowError, ValueError):
        raise ValueError(f"{text!r} is out of range once converted to UTC") from None


@dataclass
class Reply:
    """What ServiceNow answered one call."""

    #: HTTP status of the last response; None when no response came.
    status: int | None
    #: The parsed JSON of the response.
    data: Any = None
    #: Why the call failed (transport, refusal, unexpected status), or None.
    error: str | None = None
    #: The failure may pass by itself (rate limit, instance busy, network): try again later.
    transient: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def permanent(self) -> bool:
        """A failure that checking again cannot fix (no access, no such record, bad config)."""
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


class ServiceNowClient:
    """Calls ServiceNow's Table API for one step, with the step's connection settings."""

    def __init__(
        self,
        handler_id: str,
        connection: ServiceNowConnection,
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
        self._secret = ""
        self.scrub = Scrubber()
        self.totals = _Totals()

    @property
    def site(self) -> str:
        """The instance URL without a trailing slash."""
        return self.connection.url.strip().rstrip("/")

    def record_url(self, sys_id: str, table: str = CHANGE_TABLE) -> str:
        """The link that opens record ``sys_id`` of ``table`` in the instance's UI."""
        return f"{self.site}/{table}.do?sys_id={quote(sys_id, safe='')}"

    async def prepare(self) -> None:
        """Resolve the password (a reference, a template or literal text). Raises ``ValueError``."""
        secret = await resolve_secret_text(
            self.services,
            self.connection.password,
            field="password",
            source=f"{self.handler_id}.password",
        )
        secret = secret.strip()
        if len(secret) < MIN_SCRUB_LENGTH:
            raise ValueError("password resolved to a value too short to be a password or token")
        if is_bare_secret_ref(secret) or is_templated(secret):
            # http.request would read it as a reference again.
            raise ValueError("password resolved to text that is not a password or token")
        self._secret = secret
        secrets = [secret, f"Bearer {secret}"]
        if self.connection.auth_type == "basic":
            basic = base64.b64encode(f"{self.connection.username.strip()}:{secret}".encode())
            secrets += [basic.decode(), f"Basic {basic.decode()}"]
        self.scrub = Scrubber(secrets)

    def url(self, path: str, query: dict[str, Any] | None = None) -> str:
        """The URL of ``path`` (relative to ``/api/now/table/``) with ``query``."""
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
        """One request to ServiceNow; a read is retried while the instance is busy.

        ``retry`` defaults to retrying GET only: a write that may have reached
        ServiceNow is never sent twice.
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
            auth_secret=self._secret,
            allow_insecure_auth=self.connection.allow_insecure_auth,
            # The status is judged here, from ServiceNow's answer.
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
            error=self.scrub.text(servicenow_error(status, data, str(output.get("body") or ""))),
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
        """``error`` scrubbed; a refused http.request config named by the ServiceNow settings."""
        error = self.scrub.text(error)
        if not error.startswith(_HTTP_CONFIG_ERROR):
            return error
        detail = error[len(_HTTP_CONFIG_ERROR) :]
        for http_field, sn_field in _HTTP_FIELDS.items():
            detail = detail.replace(http_field, sn_field)
        return f"Invalid {self.handler_id} config: {detail}"

    async def get_change(self, ref: str, *, fields: list[str], retry: bool | None = None) -> Reply:
        """Read change ``ref`` (a number or a sys_id) with ``fields``, display values included.

        On success ``data`` is the record: each field as ``{"value", "display_value"}``.
        A number is looked up with a query, and the record found must carry that
        number: ServiceNow answers a query it cannot apply with every record.
        """
        ref = ref.strip()
        wanted = list(dict.fromkeys(["number", "sys_id", *fields]))
        query: dict[str, Any] = {
            "sysparm_display_value": "all",
            "sysparm_exclude_reference_link": "true",
            "sysparm_fields": ",".join(wanted),
        }
        if SYS_ID_RE.fullmatch(ref):
            reply = await self.call(
                "GET",
                f"{CHANGE_TABLE}/{ref.lower()}",
                query=query,
                expected_status="200",
                retry=retry,
            )
            if not reply.ok:
                return reply
            record = as_dict(reply.data).get("result")
            if not isinstance(record, dict) or value_of(record, "sys_id") != ref.lower():
                return Reply(
                    status=reply.status,
                    error=f"ServiceNow's answer for {ref} is not that change request",
                    transient=not isinstance(record, dict),
                )
            return Reply(status=reply.status, data=record)
        query["sysparm_query"] = f"number={query_value(ref)}"
        query["sysparm_limit"] = 2
        reply = await self.call(
            "GET", CHANGE_TABLE, query=query, expected_status="200", retry=retry
        )
        if not reply.ok:
            return reply
        records = as_dict(reply.data).get("result")
        if not isinstance(records, list):
            # A login or maintenance page (a hibernating instance) instead of JSON.
            return Reply(
                status=reply.status,
                error="ServiceNow's answer is not a list of records",
                transient=True,
            )
        if not records:
            return Reply(
                status=404,
                error=(f"ServiceNow has no change request {ref}, or the account cannot read it"),
            )
        matching = all(
            isinstance(record, dict)
            and fold(value_of(record, "number")) == fold(ref)
            and SYS_ID_RE.fullmatch(value_of(record, "sys_id"))
            for record in records
        )
        if matching and len(records) > 1:
            # Numbers are not unique: imported or demo records can reuse one.
            return Reply(
                status=reply.status,
                error=(
                    f"More than one ServiceNow change request has the number {ref}; "
                    "name the change by its sys_id instead, such as "
                    "{{ steps.change.output.sys_id }}"
                ),
            )
        if not matching:
            return Reply(
                status=reply.status,
                error=(
                    f"ServiceNow's answer to the query for {ref} holds other records: the "
                    "account may not be allowed to query the number field"
                ),
            )
        return Reply(status=reply.status, data=records[0])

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
        evidence.append({"kind": "transport_meta", "name": "servicenow", "content_json": content})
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
    """ServiceNow's own explanation: ``error.message`` and ``error.detail``, as one line."""
    parts: list[str] = []
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict):
        parts += [str(error[key]) for key in ("message", "detail") if error.get(key)]
    elif isinstance(error, str) and error:
        parts.append(error)
    detail = ": ".join(parts) or " ".join(body.split())[:300] or "no details"
    if len(detail) > MAX_ERROR_CHARS:
        detail = detail[: MAX_ERROR_CHARS - 1] + "…"
    return detail


def servicenow_error(status: int | None, data: Any, body: str) -> str:
    """A step error from ServiceNow's answer to a request it did not carry out."""
    if status is not None and 300 <= status < 400:
        return (
            f"ServiceNow answered with a redirect (HTTP {status}), which the step does not "
            "follow: set Instance URL to the address the instance serves its API at"
        )
    detail = _detail(data, body)
    if status == 401:
        return (
            f"ServiceNow did not accept the credentials (HTTP 401): {detail}. Check "
            "Username, Password and Authentication"
        )
    if status == 403:
        return (
            "the ServiceNow account may not do this, or a business rule refused it "
            f"(HTTP 403): {detail}"
        )
    if status == 404:
        return f"ServiceNow has no such record, or the account cannot read it (HTTP 404): {detail}"
    if status == 429:
        return f"ServiceNow is rate limiting the requests (HTTP 429): {detail}"
    return f"ServiceNow refused the request (HTTP {status}): {detail}"


def as_dict(value: Any) -> dict[str, Any]:
    """``value`` when it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def value_of(record: Any, name: str) -> str:
    """The stored value of field ``name`` of a record read with display values ('' if none)."""
    item = record.get(name) if isinstance(record, dict) else None
    if isinstance(item, dict):
        item = item.get("value")
    return "" if item is None else str(item)


def display_of(record: Any, name: str) -> str:
    """The display value of field ``name`` (its stored value when it has none)."""
    item = record.get(name) if isinstance(record, dict) else None
    if isinstance(item, dict):
        shown = item.get("display_value")
        return str(shown) if shown not in (None, "") else value_of(record, name)
    return "" if item is None else str(item)


def matches(record: Any, name: str, wanted: set[str]) -> bool:
    """Whether field ``name``'s value or display value is one of the folded ``wanted``."""
    return fold(value_of(record, name)) in wanted or fold(display_of(record, name)) in wanted


__all__ = [
    "APPROVER_TABLE",
    "CHANGE_TABLE",
    "FIELD_NAME_RE",
    "MAX_OUTPUT_DATA_BYTES",
    "MAX_REQUEST_TIMEOUT_SECONDS",
    "NUMBER_RE",
    "SECRET_KEYS",
    "SYS_ID_RE",
    "Reply",
    "ServiceNowClient",
    "ServiceNowConnection",
    "as_dict",
    "change_ref_error",
    "connection_errors",
    "display_of",
    "field_names_errors",
    "fits_output",
    "fold",
    "matches",
    "names_errors",
    "parse_sn_time",
    "query_value",
    "servicenow_error",
    "sn_time_text",
    "value_of",
]
