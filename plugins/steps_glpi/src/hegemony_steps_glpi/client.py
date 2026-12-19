# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What every GLPI step (and the GLPI approval provider) shares.

A call is sent by ``http.request``'s own client (:meth:`HttpRequestHandler.send`),
as the NetBox, Jira and ServiceNow steps do, so every safeguard of that step
applies to GLPI too: the flow's egress policy on every request, the refused
destinations (loopback, link-local, metadata), no credentials over plain HTTP
unless allowed, the organization's trusted CAs, response size caps, and
credentials scrubbed from everything the step reports.

This module adds what is GLPI's own. GLPI's REST API (``apirest.php``, served by
GLPI 10, 11 and 12) reads and writes only under a session: the user's API token
(``Authorization: user_token ...``) or user name and password (HTTP Basic), with
the API client's app token (``App-Token``) when it has one, are traded for a
session token at ``initSession``, and every later call carries ``Session-Token``.
The client opens a session on its first call, opens a new one when GLPI no
longer knows the old one (a long wait outlives it), and closes it at
``killSession``. With an entity set it makes that entity, and those below it,
the session's active ones (``changeActiveEntities``). GLPI answers an error
with ``["ERROR_CODE", "message"]``; the message is what the step reports.

GLPI writes times without a zone, in its own; :class:`GlpiClock` reads that
zone's offset from GLPI's session and the same response's ``Date`` header.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import email.utils
import json
import math
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlencode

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
#: The legacy REST API every call uses: GLPI 10, 11 and 12 all serve it.
API_ROOT = "apirest.php/"
#: The item type of a change.
CHANGE = "Change"
#: The item type of one approval request (validation) of a change.
VALIDATION = "ChangeValidation"
#: Largest response a call reads, in bytes.
MAX_RESPONSE_BYTES = 8 * MIB
#: The longest time limit a single request may have.
MAX_REQUEST_TIMEOUT_SECONDS = 120
#: Tries of a read while GLPI is busy or unreachable, after the first.
READ_RETRIES = 2
#: Longest wait before a retry, whatever Retry-After asks for.
MAX_RETRY_WAIT_SECONDS = 30
#: A retry wait GLPI did not set: back off 1, 2, 4… seconds instead.
_BACKOFF = -1.0
#: Largest value a step puts in its output, in bytes of compact JSON.
MAX_OUTPUT_DATA_BYTES = 64 * 1024
#: Characters of a GLPI error message kept in the step's error.
MAX_ERROR_CHARS = 600
#: Requests listed in the step's ``glpi`` evidence record; the rest are counted.
MAX_LOGGED_REQUESTS = 200
#: Failed requests whose full evidence the step keeps (the latest ones).
MAX_FAILURE_EVIDENCE = 5
#: Statuses a read is retried on: GLPI is rate limiting or busy.
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
#: A change's id: GLPI numbers items from 1.
CHANGE_ID_RE = re.compile(r"^[1-9][0-9]{0,9}$")
#: A GLPI table column, such as ``itilcategories_id`` or ``rolloutplancontent``.
FIELD_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
#: GLPI's errors that mean the session is gone: open a new one and send again.
SESSION_ERRORS = frozenset({"ERROR_SESSION_TOKEN_INVALID", "ERROR_SESSION_TOKEN_MISSING"})
#: How GLPI writes a time: in its own zone, without one.
GLPI_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
_HTTP_CONFIG_ERROR = f"Invalid {HTTP_HANDLER_ID} config: "
_HTTP_FIELDS = {"auth_secret": "password", "auth_username": "username"}
_PEM_CERTIFICATE = "-----BEGIN CERTIFICATE-----"
#: Every time zone's offset from UTC is a whole number of these.
_OFFSET_STEP = timedelta(minutes=15)

#: A change's statuses, by value, as GLPI names them in English. Refused (13) and
#: Cancelled (14) exist from GLPI 11 on.
STATUS_NAMES: dict[int, str] = {
    1: "New",
    9: "Evaluation",
    10: "Approval",
    7: "Accepted",
    4: "Pending",
    11: "Testing",
    12: "Qualification",
    5: "Applied",
    8: "Review",
    6: "Closed",
    13: "Refused",
    14: "Cancelled",
}
#: Other spellings of a status name, folded.
_STATUS_ALIASES = {"canceled": 14, "approval": 10}
#: A change's approval (``global_validation``), by value.
APPROVAL_NAMES: dict[int, str] = {1: "none", 2: "waiting", 3: "accepted", 4: "refused"}
#: Other spellings of an approval name, folded: GLPI's own labels and common words.
_APPROVAL_ALIASES = {
    "not subject to approval": 1,
    "waiting for approval": 2,
    "granted": 3,
    "approved": 3,
    "rejected": 4,
}


class GlpiConnection(BaseModel):
    """The connection settings every GLPI step and the approval provider have."""

    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    url: str = Field(
        min_length=1,
        title="GLPI URL",
        description=(
            "Address GLPI is served at, such as https://glpi.example.com or "
            "https://example.com/glpi, without /apirest.php. Change links in the "
            "output are built from it. May use templates such as {{ vars.GLPI.url }}."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "https://glpi.example.com",
            "x_col_span": 2,
        },
    )
    auth_type: Literal["user_token", "basic"] = Field(
        default="user_token",
        title="Authentication",
        description=(
            "How the step opens a GLPI session. User token, the default, sends the API "
            "token of a GLPI user (My settings, API token), which can be revoked on its "
            "own. Basic sends a GLPI user's login and password."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_option_labels": {
                "user_token": "User API token",
                "basic": "Basic (login and password)",
            },
        },
    )
    username: str = Field(
        default="",
        title="Login",
        description="For Basic: the GLPI user's login. May use templates.",
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "hegemony",
            "x_show_when": {"field": "auth_type", "value": "basic"},
        },
    )
    password: str = Field(
        min_length=1,
        title="User Token or Password",
        description=(
            "The user's API token (User token) or password (Basic): a secret reference "
            "such as vault://orgs/acme/secrets/glpi/user_token, a {{ secret('...') }} "
            "template, or literal text. A value resolved from a reference is redacted "
            "from the run's logs; literal text is not, so prefer a reference. Give the "
            "user a profile with only the rights the flow needs on changes."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_placeholder": "vault://orgs/acme/secrets/glpi/user_token",
            "x_col_span": 2,
        },
    )
    app_token: str = Field(
        default="",
        title="App Token",
        description=(
            "The app token of the GLPI API client (Setup, General, API) this step "
            "connects as, as a secret reference, a {{ secret('...') }} template or "
            "literal text. Empty when that API client has none."
        ),
        json_schema_extra={
            "x_group": "Connection",
            "x_empty_text": "No app token",
            "x_placeholder": "vault://orgs/acme/secrets/glpi/app_token",
            "x_col_span": 2,
        },
    )
    entity_id: int | None = Field(
        default=None,
        ge=0,
        le=2**32 - 1,
        title="Entity",
        description=(
            "The id of the GLPI entity to work in (Administration, Entities; 0 is the "
            "root entity), with the entities below it. A new change is created in it. "
            "Empty uses the user's default entity, as GLPI does at login."
        ),
        json_schema_extra={
            "x_empty_text": "The user's default entity",
            "x_placeholder": "0",
            "x_advanced": True,
        },
    )
    allow_insecure_auth: bool = Field(
        default=False,
        title="Allow credentials over HTTP",
        description=(
            "Send the token or password to a plain http:// GLPI URL. Off by default, "
            "because over HTTP it travels unencrypted; turn on only for an internal "
            "GLPI that offers no HTTPS."
        ),
        json_schema_extra={"x_advanced": True},
    )
    verify_tls: bool = Field(
        default=True,
        title="Verify TLS certificate",
        description=(
            "Validate GLPI's certificate on HTTPS. Turn off only for a test GLPI with a "
            "self-signed certificate, and prefer CA Bundle. On by default."
        ),
        json_schema_extra={"x_advanced": True},
    )
    ca_bundle: str = Field(
        default="",
        title="CA Bundle",
        description=(
            "PEM certificates to trust for GLPI instead of the public certificate "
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
            "Time limit for each request to GLPI, in seconds: connecting, sending and "
            "reading the whole response. Each retry gets its own. Defaults to 30; 1 to 120."
        ),
        json_schema_extra={"x_group": "Timing", "x_advanced": True},
    )


#: Config keys that hold secrets: they reach the handler as written.
SECRET_KEYS = frozenset({"password", "app_token", "ca_bundle"})


def connection_errors(config: GlpiConnection, *, allow_templates: bool) -> list[str]:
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
                "the token or password needs an https:// GLPI URL: over http:// it travels "
                "unencrypted (turn on 'allow_insecure_auth' for an internal GLPI without HTTPS)"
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
    """Why ``url`` is not GLPI's address, or None."""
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
        return "'url' must not carry credentials (user:password@); use Login and Password"
    if parsed.query or parsed.fragment:
        return "'url' is GLPI's address alone, without a query or fragment"
    path = parsed.path.rstrip("/").lower()
    if path.endswith(("/apirest.php", "/api.php")) or "/apirest.php/" in path + "/":
        return "'url' is GLPI's address without /apirest.php, such as https://glpi.example.com"
    return None


def change_ref_error(field_name: str, value: str, *, allow_templates: bool) -> str | None:
    """Why ``value`` is not a change's id (such as 42), or None."""
    text = value.strip()
    if not text:
        return f"'{field_name}' is required"
    if allow_templates and is_templated(text):
        return None
    if not CHANGE_ID_RE.fullmatch(text):
        return f"'{field_name}' must be a change's id, a whole number such as 42"
    return None


def field_names_errors(field_name: str, names: Any) -> list[str]:
    """Errors in a list (or the keys of a map) of GLPI field names."""
    return [
        f"'{field_name}' item {index} must be a field name such as itilcategories_id"
        for index, name in enumerate(names, 1)
        if not FIELD_NAME_RE.fullmatch(str(name))
    ]


def fold(value: Any) -> str:
    """A status or approval name for comparing: case and surrounding space ignored."""
    return str(value if value is not None else "").strip().casefold()


def _value_of_name(text: str, names: dict[int, str], aliases: dict[str, int]) -> int | None:
    folded = fold(text)
    if re.fullmatch(r"-?[0-9]{1,4}", folded):
        number = int(folded)
        return number if number in names else None
    for number, name in names.items():
        if fold(name) == folded:
            return number
    return aliases.get(folded)


def status_value(text: str) -> int | None:
    """The value of a change status given by value (7) or name (Accepted), or None."""
    return _value_of_name(text, STATUS_NAMES, _STATUS_ALIASES)


def approval_value(text: str) -> int | None:
    """The value of an approval given by value (3) or name (accepted), or None."""
    return _value_of_name(text, APPROVAL_NAMES, _APPROVAL_ALIASES)


def status_names_errors(field_name: str, values: list[str]) -> list[str]:
    """Errors in a list of statuses: each a status a change has, by value or name."""
    return [
        f"'{field_name}' item {index} ({value!r}) is not a change status; use a value or "
        f"name such as 7 or Accepted ({', '.join(f'{v} {n}' for v, n in STATUS_NAMES.items())})"
        for index, value in enumerate(values, 1)
        if status_value(value) is None
    ]


def approval_names_errors(field_name: str, values: list[str]) -> list[str]:
    """Errors in a list of approvals: each none, waiting, accepted or refused (or 1 to 4)."""
    return [
        f"'{field_name}' item {index} ({value!r}) is not an approval; use none, waiting, "
        "accepted or refused (or 1 to 4)"
        for index, value in enumerate(values, 1)
        if approval_value(value) is None
    ]


def as_int(value: Any) -> int | None:
    """``value`` as a whole number when GLPI sent one (or its digits), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,12}", value.strip()):
        return int(value)
    return None


def status_of(record: Any) -> int | None:
    """A change's status value."""
    return as_int(record.get("status")) if isinstance(record, dict) else None


def approval_of(record: Any) -> int | None:
    """A change's approval (``global_validation``) value."""
    return as_int(record.get("global_validation")) if isinstance(record, dict) else None


def status_name(value: int | None) -> str | None:
    """A status's English name, or its value as text when GLPI has one this does not know."""
    if value is None:
        return None
    return STATUS_NAMES.get(value, str(value))


def approval_name(value: int | None) -> str | None:
    """An approval's name, or its value as text when unknown."""
    if value is None:
        return None
    return APPROVAL_NAMES.get(value, str(value))


def json_size(value: Any) -> int:
    """Bytes of ``value`` as compact UTF-8 JSON."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return len(text.encode("utf-8", errors="surrogatepass"))


def fits_output(value: Any) -> bool:
    """Whether ``value`` is small enough for a step's output."""
    return json_size(value) <= MAX_OUTPUT_DATA_BYTES


def parse_glpi_time(value: Any) -> datetime | None:
    """A GLPI ``YYYY-MM-DD HH:MM:SS`` (in GLPI's own zone) as a naive datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.strptime(value.strip(), GLPI_TIME_FORMAT)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class GlpiClock:
    """The current offset of GLPI's own time zone from UTC."""

    offset: timedelta

    @classmethod
    def read(cls, current_time: Any, date_header: str | None) -> GlpiClock | None:
        """The offset from ``glpi_currenttime`` and the HTTP ``Date`` of one response."""
        now_local = parse_glpi_time(current_time)
        if now_local is None or not date_header:
            return None
        try:
            now_utc = email.utils.parsedate_to_datetime(date_header)
        except (TypeError, ValueError, IndexError):
            return None
        if now_utc.tzinfo is None:
            return None
        now_utc = now_utc.astimezone(UTC).replace(tzinfo=None)
        steps = round((now_local - now_utc) / _OFFSET_STEP)
        # No zone is more than 14 hours from UTC; anything else is a broken clock.
        if abs(steps) > 14 * 4:
            return None
        return cls(offset=steps * _OFFSET_STEP)

    def to_utc(self, local: datetime) -> datetime:
        """A GLPI time in its own zone, as an aware UTC datetime."""
        return (local - self.offset).replace(tzinfo=UTC)


@dataclass
class Reply:
    """What GLPI answered one call."""

    #: HTTP status of the last response; None when no response came.
    status: int | None
    #: The parsed JSON of the response.
    data: Any = None
    #: Why the call failed (transport, refusal, unexpected status), or None.
    error: str | None = None
    #: The failure may pass by itself (rate limit, GLPI busy, network): try again later.
    transient: bool = False
    #: Response headers, names lower-cased.
    headers: dict[str, str] = field(default_factory=dict)
    #: GLPI's error code (``ERROR_ITEM_NOT_FOUND``), when it sent one.
    code: str | None = None
    #: The parsed JSON before scrubbing: only for checks that must see GLPI's own
    #: values (a new session token, an update keyed by the change id), never output.
    raw: Any = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def permanent(self) -> bool:
        """A failure that trying again cannot fix (no access, no such change, bad config)."""
        return not self.ok and not self.transient


@dataclass
class _Totals:
    requests: int = 0
    elapsed_ms: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)
    unlogged: int = 0
    failures: list[list[dict[str, Any]]] = field(default_factory=list)
    failures_dropped: int = 0

    def keep_failure(self, evidence: list[dict[str, Any]]) -> None:
        """Keep a failed request's evidence, dropping the oldest past the cap."""
        self.failures.append(list(evidence))
        if len(self.failures) > MAX_FAILURE_EVIDENCE:
            self.failures.pop(0)
            self.failures_dropped += 1


#: Rows asked for in one page of a list, and the most pages read.
PAGE_SIZE = 1000
MAX_PAGES = 20


class GlpiClient:
    """Calls GLPI's REST API for one step, under a session it opens and closes."""

    def __init__(
        self,
        handler_id: str,
        connection: GlpiConnection,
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
        self._app_token = ""
        self._session = ""
        self._secrets: list[str] = []
        self.scrub = Scrubber()
        self.totals = _Totals()

    @property
    def site(self) -> str:
        """GLPI's URL without a trailing slash."""
        return self.connection.url.strip().rstrip("/")

    def change_url(self, change_id: int | str | None) -> str | None:
        """The link that opens change ``change_id`` in GLPI's UI (None without an id)."""
        if change_id is None:
            return None
        return f"{self.site}/front/change.form.php?id={int(change_id)}"

    async def prepare(self) -> None:
        """Resolve the token or password and the app token. Raises ``ValueError``."""
        # A password is sent as typed, spaces included: GLPI checks it byte for byte.
        self._secret = await self._resolve(
            self.connection.password,
            "password",
            strip=self.connection.auth_type != "basic",
        )
        if self.connection.app_token.strip():
            self._app_token = await self._resolve(self.connection.app_token, "app_token")
        self._secrets = [self._secret, f"user_token {self._secret}"]
        if self._app_token:
            self._secrets.append(self._app_token)
        if self.connection.auth_type == "basic":
            basic = base64.b64encode(
                f"{self.connection.username.strip()}:{self._secret}".encode()
            ).decode()
            self._secrets += [basic, f"Basic {basic}"]
        self.scrub = Scrubber(self._secrets)

    async def _resolve(self, value: str, name: str, *, strip: bool = True) -> str:
        secret = await resolve_secret_text(
            self.services, value, field=name, source=f"{self.handler_id}.{name}"
        )
        if strip or not secret.strip():
            secret = secret.strip()
        if len(secret) < MIN_SCRUB_LENGTH:
            raise ValueError(f"{name} resolved to a value too short to be a token or password")
        if is_bare_secret_ref(secret) or is_templated(secret):
            # http.request would read it as a reference again.
            raise ValueError(f"{name} resolved to text that is not a token or password")
        return secret

    def url(self, path: str, query: dict[str, Any] | None = None) -> str:
        """The URL of ``path`` (relative to ``/apirest.php/``) with ``query``."""
        url = f"{self.site}/{API_ROOT}{path}"
        if query:
            url += "?" + urlencode(query, doseq=True)
        return url

    # -- sessions -----------------------------------------------------------------

    async def open_session(self) -> Reply:
        """Open a GLPI session, and make the configured entity active in it."""
        self._session = ""
        basic = self.connection.auth_type == "basic"
        config = self._config(
            "GET",
            self.url("initSession"),
            None,
            auth_type="basic" if basic else "header",
            auth_username=self.connection.username.strip() if basic else "",
            auth_header_name="Authorization",
            auth_prefix="" if basic else "user_token ",
            auth_secret=self._secret,
        )
        reply, _ = await self._send(config, "200")
        if not reply.ok:
            return reply
        # Read before scrubbing: a token equal to a value already scrubbed would read
        # as the redaction mark.
        token = reply.raw.get("session_token") if isinstance(reply.raw, dict) else None
        if not isinstance(token, str) or len(token.strip()) < MIN_SCRUB_LENGTH:
            return Reply(status=reply.status, error="GLPI did not open a session", transient=True)
        self._session = token.strip()
        self._secrets.append(self._session)
        self.scrub = Scrubber(self._secrets)
        entity = self.connection.entity_id
        if entity is None:
            return reply
        changed = await self._session_call(
            "POST",
            "changeActiveEntities",
            None,
            {"entities_id": entity, "is_recursive": True},
            "200",
        )
        if changed.ok and changed.data is not True:
            # GLPI answers false, with a 200, for an entity it has not got or the
            # user may not see; going on would act in the user's default entity.
            changed = Reply(
                status=changed.status,
                error=(
                    f"GLPI would not make entity {entity} active: it does not exist, or the "
                    "user has no profile in it"
                ),
            )
        if not changed.ok:
            # A session left open here would serve the next request, or the next
            # poll, in the user's default entity: drop it, so that the entity is
            # made active again before anything else is sent.
            await self.close()
        return changed

    async def close(self) -> None:
        """Close the session (best effort: GLPI expires an abandoned one on its own)."""
        if not self._session:
            return
        with contextlib.suppress(PermissionError):
            await self._session_call("GET", "killSession", None, None, "200")
        self._session = ""

    # -- calls --------------------------------------------------------------------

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
        """One request under the session; a read is retried while GLPI is busy.

        ``retry`` defaults to retrying GET only: a write that may have reached
        GLPI is never sent twice. A session GLPI no longer knows is opened
        again once, and the request sent again: GLPI refused it unread.
        """
        retry = method == "GET" if retry is None else retry
        attempts = 1 + (self.retries if retry else 0)
        reply = Reply(status=None)
        reopened = False
        attempt = 0
        while attempt < attempts:
            attempt += 1
            if not self._session:
                opened = await self.open_session()
                if not opened.ok:
                    reply, wait = opened, (_BACKOFF if opened.transient else None)
                    if attempt == attempts or wait is None:
                        break
                    await asyncio.sleep(min(2 ** (attempt - 1), 8))
                    continue
            reply, wait = await self._once(method, path, query, body, expected_status)
            if reply.code in SESSION_ERRORS and not reopened:
                reopened = True
                self._session = ""
                attempt -= 1
                continue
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
        return await self._send(self._session_config(method, path, query, body), expected_status)

    async def _session_call(
        self,
        method: Method,
        path: str,
        query: dict[str, Any] | None,
        body: Any,
        expected_status: str,
    ) -> Reply:
        reply, _ = await self._send(
            self._session_config(method, path, query, body), expected_status
        )
        return reply

    def _session_config(
        self, method: Method, path: str, query: dict[str, Any] | None, body: Any
    ) -> HttpRequestConfig:
        return self._config(
            method,
            self.url(path, query),
            body,
            auth_type="header",
            auth_header_name="Session-Token",
            auth_prefix="",
            auth_secret=self._session,
        )

    def _config(self, method: Method, url: str, body: Any, **auth: Any) -> HttpRequestConfig:
        headers = {"Accept": "application/json"}
        if self._app_token:
            headers["App-Token"] = self._app_token
        return HttpRequestConfig(
            url=url,
            method=method,
            headers=headers,
            json_body=body,
            allow_insecure_auth=self.connection.allow_insecure_auth,
            # The status is judged here, from GLPI's answer.
            expected_status="100-599",
            request_timeout_seconds=self.connection.request_timeout_seconds,
            verify_tls=self.connection.verify_tls,
            ca_bundle=self.connection.ca_bundle,
            max_response_bytes=MAX_RESPONSE_BYTES,
            **auth,
        )

    async def _send(
        self, config: HttpRequestConfig, expected_status: str
    ) -> tuple[Reply, float | None]:
        """Send one request; also how long to wait before a retry (None: do not retry)."""
        started = time.perf_counter()
        response = await self._http.send(self.services, config)
        self.totals.elapsed_ms += round((time.perf_counter() - started) * 1000)
        result = response.result
        self.totals.requests += self._log(result.evidence)
        output = result.output or {}
        status = output.get("status")
        headers = {str(k).lower(): str(v) for k, v in (output.get("headers") or {}).items()}
        if not result.success:
            self.totals.keep_failure(result.evidence)
            error = self._http_error(result.error or "the request failed")
            transient = bool(response.transient)
            return (
                Reply(status=status, error=error, transient=transient, headers=headers),
                (_BACKOFF if transient else None),
            )
        data = _scrub_text(self.scrub, response.data)
        if status is not None and status_matches(status, parse_status_spec(expected_status)):
            return Reply(status=status, data=data, headers=headers, raw=response.data), None
        self.totals.keep_failure(result.evidence)
        transient = status is not None and (status in RETRY_STATUSES or status >= 500)
        code = error_code(data)
        reply = Reply(
            status=status,
            data=data,
            error=self.scrub.text(glpi_error(status, data, str(output.get("body") or ""))),
            transient=transient,
            headers=headers,
            code=code,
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
        """``error`` scrubbed; a refused http.request config named by the GLPI settings."""
        error = self.scrub.text(error)
        if not error.startswith(_HTTP_CONFIG_ERROR):
            return error
        detail = error[len(_HTTP_CONFIG_ERROR) :]
        for http_field, glpi_field in _HTTP_FIELDS.items():
            detail = detail.replace(http_field, glpi_field)
        return f"Invalid {self.handler_id} config: {detail}"

    # -- reads ----------------------------------------------------------------------

    async def get_change(
        self, ref: str, *, expand: bool = False, retry: bool | None = None
    ) -> Reply:
        """Read change ``ref`` (its id); ``data`` is the change on success.

        With ``expand``, GLPI names each dropdown (a category, an entity) instead
        of giving its id. A change in GLPI's trash counts as missing.
        """
        ref = ref.strip()
        query: dict[str, Any] = {"get_hateoas": "false"}
        if expand:
            query["expand_dropdowns"] = "true"
        reply = await self.call(
            "GET", f"{CHANGE}/{int(ref)}", query=query, expected_status="200", retry=retry
        )
        if not reply.ok:
            if reply.status == 404 or reply.code == "ERROR_ITEM_NOT_FOUND":
                return Reply(
                    status=404,
                    error=f"GLPI has no change {ref}, or the user cannot see it",
                    code=reply.code,
                )
            return reply
        record = reply.data
        if not isinstance(record, dict) or as_int(record.get("id")) != int(ref):
            return Reply(
                status=reply.status,
                error=f"GLPI's answer for change {ref} is not that change",
                transient=not isinstance(record, dict),
            )
        if as_int(record.get("is_deleted")) == 1:
            return Reply(status=404, error=f"GLPI change {ref} is in the trash")
        return Reply(status=reply.status, data=record, headers=reply.headers)

    async def list_rows(self, path: str, what: str) -> Reply:
        """Every row of a GLPI list (``Change/1/ChangeValidation``), page by page.

        GLPI answers 206 while rows remain past the page; a reply that is not a
        list, or a list that ends short of the count GLPI gave, is an error, so
        that no caller takes a partial list for the whole.
        """
        rows: list[Any] = []
        start = 0
        count: int | None = None
        changed = Reply(
            status=None,
            error=f"could not read {what}: the list changed while it was read; try again",
            transient=True,
        )
        while True:
            reply = await self.call(
                "GET",
                path,
                query={"get_hateoas": "false", "range": f"{start}-{start + PAGE_SIZE - 1}"},
                expected_status="200-206",
            )
            if not reply.ok:
                return Reply(
                    status=reply.status,
                    error=f"could not read {what}: {reply.error}",
                    transient=reply.transient,
                    code=reply.code,
                )
            if not isinstance(reply.data, list):
                return Reply(
                    status=reply.status,
                    error=f"could not read {what}: GLPI's answer is not a list",
                    transient=True,
                )
            rows.extend(reply.data)
            total = _range_total(reply.headers)
            # Rows added or removed between pages shift the others across them,
            # so one could be read twice or not at all: only a list whose count
            # held from the first page to the last is whole.
            if count is None:
                count = total
            elif total is not None and total != count:
                return changed
            if reply.status != 206 or (total is not None and len(rows) >= total):
                if start and count is not None and len(rows) != count:
                    return changed
                return Reply(status=reply.status, data=rows, headers=reply.headers)
            if not reply.data or start // PAGE_SIZE >= MAX_PAGES - 1:
                return Reply(
                    status=reply.status,
                    error=f"could not read all of {what}: GLPI stopped short of its count",
                    transient=True,
                )
            start += PAGE_SIZE

    async def clock(self) -> GlpiClock | None:
        """GLPI's time zone offset, from its session; None when it cannot be read."""
        try:
            reply = await self.call("GET", "getFullSession", expected_status="200", retry=False)
        except PermissionError:
            return None
        if not reply.ok:
            return None
        session = reply.data.get("session") if isinstance(reply.data, dict) else None
        current = session.get("glpi_currenttime") if isinstance(session, dict) else None
        return GlpiClock.read(current, reply.headers.get("date"))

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
        evidence.append({"kind": "transport_meta", "name": "glpi", "content_json": content})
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
            output=_scrub_text(self.scrub, output),
        )


def _scrub_text(scrub: Scrubber, value: Any) -> Any:
    """``value`` with the credentials taken out of its text; numbers are kept.

    GLPI never sends a credential back as a JSON number, while the scrubber
    would replace an id that merely contains a short numeric password.
    """
    if isinstance(value, str):
        return scrub.text(value)
    if isinstance(value, dict):
        return {_scrub_text(scrub, k): _scrub_text(scrub, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_text(scrub, item) for item in value]
    return value


def _range_total(headers: dict[str, str]) -> int | None:
    """The row count of a ``Content-Range: 0-999/1500`` header, or None."""
    _, _, total = headers.get("content-range", "").partition("/")
    return int(total) if total.strip().isdigit() else None


def _retry_after(headers: dict[str, str]) -> float:
    """Seconds a Retry-After header asks to wait, capped (``_BACKOFF``: none given)."""
    value = headers.get("retry-after", "").strip()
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


def error_code(data: Any) -> str | None:
    """GLPI's error code from an answer such as ``["ERROR_ITEM_NOT_FOUND", "..."]``."""
    if isinstance(data, list) and data and isinstance(data[0], str):
        code = data[0].strip()
        if code.startswith("ERROR"):
            return code
    return None


def _detail(data: Any, body: str) -> str:
    """GLPI's own explanation: the message of ``["ERROR_CODE", "message"]``, as one line."""
    parts: list[str] = []
    if isinstance(data, list):
        parts = [str(item) for item in data[:2] if isinstance(item, str | int) and str(item)]
    elif isinstance(data, dict) and data.get("message"):
        parts = [str(data["message"])]
    detail = ": ".join(parts) or " ".join(body.split())[:300] or "no details"
    # GLPI appends where its documentation is; the step's error has no use for it.
    detail = re.sub(r";? *view documentation in your browser at \S+", "", detail)
    if len(detail) > MAX_ERROR_CHARS:
        detail = detail[: MAX_ERROR_CHARS - 1] + "…"
    return detail


def glpi_error(status: int | None, data: Any, body: str) -> str:
    """A step error from GLPI's answer to a request it did not carry out."""
    if status is not None and 300 <= status < 400:
        return (
            f"GLPI answered with a redirect (HTTP {status}), which the step does not "
            "follow: set GLPI URL to the address GLPI serves apirest.php at"
        )
    detail = _detail(data, body)
    code = error_code(data) or ""
    if status == 401 or code in {"ERROR_GLPI_LOGIN_USER_TOKEN", "ERROR_GLPI_LOGIN"}:
        return (
            f"GLPI did not accept the credentials (HTTP {status}): {detail}. Check "
            "Authentication, Login and User Token or Password"
        )
    if code == "ERROR_WRONG_APP_TOKEN_PARAMETER" or code == "ERROR_APP_TOKEN_PARAMETERS_MISSING":
        return f"GLPI did not accept the App Token (HTTP {status}): {detail}"
    if code == "ERROR_NOT_ALLOWED_IP":
        return f"GLPI's API client does not allow this address (HTTP {status}): {detail}"
    if code == "API disabled" or "API disabled" in detail:
        return f"GLPI's REST API is turned off (Setup, General, API) (HTTP {status})"
    if status == 403 or code == "ERROR_RIGHT_MISSING":
        return f"the GLPI user may not do this (HTTP {status}): {detail}"
    if status == 404:
        return f"GLPI has no such item, or the user cannot see it (HTTP 404): {detail}"
    if status == 429:
        return f"GLPI is rate limiting the requests (HTTP 429): {detail}"
    return f"GLPI refused the request (HTTP {status}): {detail}"


def as_dict(value: Any) -> dict[str, Any]:
    """``value`` when it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def text_of(record: Any, name: str) -> str:
    """Field ``name`` of a record as text ('' when missing or null)."""
    item = record.get(name) if isinstance(record, dict) else None
    return "" if item is None else str(item)


__all__ = [
    "APPROVAL_NAMES",
    "CHANGE",
    "CHANGE_ID_RE",
    "FIELD_NAME_RE",
    "MAX_OUTPUT_DATA_BYTES",
    "MAX_REQUEST_TIMEOUT_SECONDS",
    "SECRET_KEYS",
    "STATUS_NAMES",
    "VALIDATION",
    "GlpiClient",
    "GlpiClock",
    "GlpiConnection",
    "Reply",
    "approval_name",
    "approval_names_errors",
    "approval_of",
    "approval_value",
    "as_dict",
    "as_int",
    "change_ref_error",
    "connection_errors",
    "error_code",
    "field_names_errors",
    "fits_output",
    "fold",
    "glpi_error",
    "parse_glpi_time",
    "status_name",
    "status_names_errors",
    "status_of",
    "status_value",
    "text_of",
]
