# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``http.request`` against a real HTTP server (go-httpbin), on HTTP and on HTTPS.

``scripts/run_integration_external.py http`` starts both servers and sets
``HEGEMONY_IT_HTTP_URL``, ``HEGEMONY_IT_HTTPS_URL`` and ``HEGEMONY_IT_HTTPS_CA`` (the
CA that signed the HTTPS server's certificate). The server echoes what it received
(``/anything``), so each test checks what really went over the wire: the method,
query, headers, body and credentials, and what a redirect to another origin
still carried.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import certifi
import pytest

from hegemony_steps_http.request import HttpRequestHandler
from tests.integration.external.live import (
    LiveServices,
    context,
    env,
    everything,
    loopback_allowed,
    needs,
    ref,
)

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_HTTP_URL",
        "HEGEMONY_IT_HTTPS_URL",
        "HEGEMONY_IT_HTTPS_CA",
        how="run scripts/run_integration_external.py http",
    ),
]

TOKEN = "it-http-token-7d1c0b5e"
PASSWORD = "it-http-password-41f2"
SECRETS = {ref("api/token"): TOKEN, ref("api/password"): PASSWORD}


@pytest.fixture(autouse=True)
def _loopback(monkeypatch):
    with loopback_allowed(monkeypatch):
        yield


@pytest.fixture
def plain() -> str:
    return env("HEGEMONY_IT_HTTP_URL")


@pytest.fixture
def secure() -> str:
    return env("HEGEMONY_IT_HTTPS_URL")


@pytest.fixture
def ca_pem() -> str:
    return Path(env("HEGEMONY_IT_HTTPS_CA")).read_text()


async def _request(config: dict[str, Any], services: LiveServices | None = None):
    services = services or LiveServices(SECRETS)
    config = {"request_timeout_seconds": 10, **config}
    return await HttpRequestHandler().execute(context(config, services)), services


def _received(result) -> dict[str, Any]:
    """What go-httpbin's /anything says it received."""
    data = result.output["data"]
    assert isinstance(data, dict), result.output
    return data


def _header(echo: dict[str, Any], name: str) -> list[str] | None:
    for key, values in echo["headers"].items():
        if key.lower() == name.lower():
            return values
    return None


# --- Methods, query, headers and bodies ---------------------------------------


async def test_get_sends_the_query_and_headers_and_parses_the_json_answer(plain):
    result, services = await _request(
        {
            "url": f"{plain}/anything/items?page=1",
            "query": {"page": "2", "q": "core router"},
            "headers": {"X-Hegemony-Test": "yes", "Accept": "application/json"},
            "extract": {"page": "args.page[0]", "method": "method"},
        }
    )
    assert result.success, result.error
    echo = _received(result)
    assert echo["method"] == "GET"
    # A parameter the URL already carries is replaced, not repeated.
    assert echo["args"] == {"page": ["2"], "q": ["core router"]}
    assert _header(echo, "X-Hegemony-Test") == ["yes"]
    assert result.output["status"] == 200
    assert result.output["extracted"] == {"page": "2", "method": "GET"}
    assert result.output["headers"]["content-type"].startswith("application/json")
    assert result.output["size_bytes"] > 0
    # The egress gate saw the real destination.
    assert services.gated and services.gated[0][1] == int(plain.rsplit(":", 1)[1])


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_a_json_body_arrives_as_json(plain, method):
    body = {"name": "core-1", "tags": ["a", "b"], "count": 3}
    result, _ = await _request({"url": f"{plain}/anything", "method": method, "json_body": body})
    assert result.success, result.error
    echo = _received(result)
    assert echo["method"] == method
    assert echo["json"] == body
    assert _header(echo, "Content-Type") == ["application/json"]


async def test_a_text_body_arrives_as_written(plain):
    text = "hostname core-1\ninterface Gi0/1\n"
    result, _ = await _request({"url": f"{plain}/anything", "method": "POST", "text_body": text})
    assert result.success, result.error
    echo = _received(result)
    assert echo["data"] == text
    assert _header(echo, "Content-Type") == ["text/plain; charset=utf-8"]


async def test_head_reads_no_body(plain):
    result, _ = await _request({"url": f"{plain}/get", "method": "HEAD"})
    assert result.success, result.error
    assert result.output["status"] == 200
    assert result.output["size_bytes"] == 0
    assert result.output["data"] is None


async def test_a_gzip_answer_is_decoded(plain):
    result, _ = await _request({"url": f"{plain}/gzip"})
    assert result.success, result.error
    assert result.output["data"]["gzipped"] is True


# --- Status codes -------------------------------------------------------------


async def test_an_unexpected_status_fails_the_step_with_the_status(plain):
    result, _ = await _request({"url": f"{plain}/status/503"})
    assert not result.success
    assert result.output["status"] == 503
    assert "503" in (result.error or "")


async def test_expected_status_accepts_a_listed_error_code(plain):
    result, _ = await _request({"url": f"{plain}/status/418", "expected_status": "200,418"})
    assert result.success, result.error
    assert result.output["status"] == 418


async def test_a_body_over_the_limit_fails_instead_of_being_cut(plain):
    result, _ = await _request({"url": f"{plain}/bytes/4096", "max_response_bytes": 1024})
    assert not result.success
    assert "1024" in (result.error or "")


async def test_a_slow_answer_times_out(plain):
    result, _ = await _request({"url": f"{plain}/delay/5", "request_timeout_seconds": 1})
    assert not result.success
    assert "time" in (result.error or "").lower()


# --- Authentication -----------------------------------------------------------


async def test_a_bearer_token_reaches_the_server_and_never_the_output(secure, ca_pem):
    result, services = await _request(
        {
            "url": f"{secure}/bearer",
            "auth_type": "bearer",
            "auth_secret": ref("api/token"),
            "ca_bundle": ca_pem,
        }
    )
    assert result.success, result.error
    assert result.output["data"]["authenticated"] is True
    # The server echoes the token back; the step redacts it.
    assert TOKEN not in everything(result)
    assert "http.request" in services.resolved[0]


async def test_basic_auth_is_accepted_and_a_wrong_password_is_refused(secure, ca_pem):
    ok, _ = await _request(
        {
            "url": f"{secure}/basic-auth/netops/{PASSWORD}",
            "auth_type": "basic",
            "auth_username": "netops",
            "auth_secret": ref("api/password"),
            "ca_bundle": ca_pem,
        }
    )
    assert ok.success, ok.error
    assert ok.output["data"] == {"authenticated": True, "authorized": True, "user": "netops"}
    assert PASSWORD not in everything(ok)

    wrong, _ = await _request(
        {
            "url": f"{secure}/basic-auth/netops/another-password",
            "auth_type": "basic",
            "auth_username": "netops",
            "auth_secret": ref("api/password"),
            "ca_bundle": ca_pem,
        }
    )
    assert not wrong.success
    assert wrong.output["status"] == 401


async def test_a_custom_header_carries_the_secret_with_its_prefix(secure, ca_pem):
    result, _ = await _request(
        {
            "url": f"{secure}/anything",
            "auth_type": "header",
            "auth_header_name": "X-Api-Key",
            "auth_prefix": "Key ",
            "auth_secret": ref("api/token"),
            "ca_bundle": ca_pem,
            "extract": {"key": "headers.X-Api-Key[0]"},
        }
    )
    assert result.success, result.error
    # The server got it (the step succeeded only with a header there); the output shows
    # it redacted.
    assert result.output["extracted"]["key"] is not None
    assert "[redacted]" in result.output["extracted"]["key"]
    assert TOKEN not in everything(result)


async def test_credentials_over_plain_http_need_allow_insecure_auth(plain):
    config = {"url": f"{plain}/bearer", "auth_type": "bearer", "auth_secret": ref("api/token")}
    refused, _ = await _request(config)
    assert not refused.success
    assert "allow_insecure_auth" in (refused.error or ""), refused.error

    allowed, _ = await _request({**config, "allow_insecure_auth": True})
    assert allowed.success, allowed.error
    assert allowed.output["data"]["authenticated"] is True


# --- TLS ----------------------------------------------------------------------


async def test_a_certificate_from_an_unknown_ca_is_refused(secure):
    result, _ = await _request({"url": f"{secure}/get"})
    assert not result.success
    assert result.output["status"] is None
    assert "certificate" in (result.error or "").lower()


async def test_the_ca_bundle_or_the_organization_cas_make_the_server_trusted(secure, ca_pem):
    pinned, _ = await _request({"url": f"{secure}/get", "ca_bundle": ca_pem})
    assert pinned.success, pinned.error

    org, _ = await _request({"url": f"{secure}/get"}, LiveServices(SECRETS, trusted_cas=ca_pem))
    assert org.success, org.error

    unverified, _ = await _request({"url": f"{secure}/get", "verify_tls": False})
    assert unverified.success, unverified.error


async def test_a_ca_bundle_pins_the_trust_and_drops_the_organization_cas(secure, ca_pem):
    """A bundle of the public CAs fails, though the organization trusts the server's CA."""
    public = Path(certifi.where()).read_text()
    result, _ = await _request(
        {"url": f"{secure}/get", "ca_bundle": public},
        LiveServices(SECRETS, trusted_cas=ca_pem),
    )
    assert not result.success
    assert "certificate" in (result.error or "").lower()


# --- Redirects ----------------------------------------------------------------


async def test_a_redirect_is_the_result_unless_followed(secure, ca_pem):
    config = {"url": f"{secure}/redirect-to?url=/anything/landed", "ca_bundle": ca_pem}
    unfollowed, _ = await _request({**config, "expected_status": "302"})
    assert unfollowed.success, unfollowed.error
    assert unfollowed.output["status"] == 302
    assert unfollowed.output["headers"]["location"] == "/anything/landed"

    followed, _ = await _request({**config, "follow_redirects": True})
    assert followed.success, followed.error
    assert followed.output["status"] == 200
    assert followed.output["url"] == f"{secure}/anything/landed"


async def test_a_redirect_to_another_origin_drops_the_credentials_and_headers(secure, ca_pem):
    port = secure.rsplit(":", 1)[1]
    # 127.0.0.1 is the same server under another host name: another origin.
    other = f"https://127.0.0.1:{port}/anything/elsewhere"
    result, _ = await _request(
        {
            "url": f"{secure}/redirect-to?url={other}",
            "follow_redirects": True,
            "auth_type": "bearer",
            "auth_secret": ref("api/token"),
            "headers": {"X-Tenant": "acme", "Accept": "application/json"},
            "ca_bundle": ca_pem,
        }
    )
    assert result.success, result.error
    echo = _received(result)
    assert result.output["url"] == other
    assert _header(echo, "Authorization") is None
    assert _header(echo, "X-Tenant") is None
    assert _header(echo, "Accept") == ["application/json"]


async def test_a_redirect_that_would_carry_the_body_elsewhere_is_refused(secure, ca_pem):
    port = secure.rsplit(":", 1)[1]
    result, _ = await _request(
        {
            "url": f"{secure}/redirect-to?url=https://127.0.0.1:{port}/anything&status_code=307",
            "method": "POST",
            "json_body": {"secret": "do-not-forward"},
            "follow_redirects": True,
            "ca_bundle": ca_pem,
        }
    )
    assert not result.success
    assert result.output["status"] == 307


async def test_a_sensitive_answer_stays_out_of_the_output(plain):
    result, _ = await _request({"url": f"{plain}/anything", "sensitive": True})
    assert result.success, result.error
    assert result.output.get("data") is None
    assert result.output.get("body") is None
    assert result.output["body_sha256"]
    assert "/anything" not in str(result.output.get("body"))
