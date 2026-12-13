# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The probe steps and the network probes against real servers.

The netlab container runs net-snmp's snmpd, nginx (plain HTTP, and TLS with a
certificate the run's own CA signed), a Dante SOCKS5 proxy with password
login and dnsmasq. ``services.run_probe`` runs the probe wheel's own probes
(``hegemony_probe_net``), as the worker's registry does. The unit tests in
``tests/test_probe_*.py`` use in-process servers (pysnmp, Python's ssl).

The wait steps and the DNS check talk to the container's own address: on a
published loopback port Docker's proxy accepts connections even while the
service behind it is down, and a DNS resolver is an address on port 53.

``scripts/run_device_integration.py network`` starts the lab; without it the
module is skipped.
"""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from urllib.parse import quote

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from hegemony_steps_probe.connectivity import ConnectivityCheckHandler
from hegemony_steps_probe.dns_check import DnsProbeHandler
from hegemony_steps_probe.http_check import HttpProbeHandler
from hegemony_steps_probe.snmp_check import SnmpProbeHandler
from hegemony_steps_probe.tls_check import TlsProbeHandler
from hegemony_steps_probe.wait_reachable import WaitReachableHandler
from hegemony_steps_probe.wait_unreachable import WaitUnreachableHandler
from tests.integration.network.harness import Netlab, ProbeServices, context

LAB = Netlab()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not LAB.available, reason="needs the lab: run scripts/run_device_integration.py network"
    ),
]

SYS_DESCR, SYS_CONTACT, SYS_NAME, SYS_LOCATION = (
    "1.3.6.1.2.1.1.1.0",
    "1.3.6.1.2.1.1.4.0",
    "1.3.6.1.2.1.1.5.0",
    "1.3.6.1.2.1.1.6.0",
)


def _snmp_services() -> ProbeServices:
    return ProbeServices(
        {
            "community": LAB.snmp_community,
            "auth": LAB.snmp_auth_key,
            "priv": LAB.snmp_priv_key,
        }
    )


def _snmp(**extra) -> dict:
    return {"port": LAB.snmp_port, "attempt_timeout_seconds": 2, "attempts": 2, **extra}


def _socks(password: str | None = None) -> str:
    secret = quote(password if password is not None else LAB.shell_password, safe="")
    return f"socks5h://{LAB.shell_user}:{secret}@127.0.0.1:{LAB.socks_port}"


def _fingerprint() -> str:
    certificate = x509.load_pem_x509_certificate(Path(LAB.cert_file).read_bytes())
    return certificate.fingerprint(hashes.SHA256()).hex()


# --- SNMP ---------------------------------------------------------------------


async def test_snmp_v2c_get_reads_the_agents_system_group():
    result = await SnmpProbeHandler().execute(
        context(
            _snmp(community="vault://it/community", oids=[SYS_NAME, SYS_LOCATION, SYS_DESCR]),
            _snmp_services(),
            ips=["127.0.0.1"],
        )
    )

    assert result.success, result.error
    values = result.output["targets"]["127.0.0.1"]["values"]
    assert values[SYS_NAME] == "netlab"
    assert values[SYS_LOCATION] == "integration-test-rack"
    assert values[SYS_DESCR].startswith("Linux")


async def test_snmp_v3_auth_priv_walk_reads_the_system_subtree():
    config = _snmp(
        version="v3",
        operation="walk",
        oids=["1.3.6.1.2.1.1"],
        username=LAB.snmp_user,
        auth_protocol="sha256",
        auth_secret="vault://it/auth",
        priv_protocol="aes128",
        priv_secret="vault://it/priv",
    )

    result = await SnmpProbeHandler().execute(context(config, _snmp_services(), ips=["127.0.0.1"]))

    assert result.success, result.error
    values = result.output["targets"]["127.0.0.1"]["values"]
    assert values[SYS_CONTACT] == "noc@netlab.test"
    assert values[SYS_NAME] == "netlab"
    assert LAB.snmp_priv_key not in str(result.output)


async def test_snmp_wrong_community_gets_no_answer():
    services = ProbeServices({"community": "not-the-community"})
    config = _snmp(community="vault://it/community", attempts=1, attempt_timeout_seconds=1)

    result = await SnmpProbeHandler().execute(context(config, services, ips=["127.0.0.1"]))

    assert result.success is False
    assert result.output["targets"]["127.0.0.1"]["ok"] is False


async def test_snmp_v3_wrong_auth_key_is_refused():
    services = ProbeServices({"auth": "wrong-auth-key-1", "priv": LAB.snmp_priv_key})
    config = _snmp(
        version="v3",
        username=LAB.snmp_user,
        auth_secret="vault://it/auth",
        priv_secret="vault://it/priv",
        attempts=1,
    )

    result = await SnmpProbeHandler().execute(context(config, services, ips=["127.0.0.1"]))

    assert result.success is False
    assert result.output["targets"]["127.0.0.1"]["ok"] is False


# --- TLS ----------------------------------------------------------------------


async def test_tls_reads_the_served_certificate_and_verifies_it_against_the_ca():
    config = {
        "port": LAB.tls_port,
        "sni": "netlab.test",
        "ca_bundle": Path(LAB.ca_file).read_text(),
        "require_valid_chain": True,
        "require_hostname_match": True,
        "expected_fingerprint": _fingerprint(),
        "min_days_left": 0,
    }

    result = await TlsProbeHandler().execute(context(config, ProbeServices(), ips=["127.0.0.1"]))

    assert result.success, result.error
    [endpoint] = result.output["endpoints"]
    assert endpoint["reachable"] is True
    assert endpoint["chain_ok"] is True
    assert endpoint["hostname_ok"] is True
    assert endpoint["matches_expected"] is True
    assert endpoint["fingerprint_sha256"] == _fingerprint()
    assert endpoint["subject_cn"] == "netlab.test"
    assert endpoint["issuer_cn"] == "Hegemony integration test CA"
    assert "netlab.test" in endpoint["sans"]
    assert endpoint["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert result.output["trust_store"] == "ca_bundle"


async def test_tls_without_the_ca_the_chain_does_not_verify():
    config = {"port": LAB.tls_port, "sni": "netlab.test", "require_valid_chain": True}

    result = await TlsProbeHandler().execute(context(config, ProbeServices(), ips=["127.0.0.1"]))

    assert result.success is False
    [endpoint] = result.output["endpoints"]
    assert endpoint["reachable"] is True
    assert endpoint["chain_ok"] is False
    assert endpoint["fingerprint_sha256"] == _fingerprint()


async def test_tls_a_name_the_certificate_does_not_cover_fails_the_host_check():
    config = {
        "port": LAB.tls_port,
        "sni": "other.example",
        "ca_bundle": Path(LAB.ca_file).read_text(),
        "require_hostname_match": True,
    }

    result = await TlsProbeHandler().execute(context(config, ProbeServices(), ips=["127.0.0.1"]))

    assert result.success is False
    [endpoint] = result.output["endpoints"]
    assert endpoint["hostname_ok"] is False


# --- HTTP, TCP, DNS and SOCKS -------------------------------------------------


async def test_http_check_reads_status_and_body():
    config = {"port": LAB.http_port, "path": "/health", "body_contains": "ok"}

    result = await HttpProbeHandler().execute(context(config, ProbeServices(), ips=["127.0.0.1"]))

    assert result.success, result.error
    target = result.output["targets"]["127.0.0.1"]
    assert target["ok"] is True
    assert target["status"] == 200


async def test_http_check_fails_on_an_unexpected_status():
    config = {"port": LAB.http_port, "path": "/missing", "expected_status": "200"}

    result = await HttpProbeHandler().execute(context(config, ProbeServices(), ips=["127.0.0.1"]))

    assert result.success is False
    assert result.output["targets"]["127.0.0.1"]["status"] == 404


async def test_connectivity_tcp_connect_to_the_ssh_port():
    services = ProbeServices()
    config = {"check_type": "tcp_connect", "port": LAB.ssh_port, "attempts": 1}

    result = await ConnectivityCheckHandler().execute(context(config, services, ips=["127.0.0.1"]))

    assert result.success, result.error
    assert services.probed == [
        ("tcp_connect", "127.0.0.1", {"timeout_ms": 10000, "port": LAB.ssh_port})
    ]


async def test_connectivity_a_closed_port_is_refused():
    config = {"check_type": "tcp_connect", "port": 9, "attempts": 1}

    result = await ConnectivityCheckHandler().execute(
        context(config, ProbeServices(), ips=[LAB.address])
    )

    assert result.success is False
    assert "refused" in (result.error or "").lower()


async def test_connectivity_http_health_through_the_socks_proxy():
    """``netlab`` resolves only inside the container: the check went through the proxy."""
    config = {
        "check_type": "http_health",
        "port": 8080,
        "url_path": "/health",
        "socks_proxy": _socks(),
        "attempts": 1,
    }

    result = await ConnectivityCheckHandler().execute(
        context(config, ProbeServices(), ips=["netlab"])
    )

    assert result.success, result.error


async def test_connectivity_socks_proxy_refuses_a_wrong_password():
    config = {
        "check_type": "tcp_connect",
        "port": 8080,
        "socks_proxy": _socks("wrong-password"),
        "attempts": 1,
    }

    result = await ConnectivityCheckHandler().execute(
        context(config, ProbeServices(), ips=["netlab"])
    )

    assert result.success is False
    assert LAB.shell_password not in (result.error or "")


async def test_dns_check_asks_the_labs_nameserver():
    config = {
        "query_name": "netlab.test",
        "record_type": "A",
        "resolver": LAB.address,
        "expected_values": ["192.0.2.10"],
    }

    result = await DnsProbeHandler().execute(context(config, ProbeServices(), ips=[LAB.address]))

    assert result.success, result.error


async def test_dns_check_fails_when_the_answer_differs():
    config = {
        "query_name": "netlab.test",
        "record_type": "A",
        "resolver": LAB.address,
        "expected_values": ["192.0.2.99"],
    }

    result = await DnsProbeHandler().execute(context(config, ProbeServices(), ips=[LAB.address]))

    assert result.success is False


@pytest.mark.skipif(shutil.which("ping") is None, reason="icmp_ping runs the system's ping")
async def test_connectivity_icmp_ping_reaches_the_container():
    config = {"check_type": "icmp_ping", "attempts": 2}

    result = await ConnectivityCheckHandler().execute(
        context(config, ProbeServices(), ips=[LAB.address])
    )

    assert result.success, result.error


# --- Waiting for a service to go down and come back ---------------------------


async def test_wait_unreachable_then_wait_reachable_follow_the_service():
    """nginx stops while the first step waits, and starts while the second does."""
    port_check = {
        "check_type": "tcp_connect",
        "port": 8080,
        "max_wait_seconds": 60,
        "stable_seconds": 2,
        "poll_interval_seconds": 1,
        "connect_timeout_seconds": 2,
    }
    try:
        down = asyncio.ensure_future(
            WaitUnreachableHandler().execute(
                context(dict(port_check), ProbeServices(), ips=[LAB.address])
            )
        )
        await asyncio.sleep(2)
        assert not down.done()
        LAB.exec("nginx", "-s", "stop")
        went_down = await down

        up = asyncio.ensure_future(
            WaitReachableHandler().execute(
                context(dict(port_check), ProbeServices(), ips=[LAB.address])
            )
        )
        await asyncio.sleep(2)
        assert not up.done()
        LAB.exec("nginx")
        came_up = await up
    finally:
        LAB.exec("sh", "-c", "pgrep nginx >/dev/null || nginx")

    assert went_down.success, went_down.error
    assert came_up.success, came_up.error
