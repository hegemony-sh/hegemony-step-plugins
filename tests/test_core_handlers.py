# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Registration and metadata smoke tests for the handler wheels.

Deep behavioral coverage for these handlers lives in the platform repo (which
exercises them through the installed wheels with host-bound services); this
suite pins what the wheels themselves own: per-wheel handler sets, namespace
discipline, metadata, and config schemas.
"""

import asyncio
import json
from typing import Any, cast

import pytest

import hegemony_steps_container
import hegemony_steps_evidence
import hegemony_steps_flow
import hegemony_steps_general
import hegemony_steps_git
import hegemony_steps_glpi
import hegemony_steps_gnmi
import hegemony_steps_http
import hegemony_steps_inventory
import hegemony_steps_jira
import hegemony_steps_monitor
import hegemony_steps_netbox
import hegemony_steps_netcli
import hegemony_steps_netconf
import hegemony_steps_probe
import hegemony_steps_secret
import hegemony_steps_servicenow
import hegemony_steps_shell
from hegemony_step_sdk import BaseHandler, HandlerContext, HandlerServices, ProbeResult, StepKind

# module, claimed namespace prefix (= entry-point name), expected handler ids
WHEELS = [
    (hegemony_steps_general, "general", {"general.noop", "general.sleep"}),
    (
        hegemony_steps_probe,
        "probe",
        {
            "probe.connectivity",
            "probe.wait_reachable",
            "probe.wait_unreachable",
            "probe.http",
            "probe.dns",
            "probe.snmp",
            "probe.tls",
        },
    ),
    (
        hegemony_steps_netcli,
        "netcli",
        {"netcli.execute", "netcli.collect_evidence", "netcli.file_download", "netcli.wait_for"},
    ),
    (hegemony_steps_evidence, "evidence", {"evidence.assert", "evidence.compare"}),
    (hegemony_steps_container, "container", {"container.run", "container.build"}),
    (hegemony_steps_shell, "shell", {"shell.execute", "shell.file_download", "shell.wait_for"}),
    (hegemony_steps_flow, "flow", {"flow.run", "flow.notify", "flow.approval_watch"}),
    (hegemony_steps_monitor, "monitor", {"monitor.connectivity"}),
    (hegemony_steps_http, "http", {"http.request"}),
    (hegemony_steps_secret, "secret", {"secret.write"}),
    (hegemony_steps_inventory, "inventory", {"inventory.sync"}),
    (hegemony_steps_git, "git", {"git.commit"}),
    (
        hegemony_steps_netconf,
        "netconf",
        {
            "netconf.get",
            "netconf.edit_config",
            "netconf.commit",
            "netconf.cancel_commit",
            "netconf.rpc",
        },
    ),
    (
        hegemony_steps_gnmi,
        "gnmi",
        {"gnmi.get", "gnmi.set", "gnmi.commit", "gnmi.cancel_commit"},
    ),
    (
        hegemony_steps_netbox,
        "netbox",
        {
            "netbox.request",
            "netbox.ipam.allocate",
            "netbox.ipam.release",
            "netbox.render_config",
        },
    ),
    (
        hegemony_steps_jira,
        "jira",
        {
            "jira.issue.create",
            "jira.issue.comment",
            "jira.issue.transition",
            "jira.issue.get",
            "jira.issue.wait",
        },
    ),
    (
        hegemony_steps_servicenow,
        "servicenow",
        {
            "servicenow.change.create",
            "servicenow.change.comment",
            "servicenow.change.update",
            "servicenow.change.get",
            "servicenow.change.wait",
        },
    ),
    (
        hegemony_steps_glpi,
        "glpi",
        {
            "glpi.change.create",
            "glpi.change.comment",
            "glpi.change.update",
            "glpi.change.get",
            "glpi.change.wait",
        },
    ),
]

HIDDEN_IDS = {"general.noop", "flow.approval_watch"}


class RecordingRegistry:
    api_version = 1

    def __init__(self) -> None:
        # list[Any]: the protocol's parameter type is plain ``type`` (duck-typed).
        self.registered: list[Any] = []

    def register_handler_type(self, handler_class: type) -> None:
        self.registered.append(handler_class)


@pytest.mark.parametrize(("module", "namespace", "expected_ids"), WHEELS)
def test_register_registers_declared_handlers(module, namespace, expected_ids):
    registry = RecordingRegistry()
    module.register(registry)
    ids = {cls.handler_id for cls in registry.registered}
    assert ids == expected_ids
    assert len(registry.registered) == len(expected_ids)


@pytest.mark.parametrize(("module", "namespace", "expected_ids"), WHEELS)
def test_all_ids_stay_inside_the_claimed_namespace(module, namespace, expected_ids):
    for cls in module.ALL_HANDLERS:
        assert cls.handler_id.startswith(namespace + "."), cls.handler_id


@pytest.mark.parametrize(("module", "namespace", "expected_ids"), WHEELS)
def test_handlers_are_well_formed(module, namespace, expected_ids):
    for cls in module.ALL_HANDLERS:
        assert issubclass(cls, BaseHandler), cls
        assert cls.supported_kinds, cls
        assert all(isinstance(kind, StepKind) for kind in cls.supported_kinds), cls
        model = cls.config_model
        assert model is not None, cls.handler_id
        json.dumps(model.model_json_schema())
        if cls.handler_id in HIDDEN_IDS:
            assert cls.hidden, cls.handler_id
        else:
            assert not cls.hidden, cls.handler_id
            assert cls.display_name and cls.display_name != cls.handler_id, cls.handler_id
            assert cls.description, cls.handler_id
            assert cls.category, cls.handler_id


def test_no_duplicate_ids_across_wheels():
    all_ids: list[str] = []
    for module, _ns, _expected in WHEELS:
        all_ids += [cls.handler_id for cls in module.ALL_HANDLERS]
    # The total follows the table above, so a new wheel never has to guess what
    # another branch's count will be when the two merge.
    assert len(all_ids) == len(set(all_ids)) == sum(len(expected) for _, _, expected in WHEELS)


def test_connectivity_check_type_is_registry_driven():
    """check_type is a plain string marked for host enum injection, not a static Literal."""
    from hegemony_steps_probe.connectivity import ConnectivityCheckConfig

    prop = ConnectivityCheckConfig.model_json_schema()["properties"]["check_type"]
    assert prop.get("type") == "string"
    assert "enum" not in prop  # the host injects options from the probe registry
    assert prop["x_options_source"] == "probes"


async def test_connectivity_probe_runs_through_services_run_probe():
    """probe.connectivity delegates each check to the host's shared probe registry."""
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    calls: list[tuple[str, str, dict[str, Any]]] = []

    class _Services:
        async def run_probe(self, check_type, address, options):
            calls.append((check_type, address, options))
            return ProbeResult(ok=True, metrics={"connect_ms": 1.2})

    handler = ConnectivityCheckHandler()
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"check_type": "tcp_connect", "port": 443, "timeout_sec": 3},
        target_roles=["primary"],
        target_devices_by_role={"primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1"}]},
        services=cast(HandlerServices, _Services()),
    )
    result = await handler.execute(ctx)
    assert result.success is True
    assert calls == [("tcp_connect", "192.0.2.1", {"timeout_ms": 3000, "port": 443})]


async def test_connectivity_probe_forwards_socks_proxy():
    """The socks_proxy option rides the existing config path into run_probe."""
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    calls: list[tuple[str, str, dict[str, Any]]] = []

    class _Services:
        async def run_probe(self, check_type, address, options):
            calls.append((check_type, address, options))
            return ProbeResult(ok=True, metrics={"connect_ms": 1.2})

    handler = ConnectivityCheckHandler()
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={
            "check_type": "tcp_connect",
            "port": 22,
            "timeout_sec": 3,
            "socks_proxy": "socks5://jump:pw@dind:1080",
        },
        target_roles=["primary"],
        target_devices_by_role={"primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1"}]},
        services=cast(HandlerServices, _Services()),
    )
    result = await handler.execute(ctx)
    assert result.success is True
    assert calls[0][2]["socks_proxy"] == "socks5://jump:pw@dind:1080"


async def test_connectivity_probe_reports_unsupported_check_type():
    """A known-but-unregistered check type surfaces as a clean failure, not a crash."""
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    class _Services:
        async def run_probe(self, check_type, address, options):
            raise KeyError(check_type)

    handler = ConnectivityCheckHandler()
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"check_type": "tls_handshake", "port": 443},
        target_roles=["primary"],
        target_devices_by_role={"primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1"}]},
        services=cast(HandlerServices, _Services()),
    )
    result = await handler.execute(ctx)
    assert result.success is False
    assert "not available" in (result.error or "")


def _ip_target_ctx(handler_config: dict[str, Any], ips: list[str], services=None, **kwargs):
    """A ctx targeted purely by direct-IP selectors — no devices, no roles."""
    return HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config=handler_config,
        step_target_ips=ips,
        services=cast(HandlerServices, services) if services is not None else None,
        **kwargs,
    )


async def test_connectivity_probe_accepts_direct_ip_targets():
    """A probe aims at addresses, not at inventory: IP selectors alone are a
    complete targeting — this exact shape used to fail 'No target devices
    configured' while the monitor handler accepted it."""
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    calls: list[str] = []

    class _Services:
        async def run_probe(self, check_type, address, options):
            calls.append(address)
            return ProbeResult(ok=True, metrics={"rtt_ms": 2.5})

    handler = ConnectivityCheckHandler()
    ctx = _ip_target_ctx(
        {"check_type": "icmp_ping", "timeout_sec": 3},
        ["192.0.2.7", "192.0.2.8"],
        services=_Services(),
    )
    result = await handler.execute(ctx)
    assert result.success is True, result.error
    assert calls == ["192.0.2.7", "192.0.2.8"]
    assert result.summary == "icmp_ping: 2/2 targets OK"
    # No inventory identity: the evidence must not invent one — the artifact
    # column behind device_id is a UUID and an address would not survive it.
    assert [e["device_id"] for e in result.evidence] == [None, None]
    assert result.metrics == {"192.0.2.7_ms": 2.5, "192.0.2.8_ms": 2.5}


async def test_connectivity_probe_output_holds_every_targets_result():
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    class _Services:
        async def run_probe(self, check_type, address, options):
            if address == "192.0.2.8":
                return ProbeResult(ok=False, error_kind="timeout", error_detail="no reply")
            return ProbeResult(ok=True, metrics={"rtt_ms": 2.5})

    ctx = _ip_target_ctx(
        {"check_type": "icmp_ping", "timeout_sec": 3},
        ["192.0.2.7", "192.0.2.8"],
        services=_Services(),
    )
    result = await ConnectivityCheckHandler().execute(ctx)

    assert result.success is False
    assert result.output is not None
    targets = result.output["targets"]
    assert targets["192.0.2.7"]["ok"] is True
    assert targets["192.0.2.7"]["check_type"] == "icmp_ping"
    assert targets["192.0.2.8"]["ok"] is False
    assert targets["192.0.2.8"]["error"]


async def test_connectivity_probe_unions_devices_and_ips():
    """Devices and direct IPs are one target list, devices first."""
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler

    calls: list[str] = []

    class _Services:
        async def run_probe(self, check_type, address, options):
            calls.append(address)
            return ProbeResult(ok=True, metrics={"connect_ms": 1.0})

    handler = ConnectivityCheckHandler()
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"check_type": "tcp_connect", "port": 443},
        target_roles=["primary"],
        target_devices_by_role={"primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1"}]},
        step_target_ips=["198.51.100.9"],
        services=cast(HandlerServices, _Services()),
    )
    result = await handler.execute(ctx)
    assert result.success is True, result.error
    assert calls == ["192.0.2.1", "198.51.100.9"]
    assert result.summary == "tcp_connect: 2/2 targets OK"


async def test_connectivity_port_defaults_by_check_type():
    """An empty Port is 80 for HTTP Health, and 22 for the others as it always was."""
    from hegemony_step_sdk import ProbeResult
    from hegemony_steps_probe.connectivity import (
        ConnectivityCheckConfig,
        ConnectivityCheckHandler,
    )

    calls: list[tuple[str, int | None]] = []

    class _Services:
        async def run_probe(self, check_type, address, options):
            calls.append((check_type, options.get("port")))
            return ProbeResult(ok=True)

    handler = ConnectivityCheckHandler()
    # A new step starts without a port, so the check's own default applies.
    assert "port" not in handler.default_config
    assert ConnectivityCheckConfig().port is None
    configs: list[dict[str, Any]] = [
        {},
        {"check_type": "http_health"},
        {"check_type": "http_health", "port": None},
        {"check_type": "http_health", "port": 8080},
        {"check_type": "tcp_connect", "port": 443},
    ]
    for config in configs:
        result = await handler.execute(_ip_target_ctx(config, ["192.0.2.7"], services=_Services()))
        assert result.success is True, (config, result.error)
    assert calls == [
        ("tcp_connect", 22),
        ("http_health", 80),
        ("http_health", 80),
        ("http_health", 8080),
        ("tcp_connect", 443),
    ]


async def test_probe_handlers_fail_the_same_way_without_any_target():
    """All four probe handlers speak with one voice when nothing is targeted."""
    from hegemony_steps_probe.connectivity import ConnectivityCheckHandler
    from hegemony_steps_probe.dns_check import DnsProbeHandler
    from hegemony_steps_probe.http_check import HttpProbeHandler
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler
    from hegemony_steps_probe.wait_unreachable import WaitUnreachableHandler

    for handler in (
        ConnectivityCheckHandler(),
        DnsProbeHandler(),
        HttpProbeHandler(),
        WaitReachableHandler(),
        WaitUnreachableHandler(),
    ):
        result = await handler.execute(_ip_target_ctx({}, []))
        assert result.success is False, handler.handler_id
        assert result.error == "No target devices or IPs configured", handler.handler_id


async def test_dns_probe_refuses_a_bare_ip_target_without_a_query_name(monkeypatch):
    """An IP literal is not a DNS question. Without a Name to Resolve the
    target fails with a pointed message instead of a baffling NXDOMAIN; with
    one, the IP target is simply where the question came from."""
    from hegemony_steps_probe import dns_check
    from hegemony_steps_probe.dns_check import DnsProbeHandler

    handler = DnsProbeHandler()
    result = await handler.execute(_ip_target_ctx({}, ["192.0.2.7"]))
    assert result.success is False
    assert "IP target needs a Name to Resolve" in (result.error or "")

    async def fake_resolve(query_name, record_type, *, resolver_ip="", timeout_sec=5.0):
        assert query_name == "device.example.com"
        return ["192.0.2.7"]

    monkeypatch.setattr(dns_check, "resolve_records", fake_resolve)
    result = await handler.execute(
        _ip_target_ctx({"query_name": "device.example.com"}, ["192.0.2.7"])
    )
    assert result.success is True, result.error
    # Later steps read each target's answer from the step's output.
    assert result.output is not None
    target = result.output["targets"]["192.0.2.7"]
    assert target["ok"] is True
    assert target["error"] is None
    assert "device_id" not in target
    assert "device_name" not in target


def test_probe_output_keeps_targets_that_share_a_name_apart():
    from hegemony_steps_probe.targets import TargetOutcome, chain_output

    def outcome(device_id):
        return TargetOutcome(
            name="edge", ok=True, evidence={"content_json": {"device_id": device_id}}
        )

    targets = chain_output([outcome("d1"), outcome("d2"), outcome(None)])["targets"]
    assert sorted(targets) == ["edge", "edge (d1)", "edge (d2)"]


async def test_probe_output_lists_failed_targets_too():
    """A failed target keeps its own ok and error, whatever its evidence says."""
    from hegemony_steps_probe.targets import TargetOutcome, chain_output

    outcomes = [
        TargetOutcome(
            name="r1",
            ok=True,
            latency_ms=1.5,
            # Evidence keys named like the outcome's own fields lose to them.
            evidence={
                "content_json": {
                    "device_id": "d1",
                    "success": True,
                    "status": 200,
                    "ok": False,
                    "latency_ms": 99.0,
                }
            },
        ),
        TargetOutcome(name="r2", ok=False, error="no address"),
    ]
    assert chain_output(outcomes) == {
        "targets": {
            "r1": {"ok": True, "error": None, "latency_ms": 1.5, "status": 200},
            "r2": {"ok": False, "error": "no address", "latency_ms": None},
        }
    }


async def test_dns_probe_puts_a_chosen_resolver_through_the_egress_gate(monkeypatch):
    """A chosen nameserver is a destination the policy must see, on UDP and TCP."""
    from hegemony_steps_probe import dns_check
    from hegemony_steps_probe.dns_check import DnsProbeHandler

    gated: list[tuple[str, int, str, str]] = []
    asked: list[str] = []

    class _Services:
        async def enforce_egress(self, host, port, *, proto, kind):
            gated.append((host, port, proto, kind))

    async def fake_resolve(query_name, record_type, *, resolver_ip="", timeout_sec=5.0):
        asked.append(resolver_ip)
        return ["192.0.2.7"]

    monkeypatch.setattr(dns_check, "resolve_records", fake_resolve)
    config = {"query_name": "device.example.com", "resolver": "2001:db8::53"}
    ctx = _ip_target_ctx(config, ["192.0.2.7"], services=_Services())
    result = await DnsProbeHandler().execute(ctx)
    assert result.success is True, result.error
    assert gated == [
        ("2001:db8::53", 53, "udp", "dns query"),
        ("2001:db8::53", 53, "tcp", "dns query"),
    ]
    assert asked == ["2001:db8::53"]


async def test_dns_probe_does_not_ask_a_resolver_the_policy_denies(monkeypatch):
    from hegemony_steps_probe import dns_check
    from hegemony_steps_probe.dns_check import DnsProbeHandler

    class _Denied(Exception):
        pass

    class _Services:
        async def enforce_egress(self, host, port, *, proto, kind):
            raise _Denied(f"{kind} to {host} refused by the flow egress policy")

    async def fail_resolve(*args, **kwargs):
        raise AssertionError("the denied resolver was asked")

    monkeypatch.setattr(dns_check, "resolve_records", fail_resolve)
    config = {"query_name": "device.example.com", "resolver": "198.51.100.53"}
    ctx = _ip_target_ctx(config, ["192.0.2.7"], services=_Services())
    with pytest.raises(_Denied):
        await DnsProbeHandler().execute(ctx)


async def test_dns_probe_refuses_a_resolver_when_no_gate_can_check_it(monkeypatch):
    """Fail closed: a host without enforce_egress cannot apply the policy."""
    from hegemony_steps_probe import dns_check
    from hegemony_steps_probe.dns_check import DnsProbeHandler

    async def fail_resolve(*args, **kwargs):
        raise AssertionError("an unchecked resolver was asked")

    monkeypatch.setattr(dns_check, "resolve_records", fail_resolve)
    config = {"query_name": "device.example.com", "resolver": "192.0.2.53"}
    for services in (None, type("_Services", (), {})()):
        result = await DnsProbeHandler().execute(
            _ip_target_ctx(config, ["192.0.2.7"], services=services)
        )
        assert result.success is False
        assert "cannot apply the flow's network policy" in (result.error or "")


@pytest.mark.parametrize(
    "resolver", ["dns.google", "1.2.3.4:53", "https://dns.google/dns-query", "tls://1.1.1.1"]
)
async def test_dns_probe_refuses_a_resolver_that_is_not_an_ip(monkeypatch, resolver):
    from hegemony_steps_probe import dns_check
    from hegemony_steps_probe.dns_check import DnsProbeConfig, DnsProbeHandler

    async def fail_resolve(*args, **kwargs):
        raise AssertionError("an invalid resolver was asked")

    monkeypatch.setattr(dns_check, "resolve_records", fail_resolve)
    config = {"query_name": "device.example.com", "resolver": resolver}
    assert DnsProbeHandler().validate_config(config)
    with pytest.raises(ValueError):
        DnsProbeConfig.model_validate(config)
    result = await DnsProbeHandler().execute(_ip_target_ctx(config, ["192.0.2.7"]))
    assert result.success is False
    assert "must be a nameserver IP address" in (result.error or "")


class _FakeProbes:
    """services.run_probe stand-in: records each call and gives one answer."""

    def __init__(self, answer: ProbeResult | BaseException | None = None) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.answer = answer if answer is not None else ProbeResult(ok=True)

    async def run_probe(self, check_type, address, options):
        self.calls.append((check_type, address, dict(options)))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


#: A wait that succeeds on the second poll, about a second in.
_QUICK_WAIT = {"max_wait_seconds": 10, "stable_seconds": 1, "poll_interval": 1}


def _device_and_ip_ctx(config: dict[str, Any], services: Any) -> HandlerContext:
    """One device with an inventory mgmt_port, and one direct-IP target."""
    return HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config=config,
        target_roles=["primary"],
        target_devices_by_role={
            "primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1", "mgmt_port": 2222}]
        },
        step_target_ips=["2001:db8::7"],
        services=cast(HandlerServices, services),
    )


async def test_wait_reachable_accepts_ip_targets():
    """Reachability needs an address, not a device record."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes()
    ctx = _ip_target_ctx(dict(_QUICK_WAIT), ["192.0.2.7"], services=probes)
    result = await WaitReachableHandler().execute(ctx)
    assert result.success is True, result.error
    assert {call[1] for call in probes.calls} == {"192.0.2.7"}
    assert [e["device_id"] for e in result.evidence] == [None]
    assert "target(s) stable" in (result.summary or "")


def test_wait_reachable_declares_its_connect_timeout():
    """connect_timeout was read but never declared, so nothing validated it."""
    from hegemony_steps_probe.wait_reachable import WaitReachableConfig, WaitReachableHandler

    prop = WaitReachableConfig.model_json_schema()["properties"]["connect_timeout_seconds"]
    assert (prop["default"], prop["minimum"], prop["maximum"]) == (5, 1, 60)
    # Steps saved with the old key keep their value.
    assert WaitReachableConfig.model_validate({"connect_timeout": "7"}).connect_timeout_seconds == 7
    assert WaitReachableHandler().validate_config({"connect_timeout": "abc"})
    assert WaitReachableHandler().validate_config({"connect_timeout_seconds": 61})


@pytest.mark.parametrize(
    ("config", "expected_ms"),
    [({"connect_timeout_seconds": 3}, 3000), ({"connect_timeout": "2"}, 2000)],
)
async def test_wait_reachable_polls_with_the_validated_connect_timeout(config, expected_ms):
    """A string timeout used to reach asyncio.wait_for, whose TypeError the
    check swallowed: every target stayed "unreachable" until the deadline."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes()
    ctx = _ip_target_ctx({**_QUICK_WAIT, **config}, ["192.0.2.7"], services=probes)
    result = await WaitReachableHandler().execute(ctx)
    assert result.success is True, result.error
    assert {call[2]["timeout_ms"] for call in probes.calls} == {expected_ms}


async def test_wait_reachable_refuses_an_invalid_config():
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    ctx = _ip_target_ctx({"connect_timeout": "soon"}, ["192.0.2.7"])
    result = await WaitReachableHandler().execute(ctx)
    assert result.success is False
    assert "Invalid probe.wait_reachable config" in (result.error or "")


@pytest.mark.parametrize(
    ("config", "valid"),
    [
        ({"max_wait_seconds": 30, "stable_seconds": 30}, False),
        ({"max_wait_seconds": 20}, False),  # the default 30 s window
        ({"max_wait": 10, "stable_seconds": 12}, False),
        ({"max_wait_seconds": 31}, True),
        ({"max_wait_seconds": 2, "stable_seconds": 1}, True),
    ],
)
def test_wait_reachable_refuses_a_window_as_long_as_the_wait(config, valid):
    """No target can complete a window that does not end before the deadline."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    errors = WaitReachableHandler().validate_config(config)
    if valid:
        assert errors == []
    else:
        assert len(errors) == 1
        assert "must be shorter than max_wait_seconds" in errors[0]


async def test_wait_reachable_does_not_poll_with_a_window_as_long_as_the_wait():
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes()
    config = {"max_wait_seconds": 30, "stable_seconds": 30}
    result = await WaitReachableHandler().execute(_ip_target_ctx(config, ["192.0.2.7"], probes))
    assert result.success is False
    assert (result.error or "").startswith("Invalid probe.wait_reachable config: ")
    assert "stable_seconds (30) must be shorter than max_wait_seconds (30)" in (result.error or "")
    assert probes.calls == []


@pytest.mark.parametrize(
    ("ips", "error", "summary"),
    [
        (
            ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            "Timeout waiting for targets - not reachable: 192.0.2.2; "
            "reachable but not yet stable for 1s: 192.0.2.3",
            "Targets not reachable after 2s",
        ),
        (
            ["192.0.2.3"],
            "Timeout waiting for targets - reachable but not yet stable for 1s: 192.0.2.3",
            "Targets not stable after 2s",
        ),
    ],
    ids=["some_unreachable", "all_reachable"],
)
async def test_wait_reachable_names_unreachable_and_unsettled_targets_apart(ips, error, summary):
    """At the deadline the error names the targets that were not reachable and,
    apart from them, those still partway through their window. A wait where
    every target answered used to fail naming none of them."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    class _Probes(_FakeProbes):
        """192.0.2.1 always answers, 192.0.2.2 never, 192.0.2.3 from its second poll."""

        async def run_probe(self, check_type, address, options):
            polls = sum(1 for call in self.calls if call[1] == address)
            self.calls.append((check_type, address, dict(options)))
            ok = address == "192.0.2.1" or (address == "192.0.2.3" and polls >= 1)
            return ProbeResult(ok=ok)

    config = {"max_wait_seconds": 2, "stable_seconds": 1, "poll_interval": 1}
    result = await WaitReachableHandler().execute(_ip_target_ctx(config, ips, _Probes()))
    assert result.success is False
    assert result.error == error
    assert result.summary == summary


def test_wait_reachable_check_type_is_registry_driven():
    from hegemony_steps_probe.wait_reachable import WaitReachableConfig

    props = WaitReachableConfig.model_json_schema()["properties"]
    assert props["check_type"]["default"] == "tcp_connect"
    assert "enum" not in props["check_type"]  # the host injects the probe ids
    assert props["check_type"]["x_options_source"] == "probes"
    assert props["port"]["x_hide_when"] == {"field": "check_type", "value": "icmp_ping"}
    assert props["socks_proxy"]["default"] == ""


def test_wait_reachable_offers_the_url_path_of_probe_connectivity():
    """HTTP Health always requested /health: the path had no setting here."""
    from hegemony_steps_probe.connectivity import ConnectivityCheckConfig
    from hegemony_steps_probe.wait_reachable import WaitReachableConfig

    wait = WaitReachableConfig.model_json_schema()["properties"]["url_path"]
    one_shot = ConnectivityCheckConfig.model_json_schema()["properties"]["url_path"]
    assert wait == one_shot
    assert wait["default"] == ""


async def test_wait_reachable_defaults_poll_tcp_on_the_management_port():
    """Without the new settings a poll is today's TCP connect: a device on
    its inventory mgmt_port, a direct IP (IPv6 too) on 22."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes()
    result = await WaitReachableHandler().execute(_device_and_ip_ctx(dict(_QUICK_WAIT), probes))
    assert result.success is True, result.error
    first_round = probes.calls[:2]
    assert first_round == [
        ("tcp_connect", "192.0.2.1", {"timeout_ms": 5000, "port": 2222}),
        ("tcp_connect", "2001:db8::7", {"timeout_ms": 5000, "port": 22}),
    ]
    assert [
        (e["content_json"]["check_type"], e["content_json"]["port"]) for e in result.evidence
    ] == [
        ("tcp_connect", 2222),
        ("tcp_connect", 22),
    ]


@pytest.mark.parametrize(
    ("config", "device_options", "ip_options"),
    [
        ({"port": 443}, {"port": 443}, {"port": 443}),
        (
            {"check_type": "http_health"},
            {"port": 80, "url_path": "/health"},
            {"port": 80, "url_path": "/health"},
        ),
        (
            {"check_type": "http_health", "url_path": "/api/ready"},
            {"port": 80, "url_path": "/api/ready"},
            {"port": 80, "url_path": "/api/ready"},
        ),
        ({"check_type": "icmp_ping", "port": 443}, {"count": 1}, {"count": 1}),
        ({"url_path": "/api/ready"}, {"port": 2222}, {"port": 22}),
        (
            {"socks_proxy": " socks5://jump:pw@dind:1080 "},
            {"port": 2222, "socks_proxy": "socks5://jump:pw@dind:1080"},
            {"port": 22, "socks_proxy": "socks5://jump:pw@dind:1080"},
        ),
    ],
)
async def test_wait_reachable_polls_with_the_check_type_port_and_proxy(
    config, device_options, ip_options
):
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes()
    ctx = _device_and_ip_ctx({**_QUICK_WAIT, **config}, probes)
    result = await WaitReachableHandler().execute(ctx)
    assert result.success is True, result.error
    check_type = config.get("check_type", "tcp_connect")
    assert probes.calls[:2] == [
        (check_type, "192.0.2.1", {"timeout_ms": 5000, **device_options}),
        (check_type, "2001:db8::7", {"timeout_ms": 5000, **ip_options}),
    ]
    ports = [e["content_json"]["port"] for e in result.evidence]
    assert ports == [device_options.get("port"), ip_options.get("port")]


async def test_wait_reachable_fails_on_the_first_poll_of_a_denied_target():
    """run_probe applies the egress gate; a denial ends the wait at once."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    class _Denied(Exception):
        pass

    probes = _FakeProbes(_Denied("probe to 192.0.2.7 refused by the flow egress policy"))
    ctx = _ip_target_ctx({"max_wait_seconds": 300}, ["192.0.2.7"], services=probes)
    with pytest.raises(_Denied):
        await asyncio.wait_for(WaitReachableHandler().execute(ctx), timeout=5)
    assert len(probes.calls) == 1


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (KeyError("tcp_connect"), "Check type 'tcp_connect' is not available on this worker"),
        (
            ProbeResult(
                ok=False,
                error_kind="config_error",
                error_detail="icmp_ping cannot use socks_proxy",
            ),
            "tcp_connect cannot run against 192.0.2.7: icmp_ping cannot use socks_proxy",
        ),
    ],
)
async def test_wait_reachable_fails_at_once_when_the_check_cannot_run(answer, error):
    """An unknown check type or refused options fail every poll the same
    way, so the step says so instead of polling until the deadline."""
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = _FakeProbes(answer)
    ctx = _ip_target_ctx({"max_wait_seconds": 300}, ["192.0.2.7"], services=probes)
    result = await asyncio.wait_for(WaitReachableHandler().execute(ctx), timeout=5)
    assert result.success is False
    assert result.error == error
    assert len(probes.calls) == 1


@pytest.mark.parametrize("check_type", ["tcp_connect", "http_health"])
async def test_wait_reachable_stops_at_once_on_an_invalid_proxy(check_type):
    """The bundled probes report a SOCKS5 Proxy that is no socks5:// URL as
    a config_error, so the wait ends on the first poll instead of polling a
    setting that cannot work until Max Wait (sec)."""
    from hegemony_probe_net.http_health import HttpHealthProbe
    from hegemony_probe_net.tcp_connect import TcpConnectProbe
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    probes = {"tcp_connect": TcpConnectProbe(), "http_health": HttpHealthProbe()}

    class _BundledProbes(_FakeProbes):
        async def run_probe(self, check_type, address, options):
            self.calls.append((check_type, address, dict(options)))
            return await probes[check_type].execute(address, options)

    services = _BundledProbes()
    config = {"check_type": check_type, "max_wait_seconds": 300, "socks_proxy": "socks5://dind"}
    ctx = _ip_target_ctx(config, ["192.0.2.7"], services=services)
    result = await asyncio.wait_for(WaitReachableHandler().execute(ctx), timeout=5)
    assert result.success is False
    assert result.error == (
        f"{check_type} cannot run against 192.0.2.7: socks_proxy requires host and port "
        "(e.g. socks5://user:pass@dind:1080)"
    )
    assert len(services.calls) == 1


async def test_wait_reachable_measures_each_target_up_to_its_own_answer():
    """A slow poll of one target must not count toward another's window.

    Polled one after another, both targets answer at 0 s. In the second
    round 192.0.2.7 answers at 1 s and 192.0.2.8 at 2.5 s. The round ends
    2.5 s after the first answers, but 192.0.2.7's answers span only 1 s of
    the 2 s window, so the wait needs a third round.
    """
    from hegemony_steps_probe.wait_reachable import WaitReachableHandler

    class _SlowSecondPoll(_FakeProbes):
        async def run_probe(self, check_type, address, options):
            polls = sum(1 for call in self.calls if call[1] == address)
            if address == "192.0.2.8" and polls == 1:
                await asyncio.sleep(1.5)
            return await super().run_probe(check_type, address, options)

    probes = _SlowSecondPoll()
    config = {
        "max_wait_seconds": 10,
        "stable_seconds": 2,
        "poll_interval": 1,
        "max_parallel_devices": 1,
    }
    ctx = _ip_target_ctx(config, ["192.0.2.7", "192.0.2.8"], services=probes)
    result = await WaitReachableHandler().execute(ctx)
    assert result.success is True, result.error
    assert result.metrics["attempts"] == 3


async def test_http_probe_brackets_ipv6_literals_and_gates_every_hop(monkeypatch):
    """IPv6 authorities are bracketed, and each request walks the egress gate."""
    import httpx

    from hegemony_steps_probe import http_check
    from hegemony_steps_probe.http_check import HttpProbeHandler

    seen_urls: list[str] = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        """Record each URL the client actually sends and answer 200."""
        seen_urls.append(str(request.url))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(transport_handler)
    real_client = httpx.AsyncClient

    def client_with_mock_transport(**kwargs):
        """The handler's own client, rerouted through the mock transport."""
        kwargs["transport"] = transport
        return real_client(**kwargs)

    monkeypatch.setattr(http_check.httpx, "AsyncClient", client_with_mock_transport)

    gated: list[tuple[str, int]] = []

    class _Services:
        async def enforce_egress(self, host, port, *, proto, kind):
            gated.append((host, port))

    handler = HttpProbeHandler()
    ctx = _ip_target_ctx(
        {"scheme": "http", "path": "/health", "port": 8080},
        ["2001:db8::7"],
        services=_Services(),
    )
    result = await handler.execute(ctx)
    assert result.success is True, result.error
    assert seen_urls == ["http://[2001:db8::7]:8080/health"]
    # The gate saw the unbracketed host with the effective port.
    assert gated == [("2001:db8::7", 8080)]
    assert result.output is not None
    target = result.output["targets"]["2001:db8::7"]
    assert target["ok"] is True
    assert target["url"] == "http://[2001:db8::7]:8080/health"


async def test_http_probe_trusts_the_organization_cas_on_https(monkeypatch):
    """HTTPS checks trust the default store plus the organization's trusted CAs;
    a host without the service, or an organization without CAs, verifies as before."""
    import ssl

    import httpx

    from hegemony_steps_probe import http_check
    from hegemony_steps_probe.http_check import HttpProbeHandler

    verify_seen: list[Any] = []
    real_client = httpx.AsyncClient

    def client_with_mock_transport(**kwargs):
        verify_seen.append(kwargs.get("verify"))
        kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(200))
        return real_client(**kwargs)

    monkeypatch.setattr(http_check.httpx, "AsyncClient", client_with_mock_transport)

    from pathlib import Path

    import certifi

    pem = Path(certifi.where()).read_text(encoding="ascii")
    start = pem.index("-----BEGIN CERTIFICATE-----")
    end = pem.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
    org_ca = pem[start:end] + "\n"

    class _Services:
        def __init__(self, org_pem: str | None) -> None:
            self.org_pem = org_pem

        async def enforce_egress(self, host, port, *, proto, kind):
            return None

        def __getattr__(self, name):
            org_pem = self.org_pem
            if name == "trusted_ca_certificates" and org_pem is not None:

                async def trusted_ca_certificates() -> str:
                    return org_pem

                return trusted_ca_certificates
            raise AttributeError(name)

    config = {"scheme": "https", "path": "/", "port": 8443}
    for services in (_Services(org_ca), _Services(""), _Services(None)):
        ctx = _ip_target_ctx(config, ["192.0.2.7"], services=services)
        result = await HttpProbeHandler().execute(ctx)
        assert result.success is True, result.error
    with_org, empty, old_host = verify_seen
    assert isinstance(with_org, ssl.SSLContext)
    assert empty is True and old_host is True

    ctx = _ip_target_ctx({**config, "verify_tls": False}, ["192.0.2.7"], services=_Services(org_ca))
    await HttpProbeHandler().execute(ctx)
    assert verify_seen[-1] is False

    class _Unavailable(_Services):
        async def trusted_ca_certificates(self) -> str:
            raise RuntimeError("database unavailable")

    # Plain HTTP still runs; an HTTPS check fails rather than trust less than it should.
    plain = _ip_target_ctx({**config, "scheme": "http"}, ["192.0.2.7"], services=_Unavailable(None))
    assert (await HttpProbeHandler().execute(plain)).success is True
    assert verify_seen[-1] is True
    secure = _ip_target_ctx(config, ["192.0.2.7"], services=_Unavailable(None))
    failed = await HttpProbeHandler().execute(secure)
    assert failed.success is False
    assert failed.error == "Could not load the organization's trusted CAs: database unavailable"


async def test_http_probe_fails_only_the_target_whose_request_cannot_be_made(monkeypatch):
    """Only an IPv6 address is bracketed, and a URL that does not parse, or a
    request that raises something other than an httpx.HTTPError, fails that
    target alone: the others are still requested and keep their evidence."""
    import httpx

    from hegemony_steps_probe import http_check
    from hegemony_steps_probe.http_check import HttpProbeHandler

    sent: list[str] = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        """Answer 200, except for the host whose transport breaks."""
        if request.url.host == "192.0.2.66":
            raise ValueError("transport broke")
        sent.append(str(request.url))
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(transport_handler)
    real_client = httpx.AsyncClient

    def client_with_mock_transport(**kwargs):
        """The handler's own client, rerouted through the mock transport."""
        kwargs["transport"] = transport
        return real_client(**kwargs)

    monkeypatch.setattr(http_check.httpx, "AsyncClient", client_with_mock_transport)

    hosts = {
        "v4": "192.0.2.1",
        "v6": "2001:db8::7",
        "bracketed": "[2001:db8::8]",
        "host_port": "192.0.2.5:8443",
        "broken": "192.0.2.66",
    }
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"path": "/health", "port": 8080, "max_parallel_devices": 5},
        target_roles=["primary"],
        target_devices_by_role={
            "primary": [{"name": name, "mgmt_host": host} for name, host in hosts.items()]
        },
        services=cast(HandlerServices, type("_Services", (), {})()),
    )
    result = await HttpProbeHandler().execute(ctx)

    assert result.success is False
    assert sorted(sent) == [
        "http://192.0.2.1:8080/health",
        "http://[2001:db8::7]:8080/health",
        "http://[2001:db8::8]:8080/health",
    ]
    assert result.error == (
        "Failed: host_port (invalid URL http://192.0.2.5:8443:8080/health: "
        "Invalid port: '8443:8080'), broken (ValueError: transport broke)"
    )
    assert result.summary == "http GET /health: 3/5 targets OK"
    assert [e["name"] for e in result.evidence] == [f"http_{name}" for name in hosts]
    assert [e["content_json"]["success"] for e in result.evidence] == [
        True,
        True,
        True,
        False,
        False,
    ]


async def test_http_probe_refuses_a_redirect_to_a_denied_destination(monkeypatch):
    """A redirect must not launder a denied destination through an allowed
    first hop: the request hook walks every hop past the gate, and the denial
    propagates as the policy's reason instead of a failed check."""
    import httpx

    from hegemony_steps_probe import http_check
    from hegemony_steps_probe.http_check import HttpProbeHandler

    sent: list[str] = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        """First hop redirects to a host the policy denies."""
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://198.51.100.99/steal"})

    transport = httpx.MockTransport(transport_handler)
    real_client = httpx.AsyncClient

    def client_with_mock_transport(**kwargs):
        """The handler's own client, rerouted through the mock transport."""
        kwargs["transport"] = transport
        return real_client(**kwargs)

    monkeypatch.setattr(http_check.httpx, "AsyncClient", client_with_mock_transport)

    class _Denied(Exception):
        pass

    class _Services:
        async def enforce_egress(self, host, port, *, proto, kind):
            if host == "198.51.100.99":
                raise _Denied(f"{kind} to {host} refused by the flow egress policy")

    handler = HttpProbeHandler()
    ctx = _ip_target_ctx(
        {"scheme": "http", "path": "/", "follow_redirects": True},
        ["192.0.2.1"],
        services=_Services(),
    )
    with pytest.raises(_Denied):
        await handler.execute(ctx)
    # The redirected request was never sent — only the allowed first hop was.
    assert sent == ["http://192.0.2.1/"]


async def test_execute_cli_connects_with_the_device_platform():
    """netcli.execute forwards each device's platform to services.connect.

    Transports pick their driver from the spec's platform (scrapli especially),
    so falling back to the ios-xe default for every device — the old behavior —
    would drive non-IOS-XE devices with the wrong driver.
    """
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    class _Result:
        command = "show version"
        output = "ok"
        exit_code = 0
        error = None
        latency_ms = 1.0

    class _Transport:
        async def execute_commands(self, commands):
            return [_Result() for _ in commands]

    connects: list[str | None] = []

    class _Services:
        def connect(self, device, *, platform=None, **kwargs):
            connects.append(platform)
            return _Transport()

    handler = ExecuteCLIActionHandler()
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"commands": ["show version"]},
        target_roles=["primary"],
        target_devices_by_role={
            "primary": [{"id": "d1", "name": "eos1", "mgmt_host": "192.0.2.1", "platform": "eos"}]
        },
        services=cast(HandlerServices, _Services()),
    )
    result = await handler.execute(ctx)
    assert result.success is True
    assert connects == ["eos"]


async def test_execute_cli_leading_blank_line_is_still_a_configuration_session():
    """A blank first line, which a template easily leaves, used to turn the
    configuration session into show/exec mode: one artifact per command and
    no consolidated configuration transcript."""
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    class _Result:
        def __init__(self, command: str) -> None:
            self.command = command
            self.output = f"echo of {command}" if command.strip() else ""
            self.exit_code = 0
            self.error = None
            self.latency_ms = 1.0

    class _Transport:
        async def execute_commands(self, commands):
            return [_Result(c) for c in commands]

    class _Services:
        def connect(self, device, **kwargs):
            return _Transport()

    commands = ["", "configure terminal", "hostname r1", "end", "write memory"]
    result = await ExecuteCLIActionHandler().execute(_netcli_ctx(_Services(), commands=commands))

    assert result.success is True, result.error
    assert [e["name"] for e in result.evidence] == ["Configuration"]
    assert "echo of hostname r1" in result.evidence[0]["content_text"]
    assert "hostname r1" in result.evidence[0]["content_json"]["commands"]
    assert "write memory" not in result.evidence[0]["content_json"]["commands"]


def _netcli_ctx(services: Any, **config: Any) -> HandlerContext:
    return HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"commands": ["show version"], **config},
        target_roles=["primary"],
        target_devices_by_role={"primary": [{"id": "d1", "name": "r1", "mgmt_host": "192.0.2.1"}]},
        services=cast(HandlerServices, services),
    )


class _RecordingConnects:
    """services.connect stand-in recording its keyword arguments."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def connect(self, device, **kwargs):
        self.calls.append(kwargs)

        class _Result:
            command = "show version"
            output = "ok"
            exit_code = 0
            error = None
            latency_ms = 1.0

        class _Transport:
            async def execute_commands(self, commands):
                return [_Result() for _ in commands]

        return _Transport()


def _netcli_handlers() -> list[BaseHandler]:
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    return [ExecuteCLIActionHandler(), CollectEvidenceHandler()]


@pytest.mark.parametrize("handler", _netcli_handlers(), ids=lambda h: h.handler_id)
async def test_netcli_sessions_register_for_cancellation(handler: BaseHandler):
    """The step run id reaches services.connect, so cancelling the run closes
    the device session instead of leaving it running."""
    services = _RecordingConnects()
    result = await handler.execute(_netcli_ctx(services))
    assert result.success is True, result.error
    assert [call["step_run_id"] for call in services.calls] == ["sr"]


@pytest.mark.parametrize("handler", _netcli_handlers(), ids=lambda h: h.handler_id)
def test_netcli_steps_target_roles_only(handler: BaseHandler):
    # A device session needs the login details only inventory devices carry,
    # so the editor offers no additional-IP list for these steps.
    assert handler.targeting.roles is True and handler.targeting.ips is False


@pytest.mark.parametrize("handler", _netcli_handlers(), ids=lambda h: h.handler_id)
@pytest.mark.parametrize(
    ("config", "expected"), [({}, 30.0), ({"command_timeout_seconds": 600}, 600.0)]
)
async def test_netcli_command_timeout_reaches_connect(
    handler: BaseHandler, config: dict[str, Any], expected: float
):
    services = _RecordingConnects()
    result = await handler.execute(_netcli_ctx(services, **config))
    assert result.success is True, result.error
    assert [call["command_timeout"] for call in services.calls] == [expected]


@pytest.mark.parametrize("handler", _netcli_handlers(), ids=lambda h: h.handler_id)
def test_netcli_command_timeout_is_bounded(handler: BaseHandler):
    config = {"commands": ["show version"]}
    assert handler.validate_config({**config, "command_timeout_seconds": 3600}) == []
    assert handler.validate_config({**config, "command_timeout_seconds": 0})
    assert handler.validate_config({**config, "command_timeout_seconds": 3601})


class _FailingConnects:
    """services.connect stand-in: each device fails the way ``failures`` names it.

    A string is the error every command returns (a transport that folds a
    refused connection into its results); an exception is raised by connect.
    """

    def __init__(self, failures: dict[str, str | Exception | int]) -> None:
        self.failures = failures

    def connect(self, device, **kwargs):
        failure = self.failures[device["name"]]
        if isinstance(failure, Exception):
            raise failure

        class _Result:
            command = "show ip ospf neighbor"
            output = ""
            exit_code = failure if isinstance(failure, int) else 1
            error = None if isinstance(failure, int) else failure
            latency_ms = 1.0

        class _Transport:
            async def execute_commands(self, commands):
                return [_Result() for _ in commands]

        return _Transport()


def _collect_ctx(services: Any, *names: str, **device: Any) -> HandlerContext:
    devices = [{"id": name, "name": name, "mgmt_host": "192.0.2.1", **device} for name in names]
    return HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"commands": ["show ip ospf neighbor"]},
        target_roles=["primary"],
        target_devices_by_role={"primary": devices},
        services=cast(HandlerServices, services),
    )


async def test_collect_evidence_says_why_each_device_failed():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    refused = "SSH connection failed: The SSH host key of dind:2222 does not match"
    services = _FailingConnects(
        {
            "dc1-core-01": refused,
            "dc1-core-02": refused,
            "dc2-core-01": TimeoutError("timed out connecting to 172.20.30.41:22"),
            "dc2-core-02": refused,
        }
    )

    result = await CollectEvidenceHandler().execute(
        _collect_ctx(services, "dc1-core-01", "dc1-core-02", "dc2-core-01", "dc2-core-02")
    )

    assert result.success is False
    # Devices behind one jump host fail alike: the reason is said once.
    assert result.error == (
        f"Failed on: dc1-core-01, dc1-core-02, dc2-core-02 ({refused}); "
        "dc2-core-01 (timed out connecting to 172.20.30.41:22)"
    )
    assert result.metrics is not None
    assert result.metrics["failed_devices"] == 4


async def test_collect_evidence_names_an_exit_code_without_error_text():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    result = await CollectEvidenceHandler().execute(_collect_ctx(_FailingConnects({"r1": 2}), "r1"))

    assert result.error == "Failed on: r1 (CLI command failed with exit code 2)"


async def test_collect_evidence_names_a_device_without_a_management_host():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    result = await CollectEvidenceHandler().execute(
        _collect_ctx(_FailingConnects({}), "r1", mgmt_host=None)
    )

    assert result.error == "Failed on: r1 (no mgmt_host configured)"


class _AnsweringConnects:
    """services.connect stand-in: each device answers each command with ``texts``."""

    def __init__(self, texts: dict[str, dict[str, str]]) -> None:
        self.texts = texts

    def connect(self, device, **kwargs):
        texts = self.texts[device["name"]]

        class _Result:
            def __init__(self, command: str) -> None:
                self.command = command
                self.output = texts[command]
                self.exit_code = 0
                self.error = None
                self.latency_ms = 1.0

        class _Transport:
            async def execute_commands(self, commands):
                return [_Result(command) for command in commands]

        return _Transport()


async def test_collect_evidence_hands_each_devices_output_to_later_steps():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    services = _AnsweringConnects(
        {
            "r1": {"show ip ospf neighbor": "10.255.0.2 Full/DR"},
            "r2": {"show ip ospf neighbor": "10.255.0.1 Full/BDR"},
        }
    )
    result = await CollectEvidenceHandler().execute(_collect_ctx(services, "r1", "r2"))

    assert result.success is True, result.error
    assert result.output == {
        "devices": {
            "r1": {
                "success": True,
                "error": None,
                "commands": {"show ip ospf neighbor": "10.255.0.2 Full/DR"},
            },
            "r2": {
                "success": True,
                "error": None,
                "commands": {"show ip ospf neighbor": "10.255.0.1 Full/BDR"},
            },
        },
        "truncated": [],
        "omitted": [],
    }


async def test_collect_evidence_output_names_a_failed_device():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    result = await CollectEvidenceHandler().execute(_collect_ctx(_FailingConnects({"r1": 2}), "r1"))

    assert result.output is not None
    device = result.output["devices"]["r1"]
    assert device["success"] is False
    assert device["error"] == "CLI command failed with exit code 2"


async def test_collect_evidence_output_is_bounded_and_says_what_it_cut(monkeypatch):
    from hegemony_steps_netcli import collect_evidence

    monkeypatch.setattr(collect_evidence, "MAX_OUTPUT_TEXT_CHARS", 10)
    monkeypatch.setattr(collect_evidence, "MAX_OUTPUT_TOTAL_CHARS", 50)
    command = "show ip ospf neighbor"
    services = _AnsweringConnects(
        {
            "r1": {command: "aaaa\naaaa\naaaa\n"},
            "r2": {command: "bbbb\nbbbb\n"},
            "r3": {command: "cccc\n"},
        }
    )
    result = await collect_evidence.CollectEvidenceHandler().execute(
        _collect_ctx(services, "r1", "r2", "r3")
    )

    assert result.output is not None
    devices = result.output["devices"]
    # The budget counts names as well as text (50 - "r1" - the command leaves
    # 27): r1 keeps the whole lines within its 10-character cap, r2 gets no
    # room for a whole line, and r3 comes after the budget is spent.
    assert devices["r1"]["commands"] == {command: "aaaa\naaaa\n"}
    assert devices["r2"]["commands"] == {command: ""}
    assert devices["r3"] == {"success": True, "error": None, "commands": {}}
    assert result.output["truncated"] == [f"r1:{command}", f"r2:{command}"]
    assert result.output["omitted"] == ["r3"]
    # The evidence keeps the whole text.
    assert [item["content_text"] for item in result.evidence] == [
        "aaaa\naaaa\naaaa\n",
        "bbbb\nbbbb\n",
        "cccc\n",
    ]


def test_collect_evidence_cuts_output_only_at_a_line_end():
    """A cut inside a line could keep the start of a secret the host masks by
    its whole value, so text is cut after the last whole line, or dropped."""
    from hegemony_steps_netcli.collect_evidence import _whole_lines

    assert _whole_lines("user admin\npassword s3cr3t-value\n", 25) == "user admin\n"
    assert _whole_lines("password s3cr3t-value", 12) == ""
    assert _whole_lines("short\n", 25) == "short\n"


async def test_collect_evidence_keeps_devices_that_share_a_name_apart():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    command = "show ip ospf neighbor"
    devices = [
        {"id": "d1", "name": "edge", "mgmt_host": "192.0.2.1"},
        {"id": "d2", "name": "edge", "mgmt_host": "192.0.2.2"},
        {"id": "d3", "name": "core", "mgmt_host": "192.0.2.3"},
    ]
    ctx = HandlerContext(
        run_id="r",
        flow_id="f",
        step_run_id="sr",
        step_id="s",
        config={"commands": [command]},
        target_roles=["primary"],
        target_devices_by_role={"primary": devices},
        services=cast(
            HandlerServices,
            _AnsweringConnects({"edge": {command: "x\n"}, "core": {command: "y\n"}}),
        ),
    )
    result = await CollectEvidenceHandler().execute(ctx)

    assert result.output is not None
    assert sorted(result.output["devices"]) == ["core", "edge (d1)", "edge (d2)"]


class _PromptTransport:
    """A transport that records the prompts the step hands it."""

    def __init__(self, *, answers_prompts: bool = True) -> None:
        self.prompts: list[Any] | None = None
        if answers_prompts:
            self.configure_cli_prompts = self._configure

    def _configure(self, prompts) -> None:
        self.prompts = list(prompts)

    async def execute_commands(self, commands):
        class _Result:
            def __init__(self, command: str) -> None:
                self.command = command
                self.output = ""
                self.exit_code = 0
                self.error = None
                self.latency_ms = 1.0

        return [_Result(c) for c in commands]


class _OneTransport:
    def __init__(self, transport: _PromptTransport) -> None:
        self.transport = transport

    def connect(self, device, **kwargs):
        return self.transport


_DELETE_PROMPTS = [
    {"command": "^delete ", "expect": r"Delete filename \[.*\]\?"},
    {"command": "^delete ", "expect": r"\[confirm\]", "answer": "", "repeat": False},
]


async def test_execute_cli_hands_the_listed_prompts_to_the_transport():
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    transport = _PromptTransport()
    result = await ExecuteCLIActionHandler().execute(
        _netcli_ctx(
            _OneTransport(transport), commands=["delete flash:a.bin"], prompts=_DELETE_PROMPTS
        )
    )

    assert result.success is True, result.error
    assert transport.prompts is not None
    assert [p.expect for p in transport.prompts] == [p["expect"] for p in _DELETE_PROMPTS]


async def test_execute_cli_without_prompts_leaves_the_transport_as_it_was():
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    transport = _PromptTransport()
    result = await ExecuteCLIActionHandler().execute(_netcli_ctx(_OneTransport(transport)))

    assert result.success is True, result.error
    assert transport.prompts is None


async def test_execute_cli_refuses_prompts_a_transport_cannot_answer():
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    result = await ExecuteCLIActionHandler().execute(
        _netcli_ctx(
            _OneTransport(_PromptTransport(answers_prompts=False)),
            commands=["delete flash:a.bin"],
            prompts=_DELETE_PROMPTS,
        )
    )

    assert result.success is False
    assert "cannot answer prompts" in (result.error or "")


async def test_execute_cli_rejects_an_invalid_prompt_before_connecting():
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    services = _RecordingConnects()
    result = await ExecuteCLIActionHandler().execute(
        _netcli_ctx(services, prompts=[{"expect": "("}])
    )

    assert result.success is False
    assert (result.error or "").startswith("Invalid prompts:")
    assert services.calls == []


async def test_execute_cli_declares_the_keys_it_outputs():
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    result = await ExecuteCLIActionHandler().execute(_netcli_ctx(_OneTransport(_PromptTransport())))

    assert result.success is True, result.error
    assert {field.name for field in ExecuteCLIActionHandler.output_fields} == set(result.output)


async def test_collect_evidence_declares_the_keys_it_outputs():
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    services = _AnsweringConnects({"r1": {"show ip ospf neighbor": "10.255.0.2 Full/DR"}})
    result = await CollectEvidenceHandler().execute(_collect_ctx(services, "r1"))

    assert result.success is True, result.error
    assert {field.name for field in CollectEvidenceHandler.output_fields} == set(result.output)


def test_netcli_execute_docs_name_every_declared_output_field():
    from hegemony_step_sdk.docs import load_docs_bundle
    from hegemony_steps_netcli.execute import ExecuteCLIActionHandler

    page = load_docs_bundle("hegemony_steps_netcli")["netcli.execute"]
    output_section = page.split("## Output", 1)[1].split("\n## ", 1)[0]
    for field in ExecuteCLIActionHandler.output_fields:
        name = field.name
        assert f"`{name}`" in output_section or f"output.{name}`" in output_section, name
        assert field.description and field.type, name


def test_netcli_collect_evidence_docs_name_every_declared_output_field():
    from hegemony_step_sdk.docs import load_docs_bundle
    from hegemony_steps_netcli.collect_evidence import CollectEvidenceHandler

    page = load_docs_bundle("hegemony_steps_netcli")["netcli.collect_evidence"]
    output_section = page.split("## Output", 1)[1].split("\n## ", 1)[0]
    for field in CollectEvidenceHandler.output_fields:
        name = field.name
        assert f"`{name}`" in output_section or f"output.{name}`" in output_section, name
        assert field.description and field.type, name
