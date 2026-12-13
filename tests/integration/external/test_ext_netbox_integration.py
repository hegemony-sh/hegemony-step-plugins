# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The NetBox steps against a real NetBox: request, allocate, release, render_config.

``scripts/run_netbox_integration.py`` starts NetBox from a source checkout and sets
``HEGEMONY_IT_NETBOX_URL``, ``HEGEMONY_IT_NETBOX_TOKEN`` (a v2 token on NetBox 4.5
and later, v1 before) and ``HEGEMONY_IT_NETBOX_VERSION``. The tests seed what they
need through the REST API (``netbox_seed``), run each step as a worker runs it,
and check every write by reading NetBox back.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any

import pytest

from hegemony_steps_netbox import client as netbox_client
from hegemony_steps_netbox.ipam import AllocateHandler, ReleaseHandler
from hegemony_steps_netbox.render_config import RenderConfigHandler
from hegemony_steps_netbox.request import NetBoxRequestHandler
from tests.integration.external import netbox_seed
from tests.integration.external.live import (
    LiveServices,
    context,
    everything,
    loopback_allowed,
    needs,
    ref,
)
from tests.integration.external.netbox_seed import create, get

pytestmark = [
    pytest.mark.integration,
    needs(
        "HEGEMONY_IT_NETBOX_URL",
        "HEGEMONY_IT_NETBOX_TOKEN",
        how="run scripts/run_netbox_integration.py",
    ),
]

TOKEN_REF = ref("netbox/token")
#: NetBox records a change log message from 4.4 on.
CHANGELOG = netbox_seed.version() >= (4, 4)


@pytest.fixture(autouse=True)
def _loopback(monkeypatch):
    with loopback_allowed(monkeypatch):
        yield


@pytest.fixture(scope="module")
def api():
    client = netbox_seed.client()
    yield client
    client.close()


_octets = iter(range(1, 250))


@pytest.fixture
def seeded(api) -> netbox_seed.Seeded:
    return netbox_seed.seed(api, uuid.uuid4().hex[:8], next(_octets))


def _services() -> LiveServices:
    return LiveServices({TOKEN_REF: netbox_seed.TOKEN})


async def _step(handler_class: type, config: dict[str, Any], **ctx: Any):
    config = {
        "url": netbox_seed.URL,
        "token": TOKEN_REF,
        # The test server speaks plain HTTP on loopback.
        "allow_insecure_auth": True,
        **config,
    }
    result = await handler_class().execute(context(config, _services(), **ctx))
    assert netbox_seed.TOKEN not in everything(result)
    return result


def _changes(api, object_type: str, object_id: int) -> list[dict[str, Any]]:
    listed = get(
        api,
        "core/object-changes/",
        changed_object_type=object_type,
        changed_object_id=object_id,
    )
    return listed["results"] if listed else []


# --- netbox.request -----------------------------------------------------------


async def test_create_get_update_and_delete_one_object(api, seeded):
    slug = f"it-{seeded.tag}-paris"
    created = await _step(
        NetBoxRequestHandler,
        {
            "action": "create",
            "endpoint": "dcim/sites",
            "data": {"name": f"Paris {seeded.tag}", "slug": slug, "status": "planned"},
            "changelog_message": "Hegemony integration test",
        },
    )
    assert created.success, created.error
    site_id = created.output["id"]
    stored = get(api, f"dcim/sites/{site_id}/")
    assert stored["slug"] == slug
    assert stored["status"]["value"] == "planned"
    if CHANGELOG:
        messages = [c.get("message") for c in _changes(api, "dcim.site", site_id)]
        assert "Hegemony integration test" in messages

    by_id = await _step(NetBoxRequestHandler, {"endpoint": "dcim/sites", "object_id": site_id})
    assert by_id.success, by_id.error
    assert by_id.output["object"]["slug"] == slug

    by_filter = await _step(
        NetBoxRequestHandler,
        {"endpoint": "dcim/sites", "filters": {"slug": slug}, "extract": {"name": "name"}},
    )
    assert by_filter.success, by_filter.error
    assert by_filter.output["id"] == site_id
    assert by_filter.output["extracted"] == {"name": f"Paris {seeded.tag}"}

    updated = await _step(
        NetBoxRequestHandler,
        {
            "action": "update",
            "endpoint": "dcim/sites",
            "object_id": str(site_id),
            "data": {"status": "active", "description": "moved in"},
        },
    )
    assert updated.success, updated.error
    stored = get(api, f"dcim/sites/{site_id}/")
    assert stored["status"]["value"] == "active"
    assert stored["description"] == "moved in"

    deleted = await _step(
        NetBoxRequestHandler,
        {"action": "delete", "endpoint": "dcim/sites", "object_id": str(site_id)},
    )
    assert deleted.success, deleted.error
    assert get(api, f"dcim/sites/{site_id}/") is None

    again = await _step(
        NetBoxRequestHandler,
        {
            "action": "delete",
            "endpoint": "dcim/sites",
            "object_id": str(site_id),
            "missing_ok": True,
        },
    )
    assert again.success, again.error
    assert again.output["found"] is False

    strict = await _step(
        NetBoxRequestHandler, {"endpoint": "dcim/sites", "object_id": str(site_id)}
    )
    assert not strict.success
    assert strict.output["status"] == 404


async def test_list_filters_and_pages_until_max_results(api, seeded, monkeypatch):
    # Two objects a page, so five take three real requests and the offsets matter.
    monkeypatch.setattr(netbox_client, "PAGE_SIZE", 2)
    tag = seeded.tag
    for n in range(5):
        create(api, "ipam/vlans/", {"vid": 3000 + n, "name": f"it-{tag}-{n}", "description": tag})
    listed = await _step(
        NetBoxRequestHandler,
        {"action": "list", "endpoint": "ipam/vlans", "filters": {"description": tag}},
    )
    assert listed.success, listed.error
    assert listed.output["count"] == 5
    assert sorted(o["vid"] for o in listed.output["objects"]) == [3000, 3001, 3002, 3003, 3004]

    capped = await _step(
        NetBoxRequestHandler,
        {
            "action": "list",
            "endpoint": "ipam/vlans",
            "filters": {"description": tag},
            "max_results": 3,
        },
    )
    assert capped.success, capped.error
    assert capped.output["returned"] == 3
    assert capped.output["more"] is True


async def test_bulk_update_and_bulk_delete(api, seeded):
    ids = [
        create(api, "ipam/vlans/", {"vid": 3100 + n, "name": f"it-{seeded.tag}-b{n}"})["id"]
        for n in range(3)
    ]
    updated = await _step(
        NetBoxRequestHandler,
        {
            "action": "update",
            "endpoint": "ipam/vlans",
            "data": [{"id": i, "status": "reserved"} for i in ids],
        },
    )
    assert updated.success, updated.error
    assert sorted(updated.output["ids"]) == sorted(ids)
    assert {get(api, f"ipam/vlans/{i}/")["status"]["value"] for i in ids} == {"reserved"}

    deleted = await _step(
        NetBoxRequestHandler, {"action": "delete", "endpoint": "ipam/vlans", "data": ids}
    )
    assert deleted.success, deleted.error
    assert all(get(api, f"ipam/vlans/{i}/") is None for i in ids)


async def test_netbox_validation_errors_carry_netboxs_message(seeded):
    result = await _step(
        NetBoxRequestHandler,
        {"action": "create", "endpoint": "dcim/sites", "data": {"name": "no slug"}},
    )
    assert not result.success
    assert result.output["status"] == 400
    assert "slug" in (result.error or "")


async def test_a_refused_token_fails_and_is_never_shown(seeded):
    services = LiveServices({TOKEN_REF: "0123456789abcdef0123456789abcdef01234567"})
    config = {
        "url": netbox_seed.URL,
        "token": TOKEN_REF,
        "allow_insecure_auth": True,
        "endpoint": "dcim/sites",
        "object_id": seeded.site,
    }
    result = await NetBoxRequestHandler().execute(context(config, services))
    assert not result.success
    assert result.output["status"] in (401, 403)
    assert "0123456789abcdef0123456789abcdef01234567" not in everything(result)


# --- netbox.ipam.allocate / release ------------------------------------------


async def test_allocate_an_ip_then_reuse_it_then_release_it(api, seeded):
    dns = f"web-{seeded.tag}.example.com"
    config = {
        "pool_id": str(seeded.prefix),
        "data": {"dns_name": dns, "status": "active"},
        "existing_filters": {"dns_name": dns},
        "changelog_message": "allocated by the integration test",
    }
    first = await _step(AllocateHandler, config)
    assert first.success, first.error
    assert first.output["allocated"] is True
    address = get(api, f"ipam/ip-addresses/{first.output['id']}/")
    assert address["dns_name"] == dns
    assert address["address"] == first.output["value"]
    network = ipaddress.ip_network(seeded.prefix_cidr)
    assert ipaddress.ip_interface(address["address"]).ip in network

    again = await _step(AllocateHandler, config)
    assert again.success, again.error
    assert again.output["allocated"] is False
    assert again.output["id"] == first.output["id"]
    assert get(api, "ipam/ip-addresses/", dns_name=dns)["count"] == 1

    released = await _step(ReleaseHandler, {"object_id": str(first.output["id"])})
    assert released.success, released.error
    assert released.output["released"] == 1
    assert get(api, f"ipam/ip-addresses/{first.output['id']}/") is None


async def test_allocate_finds_the_pool_by_filters_and_takes_several(api, seeded):
    result = await _step(
        AllocateHandler,
        {
            "pool_filters": {"prefix": seeded.prefix_cidr},
            "count": 3,
            "data": {"description": f"it-{seeded.tag}-batch"},
        },
    )
    assert result.success, result.error
    assert len(result.output["ids"]) == 3
    stored = get(api, "ipam/ip-addresses/", description=f"it-{seeded.tag}-batch")
    assert sorted(o["id"] for o in stored["results"]) == sorted(result.output["ids"])


async def test_a_full_pool_fails_without_taking_anything(api, seeded):
    two = await _step(AllocateHandler, {"pool_id": str(seeded.small_prefix), "count": 2})
    assert two.success, two.error
    third = await _step(AllocateHandler, {"pool_id": str(seeded.small_prefix)})
    assert not third.success
    cidr = get(api, f"ipam/prefixes/{seeded.small_prefix}/")["prefix"]
    assert get(api, "ipam/ip-addresses/", parent=cidr)["count"] == 2


async def test_allocate_from_an_ip_range(api, seeded):
    result = await _step(
        AllocateHandler, {"allocate": "ip_from_range", "pool_id": str(seeded.ip_range)}
    )
    assert result.success, result.error
    ip = ipaddress.ip_interface(get(api, f"ipam/ip-addresses/{result.output['id']}/")["address"])
    pool = get(api, f"ipam/ip-ranges/{seeded.ip_range}/")
    start = ipaddress.ip_interface(pool["start_address"]).ip
    end = ipaddress.ip_interface(pool["end_address"]).ip
    assert start <= ip.ip <= end


async def test_allocate_a_child_prefix_and_release_it(api, seeded):
    result = await _step(
        AllocateHandler,
        {"allocate": "prefix_from_prefix", "pool_id": str(seeded.prefix), "prefix_length": 28},
    )
    assert result.success, result.error
    child = get(api, f"ipam/prefixes/{result.output['id']}/")
    assert child["prefix"].endswith("/28")
    assert ipaddress.ip_network(child["prefix"]).subnet_of(ipaddress.ip_network(seeded.prefix_cidr))

    released = await _step(
        ReleaseHandler, {"resource": "prefix", "object_id": str(result.output["id"])}
    )
    assert released.success, released.error
    assert get(api, f"ipam/prefixes/{result.output['id']}/") is None


async def test_allocate_a_vlan_and_an_asn(api, seeded):
    vlan = await _step(
        AllocateHandler,
        {
            "allocate": "vlan_from_group",
            "pool_id": str(seeded.vlan_group),
            "data": {"name": f"it-{seeded.tag}-servers"},
        },
    )
    assert vlan.success, vlan.error
    stored = get(api, f"ipam/vlans/{vlan.output['id']}/")
    assert stored["group"]["id"] == seeded.vlan_group
    assert stored["vid"] == vlan.output["value"]

    asn = await _step(AllocateHandler, {"allocate": "asn_from_range", "pool_id": seeded.asn_range})
    assert asn.success, asn.error
    pool = get(api, f"ipam/asn-ranges/{seeded.asn_range}/")
    stored_asn = get(api, f"ipam/asns/{asn.output['id']}/")
    assert pool["start"] <= stored_asn["asn"] <= pool["end"]

    released = await _step(
        ReleaseHandler, {"resource": "vlan", "filters": {"name": f"it-{seeded.tag}-servers"}}
    )
    assert released.success, released.error
    assert released.output["ids"] == [vlan.output["id"]]
    assert get(api, f"ipam/vlans/{vlan.output['id']}/") is None


async def test_release_by_filters_refuses_more_than_max_objects(api, seeded):
    tag = f"it-{seeded.tag}-many"
    for n in range(3):
        create(api, "ipam/ip-addresses/", {"address": f"192.0.2.{10 + n}/24", "description": tag})
    refused = await _step(ReleaseHandler, {"filters": {"description": tag}, "max_objects": 2})
    assert not refused.success
    assert get(api, "ipam/ip-addresses/", description=tag)["count"] == 3

    released = await _step(ReleaseHandler, {"filters": {"description": tag}, "max_objects": 3})
    assert released.success, released.error
    assert released.output["released"] == 3
    assert get(api, "ipam/ip-addresses/", description=tag)["count"] == 0


# --- netbox.render_config -----------------------------------------------------


async def test_render_config_by_ids_renders_netboxs_template(api, seeded):
    result = await _step(
        RenderConfigHandler,
        {"object_ids": f"{seeded.device}, {seeded.second_device}", "context": {"change": "CHG1"}},
    )
    assert result.success, result.error
    # With Object IDs the configurations are keyed by ID. NetBox's Jinja drops the
    # template's last newline.
    configs = result.output["configs"]
    assert configs[str(seeded.device)] == (
        f"hostname {seeded.device_name}\n! change CHG1\n! site IT {seeded.tag}"
    )
    assert configs[str(seeded.second_device)].startswith("hostname it-")
    assert len(result.output["rendered"]) == 2
    assert result.output["failed"] == []


async def test_render_config_for_target_devices_from_a_netbox_provider(api, seeded):
    device = {
        "id": "uuid-1",
        "name": seeded.device_name,
        "provider_id": "netbox:main",
        "external_id": str(seeded.device),
    }
    result = await _step(
        RenderConfigHandler,
        {},
        target_devices_by_role={"fleet": [device]},
        target_roles=["fleet"],
    )
    assert result.success, result.error
    assert result.output["configs"] == {
        seeded.device_name: f"hostname {seeded.device_name}\n! site IT {seeded.tag}"
    }


async def test_render_config_reports_a_device_without_a_template(api, seeded):
    bare = create(
        api,
        "dcim/devices/",
        {
            "name": f"it-{seeded.tag}-bare",
            "device_type": get(api, f"dcim/devices/{seeded.device}/")["device_type"]["id"],
            "role": get(api, f"dcim/devices/{seeded.device}/")["role"]["id"],
            "site": seeded.site,
        },
    )
    result = await _step(RenderConfigHandler, {"object_ids": f"{seeded.device},{bare['id']}"})
    assert not result.success
    assert [entry["id"] for entry in result.output["failed"]] == [bare["id"]]
    assert list(result.output["configs"]) == [str(seeded.device)]
