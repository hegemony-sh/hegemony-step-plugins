# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fill a NetBox with what the NetBox steps' integration tests work on.

Adapted from hegemony-inventory-plugins (``tests/integration/netbox_seed.py``): the
same client and helpers, with the objects the steps need instead of an inventory (a
device with a config template, and pools to allocate from). Everything is written
through the public REST API with the run's token, as an operator's script would,
and every check of a step reads NetBox back the same way. Addresses are from
private and documentation ranges, ASNs from the private range, and every name is
made up and carries the run's tag, so two seedings never collide.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx

URL = os.environ.get("HEGEMONY_IT_NETBOX_URL", "")
TOKEN = os.environ.get("HEGEMONY_IT_NETBOX_TOKEN", "")
VERSION = os.environ.get("HEGEMONY_IT_NETBOX_VERSION", "")

TEMPLATE = (
    "hostname {{ device.name }}\n"
    "{% if change is defined %}! change {{ change }}\n{% endif %}"
    "! site {{ device.site.name }}\n"
)


def version() -> tuple[int, int]:
    major, minor, *_ = (VERSION or "0.0").split(".")
    return int(major), int(minor)


def auth_header(token: str = TOKEN) -> dict[str, str]:
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    return {"Authorization": f"{scheme} {token}"}


def client() -> httpx.Client:
    return httpx.Client(
        base_url=f"{URL}/api/",
        headers={**auth_header(), "Accept": "application/json"},
        timeout=60,
        trust_env=False,
    )


def create(api: httpx.Client, path: str, payload: Mapping[str, Any] | list) -> Any:
    response = api.post(path, json=payload)
    if response.status_code >= 400:
        raise AssertionError(f"POST {path}: {response.status_code} {response.text[:2000]}")
    return response.json()


def get(api: httpx.Client, path: str, **params: Any) -> Any:
    """The object or list at ``path``, or None for a 404."""
    response = api.get(path, params=params)
    if response.status_code == 404:
        return None
    if response.status_code >= 400:
        raise AssertionError(f"GET {path}: {response.status_code} {response.text[:2000]}")
    return response.json()


@dataclass
class Seeded:
    """The ids NetBox gave what was created, and the run's tag."""

    tag: str
    site: int
    device: int
    device_name: str
    second_device: int
    prefix: int
    prefix_cidr: str
    small_prefix: int
    ip_range: int
    vlan_group: int
    asn_range: int


def seed(api: httpx.Client, tag: str, octet: int) -> Seeded:
    """Create one set of objects; ``octet`` keeps their address space apart (1-250)."""
    manufacturer = create(api, "dcim/manufacturers/", {"name": f"IT {tag}", "slug": f"it-{tag}"})
    device_type = create(
        api,
        "dcim/device-types/",
        {"manufacturer": manufacturer["id"], "model": f"IT-{tag}", "slug": f"it-{tag}"},
    )
    role = create(
        api, "dcim/device-roles/", {"name": f"IT {tag}", "slug": f"it-{tag}", "color": "2196f3"}
    )
    site = create(api, "dcim/sites/", {"name": f"IT {tag}", "slug": f"it-{tag}"})
    template = create(
        api, "extras/config-templates/", {"name": f"it-{tag}", "template_code": TEMPLATE}
    )
    devices = [
        create(
            api,
            "dcim/devices/",
            {
                "name": f"it-{tag}-{n}",
                "device_type": device_type["id"],
                "role": role["id"],
                "site": site["id"],
                "config_template": template["id"],
            },
        )
        for n in (1, 2)
    ]
    cidr = f"10.{octet}.0.0/24"
    prefix = create(api, "ipam/prefixes/", {"prefix": cidr, "description": f"it-{tag}"})
    # Two usable addresses: room for exactly two allocations.
    small = create(api, "ipam/prefixes/", {"prefix": f"10.{octet}.9.0/30"})
    ip_range = create(
        api,
        "ipam/ip-ranges/",
        {"start_address": f"10.{octet}.5.10/24", "end_address": f"10.{octet}.5.20/24"},
    )
    vlan_group = create(
        api,
        "ipam/vlan-groups/",
        {"name": f"it-{tag}", "slug": f"it-{tag}", "vid_ranges": [[100 + octet, 110 + octet]]},
    )
    rir = create(api, "ipam/rirs/", {"name": f"IT {tag}", "slug": f"it-{tag}", "is_private": True})
    asn_start = 4_200_000_000 + octet * 1000
    asn_range = create(
        api,
        "ipam/asn-ranges/",
        {
            "name": f"it-{tag}",
            "slug": f"it-{tag}",
            "rir": rir["id"],
            "start": asn_start,
            "end": asn_start + 99,
        },
    )
    return Seeded(
        tag=tag,
        site=site["id"],
        device=devices[0]["id"],
        device_name=devices[0]["name"],
        second_device=devices[1]["id"],
        prefix=prefix["id"],
        prefix_cidr=cidr,
        small_prefix=small["id"],
        ip_range=ip_range["id"],
        vlan_group=vlan_group["id"],
        asn_range=asn_range["id"],
    )
