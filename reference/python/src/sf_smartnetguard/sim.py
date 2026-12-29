"""
Device simulator -- emits realistic normalized snapshots so the pack is testable
without a lab full of hardware. Three conditions per device: healthy, overloaded,
vulnerable. Replace with a real gNMI/NETCONF collector in production.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .net import DeviceSnapshot
from .vendors.catalog import REGISTRY

_OS = {
    "cisco": "IOS-XE 17.12.3", "juniper": "Junos 23.4R1", "arista": "EOS 4.31.2F",
    "aruba": "AOS-CX 10.13", "fortinet": "FortiOS 7.4.3", "paloalto": "PAN-OS 11.1.2",
    "nokia": "SR OS 23.10", "mikrotik": "RouterOS 7.14", "ubiquiti": "UniFi 8.1.113",
}


def _telemetry(device_class: str, load: float) -> dict[str, float]:
    """Scale the class's capacity signals by a 0..1+ load factor."""
    base = {
        "router": {"cpu": 100, "pps": 1_000_000, "fib": 1_000_000},
        "switch": {"cpu": 100, "pps": 1_000_000, "tcam": 100},
        "firewall": {"cpu": 100, "sessions": 1_000_000, "cps": 100_000},
        "ap": {"cpu": 100, "sessions": 512},
        "controller": {"cpu": 100, "sessions": 10_000},
    }[device_class]
    t = {k: v * load for k, v in base.items()}
    t["mem"] = 100 * min(load, 1.0)
    return t


def simulate(vendor: str, condition: str = "healthy",
             device_id: str | None = None) -> DeviceSnapshot:
    cls = REGISTRY[vendor.lower()]
    prof = cls.PROFILE
    device_id = device_id or f"{vendor}-01"

    load = {"healthy": 0.2, "overloaded": 0.98, "vulnerable": 0.3}.get(condition, 0.2)
    facts: dict[str, object] = {"telnet_enabled": False, "snmp_v2_public": False,
                                "mgmt_acl_missing": False, "firmware_unsigned": False,
                                "known_vuln": False, "default_creds": False,
                                "unauthenticated_api": False}
    if condition == "vulnerable":
        facts.update(known_vuln=True, snmp_v2_public=True, mgmt_acl_missing=True)

    return DeviceSnapshot(
        device_id=device_id,
        vendor=prof.vendor,
        device_class=prof.device_class,
        os_version=_OS[vendor.lower()],
        telemetry=_telemetry(prof.device_class, load),
        facts=facts,
        collected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
