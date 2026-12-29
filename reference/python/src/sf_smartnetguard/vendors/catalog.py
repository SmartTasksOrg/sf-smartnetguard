"""
The vendor catalog: one named NetAdapter subclass per vendor, each carrying a
VendorProfile that declares its real management stack and governance planes.

The planes/interfaces/identity reflect each platform's actual control surface
(e.g. Cisco and Juniper expose gNMI + NETCONF and can sign attestations; Ubiquiti's
controller model is monitor-first). Capacities are nominal normalizers for the demo
telemetry, not vendor spec sheets.
"""
from __future__ import annotations

from ..net import RiskRule, VendorProfile
from .base import NetAdapter

# --- risk rules shared across vendors (network hygiene + known-vuln posture) ---
_COMMON_RISK = (
    RiskRule("telnet_enabled", 0.30, note="plaintext management"),
    RiskRule("snmp_v2_public", 0.25, note="community string exposure"),
    RiskRule("mgmt_acl_missing", 0.30, note="management plane not filtered"),
    RiskRule("firmware_unsigned", 0.20, note="no boot integrity"),
    RiskRule("known_vuln", 0.50, hard=True, note="running a CVE-affected release"),
    RiskRule("default_creds", 0.60, hard=True, note="shipping default credentials"),
    RiskRule("unauthenticated_api", 0.60, hard=True, note="management API without auth"),
)

_CAP = {
    "router": {"cpu": 100, "mem": 100, "pps": 1_000_000, "fib": 1_000_000},
    "switch": {"cpu": 100, "mem": 100, "pps": 1_000_000, "tcam": 100},
    "firewall": {"cpu": 100, "mem": 100, "sessions": 1_000_000, "cps": 100_000},
    "ap": {"cpu": 100, "mem": 100, "sessions": 512},
    "controller": {"cpu": 100, "mem": 100, "sessions": 10_000},
}


def _profile(vendor, device_class, planes, interfaces, identity):
    return VendorProfile(vendor=vendor, device_class=device_class, planes=planes,
                         interfaces=interfaces, identity=identity,
                         capacity=_CAP[device_class], risk_rules=_COMMON_RISK)


class CiscoAdapter(NetAdapter):
    PROFILE = _profile("cisco", "router",
                       ("monitor", "enforce", "attest"),
                       ("gnmi", "netconf", "restconf", "ssh"), "x509+tacacs+")

    def __init__(self):
        super().__init__(self.PROFILE)


class JuniperAdapter(NetAdapter):
    PROFILE = _profile("juniper", "router",
                       ("monitor", "enforce", "attest"),
                       ("gnmi", "netconf", "ssh"), "x509+radius")

    def __init__(self):
        super().__init__(self.PROFILE)


class AristaAdapter(NetAdapter):
    PROFILE = _profile("arista", "switch",
                       ("monitor", "enforce", "attest"),
                       ("gnmi", "eapi", "netconf"), "x509+tacacs+")

    def __init__(self):
        super().__init__(self.PROFILE)


class ArubaAdapter(NetAdapter):
    PROFILE = _profile("aruba", "switch",
                       ("monitor", "enforce"),
                       ("rest", "netconf", "gnmi"), "x509+radius")

    def __init__(self):
        super().__init__(self.PROFILE)


class FortinetAdapter(NetAdapter):
    PROFILE = _profile("fortinet", "firewall",
                       ("monitor", "enforce"),
                       ("rest", "ssh"), "apikey+x509")

    def __init__(self):
        super().__init__(self.PROFILE)


class PaloAltoAdapter(NetAdapter):
    PROFILE = _profile("paloalto", "firewall",
                       ("monitor", "enforce"),
                       ("xmlapi", "rest"), "apikey+x509")

    def __init__(self):
        super().__init__(self.PROFILE)


class NokiaAdapter(NetAdapter):
    PROFILE = _profile("nokia", "router",
                       ("monitor", "enforce", "attest"),
                       ("gnmi", "netconf", "md-cli"), "x509+radius")

    def __init__(self):
        super().__init__(self.PROFILE)


class MikroTikAdapter(NetAdapter):
    PROFILE = _profile("mikrotik", "router",
                       ("monitor", "enforce"),
                       ("rest", "api", "ssh"), "local+apikey")

    def __init__(self):
        super().__init__(self.PROFILE)


class UbiquitiAdapter(NetAdapter):
    PROFILE = _profile("ubiquiti", "ap",
                       ("monitor",),
                       ("controller-api", "ssh"), "controller-token")

    def __init__(self):
        super().__init__(self.PROFILE)


REGISTRY = {
    cls.PROFILE.vendor: cls
    for cls in (CiscoAdapter, JuniperAdapter, AristaAdapter, ArubaAdapter,
                FortinetAdapter, PaloAltoAdapter, NokiaAdapter, MikroTikAdapter,
                UbiquitiAdapter)
}


def adapter_for(vendor: str) -> NetAdapter:
    try:
        return REGISTRY[vendor.lower()]()
    except KeyError:
        raise KeyError(f"no network adapter for vendor {vendor!r}; "
                       f"have {sorted(REGISTRY)}")
