"""
Network device data shapes shared by every vendor adapter.

Honesty note: an adapter here consumes a *normalized snapshot* -- the structured
telemetry + facts a real collector emits over gNMI/NETCONF/RESTCONF. This package
does not parse nine vendors' raw CLI grammars (doing that wrong would be worse than
not doing it); it owns the governance contract on top of a normalized feed, and the
simulator in sim.py produces realistic per-vendor snapshots to drive the tests.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class DeviceSnapshot:
    """One collection cycle from a device, already normalized."""
    device_id: str
    vendor: str
    device_class: str                       # router / switch / firewall / ap / controller
    os_version: str
    telemetry: dict[str, float] = field(default_factory=dict)  # cpu, mem, sessions, pps, ...
    facts: dict[str, object] = field(default_factory=dict)     # config-derived booleans/values
    collected_at: str = ""

    def config_hash(self) -> str:
        blob = json.dumps({"os": self.os_version, "facts": self.facts},
                          sort_keys=True, separators=(",", ":")).encode()
        return "sha256:" + hashlib.sha256(blob).hexdigest()


@dataclass
class RiskRule:
    """A config fact that raises risk. hard=True makes it a deny tag."""
    fact: str
    weight: float
    hard: bool = False
    note: str = ""
    predicate: Callable[[object], bool] = bool   # fires when predicate(facts[fact]) is truthy


@dataclass
class VendorProfile:
    """Everything that differs between vendors, declared as data."""
    vendor: str
    device_class: str
    planes: tuple[str, ...]                 # which governance planes the mgmt stack can honor
    interfaces: tuple[str, ...]             # gnmi / netconf / restconf / eapi / rest / ssh ...
    identity: str                           # how the device authenticates control (x509, tacacs, apikey)
    capacity: dict[str, float]              # telemetry key -> the value that means "100%"
    risk_rules: tuple[RiskRule, ...] = ()
