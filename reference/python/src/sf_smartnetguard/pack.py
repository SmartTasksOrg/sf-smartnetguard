"""
NetGuard -- the capability pack. Governs a fleet of network devices on one shared,
hash-chained ledger, one governor scope per device, through the vendor adapters.
"""
from __future__ import annotations

from iaiso_governor import Decision, Governor, Ledger, Policy, Scope

from .net import DeviceSnapshot
from .vendors.base import NetAdapter
from .vendors.catalog import adapter_for

# Config facts that must hard-stop regardless of load.
HARD_DENY = ("known_vuln", "default_creds", "unauthenticated_api")


class NetGuard:
    def __init__(self, policy: Policy | None = None) -> None:
        self.ledger = Ledger()
        self.policy = policy or Policy(profile="composite", deny_tags=HARD_DENY,
                                       pressure_ceiling=0.90)
        self._scopes: dict[str, Governor] = {}

    def _governor(self, device_id: str) -> Governor:
        if device_id not in self._scopes:
            scope = Scope(name=device_id, budget={"load": 1.0}, policy=self.policy)
            self._scopes[device_id] = Governor(scope=scope, ledger=self.ledger)
        return self._scopes[device_id]

    def adapter(self, snapshot: DeviceSnapshot) -> NetAdapter:
        return adapter_for(snapshot.vendor)

    def assess(self, snapshot: DeviceSnapshot) -> Decision:
        """Collect -> gate -> govern -> record. Returns the governor's decision."""
        adapter = self.adapter(snapshot)
        req = adapter.gate(snapshot)
        return self._governor(snapshot.device_id).govern(req)

    def verify(self) -> bool:
        return self.ledger.verify()
