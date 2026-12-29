"""
NetAdapter -- the one network adapter, driven by a per-vendor VendorProfile.

It implements the core iaiso_governor.Adapter contract: describe / collect / gate /
attest / plan / apply. Vendors differ only in data (their VendorProfile), so there is
one correct implementation of the governance behaviour, not nine copies of it.
"""
from __future__ import annotations

from iaiso_governor import (Adapter, Capabilities, ChangePlan, DeviceState,
                            Evidence, Plane)
from iaiso_governor.governor import Request
from iaiso_governor.score import clamp01

from ..net import DeviceSnapshot, VendorProfile


class NetAdapter(Adapter):
    def __init__(self, profile: VendorProfile) -> None:
        self.profile = profile

    # ---- iaiso_governor.Adapter -----------------------------------------
    def describe(self) -> Capabilities:
        planes = tuple(Plane(p) for p in self.profile.planes)
        return Capabilities(planes=planes, interfaces=self.profile.interfaces,
                            identity=self.profile.identity)

    def collect(self, snapshot: DeviceSnapshot) -> DeviceState:
        return DeviceState(
            device_id=snapshot.device_id,
            vendor=self.profile.vendor,
            device_class=self.profile.device_class,
            os=snapshot.os_version,
            planes=tuple(Plane(p) for p in self.profile.planes),
            config_hash=snapshot.config_hash(),
            collected_at=snapshot.collected_at,
            facts=dict(snapshot.facts),
        )

    def attest(self, snapshot: DeviceSnapshot, claim: str) -> Evidence:
        if Plane.ATTEST not in self.describe().planes:
            raise NotImplementedError(f"{self.profile.vendor} cannot attest")
        return Evidence(device_id=snapshot.device_id, plane=Plane.ATTEST,
                        claim=claim, inputs={"config_hash": snapshot.config_hash(),
                                             "os": snapshot.os_version})

    def plan(self, snapshot: DeviceSnapshot, change: dict) -> ChangePlan:
        summary = f"{change.get('op', 'set')} on {snapshot.device_id}: {change.get('what', '')}"
        return ChangePlan(summary=summary.strip(), dry_run=True,
                          rollback=change.get("rollback", "restore previous config"))

    def apply(self, snapshot: DeviceSnapshot, change: dict) -> ChangePlan:
        if Plane.ENFORCE not in self.describe().planes:
            raise NotImplementedError(f"{self.profile.vendor} is monitor-only; cannot enforce")
        p = self.plan(snapshot, change)
        return ChangePlan(summary=p.summary, dry_run=False, rollback=p.rollback)

    # ---- governance bridge ----------------------------------------------
    def gate(self, snapshot: DeviceSnapshot) -> Request:
        """Turn a device snapshot into a governor Request. Pressure/rate come from
        telemetry normalized by the vendor's capacity; risk and hard deny tags come
        from the vendor's risk rules over config facts."""
        cap = self.profile.capacity
        t = snapshot.telemetry

        def util(key: str) -> float:
            c = cap.get(key)
            return clamp01(t.get(key, 0.0) / c) if c else 0.0

        pressure = max([util(k) for k in ("cpu", "mem", "sessions", "fib", "tcam")] or [0.0])
        rate = max(util("pps"), util("cps"), util("flows"))

        risk = 0.0
        tags: list[str] = []
        for r in self.profile.risk_rules:
            if r.fact in snapshot.facts and r.predicate(snapshot.facts[r.fact]):
                risk += r.weight
                if r.hard:
                    tags.append(r.fact)

        return Request(
            scope=snapshot.device_id,
            source=self.profile.vendor,
            resources={"load": max(pressure, rate)},
            risk=clamp01(risk),
            risk_tags=tags,
            pressure=pressure,
            rate=rate,
        )
