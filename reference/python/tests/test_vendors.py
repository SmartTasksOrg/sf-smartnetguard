"""Conformance: every vendor adapter honors the core contract and the plane rules."""
import pytest

from iaiso_governor import Capabilities, DeviceState, Plane
from sf_smartnetguard import REGISTRY, adapter_for, simulate


@pytest.mark.parametrize("vendor", sorted(REGISTRY))
def test_describe_is_well_formed(vendor):
    a = adapter_for(vendor)
    cap = a.describe()
    assert isinstance(cap, Capabilities)
    assert cap.planes and Plane.MONITOR in cap.planes      # every device can at least monitor
    assert cap.interfaces and cap.identity


@pytest.mark.parametrize("vendor", sorted(REGISTRY))
def test_collect_returns_device_state(vendor):
    a = adapter_for(vendor)
    snap = simulate(vendor, "healthy")
    st = a.collect(snap)
    assert isinstance(st, DeviceState)
    assert st.vendor == vendor and st.config_hash.startswith("sha256:")


@pytest.mark.parametrize("vendor", sorted(REGISTRY))
def test_monitor_only_devices_refuse_enforce(vendor):
    a = adapter_for(vendor)
    snap = simulate(vendor, "healthy")
    if Plane.ENFORCE in a.describe().planes:
        assert a.apply(snap, {"op": "set", "what": "acl"}).dry_run is False
    else:
        with pytest.raises(NotImplementedError):
            a.apply(snap, {"op": "set", "what": "acl"})


@pytest.mark.parametrize("vendor", sorted(REGISTRY))
def test_attest_matches_declared_plane(vendor):
    a = adapter_for(vendor)
    snap = simulate(vendor, "healthy")
    if Plane.ATTEST in a.describe().planes:
        ev = a.attest(snap, claim="config-unchanged")
        assert ev.plane is Plane.ATTEST and ev.inputs["config_hash"] == snap.config_hash()
    else:
        with pytest.raises(NotImplementedError):
            a.attest(snap, claim="x")


def test_unknown_vendor_is_a_clear_error():
    with pytest.raises(KeyError):
        adapter_for("acme-routers")
