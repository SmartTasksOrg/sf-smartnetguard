"""
Symptom tests -- owner's symptom -> control fires with evidence, across vendors.
Demonstrated on the simulated snapshots shown; engineering validity, not field efficacy.
"""
from iaiso_governor import Verb
from sf_smartnetguard import NetGuard, REGISTRY, simulate


def check_healthy_device_is_allowed(vendor="cisco"):
    g = NetGuard()
    d = g.assess(simulate(vendor, "healthy"))
    assert d.verb is Verb.ALLOW, (vendor, d.verb)
    assert g.verify()
    return d


def check_overloaded_device_is_throttled(vendor="arista"):
    """'This switch is pinned at 98% and dropping traffic' -> defer under pressure."""
    g = NetGuard()
    d = g.assess(simulate(vendor, "overloaded"))
    assert d.verb in (Verb.DEFER, Verb.DENY, Verb.SHAPE), (vendor, d.verb)
    assert d.verb is not Verb.ALLOW
    assert g.verify()
    return d


def check_vulnerable_device_is_denied(vendor="fortinet"):
    """'This firewall is running a CVE-affected release' -> hard deny change path."""
    g = NetGuard()
    d = g.assess(simulate(vendor, "vulnerable"))
    assert d.verb is Verb.DENY, (vendor, d.verb)
    assert "known_vuln" in (d.reason or "")
    assert g.verify()
    return d


def check_fleet_ledger_is_one_chain():
    g = NetGuard()
    for v in sorted(REGISTRY):
        g.assess(simulate(v, "healthy"))
    assert g.verify()
    assert len(g.ledger.records) == len(REGISTRY)
    return g


def test_healthy_allowed():
    for v in sorted(REGISTRY):
        check_healthy_device_is_allowed(v)


def test_overloaded_throttled():
    for v in sorted(REGISTRY):
        check_overloaded_device_is_throttled(v)


def test_vulnerable_denied():
    for v in ("cisco", "juniper", "arista", "fortinet", "paloalto", "nokia"):
        check_vulnerable_device_is_denied(v)


def test_fleet_chain():
    check_fleet_ledger_is_one_chain()


if __name__ == "__main__":
    print("healthy  :", check_healthy_device_is_allowed().verb)
    print("overload :", check_overloaded_device_is_throttled().verb)
    print("vulnerable:", check_vulnerable_device_is_denied().verb)
    g = check_fleet_ledger_is_one_chain()
    print(f"fleet    : {len(g.ledger.records)} devices on one verified chain")
    print("\nDemonstrated on the simulated snapshots shown (engineering validity).")
