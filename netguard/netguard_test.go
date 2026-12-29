package netguard

import (
	"testing"

	"github.com/SmartTasksOrg/sf-smartnetguard/governor"
)

func TestEveryVendorDescribes(t *testing.T) {
	for _, v := range Vendors() {
		a, err := AdapterFor(v)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if !a.Profile.Honors(Monitor) {
			t.Errorf("%s does not honor monitor", v)
		}
		if len(a.Profile.Interfaces) == 0 || a.Profile.Identity == "" {
			t.Errorf("%s missing interfaces/identity", v)
		}
	}
}

func TestEnforceAndAttestMatchPlanes(t *testing.T) {
	for _, v := range Vendors() {
		a, _ := AdapterFor(v)
		s := Simulate(v, "healthy")
		_, err := a.Apply(s, "set acl")
		if a.Profile.Honors(Enforce) && err != nil {
			t.Errorf("%s should enforce: %v", v, err)
		}
		if !a.Profile.Honors(Enforce) && err == nil {
			t.Errorf("%s should refuse enforce", v)
		}
		_, aerr := a.Attest(s, "config-unchanged")
		if a.Profile.Honors(Attest) != (aerr == nil) {
			t.Errorf("%s attest mismatch", v)
		}
	}
}

func TestHealthyAllowed(t *testing.T) {
	g := NewNetGuard()
	for _, v := range Vendors() {
		d, err := g.Assess(Simulate(v, "healthy"))
		if err != nil {
			t.Fatal(err)
		}
		if d.Verb != governor.Allow {
			t.Errorf("%s healthy -> %s, want allow", v, d.Verb)
		}
	}
	if !g.Verify() {
		t.Error("ledger did not verify")
	}
}

func TestOverloadedThrottled(t *testing.T) {
	for _, v := range Vendors() {
		g := NewNetGuard()
		d, _ := g.Assess(Simulate(v, "overloaded"))
		if d.Verb == governor.Allow {
			t.Errorf("%s overloaded -> allow, want throttle", v)
		}
	}
}

func TestVulnerableDenied(t *testing.T) {
	for _, v := range []string{"cisco", "juniper", "arista", "fortinet", "paloalto", "nokia"} {
		g := NewNetGuard()
		d, _ := g.Assess(Simulate(v, "vulnerable"))
		if d.Verb != governor.Deny {
			t.Errorf("%s vulnerable -> %s, want deny", v, d.Verb)
		}
	}
}

func TestFleetIsOneVerifiedChain(t *testing.T) {
	g := NewNetGuard()
	for _, v := range Vendors() {
		if _, err := g.Assess(Simulate(v, "healthy")); err != nil {
			t.Fatal(err)
		}
	}
	if !g.Verify() || len(g.Ledger.Records) != len(Vendors()) {
		t.Errorf("fleet chain: verify=%v records=%d", g.Verify(), len(g.Ledger.Records))
	}
}

func TestTamperDetected(t *testing.T) {
	g := NewNetGuard()
	for _, v := range Vendors() {
		g.Assess(Simulate(v, "healthy"))
	}
	g.Ledger.Records[2].ARS = 0.999
	if g.Verify() {
		t.Error("tamper not detected")
	}
}

func TestUnknownVendorErrors(t *testing.T) {
	if _, err := AdapterFor("acme"); err == nil {
		t.Error("expected error for unknown vendor")
	}
}
