package governor

import "testing"

func TestResourceIndexDomainAgnostic(t *testing.T) {
	r := map[string]float64{"load": 0.9}
	b := map[string]float64{"load": 1.0}
	if got := ResourceIndex(r, b, false); got != 0.9 {
		t.Errorf("got %v want 0.9", got)
	}
	if got := ResourceIndex(map[string]float64{"x": 5}, map[string]float64{}, false); got != 0 {
		t.Errorf("no budget should be 0, got %v", got)
	}
}

func TestVerbBands(t *testing.T) {
	cases := []struct {
		ars  float64
		want Verb
	}{{0.1, Allow}, {0.6, Shape}, {0.8, Defer}, {0.95, Deny}}
	for _, c := range cases {
		if got := VerbFor(c.ars, DefaultThresholds); got != c.want {
			t.Errorf("verbFor(%v)=%s want %s", c.ars, got, c.want)
		}
	}
}

func TestEvidenceChainAndTamper(t *testing.T) {
	l := &Ledger{}
	for i := 0; i < 5; i++ {
		l.Append("svc", "allow", float64(i)*0.1, "composite", "ok")
	}
	if !l.Verify() {
		t.Fatal("fresh chain should verify")
	}
	l.Records[2].Verb = "deny"
	if l.Verify() {
		t.Error("tamper not detected")
	}
}

func TestHardGuardEscalates(t *testing.T) {
	g := New(Scope{Name: "svc", Budget: map[string]float64{"usd": 1.0}, Policy: DefaultPolicy()}, nil)
	d := g.Govern(Request{Scope: "svc", Resources: map[string]float64{"usd": 0.3}, Pressure: 0.98})
	if d.Verb != Defer && d.Verb != Deny {
		t.Errorf("pressure guard: got %s", d.Verb)
	}
}
