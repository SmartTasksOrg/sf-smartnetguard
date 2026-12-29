package netguard

import "github.com/SmartTasksOrg/sf-smartnetguard/governor"

// NetGuard governs a fleet of network devices on one hash-chained ledger, one
// governor scope per device.
type NetGuard struct {
	Ledger *governor.Ledger
	Policy governor.Policy
	scopes map[string]*governor.Governor
}

func NewNetGuard() *NetGuard {
	pol := governor.DefaultPolicy()
	pol.DenyTags = HardDeny
	pol.PressureCeiling = 0.90
	return &NetGuard{Ledger: &governor.Ledger{}, Policy: pol, scopes: map[string]*governor.Governor{}}
}

func (n *NetGuard) govFor(id string) *governor.Governor {
	if g, ok := n.scopes[id]; ok {
		return g
	}
	g := governor.New(governor.Scope{
		Name:   id,
		Budget: map[string]float64{"load": 1.0},
		Policy: n.Policy,
	}, n.Ledger)
	n.scopes[id] = g
	return g
}

// Assess collects -> gates -> governs -> records, returning the decision.
func (n *NetGuard) Assess(s Snapshot) (governor.Decision, error) {
	a, err := AdapterFor(s.Vendor)
	if err != nil {
		return governor.Decision{}, err
	}
	return n.govFor(s.DeviceID).Govern(a.Gate(s)), nil
}

func (n *NetGuard) Verify() bool { return n.Ledger.Verify() }
