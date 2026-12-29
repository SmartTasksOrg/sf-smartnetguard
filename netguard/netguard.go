// Package netguard governs network devices on the governor core through per-vendor
// adapters. An adapter maps a normalized device snapshot (the structured feed a real
// gNMI/NETCONF/RESTCONF collector emits) onto a governor Request.
package netguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/SmartTasksOrg/sf-smartnetguard/governor"
)

// Plane is a governance plane a device's control surface can honor.
type Plane string

const (
	Monitor Plane = "monitor"
	Enforce Plane = "enforce"
	Attest  Plane = "attest"
)

// Snapshot is one normalized collection cycle from a device.
type Snapshot struct {
	DeviceID    string
	Vendor      string
	DeviceClass string
	OSVersion   string
	Telemetry   map[string]float64 // cpu, mem, sessions, pps, ...
	Facts       map[string]bool    // config-derived posture booleans
	CollectedAt string
}

// ConfigHash is a stable digest of the governance-relevant config facts.
func (s Snapshot) ConfigHash() string {
	type body struct {
		OS    string          `json:"os"`
		Facts map[string]bool `json:"facts"`
	}
	b, _ := json.Marshal(body{s.OSVersion, s.Facts})
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RiskRule raises risk when a config fact is set; Hard rules become deny tags.
type RiskRule struct {
	Fact   string
	Weight float64
	Hard   bool
	Note   string
}

// VendorProfile is everything that differs between vendors, as data.
type VendorProfile struct {
	Vendor      string
	DeviceClass string
	Planes      []Plane
	Interfaces  []string
	Identity    string
	Capacity    map[string]float64
	RiskRules   []RiskRule
}

func (p VendorProfile) Honors(pl Plane) bool {
	for _, x := range p.Planes {
		if x == pl {
			return true
		}
	}
	return false
}

// Adapter is the one network adapter, parameterized by a VendorProfile.
type Adapter struct{ Profile VendorProfile }

// Gate turns a snapshot into a governor Request.
func (a Adapter) Gate(s Snapshot) governor.Request {
	util := func(key string) float64 {
		cap := a.Profile.Capacity[key]
		if cap <= 0 {
			return 0
		}
		v := s.Telemetry[key] / cap
		if v < 0 {
			return 0
		}
		if v > 1 {
			return 1
		}
		return v
	}
	pressure := max4(util("cpu"), util("mem"), util("sessions"), max4(util("fib"), util("tcam"), 0, 0))
	rate := max4(util("pps"), util("cps"), util("flows"), 0)

	risk := 0.0
	var tags []string
	for _, r := range a.Profile.RiskRules {
		if s.Facts[r.Fact] {
			risk += r.Weight
			if r.Hard {
				tags = append(tags, r.Fact)
			}
		}
	}
	if risk > 1 {
		risk = 1
	}
	return governor.Request{
		Scope:     s.DeviceID,
		Source:    a.Profile.Vendor,
		Resources: map[string]float64{"load": max4(pressure, rate, 0, 0)},
		Risk:      risk,
		RiskTags:  tags,
		Pressure:  pressure,
		Rate:      rate,
	}
}

// Apply enforces a change; monitor-only devices refuse.
func (a Adapter) Apply(s Snapshot, change string) (string, error) {
	if !a.Profile.Honors(Enforce) {
		return "", fmt.Errorf("%s is monitor-only; cannot enforce", a.Profile.Vendor)
	}
	return fmt.Sprintf("applied on %s: %s", s.DeviceID, change), nil
}

// Attest returns signed-claim inputs; unsupported on non-attest devices.
func (a Adapter) Attest(s Snapshot, claim string) (map[string]string, error) {
	if !a.Profile.Honors(Attest) {
		return nil, fmt.Errorf("%s cannot attest", a.Profile.Vendor)
	}
	return map[string]string{"claim": claim, "config_hash": s.ConfigHash(), "os": s.OSVersion}, nil
}

func max4(a, b, c, d float64) float64 {
	m := a
	for _, v := range []float64{b, c, d} {
		if v > m {
			m = v
		}
	}
	return m
}

// AdapterFor returns the adapter registered for a vendor.
func AdapterFor(vendor string) (Adapter, error) {
	p, ok := registry[vendor]
	if !ok {
		return Adapter{}, fmt.Errorf("no network adapter for vendor %q; have %v", vendor, Vendors())
	}
	return Adapter{Profile: p}, nil
}

// Vendors lists the known vendors, sorted.
func Vendors() []string {
	ks := make([]string, 0, len(registry))
	for k := range registry {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
