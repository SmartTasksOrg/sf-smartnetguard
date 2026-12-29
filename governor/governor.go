// Package governor is the self-contained Go build of the universal governor core:
// measure -> score -> decide -> throttle -> record. Semantics match the Python and
// Rust reference cores. Standard library only (crypto/sha256 for the evidence chain).
package governor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// ---- score ----------------------------------------------------------------

var Dimensions = []string{"resource", "risk", "pressure", "rate"}

func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// Dims holds the four normalized dimensions.
type Dims struct{ Resource, Risk, Pressure, Rate float64 }

func (d Dims) get(name string) float64 {
	switch name {
	case "resource":
		return clamp01(d.Resource)
	case "risk":
		return clamp01(d.Risk)
	case "pressure":
		return clamp01(d.Pressure)
	case "rate":
		return clamp01(d.Rate)
	}
	return 0
}

func profileWeights(profile string) (map[string]float64, bool) {
	switch profile {
	case "composite":
		return map[string]float64{"resource": 0.40, "risk": 0.30, "pressure": 0.20, "rate": 0.10}, true
	case "resource", "energy":
		return map[string]float64{"resource": 1.0}, true
	case "rate":
		return map[string]float64{"rate": 0.60, "pressure": 0.40}, true
	}
	return nil, false
}

// ResourceIndex is the worst-constrained ratio across whatever keys the budget
// defines (domain-agnostic). With energyOnly, only the "energy" key counts.
func ResourceIndex(resources, budget map[string]float64, energyOnly bool) float64 {
	worst, seen := 0.0, false
	for k, cap := range budget {
		if energyOnly && k != "energy" {
			continue
		}
		if cap <= 0 {
			continue
		}
		seen = true
		if r := clamp01(resources[k] / cap); r > worst {
			worst = r
		}
	}
	if seen {
		return worst
	}
	return 0
}

// Score computes the ARS under a named weight profile.
func Score(d Dims, profile string) float64 {
	w, ok := profileWeights(profile)
	if !ok {
		panic(fmt.Sprintf("unknown profile %q", profile))
	}
	total, s := 0.0, 0.0
	for dim, wt := range w {
		total += wt
		s += wt * d.get(dim)
	}
	return clamp01(s / total)
}

// ---- decision --------------------------------------------------------------

type Verb string

const (
	Allow Verb = "allow"
	Shape Verb = "shape"
	Defer Verb = "defer"
	Deny  Verb = "deny"
)

func (v Verb) severity() int {
	return map[Verb]int{Allow: 0, Shape: 1, Defer: 2, Deny: 3}[v]
}

// Thresholds are the (shape, defer, deny) band edges.
type Thresholds struct{ Shape, Defer, Deny float64 }

var DefaultThresholds = Thresholds{0.50, 0.75, 0.90}

func VerbFor(ars float64, t Thresholds) Verb {
	switch {
	case ars < t.Shape:
		return Allow
	case ars < t.Defer:
		return Shape
	case ars < t.Deny:
		return Defer
	default:
		return Deny
	}
}

type Decision struct {
	Verb    Verb
	ARS     float64
	Profile string
	Reason  string
}

func (d Decision) Allowed() bool { return d.Verb == Allow }

// ---- evidence --------------------------------------------------------------

const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

type Record struct {
	Seq     int
	Prev    string
	Scope   string
	Verb    string
	ARS     float64
	Profile string
	Reason  string
	This    string
}

func canonicalBody(seq int, prev, scope, verb string, ars float64, profile, reason string) string {
	return fmt.Sprintf("seq=%d;prev=%s;scope=%s;verb=%s;ars=%.6f;profile=%s;reason=%s",
		seq, prev, scope, verb, ars, profile, reason)
}

type Ledger struct{ Records []Record }

func (l *Ledger) Append(scope, verb string, ars float64, profile, reason string) Record {
	seq := len(l.Records)
	prev := Genesis
	if seq > 0 {
		prev = l.Records[seq-1].This
	}
	body := canonicalBody(seq, prev, scope, verb, ars, profile, reason)
	sum := sha256.Sum256([]byte(body))
	rec := Record{seq, prev, scope, verb, ars, profile, reason, "sha256:" + hex.EncodeToString(sum[:])}
	l.Records = append(l.Records, rec)
	return rec
}

func (l *Ledger) Verify() bool {
	prev := Genesis
	for i, r := range l.Records {
		if r.Seq != i || r.Prev != prev {
			return false
		}
		body := canonicalBody(r.Seq, r.Prev, r.Scope, r.Verb, r.ARS, r.Profile, r.Reason)
		sum := sha256.Sum256([]byte(body))
		if "sha256:"+hex.EncodeToString(sum[:]) != r.This {
			return false
		}
		prev = r.This
	}
	return true
}

// ---- governor --------------------------------------------------------------

type Request struct {
	Scope     string
	Source    string
	Resources map[string]float64
	Risk      float64
	RiskTags  []string
	Pressure  float64
	Rate      float64
}

type Policy struct {
	Profile         string
	Thresholds      Thresholds
	DenyTags        []string
	PressureCeiling float64
	ResourceCeiling float64
}

func DefaultPolicy() Policy {
	return Policy{Profile: "composite", Thresholds: DefaultThresholds,
		PressureCeiling: 0.95, ResourceCeiling: 0.95}
}

type Scope struct {
	Name   string
	Budget map[string]float64
	Policy Policy
}

type Governor struct {
	Scope  Scope
	Ledger *Ledger
}

func New(scope Scope, ledger *Ledger) *Governor {
	if ledger == nil {
		ledger = &Ledger{}
	}
	return &Governor{Scope: scope, Ledger: ledger}
}

func dominant(d Dims) string {
	best, bv := "resource", d.Resource
	for _, p := range []struct {
		n string
		v float64
	}{{"risk", d.Risk}, {"pressure", d.Pressure}, {"rate", d.Rate}} {
		if p.v > bv {
			best, bv = p.n, p.v
		}
	}
	return best
}

func (g *Governor) Govern(req Request) Decision {
	pol := g.Scope.Policy
	dims := Dims{
		Resource: ResourceIndex(req.Resources, g.Scope.Budget, pol.Profile == "energy"),
		Risk:     clamp01(req.Risk),
		Pressure: clamp01(req.Pressure),
		Rate:     clamp01(req.Rate),
	}
	ars := Score(dims, pol.Profile)

	var verb Verb
	var reason string
	if tag := firstDeny(req.RiskTags, pol.DenyTags); tag != "" {
		verb, reason = Deny, "policy hard-stop: "+tag
	} else {
		verb = VerbFor(ars, pol.Thresholds)
		if verb == Allow {
			reason = "within budget and policy"
		} else {
			reason = dominant(dims) + " is the binding dimension"
		}
		if dims.Pressure >= pol.PressureCeiling && Defer.severity() > verb.severity() {
			verb, reason = Defer, "pressure at ceiling (controller overloaded)"
		}
		if dims.Resource >= pol.ResourceCeiling && Shape.severity() > verb.severity() {
			verb, reason = Shape, "a budget is near exhaustion"
		}
	}

	g.Ledger.Append(g.Scope.Name, string(verb), ars, pol.Profile, reason)
	return Decision{Verb: verb, ARS: ars, Profile: pol.Profile, Reason: reason}
}

func firstDeny(tags, deny []string) string {
	set := make(map[string]struct{}, len(deny))
	for _, d := range deny {
		set[d] = struct{}{}
	}
	for _, t := range tags {
		if _, ok := set[t]; ok {
			return t
		}
	}
	return ""
}
