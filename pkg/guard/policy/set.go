// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"math"
	"sort"
)

// Set combines policy layers, normally a central policy (from the console or
// a team) and a local policy (on this machine). Each layer is evaluated on
// its own with first-match-wins; the combined decision is the strictest of
// the layers. A local layer can therefore make a decision stricter but never
// looser than the central one (08 A3).
//
// Layers running in monitor mode (including any unsigned layer) are
// evaluated but only contribute to WouldBe, never to the enforced action.
type Set struct {
	Layers []*Compiled
}

// NewSet builds a set from non-nil layers, in order (central first).
func NewSet(layers ...*Compiled) *Set {
	s := &Set{}
	for _, l := range layers {
		if l != nil {
			s.Layers = append(s.Layers, l)
		}
	}
	return s
}

// LayerMatch is one layer's opinion.
type LayerMatch struct {
	Source   string `json:"source"`
	Mode     Mode   `json:"mode"`
	RuleID   string `json:"rule_id"`
	Explicit bool   `json:"explicit"`
	Then     Then   `json:"then"`
}

// Result is the combined outcome of a Set.
type Result struct {
	// Action is what must happen: the strictest decision of the enforcing
	// layers, or allow when no layer enforces.
	Action Action
	// WouldBe is the strictest decision of all layers, what enforce mode
	// everywhere would do.
	WouldBe Action
	// Enforced is true when at least one layer enforces.
	Enforced bool
	// Deciding is the layer match behind WouldBe (and Action when enforced).
	Deciding LayerMatch
	// EnforcedBy is the match of an enforcing layer behind Action (zero when
	// no layer enforces). Approvers and timeouts of a held call come from it,
	// never from a layer that only monitors.
	EnforcedBy LayerMatch
	Layers     []LayerMatch
}

// Enforcing reports whether any layer runs in enforce mode.
func (s *Set) Enforcing() bool {
	for _, l := range s.Layers {
		if l.Mode == Enforce {
			return true
		}
	}
	return false
}

// Mode is enforce when any layer enforces.
func (s *Set) Mode() Mode {
	if s.Enforcing() {
		return Enforce
	}
	return Monitor
}

// Signed reports whether at least one layer is signed by a trusted key, so
// a per-agent enforce override may turn blocking on for that agent.
func (s *Set) Signed() bool {
	for _, l := range s.Layers {
		if l != nil && !l.ForcedMonitor && l.Signature.Valid {
			return true
		}
	}
	return false
}

// Evaluate runs every layer and combines them.
func (s *Set) Evaluate(f *Facts) Result {
	res := Result{Action: Allow, WouldBe: Allow}
	if len(s.Layers) == 0 {
		// No policy at all: watch only, with the safe defaults as WouldBe.
		m := (&Compiled{Policy: &Policy{}}).Default(f.Kind)
		res.WouldBe = m.Then.Action
		res.Deciding = LayerMatch{Source: "built-in", Mode: Monitor, RuleID: m.RuleID, Then: m.Then}
		return res
	}
	// Capacity is fixed up front: the pointers below point into this slice.
	res.Layers = make([]LayerMatch, 0, len(s.Layers))
	var enforcedBest, anyBest *LayerMatch
	for _, l := range s.Layers {
		m := l.Evaluate(f)
		lm := LayerMatch{Source: l.Source, Mode: l.Mode, RuleID: m.RuleID, Explicit: m.Explicit, Then: m.Then}
		res.Layers = append(res.Layers, lm)
		cur := &res.Layers[len(res.Layers)-1]
		if anyBest == nil || cur.Then.Action.Strictness() > anyBest.Then.Action.Strictness() {
			anyBest = cur
		}
		if l.Mode == Enforce {
			res.Enforced = true
			if enforcedBest == nil || cur.Then.Action.Strictness() > enforcedBest.Then.Action.Strictness() {
				enforcedBest = cur
			}
		}
	}
	res.WouldBe = anyBest.Then.Action
	res.Deciding = *anyBest
	if enforcedBest != nil {
		res.Action = enforcedBest.Then.Action
		res.EnforcedBy = *enforcedBest
		if enforcedBest.Then.Action.Strictness() >= anyBest.Then.Action.Strictness() {
			res.Deciding = *enforcedBest
		}
	}
	return res
}

// KindOf is write when any layer says write.
func (s *Set) KindOf(tool string) ToolKind { return s.KindOfFor(tool, false) }

// KindOfFor is KindOf over enforcing layers only when enforcingOnly is set,
// so a layer that only monitors cannot turn a read tool into a write tool
// that the enforcing defaults then hold.
func (s *Set) KindOfFor(tool string, enforcingOnly bool) ToolKind {
	seen := false
	for _, l := range s.Layers {
		if enforcingOnly && l.Mode != Enforce {
			continue
		}
		seen = true
		if l.KindOf(tool) == KindWrite {
			return KindWrite
		}
	}
	if !seen {
		return GuessKind(tool)
	}
	return KindRead
}

// ToolSpec returns the first layer's entry for a tool (central first).
func (s *Set) ToolSpec(tool string) (ToolSpec, bool) {
	for _, l := range s.Layers {
		if spec, ok := l.ToolSpecFor(tool); ok {
			return spec, true
		}
	}
	return ToolSpec{}, false
}

// ToolSpecLayer is ToolSpec plus whether the layer the entry came from
// enforces. An entry of a layer that only monitors (for example an unsigned
// local edit) may shape what is reported, never what is enforced: its
// output schema must not block results and its money settings must not hold
// or count calls.
func (s *Set) ToolSpecLayer(tool string) (spec ToolSpec, enforcing, ok bool) {
	for _, l := range s.Layers {
		if spec, ok := l.ToolSpecFor(tool); ok {
			return spec, l.Mode == Enforce, true
		}
	}
	return ToolSpec{}, false, false
}

// InjectionThresholdFor is InjectionThreshold over enforcing layers only
// when enforcingOnly is set, so a monitor-only layer cannot lower the
// threshold at which results are really withheld.
func (s *Set) InjectionThresholdFor(enforcingOnly bool) float64 {
	t := 0.0
	for _, l := range s.Layers {
		if enforcingOnly && l.Mode != Enforce {
			continue
		}
		t = minPos(t, l.Policy.Detect.InjectionThreshold)
	}
	return t
}

// BulkPIIThresholdFor is BulkPIIThreshold over enforcing layers only when
// enforcingOnly is set.
func (s *Set) BulkPIIThresholdFor(enforcingOnly bool) int {
	t := 0.0
	for _, l := range s.Layers {
		if enforcingOnly && l.Mode != Enforce {
			continue
		}
		t = minPos(t, float64(l.Policy.Detect.BulkPIIThreshold))
	}
	return int(t)
}

// EffectiveLimits merges limits: for each limit the smallest non-zero value
// wins. enforcingOnly restricts the merge to enforcing layers.
func (s *Set) EffectiveLimits(enforcingOnly bool) Limits {
	var out Limits
	for _, l := range s.Layers {
		if enforcingOnly && l.Mode != Enforce {
			continue
		}
		lim := l.Policy.Limits
		out.USDPerDay = minPos(out.USDPerDay, lim.USDPerDay)
		out.TokensPerDay = int64(minPos(float64(out.TokensPerDay), float64(lim.TokensPerDay)))
		out.CallsPerMinute = int(minPos(float64(out.CallsPerMinute), float64(lim.CallsPerMinute)))
		out.IdenticalCallRepeat = int(minPos(float64(out.IdenticalCallRepeat), float64(lim.IdenticalCallRepeat)))
		if m := lim.MoneyMoved; m != nil {
			if out.MoneyMoved == nil {
				cp := *m
				out.MoneyMoved = &cp
			} else if out.MoneyMoved.Currency == m.Currency || equalFoldASCII(out.MoneyMoved.Currency, m.Currency) {
				out.MoneyMoved.PerAgentPerHour = minPos(out.MoneyMoved.PerAgentPerHour, m.PerAgentPerHour)
				out.MoneyMoved.PerAgentPerDay = minPos(out.MoneyMoved.PerAgentPerDay, m.PerAgentPerDay)
				out.MoneyMoved.PerCustomerPerDay = minPos(out.MoneyMoved.PerCustomerPerDay, m.PerCustomerPerDay)
			}
			// Caps in a different currency cannot be compared without an
			// exchange rate; the first layer's (central) caps stay.
		}
	}
	return out
}

// InjectionThreshold is the lowest threshold any layer sets (0 = default).
func (s *Set) InjectionThreshold() float64 { return s.InjectionThresholdFor(false) }

// BulkPIIThreshold is the lowest bulk threshold any layer sets (0 = default).
func (s *Set) BulkPIIThreshold() int { return s.BulkPIIThresholdFor(false) }

// Redacts reports whether any layer masks name in results.
func (s *Set) Redacts(name string) bool {
	for _, l := range s.Layers {
		if l.Redacts(name) {
			return true
		}
	}
	return false
}

// RedactList is the union of every layer's list.
func (s *Set) RedactList() []string {
	set := map[string]bool{}
	for _, l := range s.Layers {
		for k := range l.redact {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func minPos(a, b float64) float64 {
	switch {
	case a <= 0:
		return math.Max(b, 0)
	case b <= 0:
		return a
	}
	return math.Min(a, b)
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'a' && x <= 'z' {
			x -= 32
		}
		if y >= 'a' && y <= 'z' {
			y -= 32
		}
		if x != y {
			return false
		}
	}
	return true
}
