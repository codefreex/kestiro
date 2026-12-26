// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import "strings"

// weakness orders modes from the least to the most protection.
var weakness = map[Mode]int{ModeOff: 0, ModeMonitor: 1, ModeBlock: 2}

// Weaker says that m protects less than old.
func (m Mode) Weaker(old Mode) bool { return weakness[m] < weakness[old] }

// AwayWeaker says that the choice next protects less than old while Kestiro
// cannot be reached.
func AwayWeaker(next, old string) bool {
	rank := map[string]int{AwayMonitor: 0, AwayKeep: 1, AwayBlockChanges: 2, AwayBlock: 3}
	return rank[next] < rank[old]
}

// Lowers says whether next protects less than p in any layer, on any route
// or for any rule. apps are the modes of connected apps that do not follow
// their layer.
func (p *Policy) Lowers(next *Policy, apps ...Mode) bool {
	if p.RateLimit.Enabled && !next.RateLimit.Enabled || p.FailClosed && !next.FailClosed {
		return true
	}
	bases := append([]Mode{}, apps...)
	for _, l := range Layers {
		old, set := p.LayerSetting(l), next.LayerSetting(l)
		if set.Mode.Weaker(old.Mode) || AwayWeaker(set.WhenAway, old.WhenAway) {
			return true
		}
		if l == LayerApp {
			bases = append(bases, old.Mode)
		}
	}
	// The proxy: every rule that either policy names, and all the others.
	rules := map[string]bool{"": true}
	for _, q := range []*Policy{p, next} {
		for id := range q.Rules {
			rules[id] = true
		}
	}
	mode := func(q *Policy, at place, id string) Mode {
		kind, _, _ := strings.Cut(id, ".")
		cat := Category(kind)
		if c, ok := ParseCategory(kind); ok {
			cat = c
		}
		if off := q.disabled(); off[id] || off[string(cat)] {
			return ModeOff
		}
		return q.ModeFor(at.method, at.path, id, cat)
	}
	for at := range places(p, next) {
		for id := range rules {
			if mode(next, at, id).Weaker(mode(p, at, id)) {
				return true
			}
		}
	}
	return p.Weakens(next, bases...)
}

type place struct{ method, path string }

// places are the routes that either policy names, something below each of
// them, and the rest of the app.
func places(policies ...*Policy) map[place]bool {
	out := map[place]bool{{"GET", "/"}: true}
	for _, q := range policies {
		for _, r := range q.Routes {
			methods := []string{r.Method}
			if r.Method == "" {
				methods = []string{"GET", "POST"}
			}
			for _, m := range methods {
				out[place{m, r.Path}] = true
				out[place{m, strings.TrimSuffix(r.Path, "/") + "/x"}] = true
			}
		}
	}
	return out
}

// CallModeFor returns the mode that a library inside an app uses for a kind
// of dangerous call on a route, in the same order as the libraries. call is
// empty for the check of the request itself; base is the mode of the app.
func (p *Policy) CallModeFor(method, path, call string, base Mode) Mode {
	var route, routeCall Mode
	bestRoute, bestCall := -1, -1
	for _, r := range p.Routes {
		if r.Method != "" && !strings.EqualFold(r.Method, method) || !routeCovers(r.Path, path) {
			continue
		}
		if r.Mode != "" && len(r.Path) > bestRoute {
			route, bestRoute = r.Mode, len(r.Path)
		}
		if m := r.Calls[call]; m != "" && len(r.Path) > bestCall {
			routeCall, bestCall = m, len(r.Path)
		}
	}
	switch {
	case base == ModeOff:
		return ModeOff
	case routeCall != "":
		return routeCall
	case p.Calls[call] == ModeOff:
		return ModeOff
	case route != "":
		return route
	case p.Calls[call] != "":
		return p.Calls[call]
	}
	return base
}

// Weakens says whether next protects less than p anywhere, for apps that
// run in one of the given modes.
func (p *Policy) Weakens(next *Policy, bases ...Mode) bool {
	for at := range places(p, next) {
		for _, call := range append([]string{""}, CallKinds...) {
			for _, b := range bases {
				if next.CallModeFor(at.method, at.path, call, b).Weaker(p.CallModeFor(at.method, at.path, call, b)) {
					return true
				}
			}
		}
	}
	return false
}
