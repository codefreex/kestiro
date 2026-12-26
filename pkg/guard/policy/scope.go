// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package policy

import "strings"

// For returns the layers that apply to one agent: every layer that is not
// limited to another agent (Compiled.OnlyAgent). The set itself is returned
// when nothing is left out, which is the usual case.
func (s *Set) For(agent string) *Set {
	skip := 0
	for _, l := range s.Layers {
		if !l.appliesTo(agent) {
			skip++
		}
	}
	if skip == 0 {
		return s
	}
	out := &Set{Layers: make([]*Compiled, 0, len(s.Layers)-skip)}
	for _, l := range s.Layers {
		if l.appliesTo(agent) {
			out.Layers = append(out.Layers, l)
		}
	}
	return out
}

func (c *Compiled) appliesTo(agent string) bool {
	return c.OnlyAgent == "" || strings.EqualFold(c.OnlyAgent, strings.TrimSpace(agent))
}
