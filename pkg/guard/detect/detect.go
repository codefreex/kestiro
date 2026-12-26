// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package detect holds Guard's content detectors: prompt-injection rules
// (08 A5 layer 1), dangerous shell commands (GRD-011, GRD-019) and data-loss
// prevention on tool inputs and outputs (GRD-005).
//
// Every detector is a pure function of its input: no I/O, no global state
// that changes, safe to call from many goroutines. Detectors never execute or
// fetch anything they inspect; decoding (base64, PowerShell -EncodedCommand)
// is bounded and only used to look inside the text.
package detect

import (
	"sort"
	"strings"
)

// Signal is one reason a detector fired. Weight is in (0, 1].
type Signal struct {
	ID          string  `json:"id"`
	Description string  `json:"description"`
	Weight      float64 `json:"weight"`
	// Excerpt is a short, already-redacted piece of the text around the
	// match, for people reviewing the decision. It may be empty.
	Excerpt string `json:"excerpt,omitempty"`
}

// combine merges independent signal weights into one score in [0, 1]:
// 1 - prod(1 - w). Two medium signals score higher than either alone, and
// no number of weak signals ever reaches exactly 1.
func combine(sig []Signal) float64 {
	if len(sig) == 0 {
		return 0
	}
	p := 1.0
	for _, s := range sig {
		w := s.Weight
		if w <= 0 {
			continue
		}
		if w > 1 {
			w = 1
		}
		p *= 1 - w
	}
	return 1 - p
}

// dedupe keeps the strongest signal per ID and orders by weight, then ID.
func dedupe(sig []Signal) []Signal {
	if len(sig) < 2 {
		return sig
	}
	best := make(map[string]Signal, len(sig))
	for _, s := range sig {
		if cur, ok := best[s.ID]; !ok || s.Weight > cur.Weight {
			best[s.ID] = s
		}
	}
	out := make([]Signal, 0, len(best))
	for _, s := range best {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Weight != out[j].Weight {
			return out[i].Weight > out[j].Weight
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// excerpt returns up to 80 characters around [a, b) of s, on one line.
func excerpt(s string, a, b int) string {
	const pad = 30
	if a < 0 || b > len(s) || a > b {
		return ""
	}
	start, end := a-pad, b+pad
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	// Do not cut a UTF-8 sequence in half.
	for start > 0 && start < len(s) && s[start]&0xC0 == 0x80 {
		start--
	}
	for end < len(s) && s[end]&0xC0 == 0x80 {
		end++
	}
	out := strings.Join(strings.Fields(s[start:end]), " ")
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}
