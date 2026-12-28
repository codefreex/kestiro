// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"math"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Hit is one result from an analyzer, before it is stored. Fields left
// empty fall back to the rule's values.
type Hit struct {
	Rule        *Rule                   `json:"-"`
	RuleID      string                  `json:"rule_id"`
	Kind        Kind                    `json:"kind"`
	File        string                  `json:"file"`
	Line        int                     `json:"line"`
	EndLine     int                     `json:"end_line,omitempty"`
	Snippet     string                  `json:"snippet,omitempty"`
	Title       string                  `json:"title"`
	Description string                  `json:"description"`
	Remediation string                  `json:"remediation,omitempty"`
	Severity    core.Severity           `json:"severity"`
	CWE         string                  `json:"cwe,omitempty"`
	CVSS        string                  `json:"cvss,omitempty"`
	Label       core.ProofLabel         `json:"label"`
	Confidence  float64                 `json:"confidence"`
	DataFlow    []string                `json:"data_flow,omitempty"`
	Context     findings.ContextFactors `json:"context"`
	References  []string                `json:"references,omitempty"`
	// Aliases are other names of the advisory in RuleID.
	Aliases []string `json:"-"`
	// Source names the analyzer that produced the hit (for model review).
	Source string `json:"-"`
	// Traced says that the data-flow engine followed untrusted input over
	// every step to this line. A line that only matches a pattern never
	// sets it, also when DataFlow names where a value came from.
	Traced bool `json:"traced,omitempty"`
}

// finish fills defaults from the rule and cleans the snippet.
func (h *Hit) finish() {
	r := h.Rule
	if r != nil {
		if h.RuleID == "" {
			h.RuleID = r.ID
		}
		if h.Kind == "" {
			h.Kind = r.Kind
		}
		if h.Title == "" {
			h.Title = r.Title
		}
		if h.Description == "" {
			h.Description = r.Description
		}
		if h.Remediation == "" {
			h.Remediation = r.Remediation
		}
		if h.Severity == "" {
			h.Severity = r.Severity
		}
		if h.CWE == "" {
			h.CWE = r.CWE
		}
		if h.CVSS == "" {
			h.CVSS = r.CVSS
		}
		if len(h.References) == 0 {
			h.References = r.References
		}
		if h.Label == "" {
			if r.Precise {
				h.Label = core.LabelLikely
			} else {
				h.Label = core.LabelLead
			}
		}
	}
	if h.Label == "" {
		h.Label = core.LabelLead
	}
	// This scanner never confirms a finding; only a signed proof can.
	if h.Label == core.LabelVerified {
		h.Label = core.LabelLikely
	}
	if h.Confidence == 0 {
		if h.Label == core.LabelLikely {
			h.Confidence = 0.8
		} else {
			h.Confidence = 0.5
		}
	}
	h.Confidence = math.Max(0, math.Min(1, h.Confidence))
	if h.Line < 1 {
		h.Line = 1
	}
	h.Snippet = clipSnippet(maskSnippet(h.Snippet))
}

// snippetMaskOpts selects what maskSnippet hides: credentials, not e-mail
// addresses or long numbers, which are common in code and useful context.
var snippetMaskOpts = redact.Options{Skip: map[redact.Kind]bool{redact.KindEmail: true, redact.KindCard: true}}

// maskSnippet hides every credential-shaped value in a snippet before it is
// stored or shown, whichever rule produced the hit: a line can hold more
// than the one secret a rule reported, and code rules quote lines too.
// Values that are clearly code (function calls, names) are left alone.
func maskSnippet(s string) string {
	if s == "" {
		return s
	}
	ms := redact.Find(s, snippetMaskOpts)
	for i := len(ms) - 1; i >= 0; i-- {
		m := ms[i]
		v := s[m.Start:m.End]
		if (m.Kind == redact.KindPassword || m.Kind == redact.KindBearer) && (looksLikeCode(v) || isPlaceholder(v)) {
			continue
		}
		s = s[:m.Start] + maskValue(v, v) + s[m.End:]
	}
	return s
}

// Input converts the hit for findings.Store.Ingest.
func (h *Hit) Input() findings.Input {
	h.finish()
	return findings.Input{
		Finding: core.Finding{
			Kind: string(h.Kind), RuleID: h.RuleID, CWE: h.CWE, Title: h.Title, Description: h.Description,
			Severity: h.Severity, Label: h.Label, Status: core.StatusOpen, Confidence: h.Confidence,
			Location:    core.Location{File: h.File, StartLine: h.Line, EndLine: h.EndLine, Snippet: h.Snippet},
			Remediation: h.Remediation, References: h.References,
		},
		Aliases:    h.Aliases,
		CVSSVector: h.CVSS,
		Context:    h.Context,
		DataFlow:   h.DataFlow,
		Traced:     h.Traced,
		Source:     findings.SystemActor,
	}
}

func clipSnippet(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\t", " "))
	const max = 240
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}

// cweFamily groups weaknesses that describe the same problem on one line
// (for example "dynamic code execution" and "model output executed").
var cweFamily = map[string]string{"CWE-94": "code-exec", "CWE-95": "code-exec", "CWE-798": "secret", "CWE-200": "secret"}

// dedupe keeps one hit per file, line and weakness, preferring the more
// severe and more certain one. Dependency hits are keyed by advisory.
func dedupe(hs []Hit) []Hit {
	type key struct{ file, class string }
	best := map[key]int{}
	var out []Hit
	for _, h := range hs {
		h.finish()
		class := findings.RuleClass(h.CWE, string(h.Kind), h.RuleID)
		if f, ok := cweFamily[findings.NormalizeCWE(h.CWE)]; ok && h.Kind != KindDeps {
			class = f
		}
		if h.Kind == KindDeps {
			class += "|" + h.Snippet // packages of an image can share a line
		}
		k := key{h.File + ":" + itoa(h.Line), class}
		if i, ok := best[k]; ok {
			o := out[i]
			if h.Severity.Rank() > o.Severity.Rank() || (h.Severity == o.Severity && h.Label == core.LabelLikely && o.Label == core.LabelLead) {
				h, o = o, h
				out[i] = o
			}
			if h.Traced && !o.Traced {
				// The way the input takes stays known, whichever hit stays.
				out[i].Traced = true
				if len(o.DataFlow) == 0 {
					out[i].DataFlow = h.DataFlow
				}
			}
			continue
		}
		best[k] = len(out)
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() > out[j].Severity.Rank()
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
