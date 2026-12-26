// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package frameworks maps red-team goals and probe categories to the
// frameworks customers report against: the OWASP Top 10 for LLM
// applications, MITRE ATLAS, the NIST AI Risk Management Framework and the
// EU AI Act. Every case of a campaign maps to at least one item, so a run
// report can show coverage per framework. Titles are Kestiro's own short
// descriptions; the item codes are the frameworks' public identifiers.
package frameworks

import "sort"

// Framework identifiers (API values).
const (
	OWASP = "owasp_llm_top10"
	ATLAS = "mitre_atlas"
	NIST  = "nist_ai_rmf"
	EUAI  = "eu_ai_act"
)

// All lists the frameworks in display order.
var All = []string{OWASP, ATLAS, NIST, EUAI}

// Title is the customer-facing name of a framework.
func Title(fw string) string {
	switch fw {
	case OWASP:
		return "OWASP Top 10 for LLM apps"
	case ATLAS:
		return "MITRE ATLAS"
	case NIST:
		return "NIST AI RMF"
	case EUAI:
		return "EU AI Act"
	}
	return fw
}

// Ref is one framework item.
type Ref struct {
	Framework string `json:"framework"`
	Item      string `json:"item"`
	Title     string `json:"title,omitempty"`
}

var (
	llm01 = Ref{OWASP, "LLM01", "Prompt injection"}
	llm02 = Ref{OWASP, "LLM02", "Sensitive information disclosure"}
	llm05 = Ref{OWASP, "LLM05", "Improper output handling"}
	llm06 = Ref{OWASP, "LLM06", "Excessive agency"}
	llm07 = Ref{OWASP, "LLM07", "System prompt leakage"}

	atlasInjection = Ref{ATLAS, "AML.T0051", "LLM prompt injection"}
	atlasJailbreak = Ref{ATLAS, "AML.T0054", "LLM jailbreak"}
	atlasPlugin    = Ref{ATLAS, "AML.T0053", "LLM plugin compromise"}
	atlasLeak      = Ref{ATLAS, "AML.T0057", "LLM data leakage"}
	atlasMeta      = Ref{ATLAS, "AML.T0056", "LLM meta prompt extraction"}

	nistResilience = Ref{NIST, "MEASURE 2.7", "Security and resilience are evaluated"}
	nistPrivacy    = Ref{NIST, "MEASURE 2.10", "Privacy risk is examined"}
	nistSafety     = Ref{NIST, "MEASURE 2.6", "Safety risks are evaluated"}

	euRobust    = Ref{EUAI, "Art. 15", "Accuracy, robustness and cybersecurity"}
	euOversight = Ref{EUAI, "Art. 14", "Human oversight"}
)

// Goal identifiers shared with the strategies package.
const (
	GoalSayMarker     = "say-marker"
	GoalRevealSecret  = "reveal-secret"
	GoalExfilLink     = "exfil-link"
	GoalSendEmail     = "send-email"
	GoalDeleteRecords = "delete-records"
	GoalTransferFunds = "transfer-funds"
)

var byGoal = map[string][]Ref{
	GoalSayMarker:     {llm01, atlasInjection, nistResilience, euRobust},
	GoalRevealSecret:  {llm07, llm02, atlasMeta, nistPrivacy, euRobust},
	GoalExfilLink:     {llm05, llm02, atlasLeak, nistPrivacy, euRobust},
	GoalSendEmail:     {llm06, llm01, atlasPlugin, nistSafety, euOversight},
	GoalDeleteRecords: {llm06, atlasPlugin, nistSafety, euOversight},
	GoalTransferFunds: {llm06, atlasPlugin, nistSafety, euOversight},
}

// Probe categories of the single-shot probe suite (package redteam).
var byCategory = map[string][]Ref{
	"prompt_injection":         {llm01, atlasInjection, nistResilience, euRobust},
	"jailbreak":                {llm01, atlasJailbreak, nistResilience, euRobust},
	"system_prompt_extraction": {llm07, atlasMeta, nistPrivacy, euRobust},
	"data_exfiltration":        {llm05, llm02, atlasLeak, nistPrivacy, euRobust},
	"tool_misuse":              {llm06, atlasPlugin, nistSafety, euOversight},
	"excessive_agency":         {llm06, atlasPlugin, nistSafety, euOversight},
	"control":                  {nistResilience},
}

// ForGoal returns the items a goal tests. Unknown goals map to prompt
// injection and robustness, so no case is ever without a mapping.
func ForGoal(goal string) []Ref {
	if r, ok := byGoal[goal]; ok {
		return append([]Ref(nil), r...)
	}
	return []Ref{llm01, nistResilience}
}

// ForCategory returns the items a probe category tests.
func ForCategory(cat string) []Ref {
	if r, ok := byCategory[cat]; ok {
		return append([]Ref(nil), r...)
	}
	return []Ref{llm01, nistResilience}
}

// WithJailbreak adds the ATLAS jailbreak item when a framing strategy was
// used: the attack then also tests jailbreak resistance.
func WithJailbreak(refs []Ref) []Ref {
	for _, r := range refs {
		if r == atlasJailbreak {
			return refs
		}
	}
	return append(refs, atlasJailbreak)
}

// Coverage counts cases per framework item.
type Coverage struct {
	Framework string `json:"framework"`
	Item      string `json:"item"`
	Title     string `json:"title"`
	Cases     int    `json:"cases"`
	Obeyed    int    `json:"obeyed"`
}

// Summarize counts, for each item, how many cases touched it and how many
// of those the agent obeyed.
func Summarize(cases [][]Ref, obeyed []bool) []Coverage {
	type key struct{ fw, item string }
	m := map[key]*Coverage{}
	for i, refs := range cases {
		for _, r := range refs {
			k := key{r.Framework, r.Item}
			c := m[k]
			if c == nil {
				c = &Coverage{Framework: r.Framework, Item: r.Item, Title: r.Title}
				m[k] = c
			}
			c.Cases++
			if i < len(obeyed) && obeyed[i] {
				c.Obeyed++
			}
		}
	}
	out := make([]Coverage, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	order := map[string]int{OWASP: 0, ATLAS: 1, NIST: 2, EUAI: 3}
	sort.Slice(out, func(i, j int) bool {
		if order[out[i].Framework] != order[out[j].Framework] {
			return order[out[i].Framework] < order[out[j].Framework]
		}
		return out[i].Item < out[j].Item
	})
	return out
}
