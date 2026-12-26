// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/core"
)

// Kind is a family of checks. The values match `kestiro scan --only`.
type Kind string

const (
	KindCode     Kind = "code"
	KindSecrets  Kind = "secrets"
	KindDeps     Kind = "deps"
	KindConfig   Kind = "config"
	KindCI       Kind = "ci"
	KindAI       Kind = "ai"
	KindMCP      Kind = "mcp"
	KindFrontend Kind = "frontend"
	KindCMS      Kind = "cms"
)

// AllKinds lists every kind in display order.
var AllKinds = []Kind{KindCode, KindSecrets, KindDeps, KindConfig, KindCI, KindAI, KindMCP, KindFrontend, KindCMS}

// KindText is the plain-words name of a kind for human output.
func KindText(k Kind) string {
	switch k {
	case KindCode:
		return "code"
	case KindSecrets:
		return "secrets"
	case KindDeps:
		return "dependencies"
	case KindConfig:
		return "configuration and infrastructure"
	case KindCI:
		return "CI pipelines"
	case KindAI:
		return "AI features and model files"
	case KindMCP:
		return "MCP servers"
	case KindFrontend:
		return "front end"
	case KindCMS:
		return "WordPress and Shopify"
	}
	return string(k)
}

// ParseKinds reads a comma-separated --only value. Empty means every kind.
func ParseKinds(s string) ([]Kind, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "all") {
		return append([]Kind(nil), AllKinds...), nil
	}
	seen := map[Kind]bool{}
	var out []Kind
	for _, part := range strings.Split(s, ",") {
		p := Kind(strings.ToLower(strings.TrimSpace(part)))
		switch p {
		case "":
			continue
		case "dependencies", "dep":
			p = KindDeps
		case "secret":
			p = KindSecrets
		case "iac", "infra":
			p = KindConfig
		case "cicd", "pipeline", "pipelines":
			p = KindCI
		case "fe", "ui":
			p = KindFrontend
		}
		ok := false
		for _, k := range AllKinds {
			if k == p {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown check %q (use %s)", part, kindList())
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return append([]Kind(nil), AllKinds...), nil
	}
	return out, nil
}

func kindList() string {
	var s []string
	for _, k := range AllKinds {
		s = append(s, string(k))
	}
	return strings.Join(s, ", ")
}

// Lang is a source language family.
type Lang string

const (
	LangJS     Lang = "javascript" // JavaScript and TypeScript, JSX, Vue and Svelte
	LangPython Lang = "python"
	LangGo     Lang = "go"
	LangPHP    Lang = "php"
	LangJava   Lang = "java"
	LangRuby   Lang = "ruby"
	LangCSharp Lang = "csharp"
	LangKotlin Lang = "kotlin"
	LangRust   Lang = "rust"
	LangC      Lang = "c"   // C sources and headers (.h is read as C)
	LangCPP    Lang = "cpp" // C++
	LangLiquid Lang = "liquid"
	LangHTML   Lang = "html"
	LangNone   Lang = ""
)

// LangOf guesses the language from a file name.
func LangOf(name string) Lang {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte":
		return LangJS
	case ".py", ".pyw":
		return LangPython
	case ".go":
		return LangGo
	case ".php", ".phtml", ".inc":
		return LangPHP
	case ".java", ".jsp":
		return LangJava
	case ".rb", ".erb", ".rake":
		return LangRuby
	case ".cs", ".cshtml", ".razor":
		return LangCSharp
	case ".kt", ".kts":
		return LangKotlin
	case ".rs":
		return LangRust
	case ".c", ".h":
		return LangC
	case ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".ipp":
		return LangCPP
	case ".liquid":
		return LangLiquid
	case ".html", ".htm":
		return LangHTML
	}
	return LangNone
}

// Rule describes one check. Every rule has a CWE, a severity, a plain
// description, a remediation and (for pattern rules) a fixture with a true
// positive and a near-miss negative that the tests run.
type Rule struct {
	ID          string        `json:"id"`
	Kind        Kind          `json:"kind"`
	CWE         string        `json:"cwe"`
	Severity    core.Severity `json:"severity"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Remediation string        `json:"remediation"`
	// CVSS is a CVSS 4.0 base vector typical for this weakness (DET-022).
	CVSS string `json:"cvss,omitempty"`
	// Precise rules match an exact, structural fact (a known key format, a
	// parsed workflow setting, an advisory for the exact version). Their
	// findings are labelled likely; heuristic rules give leads.
	Precise    bool     `json:"precise"`
	Languages  []Lang   `json:"languages,omitempty"`
	References []string `json:"references,omitempty"`
	Fixture    *Fixture `json:"-"`
}

// Fixture is a true positive and a near-miss negative for a rule.
type Fixture struct {
	Path     string // file name the examples are scanned as
	Positive string // must produce a finding for the rule
	Negative string // looks similar but must not
	// NegativePath overrides Path for the negative example.
	NegativePath string
}

// Typical CVSS 4.0 base vectors.
const (
	cvssNetCritical = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	cvssNetHigh     = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
	cvssNetMedium   = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
	cvssXSS         = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
	cvssSecret      = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
	cvssSupplyChain = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	cvssLocalLow    = "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
	cvssInfoLeak    = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
)

var (
	regMu    sync.RWMutex
	registry = map[string]*Rule{}
)

// register adds rules to the catalogue. Called from package init code.
func register(rs ...*Rule) {
	regMu.Lock()
	defer regMu.Unlock()
	for _, r := range rs {
		if r.ID == "" || r.CWE == "" || r.Title == "" || r.Description == "" || r.Remediation == "" {
			panic("scan: incomplete rule " + r.ID)
		}
		if _, err := core.ParseSeverity(string(r.Severity)); err != nil {
			panic("scan: bad severity on rule " + r.ID)
		}
		if _, dup := registry[r.ID]; dup {
			panic("scan: duplicate rule " + r.ID)
		}
		registry[r.ID] = r
	}
}

// Rules returns the catalogue sorted by kind then id.
func Rules() []*Rule {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]*Rule, 0, len(registry))
	for _, r := range registry {
		out = append(out, r)
	}
	order := map[Kind]int{}
	for i, k := range AllKinds {
		order[k] = i
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return order[out[i].Kind] < order[out[j].Kind]
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RuleByID looks a rule up.
func RuleByID(id string) *Rule {
	regMu.RLock()
	defer regMu.RUnlock()
	return registry[id]
}
