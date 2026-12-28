// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/safeyaml"
)

// Scope lists out-of-scope paths, rules, kinds and weaknesses (--scope).
// It is read from a file the user names, never from the scanned repository
// unless --repo-config allows it (04 §1 principle 2).
type Scope struct {
	Paths []string `yaml:"paths" json:"paths"`
	Rules []string `yaml:"rules" json:"rules"`
	Kinds []string `yaml:"kinds" json:"kinds"`
	CWEs  []string `yaml:"cwes" json:"cwes"`
}

type scopeFile struct {
	Exclude    *Scope `yaml:"exclude"`
	OutOfScope *Scope `yaml:"out_of_scope"`
	Scope      `yaml:",inline"`
}

// LoadScope reads a scope file (YAML or JSON).
func LoadScope(path string) (*Scope, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scope file: %w", err)
	}
	if err := safeyaml.Check(b); err != nil {
		return nil, fmt.Errorf("scope file %s: %w", path, err)
	}
	var sf scopeFile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&sf); err != nil {
		return nil, fmt.Errorf("scope file %s: %w", path, err)
	}
	s := sf.Scope
	for _, extra := range []*Scope{sf.Exclude, sf.OutOfScope} {
		if extra != nil {
			s.Paths = append(s.Paths, extra.Paths...)
			s.Rules = append(s.Rules, extra.Rules...)
			s.Kinds = append(s.Kinds, extra.Kinds...)
			s.CWEs = append(s.CWEs, extra.CWEs...)
		}
	}
	for _, k := range s.Kinds {
		if _, err := ParseKinds(k); err != nil {
			return nil, fmt.Errorf("scope file %s: %w", path, err)
		}
	}
	return &s, nil
}

// Excludes reports whether a hit is out of scope.
func (s *Scope) Excludes(h *Hit) bool {
	if s == nil {
		return false
	}
	for _, p := range s.Paths {
		if GlobMatch(p, h.File) {
			return true
		}
	}
	for _, r := range s.Rules {
		if GlobMatch(r, h.RuleID) {
			return true
		}
	}
	for _, k := range s.Kinds {
		if strings.EqualFold(k, string(h.Kind)) {
			return true
		}
	}
	cwe := findings.NormalizeCWE(h.CWE)
	for _, c := range s.CWEs {
		if cwe != "" && findings.NormalizeCWE(c) == cwe {
			return true
		}
	}
	return false
}

// Suppression is an accepted risk with a reason, an approver and an expiry
// at most 90 days away (--suppressions).
type Suppression struct {
	ID          string    `yaml:"id" json:"id,omitempty"` // a finding ID such as KST-12
	Rule        string    `yaml:"rule" json:"rule,omitempty"`
	Path        string    `yaml:"path" json:"path,omitempty"`
	Fingerprint string    `yaml:"fingerprint" json:"fingerprint,omitempty"`
	Reason      string    `yaml:"reason" json:"reason"`
	Approver    string    `yaml:"approver" json:"approver"`
	Expires     time.Time `yaml:"-" json:"expires"`
	ExpiresRaw  string    `yaml:"expires" json:"-"`
}

// MaxSuppression is the longest an accepted risk may last.
const MaxSuppression = 90 * 24 * time.Hour

// Suppressions is a loaded suppressions file.
type Suppressions struct {
	Items    []Suppression
	Warnings []string
}

// LoadSuppressions reads and validates a suppressions file. Entries that
// are incomplete, expired or longer than 90 days are dropped with a warning.
func LoadSuppressions(path string, now time.Time) (*Suppressions, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read suppressions file: %w", err)
	}
	if err := safeyaml.Check(b); err != nil {
		return nil, fmt.Errorf("suppressions file %s: %w", path, err)
	}
	var doc struct {
		Suppressions []Suppression `yaml:"suppressions"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("suppressions file %s: %w", path, err)
	}
	out := &Suppressions{}
	for i, s := range doc.Suppressions {
		where := fmt.Sprintf("entry %d", i+1)
		if s.ID == "" && s.Rule == "" && s.Fingerprint == "" {
			out.Warnings = append(out.Warnings, where+" names no finding ID, rule or fingerprint and was ignored")
			continue
		}
		if strings.TrimSpace(s.Reason) == "" || strings.TrimSpace(s.Approver) == "" || strings.TrimSpace(s.ExpiresRaw) == "" {
			out.Warnings = append(out.Warnings, where+" needs a reason, an approver and an expiry date, and was ignored")
			continue
		}
		exp, err := parseExpiry(s.ExpiresRaw)
		if err != nil {
			out.Warnings = append(out.Warnings, where+": "+err.Error())
			continue
		}
		if !exp.After(now) {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s expired on %s and no longer applies", where, exp.Format("2 Jan 2006")))
			continue
		}
		if exp.Sub(now) > MaxSuppression {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s expires on %s, more than 90 days away, and was ignored; accepted risks must be reviewed at least every 90 days", where, exp.Format("2 Jan 2006")))
			continue
		}
		s.Expires = exp
		out.Items = append(out.Items, s)
	}
	return out, nil
}

func parseExpiry(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			if layout == "2006-01-02" {
				t = t.Add(24*time.Hour - time.Second) // end of that day
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("the expiry %q is not a date like 2027-03-01", s)
}

// Match returns the suppression covering a stored finding, if any.
func (s *Suppressions) Match(f *findings.Finding) *Suppression {
	if s == nil {
		return nil
	}
	for i := range s.Items {
		it := &s.Items[i]
		if it.ID != "" && !strings.EqualFold(it.ID, f.ID) {
			continue
		}
		if it.Fingerprint != "" && it.Fingerprint != f.Fingerprint {
			continue
		}
		if it.Rule != "" && !GlobMatch(it.Rule, f.RuleID) && !sameCWE(it.Rule, f.CWE) {
			continue
		}
		if it.Path != "" && !GlobMatch(it.Path, f.Location.File) {
			continue
		}
		return it
	}
	return nil
}

// sameCWE is true when rule names a weakness (CWE-89) and the finding has
// that weakness. A rule that is not a CWE never matches here, so it cannot
// match every finding that has no CWE.
func sameCWE(rule, cwe string) bool {
	r := findings.NormalizeCWE(rule)
	return r != "" && r == findings.NormalizeCWE(cwe)
}

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

// GlobMatch matches forward-slash paths and rule IDs against a pattern with
// *, ? and ** (any number of folders). A pattern without a slash matches
// the last path element too; a trailing slash matches a folder.
func GlobMatch(pattern, s string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	globMu.Lock()
	re, ok := globCache[pattern]
	if !ok {
		re = compileGlob(pattern)
		globCache[pattern] = re
	}
	globMu.Unlock()
	return re.MatchString(s)
}

func compileGlob(p string) *regexp.Regexp {
	dir := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
	var b strings.Builder
	anchored := strings.Contains(p, "/")
	if strings.HasPrefix(p, "/") {
		p = p[1:]
	}
	if !anchored {
		b.WriteString(`(?:^|.*/)`)
	} else {
		b.WriteString(`^`)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '*' && i+1 < len(p) && p[i+1] == '*':
			if i+2 < len(p) && p[i+2] == '/' {
				b.WriteString(`(?:.*/)?`)
				i += 2
			} else {
				b.WriteString(`.*`)
				i++
			}
		case c == '*':
			b.WriteString(`[^/]*`)
		case c == '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if dir {
		b.WriteString(`/.*`)
	} else {
		b.WriteString(`(?:/.*)?`)
	}
	b.WriteString(`$`)
	return regexp.MustCompile(b.String())
}
