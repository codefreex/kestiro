// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package ti is Kestiro's threat-intelligence and early-warning engine
// (PRD 17). It pulls public advisories (OSV, GitHub Advisory Database, NVD),
// the CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS scores,
// normalizes them into one advisory record per real vulnerability, matches
// them against a project's lockfiles and raises early-warning alerts.
//
// Every source is public, listed with what it receives, and can be turned
// off (TI-011). Offline bundles carry the same data, signed, for machines
// without network access (TI-010).
package ti

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Range types.
const (
	RangeSemver     = "SEMVER"
	RangeEcosystem  = "ECOSYSTEM"
	RangeGit        = "GIT"
	RangeConstraint = "CONSTRAINT" // GitHub-style ">= 1.0, < 1.2"
)

// Event is one OSV range event. Exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range is a set of affected versions.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events,omitempty"`
	// Expr is used by RangeConstraint.
	Expr string `json:"expr,omitempty"`
	// Fixed is the first patched version for RangeConstraint.
	Fixed string `json:"fixed,omitempty"`
}

// Affected is one package an advisory affects.
type Affected struct {
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Ranges    []Range  `json:"ranges,omitempty"`
	Versions  []string `json:"versions,omitempty"`
}

// KEV is the CISA Known Exploited Vulnerabilities entry for a CVE.
type KEV struct {
	CVE              string `json:"cve"`
	VendorProject    string `json:"vendor_project,omitempty"`
	Product          string `json:"product,omitempty"`
	Name             string `json:"name,omitempty"`
	DateAdded        string `json:"date_added,omitempty"`
	DueDate          string `json:"due_date,omitempty"`
	RequiredAction   string `json:"required_action,omitempty"`
	KnownRansomware  bool   `json:"known_ransomware,omitempty"`
	ShortDescription string `json:"short_description,omitempty"`
}

// EPSS is FIRST's exploit prediction score for a CVE (0..1).
type EPSS struct {
	CVE        string  `json:"cve"`
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// Advisory is the one normalized record for a real vulnerability, merged
// from every source that reported it.
type Advisory struct {
	// ID is the stable record key: the first identifier Kestiro stored the
	// advisory under (GitHub ID preferred, then CVE, then the source ID).
	// It never changes when aliases are learned later (TI-009).
	ID         string     `json:"id"`
	Aliases    []string   `json:"aliases,omitempty"`
	Summary    string     `json:"summary,omitempty"`
	Details    string     `json:"details,omitempty"`
	Severity   string     `json:"severity,omitempty"` // critical, high, medium, low
	CVSSVector string     `json:"cvss_vector,omitempty"`
	CVSSScore  float64    `json:"cvss_score,omitempty"`
	CWEs       []string   `json:"cwes,omitempty"`
	Affected   []Affected `json:"affected,omitempty"`
	References []string   `json:"references,omitempty"`
	Published  time.Time  `json:"published,omitzero"`
	Modified   time.Time  `json:"modified,omitzero"`
	Withdrawn  time.Time  `json:"withdrawn,omitzero"`
	Sources    []string   `json:"sources"`
	// Filled from the KEV and EPSS tables when read from the store.
	KEV  *KEV  `json:"kev,omitempty"`
	EPSS *EPSS `json:"epss,omitempty"`
}

// IDs returns the record key and every alias.
func (a *Advisory) IDs() []string {
	return uniqStrings(append([]string{a.ID}, a.Aliases...))
}

// CVEs returns every CVE identifier of the advisory.
func (a *Advisory) CVEs() []string {
	var out []string
	for _, id := range a.IDs() {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			out = append(out, strings.ToUpper(id))
		}
	}
	return out
}

// PreferredID picks the record key for a new advisory from its identifiers.
func PreferredID(ids []string) string {
	var ghsa, cve, other string
	for _, id := range ids {
		u := strings.ToUpper(id)
		switch {
		case strings.HasPrefix(u, "GHSA-") && ghsa == "":
			ghsa = canonicalID(id)
		case strings.HasPrefix(u, "CVE-") && cve == "":
			cve = u
		case other == "" && id != "":
			other = id
		}
	}
	switch {
	case ghsa != "":
		return ghsa
	case cve != "":
		return cve
	}
	return other
}

// canonicalID upper-cases CVE identifiers and lower-cases the body of GHSA
// identifiers the way GitHub prints them (GHSA-xxxx-xxxx-xxxx).
func canonicalID(id string) string {
	id = strings.TrimSpace(id)
	u := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(u, "CVE-"):
		return u
	case strings.HasPrefix(u, "GHSA-"):
		return "GHSA-" + strings.ToLower(id[5:])
	}
	return id
}

// Affects reports whether version of package in ecosystem is affected, and
// the smallest fixed version above it when one is known.
func (a *Advisory) Affects(eco, pkg, version string) (bool, string) {
	eco = NormalizeEcosystem(eco)
	want := NormalizePackage(eco, pkg)
	hit := false
	fix := ""
	for _, af := range a.Affected {
		if NormalizeEcosystem(af.Ecosystem) != eco || NormalizePackage(eco, af.Package) != want {
			continue
		}
		for _, v := range af.Versions {
			if CompareVersions(eco, v, version) == 0 {
				hit = true
			}
		}
		for _, r := range af.Ranges {
			ok, f := rangeAffects(eco, r, version)
			if ok {
				hit = true
				if f != "" && (fix == "" || CompareVersions(eco, f, fix) < 0) {
					fix = f
				}
			}
		}
	}
	return hit, fix
}

// rangeAffects evaluates one range. Git ranges cannot be checked against a
// released version and never match.
func rangeAffects(eco string, r Range, v string) (bool, string) {
	switch r.Type {
	case RangeConstraint:
		if satisfies(eco, v, parseConstraints(r.Expr)) {
			return true, r.Fixed
		}
		return false, ""
	case RangeGit:
		return false, ""
	}
	evs := append([]Event(nil), r.Events...)
	key := func(e Event) string {
		switch {
		case e.Introduced != "":
			return e.Introduced
		case e.Fixed != "":
			return e.Fixed
		case e.LastAffected != "":
			return e.LastAffected
		}
		return e.Limit
	}
	sort.SliceStable(evs, func(i, j int) bool {
		ki, kj := key(evs[i]), key(evs[j])
		if ki == "0" {
			return kj != "0"
		}
		if kj == "0" {
			return false
		}
		return CompareVersions(eco, ki, kj) < 0
	})
	affected := false
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" || CompareVersions(eco, v, e.Introduced) >= 0 {
				affected = true
			}
		case e.Fixed != "":
			if CompareVersions(eco, v, e.Fixed) >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			if CompareVersions(eco, v, e.LastAffected) > 0 {
				affected = false
			}
		case e.Limit != "":
			if e.Limit != "*" && CompareVersions(eco, v, e.Limit) >= 0 {
				affected = false
			}
		}
	}
	if !affected {
		return false, ""
	}
	fix := ""
	for _, e := range evs {
		if e.Fixed != "" && CompareVersions(eco, e.Fixed, v) > 0 {
			if fix == "" || CompareVersions(eco, e.Fixed, fix) < 0 {
				fix = e.Fixed
			}
		}
	}
	return true, fix
}

// SeverityOf returns the advisory severity as a core.Severity, defaulting
// to medium when no source gave one.
func (a *Advisory) SeverityOf() core.Severity {
	if s, err := core.ParseSeverity(a.Severity); err == nil {
		return s
	}
	if a.CVSSScore > 0 {
		return severityFromScore(a.CVSSScore)
	}
	return core.SevMedium
}

func severityFromScore(s float64) core.Severity {
	switch {
	case s >= 9:
		return core.SevCritical
	case s >= 7:
		return core.SevHigh
	case s >= 4:
		return core.SevMedium
	case s > 0:
		return core.SevLow
	}
	return core.SevInfo
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

// Merge folds b into a (same vulnerability reported by another source).
// The record key of a is kept.
func Merge(a, b Advisory) Advisory {
	out := a
	out.Aliases = uniqStrings(append(append([]string{}, a.Aliases...), b.IDs()...))
	out.Aliases = removeString(out.Aliases, out.ID)
	if out.Summary == "" || (len(b.Summary) > 0 && strings.HasPrefix(b.ID, "GHSA-") && !strings.HasPrefix(a.ID, "GHSA-")) {
		if b.Summary != "" {
			out.Summary = b.Summary
		}
	}
	if len(b.Details) > len(out.Details) {
		out.Details = b.Details
	}
	if sevRank(b.Severity) > sevRank(out.Severity) {
		out.Severity = b.Severity
	}
	switch {
	case b.CVSSScore > out.CVSSScore:
		out.CVSSVector, out.CVSSScore = b.CVSSVector, b.CVSSScore
	case out.CVSSVector == "" && b.CVSSVector != "":
		out.CVSSVector = b.CVSSVector
		out.CVSSScore = math.Max(out.CVSSScore, b.CVSSScore)
	}
	out.CWEs = uniqStrings(append(append([]string{}, a.CWEs...), b.CWEs...))
	out.References = uniqStrings(append(append([]string{}, a.References...), b.References...))
	out.Sources = uniqStrings(append(append([]string{}, a.Sources...), b.Sources...))
	out.Affected = mergeAffected(a.Affected, b.Affected)
	if out.Published.IsZero() || (!b.Published.IsZero() && b.Published.Before(out.Published)) {
		out.Published = b.Published
	}
	if b.Modified.After(out.Modified) {
		out.Modified = b.Modified
	}
	if !b.Withdrawn.IsZero() {
		out.Withdrawn = b.Withdrawn
	}
	sort.Strings(out.Aliases)
	return out
}

func mergeAffected(a, b []Affected) []Affected {
	out := append([]Affected(nil), a...)
	for _, nb := range b {
		eco := NormalizeEcosystem(nb.Ecosystem)
		found := false
		for i := range out {
			if NormalizeEcosystem(out[i].Ecosystem) == eco && NormalizePackage(eco, out[i].Package) == NormalizePackage(eco, nb.Package) {
				out[i].Versions = uniqStrings(append(out[i].Versions, nb.Versions...))
				for _, r := range nb.Ranges {
					if !hasRange(out[i].Ranges, r) {
						out[i].Ranges = append(out[i].Ranges, r)
					}
				}
				found = true
				break
			}
		}
		if !found {
			nb.Ecosystem = eco
			out = append(out, nb)
		}
	}
	return out
}

func hasRange(rs []Range, r Range) bool {
	for _, x := range rs {
		if x.Type != r.Type || x.Expr != r.Expr || x.Fixed != r.Fixed || len(x.Events) != len(r.Events) {
			continue
		}
		same := true
		for i := range x.Events {
			if x.Events[i] != r.Events[i] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

func sevRank(s string) int {
	switch normSeverity(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func removeString(in []string, s string) []string {
	var out []string
	for _, x := range in {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
