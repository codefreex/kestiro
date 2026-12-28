// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// WatchSource is recorded as the scan source of advisory-watch findings.
const WatchSource = "kestiro-advisory-watch"

// Watcher matches a project's pinned dependencies against the advisory
// database and records a finding for each affected dependency (MON-010).
// Repeated runs record known findings as seen again, so running it on a
// schedule opens a finding for every new advisory within one interval.
type Watcher struct {
	Findings  *findings.Store
	ProjectID string
	Root      string
	DB        *DB
	// Depth limits how deep lockfiles are searched (default 4).
	Depth int
}

// WatchMatch is one dependency affected by one advisory.
type WatchMatch struct {
	Dependency
	Advisory  string        `json:"advisory"`
	Summary   string        `json:"summary,omitempty"`
	Severity  core.Severity `json:"severity"`
	Malicious bool          `json:"malicious,omitempty"`
	FixedIn   string        `json:"fixed_in,omitempty"`
	Finding   string        `json:"finding,omitempty"`
}

// WatchResult reports one run.
type WatchResult struct {
	Lockfiles    []string               `json:"lockfiles"`
	Dependencies int                    `json:"dependencies"`
	Advisories   int                    `json:"advisories_known"`
	Matches      []WatchMatch           `json:"matches"`
	Ingest       *findings.IngestResult `json:"findings"`
	ScanID       string                 `json:"scan_id,omitempty"`
	Duration     time.Duration          `json:"duration_ns"`
	Errors       []string               `json:"errors,omitempty"`
}

// severityOf reads the advisory's severity: GitHub's rating when present,
// otherwise the CVSS score.
func severityOf(o *OSV) core.Severity {
	if o.Malicious() {
		return core.SevCritical
	}
	if s, _ := o.DatabaseSpecific["severity"].(string); s != "" {
		switch strings.ToUpper(s) {
		case "CRITICAL":
			return core.SevCritical
		case "HIGH":
			return core.SevHigh
		case "MODERATE", "MEDIUM":
			return core.SevMedium
		case "LOW":
			return core.SevLow
		}
	}
	for _, s := range o.Severity { // no word, but a score
		if v, ok := deps.CVSS3Score(s.Score); ok {
			switch {
			case v >= 9:
				return core.SevCritical
			case v >= 7:
				return core.SevHigh
			case v >= 4:
				return core.SevMedium
			}
			return core.SevLow
		}
	}
	return core.SevMedium
}

// fixedFor picks the lowest fixed version above the current one.
func fixedFor(o *OSV, eco, name, current string) string {
	var cands []string
	for _, f := range o.FixedVersions(eco, name) {
		if c, ok := Compare(eco, f, current); ok && c > 0 {
			cands = append(cands, f)
		}
	}
	if len(cands) == 0 {
		return ""
	}
	sortVersions(eco, cands)
	return cands[0]
}

func cweOf(o *OSV) string {
	if ids, ok := o.DatabaseSpecific["cwe_ids"].([]any); ok && len(ids) > 0 {
		if s, ok := ids[0].(string); ok {
			return s
		}
	}
	return ""
}

func cvss4(o *OSV) string {
	for _, s := range o.Severity {
		if s.Type == "CVSS_V4" {
			return s.Score
		}
	}
	return ""
}

// Run checks every lockfile under Root and records findings.
func (w *Watcher) Run(ctx context.Context) (*WatchResult, error) {
	start := time.Now()
	depth := w.Depth
	if depth <= 0 {
		depth = 4
	}
	res := &WatchResult{Advisories: w.DB.Len()}
	files, err := FindLockfiles(w.Root, depth)
	if err != nil {
		return nil, fmt.Errorf("look for lockfiles: %w", err)
	}
	res.Lockfiles = files
	var inputs []findings.Input
	for _, f := range files {
		deps, err := ParseLockfile(f)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		res.Dependencies += len(deps)
		rel, _ := filepath.Rel(w.Root, f)
		rel = filepath.ToSlash(rel)
		for _, d := range deps {
			to := w.upgradeTo(d)
			for _, o := range w.DB.Lookup(d.Ecosystem, d.Name, d.Version) {
				m := WatchMatch{Dependency: d, Advisory: o.DisplayID(), Summary: o.Summary, Severity: severityOf(o),
					Malicious: o.Malicious(), FixedIn: fixedFor(o, d.Ecosystem, d.Name, d.Version)}
				m.File = rel
				res.Matches = append(res.Matches, m)
				inputs = append(inputs, w.input(m, o, to))
			}
		}
	}
	sort.SliceStable(res.Matches, func(i, j int) bool { return res.Matches[i].Severity.Rank() > res.Matches[j].Severity.Rank() })
	if w.Findings != nil && w.ProjectID != "" {
		sc, err := w.Findings.StartScan(ctx, w.ProjectID, findings.ScanStart{Kinds: []string{"deps"}, Source: WatchSource})
		if err != nil {
			return nil, err
		}
		res.ScanID = sc.ID
		ir, err := w.Findings.Ingest(ctx, w.ProjectID, sc.ID, inputs, findings.IngestOptions{Actor: "advisory watch"})
		status := findings.ScanComplete
		note := fmt.Sprintf("%d dependencies in %d lockfiles checked against %d advisories", res.Dependencies, len(files), res.Advisories)
		if err != nil || len(res.Errors) > 0 {
			status = findings.ScanPartial
			note += "; some lockfiles could not be read"
		}
		if _, ferr := w.Findings.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: status, CoveragePct: 100, Note: note}); ferr != nil && err == nil {
			err = ferr
		}
		if err != nil {
			return nil, err
		}
		res.Ingest = ir
		// Sort order changed above; map IDs back by input order.
		ids := ir.IDs
		order := map[string]string{}
		for i, in := range inputs {
			if i < len(ids) {
				order[in.Location.File+"|"+in.RuleID+"|"+in.Location.Snippet] = ids[i]
			}
		}
		for i := range res.Matches {
			m := &res.Matches[i]
			m.Finding = order[m.File+"|"+m.Advisory+"|"+m.Name+"@"+m.Version]
		}
	}
	res.Duration = time.Since(start)
	return res, nil
}

// cutText shortens s to at most n bytes (ending in "...") without cutting
// a character in half, so titles stay valid text.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// upgradeTo is the lowest later version of d without a known flaw.
func (w *Watcher) upgradeTo(d Dependency) string {
	newer := func(a, b string) bool { c, ok := Compare(d.Ecosystem, a, b); return ok && c > 0 }
	return deps.UpgradeTo(d.Version, newer, []func(string) string{func(v string) string {
		to := ""
		for _, o := range w.DB.Vulnerabilities(d.Ecosystem, d.Name, v) {
			if f := fixedFor(o, d.Ecosystem, d.Name, v); f != "" && (to == "" || newer(f, to)) {
				to = f
			}
		}
		return to
	}})
}

// input is the finding for one match; to closes every known flaw of the
// package.
func (w *Watcher) input(m WatchMatch, o *OSV, to string) findings.Input {
	title := fmt.Sprintf("%s %s has a known vulnerability", m.Name, m.Version)
	if o.Summary != "" {
		title += ": " + o.Summary
	}
	remediation := "No fixed release is published yet. Consider replacing the package, or limit how it is used until a fix ships."
	if m.FixedIn != "" {
		if to == "" {
			to = m.FixedIn
		}
		remediation = fmt.Sprintf("Upgrade %s to %s or later.", m.Name, to) + deps.AloneNote(m.FixedIn, to)
	}
	label := core.LabelLikely
	if m.Malicious {
		title = fmt.Sprintf("%s %s is a known malicious package", m.Name, m.Version)
		if o.Summary != "" {
			title += ": " + o.Summary
		}
		remediation = fmt.Sprintf("Remove %s %s now, then treat every machine and CI runner that installed it as exposed: rotate the credentials it could read.", m.Name, m.Version)
	}
	title = cutText(title, 200)
	refs := []string{}
	if u := o.URL(); u != "" {
		refs = append(refs, u)
	}
	for _, r := range o.References {
		if len(refs) >= 6 {
			break
		}
		if r.URL != "" && r.URL != o.URL() {
			refs = append(refs, r.URL)
		}
	}
	desc := o.Details
	if desc == "" {
		desc = o.Summary
	}
	desc = cutText(desc, 1503)
	return findings.Input{
		Finding: core.Finding{
			Kind:        "deps",
			RuleID:      m.Advisory,
			CWE:         cweOf(o),
			Title:       title,
			Description: desc,
			Severity:    m.Severity,
			Label:       label,
			Confidence:  0.9,
			Location:    core.Location{File: m.File, StartLine: m.Line, Snippet: m.Name + "@" + m.Version},
			Remediation: remediation,
			References:  refs,
		},
		Aliases:    deps.OtherNames(m.Advisory, append([]string{o.ID}, o.Aliases...)),
		CVSSVector: cvss4(o),
		Source:     WatchSource,
	}
}
