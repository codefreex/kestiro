// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// Property names Kestiro writes on SARIF results (pkg/findings ToSARIF).
const (
	propID          = "kestiro/id"
	propLabel       = "kestiro/label"
	propSeverity    = "kestiro/severity"
	propEvidence    = "kestiro/evidenceRef"
	propTitle       = "kestiro/title"
	propDescription = "kestiro/description"
	propRemediation = "kestiro/remediation"
	kestiroFPKey    = "kestiroFingerprint/v1"
)

// Item is one SARIF result, reduced to what a review comment needs. Text
// fields are raw (not yet neutralised).
type Item struct {
	RuleID      string
	Path        string // as written in the SARIF file, forward slashes
	StartLine   int
	EndLine     int
	Severity    core.Severity
	Label       core.ProofLabel
	ID          string // Kestiro finding ID (KST-12) when the SARIF has one
	Title       string
	Message     string
	Description string
	Remediation string
	Fingerprint string
	Suppressed  bool // suppressed, fixed ("pass") or level "none"
}

// ReadSARIF parses a SARIF 2.1.0 log into items, in file order.
//
// The proof label is "verified" only when the result says so AND names an
// evidence bundle (Kestiro writes kestiro/evidenceRef only for findings with
// a reproduced, signed proof). A "verified" label without one is read as a
// lead. Results from other tools have no label and are leads.
func ReadSARIF(b []byte) ([]Item, error) {
	log, err := sarif.Parse(b)
	if err != nil {
		return nil, err
	}
	var out []Item
	for _, run := range log.Runs {
		rules := run.Tool.Driver.Rules
		byID := make(map[string]int, len(rules))
		for i, r := range rules {
			if _, ok := byID[r.ID]; !ok {
				byID[r.ID] = i
			}
		}
		for _, res := range run.Results {
			var rule *sarif.ReportingDescriptor
			if res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(rules) {
				rule = &rules[*res.RuleIndex]
			} else if i, ok := byID[res.RuleID]; ok {
				rule = &rules[i]
			}
			out = append(out, itemFrom(res, rule))
		}
	}
	return out, nil
}

func itemFrom(res sarif.Result, rule *sarif.ReportingDescriptor) Item {
	it := Item{RuleID: res.RuleID, Message: res.Message.Text}
	if it.RuleID == "" && rule != nil {
		it.RuleID = rule.ID
	}
	if it.Message == "" {
		it.Message = res.Message.Markdown
	}
	if len(res.Locations) > 0 && res.Locations[0].PhysicalLocation != nil {
		pl := res.Locations[0].PhysicalLocation
		if pl.ArtifactLocation != nil {
			it.Path = uriToPath(pl.ArtifactLocation.URI)
		}
		if pl.Region != nil {
			it.StartLine = pl.Region.StartLine
			it.EndLine = pl.Region.EndLine
		}
	}
	if it.EndLine < it.StartLine {
		it.EndLine = it.StartLine
	}
	p := res.Properties
	it.ID = propString(p, propID)
	it.Title = propString(p, propTitle)
	it.Description = propString(p, propDescription)
	it.Remediation = propString(p, propRemediation)
	if rule != nil {
		if it.Title == "" && rule.ShortDescription != nil {
			it.Title = rule.ShortDescription.Text
		}
		if it.Title == "" {
			it.Title = rule.Name
		}
		if it.Description == "" && rule.FullDescription != nil {
			it.Description = rule.FullDescription.Text
		}
		if it.Remediation == "" && rule.Help != nil {
			it.Remediation = rule.Help.Text
		}
	}
	if it.Title == "" {
		it.Title = it.RuleID
	}
	it.Severity = severityOf(res, rule)
	it.Label = labelOf(p)
	it.Fingerprint = fingerprintOf(res)
	level := res.Level
	if level == "" && rule != nil && rule.DefaultConfiguration != nil {
		level = rule.DefaultConfiguration.Level
	}
	it.Suppressed = len(res.Suppressions) > 0 || res.Kind == "pass" || res.Kind == "notApplicable" ||
		res.Kind == "informational" || level == "none" || res.BaselineState == "absent"
	return it
}

// uriToPath turns a SARIF artifact URI into a forward-slash path: percent
// escapes are decoded and file:// URIs become plain paths.
func uriToPath(uri string) string {
	u := strings.TrimSpace(uri)
	if u == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(u), "file:") {
		if pu, err := url.Parse(u); err == nil {
			u = pu.Path
			if len(u) >= 3 && u[0] == '/' && u[2] == ':' { // file:///C:/x
				u = u[1:]
			}
		}
	} else if dec, err := url.PathUnescape(u); err == nil {
		u = dec
	}
	return cleanPath(u)
}

func propString(p map[string]any, k string) string {
	if p == nil {
		return ""
	}
	s, _ := p[k].(string)
	return s
}

func severityOf(res sarif.Result, rule *sarif.ReportingDescriptor) core.Severity {
	if s, err := core.ParseSeverity(propString(res.Properties, propSeverity)); err == nil && s != "" {
		return s
	}
	if rule != nil && rule.Properties != nil {
		if score, ok := number(rule.Properties["security-severity"]); ok {
			switch {
			case score >= 9:
				return core.SevCritical
			case score >= 7:
				return core.SevHigh
			case score >= 4:
				return core.SevMedium
			case score > 0:
				return core.SevLow
			}
			return core.SevInfo
		}
	}
	level := res.Level
	if level == "" && rule != nil && rule.DefaultConfiguration != nil {
		level = rule.DefaultConfiguration.Level
	}
	switch level {
	case "error":
		return core.SevHigh
	case "note":
		return core.SevLow
	case "none":
		return core.SevInfo
	}
	return core.SevMedium // "warning", the SARIF default
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func labelOf(p map[string]any) core.ProofLabel {
	switch core.ProofLabel(strings.ToLower(propString(p, propLabel))) {
	case core.LabelVerified:
		if strings.TrimSpace(propString(p, propEvidence)) != "" {
			return core.LabelVerified
		}
		return core.LabelLead
	case core.LabelLikely:
		return core.LabelLikely
	}
	return core.LabelLead
}

func fingerprintOf(res sarif.Result) string {
	if v := res.PartialFingerprints[kestiroFPKey]; v != "" {
		return kestiroFPKey + "=" + v
	}
	for _, m := range []map[string]string{res.PartialFingerprints, res.Fingerprints} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m[k] != "" {
				return k + "=" + m[k]
			}
		}
	}
	return ""
}

var leadingID = regexp.MustCompile(`^[a-z]+-\d+:\s*`)

// matchKey is the baseline key used when there is no fingerprint: rule,
// path and the message without a leading finding ID, case and spacing
// ignored.
func (it Item) matchKey() string {
	m := strings.Join(strings.Fields(strings.ToLower(it.Message)), " ")
	m = leadingID.ReplaceAllString(m, "")
	return strings.ToLower(it.RuleID) + "\x00" + it.Path + "\x00" + m
}

// ReadSARIFFile is a helper for callers that hold bytes from a file; it adds
// the file name to errors.
func ReadSARIFFile(name string, b []byte) ([]Item, error) {
	items, err := ReadSARIF(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return items, nil
}
