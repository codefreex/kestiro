// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// Property names Kestiro writes into SARIF so a round trip keeps its data.
const (
	propID           = "kestiro/id"
	propLabel        = "kestiro/label"
	propStatus       = "kestiro/status"
	propSeverity     = "kestiro/severity"
	propKind         = "kestiro/kind"
	propConfidence   = "kestiro/confidence"
	propContextScore = "kestiro/contextScore"
	propCVSS         = "kestiro/cvssVector"
	propEvidence     = "kestiro/evidenceRef"
	propAcceptance   = "kestiro/acceptance"
	propSource       = "kestiro/source"
	// Per-result copies of what SARIF keeps on the rule. Several findings
	// can share one rule id but differ in title, text, CWE or references;
	// without these a SARIF round trip gave every finding the first one's
	// text, and a different CWE changed the fingerprint (duplicates).
	propTitle        = "kestiro/title"
	propDescription  = "kestiro/description"
	propRemediation  = "kestiro/remediation"
	propCWE          = "kestiro/cwe"
	propReferences   = "kestiro/references"
	propDataFlowHash = "kestiro/dataFlowHash"
	propContext      = "kestiro/context"
	fingerprintKey   = "kestiroFingerprint/v1"
)

// SARIFOptions tune ToSARIF.
type SARIFOptions struct {
	ToolVersion string // defaults to core.Version
	ScanID      string // written as run.automationDetails.id
}

// SecuritySeverity is the numeric "security-severity" rule property used by
// code-scanning services to rank results.
func SecuritySeverity(s core.Severity) string {
	switch s {
	case core.SevCritical:
		return "9.5"
	case core.SevHigh:
		return "8.0"
	case core.SevMedium:
		return "5.5"
	case core.SevLow:
		return "3.0"
	}
	return "0.0"
}

// SARIFLevel maps severity to a SARIF level.
func SARIFLevel(s core.Severity) string {
	switch s {
	case core.SevCritical, core.SevHigh:
		return "error"
	case core.SevMedium:
		return "warning"
	}
	return "note"
}

// URIPath percent-encodes a forward-slash path as a SARIF URI reference.
// Absolute paths (outside the project) become file:// URIs, because a bare
// "C:/x" would read as a URI with the scheme "c".
func URIPath(p string) string {
	if strings.Contains(p, "://") {
		return p
	}
	parts := strings.Split(p, "/")
	drive := len(parts) > 0 && len(parts[0]) == 2 && parts[0][1] == ':' && isASCIILetter(parts[0][0])
	for i, s := range parts {
		if i == 0 && drive {
			continue
		}
		parts[i] = url.PathEscape(s)
	}
	out := strings.Join(parts, "/")
	switch {
	case drive:
		return "file:///" + out
	case strings.HasPrefix(p, "//"):
		return "file:" + out // UNC share: file://server/share/...
	case strings.HasPrefix(p, "/"):
		return "file://" + out
	}
	return out
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func ruleIDOf(f *Finding) string {
	if f.RuleID != "" {
		return f.RuleID
	}
	if f.CWE != "" {
		return f.CWE
	}
	k := f.Kind
	if k == "" {
		k = "finding"
	}
	return "kestiro/" + k
}

// ToSARIF converts findings into one SARIF 2.1.0 run produced by Kestiro.
// Fixed findings are written with kind "pass"; accepted and not-reproduced
// findings carry an external suppression.
func ToSARIF(fs []Finding, o SARIFOptions) *sarif.Log {
	ver := o.ToolVersion
	if ver == "" {
		ver = core.Version
	}
	run := sarif.Run{
		Tool: sarif.Tool{Driver: sarif.ToolComponent{
			Name: "Kestiro", FullName: "Kestiro security scanner", Version: ver,
			InformationURI: "https://kestiro.io", Organization: "Codefreex",
		}},
		Results: []sarif.Result{},
	}
	if o.ScanID != "" {
		run.AutomationDetails = &sarif.RunAutomationDetails{ID: o.ScanID}
	}
	ruleIndex := map[string]int{}
	ruleSev := map[string]core.Severity{}
	for i := range fs {
		f := &fs[i]
		id := ruleIDOf(f)
		if _, ok := ruleIndex[id]; !ok {
			tags := []string{"security"}
			if f.CWE != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(f.CWE))
			}
			if f.Kind != "" && f.Kind != "security" {
				tags = append(tags, f.Kind)
			}
			r := sarif.ReportingDescriptor{
				ID:               id,
				Name:             ruleName(f.Title),
				ShortDescription: &sarif.MultiformatMessage{Text: f.Title},
				Properties:       map[string]any{"tags": tags},
			}
			if f.Description != "" {
				r.FullDescription = &sarif.MultiformatMessage{Text: f.Description}
			}
			if f.Remediation != "" {
				r.Help = &sarif.MultiformatMessage{Text: f.Remediation}
			}
			for _, ref := range f.References {
				if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
					r.HelpURI = ref
					break
				}
			}
			ruleIndex[id] = len(run.Tool.Driver.Rules)
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
		}
		if f.Severity.Rank() > ruleSev[id].Rank() || ruleSev[id] == "" {
			ruleSev[id] = f.Severity
		}
		idx := ruleIndex[id]
		res := sarif.Result{
			RuleID:              id,
			RuleIndex:           &idx,
			Level:               SARIFLevel(f.Severity),
			Message:             sarif.Message{Text: f.ID + ": " + f.Title},
			PartialFingerprints: map[string]string{fingerprintKey: f.Fingerprint},
			Properties: map[string]any{
				propID: f.ID, propLabel: string(f.Label), propStatus: string(f.Status), propSeverity: string(f.Severity),
				propKind: f.Kind, propConfidence: f.Confidence, propContextScore: f.ContextScore, propSource: f.Source,
			},
		}
		if f.CVSSVector != "" {
			res.Properties[propCVSS] = f.CVSSVector
		}
		rd := &run.Tool.Driver.Rules[idx]
		if msgText(rd.ShortDescription) != f.Title {
			res.Properties[propTitle] = f.Title
		}
		if msgText(rd.FullDescription) != f.Description {
			res.Properties[propDescription] = f.Description
		}
		if msgText(rd.Help) != f.Remediation {
			res.Properties[propRemediation] = f.Remediation
		}
		if f.CWE != "" {
			res.Properties[propCWE] = f.CWE
		}
		if len(f.References) > 0 {
			res.Properties[propReferences] = f.References
		}
		if f.DataFlowHash != "" {
			res.Properties[propDataFlowHash] = f.DataFlowHash
		}
		if c := f.Context; c.Reachable || c.InternetExposed || c.HandlesMoneyOrPII {
			res.Properties[propContext] = map[string]any{"reachable": c.Reachable, "internetExposed": c.InternetExposed,
				"handlesMoneyOrPersonalData": c.HandlesMoneyOrPII}
		}
		if f.Label == core.LabelVerified && f.EvidenceRef != "" {
			res.Properties[propEvidence] = f.EvidenceRef
		}
		if f.Location.File != "" {
			uri := URIPath(f.Location.File)
			loc := sarif.Location{PhysicalLocation: &sarif.PhysicalLocation{
				ArtifactLocation: &sarif.ArtifactLocation{URI: uri},
			}}
			if !sarif.HasScheme(uri) {
				loc.PhysicalLocation.ArtifactLocation.URIBaseID = "%SRCROOT%"
			}
			if f.Location.StartLine > 0 {
				reg := &sarif.Region{StartLine: f.Location.StartLine}
				if f.Location.EndLine >= f.Location.StartLine {
					reg.EndLine = f.Location.EndLine
				}
				if f.Location.Snippet != "" {
					reg.Snippet = &sarif.ArtifactContent{Text: f.Location.Snippet}
				}
				loc.PhysicalLocation.Region = reg
			}
			res.Locations = []sarif.Location{loc}
		}
		if len(f.DataFlow) > 0 {
			res.CodeFlows = []sarif.CodeFlow{{ThreadFlows: []sarif.ThreadFlow{{Locations: flowLocations(f.DataFlow)}}}}
		}
		switch f.Status {
		case core.StatusFixed:
			res.Kind = "pass"
			res.Level = "none"
		case core.StatusAccepted:
			j := "Risk accepted"
			if a := f.Acceptance; a != nil {
				j = fmt.Sprintf("Risk accepted: %s (approved by %s until %s)", a.Reason, a.Approver, a.ExpiresAt.Format("2006-01-02"))
				res.Properties[propAcceptance] = map[string]any{
					"reason": a.Reason, "approver": a.Approver,
					"expiresAt":  a.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"),
					"acceptedAt": a.AcceptedAt.Format("2006-01-02T15:04:05Z07:00"),
				}
			}
			res.Suppressions = []sarif.Suppression{{Kind: "external", Status: "accepted", Justification: j}}
		case core.StatusNotReproduced:
			res.Suppressions = []sarif.Suppression{{Kind: "external", Status: "accepted", Justification: "Not reproduced"}}
		}
		run.Results = append(run.Results, res)
	}
	for i := range run.Tool.Driver.Rules {
		r := &run.Tool.Driver.Rules[i]
		r.Properties["security-severity"] = SecuritySeverity(ruleSev[r.ID])
		r.DefaultConfiguration = &sarif.ReportingConfiguration{Level: SARIFLevel(ruleSev[r.ID])}
	}
	return &sarif.Log{Schema: sarif.SchemaURI, Version: sarif.Version, Runs: []sarif.Run{run}}
}

// flowLocations writes the steps of a finding as a SARIF thread flow.
func flowLocations(steps []FlowStep) []sarif.ThreadFlowLocation {
	var out []sarif.ThreadFlowLocation
	for _, st := range steps {
		loc := &sarif.Location{}
		if st.File != "" {
			art := &sarif.ArtifactLocation{URI: URIPath(st.File)}
			if !sarif.HasScheme(art.URI) {
				art.URIBaseID = "%SRCROOT%"
			}
			loc.PhysicalLocation = &sarif.PhysicalLocation{ArtifactLocation: art}
			if st.Line > 0 {
				loc.PhysicalLocation.Region = &sarif.Region{StartLine: st.Line}
			}
		}
		if st.Text != "" {
			loc.Message = &sarif.Message{Text: st.Text}
		}
		out = append(out, sarif.ThreadFlowLocation{Location: loc})
	}
	return out
}

func msgText(m *sarif.MultiformatMessage) string {
	if m == nil {
		return ""
	}
	return m.Text
}

// ruleName turns a title into a PascalCase rule name.
func ruleName(title string) string {
	var b strings.Builder
	for _, w := range strings.FieldsFunc(title, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}

// sortedKeys returns map keys in order (stable output).
func sortedKeys[M ~map[string]V, V any](m M) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
