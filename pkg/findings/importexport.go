// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// ExportSchema identifies Kestiro's findings export format.
const ExportSchema = "https://kestiro.io/findings/v1"

// reportSchema is the JSON report written by `kestiro report --format json`
// (package report). Its findings have the same shape, so it imports too.
const reportSchema = "https://kestiro.io/report/v1"

// MaxImportBytes caps an import file.
const MaxImportBytes = 64 << 20

// ExportDoc is Kestiro's JSON findings export.
type ExportDoc struct {
	Schema     string            `json:"schema"`
	Generator  string            `json:"generator"`
	ExportedAt time.Time         `json:"exported_at"`
	Project    *Project          `json:"project,omitempty"`
	Findings   []ExportedFinding `json:"findings"`
	Counts     map[string]int    `json:"counts"`
}

// ExportedFinding is a finding with its history.
type ExportedFinding struct {
	Finding
	History []Event `json:"history"`
}

// Export builds a JSON export of the findings matching fl, with history.
func (s *Store) Export(ctx context.Context, fl Filter) (*ExportDoc, error) {
	fs, err := s.List(ctx, fl)
	if err != nil {
		return nil, err
	}
	doc := &ExportDoc{Schema: ExportSchema, Generator: "Kestiro v" + core.Version, ExportedAt: s.now(),
		Findings: make([]ExportedFinding, 0, len(fs)), Counts: map[string]int{}}
	if fl.ProjectID != "" {
		if p, err := s.Project(ctx, fl.ProjectID); err == nil {
			doc.Project = p
		}
	}
	for _, f := range fs {
		h, err := s.History(ctx, f.UID)
		if err != nil {
			return nil, err
		}
		doc.Findings = append(doc.Findings, ExportedFinding{Finding: f, History: h})
		doc.Counts[string(f.Status)]++
	}
	return doc, nil
}

// ---------------------------------------------------------------------------
// Import (DET-023)

// ImportFormat names an input format.
type ImportFormat string

const (
	FormatAuto       ImportFormat = "auto"
	FormatKestiro    ImportFormat = "kestiro"
	FormatSARIF      ImportFormat = "sarif"
	FormatNuclei     ImportFormat = "nuclei"
	FormatCodeScan   ImportFormat = "github-code-scanning"
	FormatDependabot ImportFormat = "dependabot"
)

// ImportFormats lists the accepted formats for help text.
var ImportFormats = []ImportFormat{
	FormatAuto, FormatKestiro, FormatSARIF, FormatNuclei, FormatCodeScan, FormatDependabot,
	FormatSnyk, FormatSemgrep, FormatSonar, FormatTrivy, FormatCheckmarx, FormatVeracode,
	FormatSocket, FormatBurp, FormatZAP, FormatCSV,
}

// ParseImportFormat reads a --format value.
func ParseImportFormat(s string) (ImportFormat, error) {
	k := ImportFormat(strings.ToLower(strings.TrimSpace(s)))
	if k == "" {
		return FormatAuto, nil
	}
	switch k {
	case "json":
		return FormatKestiro, nil
	case "github", "code-scanning", "ghas":
		return FormatCodeScan, nil
	}
	if mapped, ok := formatNames[k]; ok {
		return mapped, nil
	}
	for _, f := range ImportFormats {
		if f == k {
			return k, nil
		}
	}
	names := make([]string, len(ImportFormats))
	for i, f := range ImportFormats {
		names[i] = string(f)
	}
	return "", invalid("unknown import format %q (use %s)", s, strings.Join(names, ", "))
}

// DetectFormat guesses the format of b.
func DetectFormat(b []byte) ImportFormat {
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return ""
	}
	if t[0] == '{' {
		var probe struct {
			Schema   string          `json:"schema"`
			Findings json.RawMessage `json:"findings"`
			TplID    string          `json:"template-id"`
		}
		if json.Unmarshal(t, &probe) == nil {
			switch {
			case probe.Schema == ExportSchema || probe.Schema == reportSchema || (probe.Findings != nil && probe.Schema == ""):
				return FormatKestiro
			case probe.TplID != "":
				return FormatNuclei
			}
		}
		if sarif.Looks(t) {
			return FormatSARIF
		}
		// JSON Lines from nuclei -jsonl: the first line is an object.
		line, _, _ := bytes.Cut(t, []byte("\n"))
		if json.Unmarshal(line, &probe) == nil && probe.TplID != "" {
			return FormatNuclei
		}
		if f := detectTool(t); f != "" {
			return f
		}
		return ""
	}
	if t[0] == '[' {
		var arr []map[string]json.RawMessage
		if json.Unmarshal(t, &arr) != nil {
			return ""
		}
		if len(arr) == 0 {
			return FormatKestiro // nothing to import either way
		}
		first := arr[0]
		switch {
		case first["template-id"] != nil:
			return FormatNuclei
		case first["security_advisory"] != nil && first["dependency"] != nil:
			return FormatDependabot
		case first["rule"] != nil && first["most_recent_instance"] != nil:
			return FormatCodeScan
		}
		if f := detectTool(t); f != "" {
			return f
		}
	}
	if t[0] == '<' {
		if f := detectTool(t); f != "" {
			return f
		}
	}
	if looksCSV(t) {
		return FormatCSV
	}
	return ""
}

// ImportResult summarises an import.
type ImportResult struct {
	Format ImportFormat `json:"format"`
	Tool   string       `json:"tool"`
	ScanID string       `json:"scan_id"`
	IngestResult
}

// Import reads findings from another tool (or a Kestiro export) and stores
// them as one imported scan. Imported findings go through the same
// fingerprinting as native ones, so a flaw already known is not duplicated.
func (s *Store) Import(ctx context.Context, projectID string, r io.Reader, format ImportFormat, actor string) (*ImportResult, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxImportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read import file: %w", err)
	}
	if len(b) > MaxImportBytes {
		return nil, invalid("the import file is larger than %d MB", MaxImportBytes>>20)
	}
	if format == "" || format == FormatAuto {
		format = DetectFormat(b)
		if format == "" {
			return nil, invalid("could not tell the file format; pass --format (sarif, nuclei, github-code-scanning, dependabot, snyk, semgrep, sonarqube, trivy, checkmarx, veracode, socket, burp, zap, csv or kestiro)")
		}
	}
	var inputs []Input
	var tool string
	var warnings []string
	switch format {
	case FormatKestiro:
		inputs, tool, err = parseKestiro(b)
	case FormatSARIF:
		inputs, tool, warnings, err = parseSARIF(b)
	case FormatNuclei:
		inputs, tool, err = parseNuclei(b)
	case FormatCodeScan:
		inputs, tool, warnings, err = parseCodeScanning(b)
	case FormatDependabot:
		inputs, tool, warnings, err = parseDependabot(b)
	case FormatCSV:
		inputs, tool, warnings, err = parseCSV(b)
	default:
		parsed := false
		for _, p := range toolParsers {
			if p.format == format {
				inputs, warnings, err = p.parse(b)
				tool = p.tool
				parsed = true
				break
			}
		}
		if !parsed {
			return nil, invalid("unknown import format %q", format)
		}
	}
	if err != nil {
		return nil, err
	}
	tool = CleanText(strings.TrimSpace(tool), false)
	kindSet := map[string]bool{}
	for _, in := range inputs {
		if in.Kind != "" {
			kindSet[in.Kind] = true
		}
	}
	kinds := sortedKeys(kindSet)
	sc, err := s.StartScan(ctx, projectID, ScanStart{Kinds: kinds, Source: tool})
	if err != nil {
		return nil, err
	}
	res, err := s.Ingest(ctx, projectID, sc.ID, inputs, IngestOptions{Actor: actor, Import: true})
	if err != nil {
		_, _ = s.FinishScan(ctx, sc.ID, ScanFinish{Status: ScanFailed, Note: "import failed"})
		return nil, err
	}
	for i := range warnings {
		warnings[i] = CleanText(warnings[i], false)
	}
	res.Warnings = append(warnings, res.Warnings...)
	if _, err := s.FinishScan(ctx, sc.ID, ScanFinish{Status: ScanComplete, Note: "imported from " + tool}); err != nil {
		return nil, err
	}
	return &ImportResult{Format: format, Tool: tool, ScanID: sc.ID, IngestResult: *res}, nil
}

func parseKestiro(b []byte) ([]Input, string, error) {
	var doc ExportDoc
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &doc.Findings); err != nil {
			return nil, "", invalid("the Kestiro findings file is not valid: %v", err)
		}
	} else if err := json.Unmarshal(t, &doc); err != nil {
		return nil, "", invalid("the Kestiro findings file is not valid: %v", err)
	}
	if doc.Schema != "" && doc.Schema != ExportSchema && doc.Schema != reportSchema {
		return nil, "", invalid("unsupported Kestiro export schema %q", doc.Schema)
	}
	out := make([]Input, 0, len(doc.Findings))
	for _, f := range doc.Findings {
		in := Input{Finding: f.Finding.Finding, CVSSVector: f.CVSSVector, Context: f.Context, DataFlow: FlowLines(f.DataFlow), DataFlowHash: f.DataFlowHash,
			Source: f.Source, Acceptance: f.Acceptance}
		out = append(out, in)
	}
	return out, "kestiro", nil
}

// ---- SARIF

func severityFromScore(s string) (core.Severity, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return "", false
	}
	switch {
	case f >= 9:
		return core.SevCritical, true
	case f >= 7:
		return core.SevHigh, true
	case f >= 4:
		return core.SevMedium, true
	case f > 0:
		return core.SevLow, true
	}
	return core.SevInfo, true
}

func severityFromLevel(level string) core.Severity {
	switch level {
	case "error":
		return core.SevHigh
	case "note":
		return core.SevLow
	case "none":
		return core.SevInfo
	}
	return core.SevMedium // SARIF default level is warning
}

func propString(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	switch v := m[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func propFloat(m map[string]any, k string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[k].(type) {
	case float64:
		return v, true
	case string:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil
	}
	return 0, false
}

func cweFromProps(props ...map[string]any) string {
	for _, p := range props {
		if p == nil {
			continue
		}
		for _, k := range []string{"cwe", "CWE"} {
			switch v := p[k].(type) {
			case string:
				if c := NormalizeCWE(v); c != "" {
					return c
				}
			case []any:
				for _, x := range v {
					if s, ok := x.(string); ok {
						if c := NormalizeCWE(s); c != "" {
							return c
						}
					}
				}
			}
		}
		if tags, ok := p["tags"].([]any); ok {
			for _, t := range tags {
				if s, ok := t.(string); ok {
					if c := NormalizeCWE(s); c != "" {
						return c
					}
				}
			}
		}
	}
	return ""
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		cut := max
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		s = strings.TrimSpace(s[:cut]) + "…"
	}
	return s
}

func parseSARIF(b []byte) ([]Input, string, []string, error) {
	lg, err := sarif.Parse(b)
	if err != nil {
		return nil, "", nil, invalid("%v", err)
	}
	var out []Input
	var warnings []string
	tools := []string{}
	skippedPass := 0
	for _, run := range lg.Runs {
		tool := strings.TrimSpace(run.Tool.Driver.Name)
		if tool == "" {
			tool = "SARIF import"
		}
		tools = append(tools, tool)
		rules := map[string]*sarif.ReportingDescriptor{}
		for i := range run.Tool.Driver.Rules {
			rules[run.Tool.Driver.Rules[i].ID] = &run.Tool.Driver.Rules[i]
		}
		bases := map[string]string{}
		for k, v := range run.OriginalURIBaseIDs {
			bases[k] = v.URI
		}
		for _, r := range run.Results {
			// Passes are not findings, except Kestiro's own fixed findings,
			// which it writes as kind "pass" with their status kept.
			ownFixed := r.Kind == "pass" && propString(r.Properties, propStatus) == string(core.StatusFixed)
			if r.Kind != "" && r.Kind != "fail" && r.Kind != "open" && r.Kind != "review" && !ownFixed {
				skippedPass++
				continue
			}
			if r.BaselineState == "absent" {
				skippedPass++
				continue
			}
			var rule *sarif.ReportingDescriptor
			ruleID := r.RuleID
			if ruleID == "" && r.RuleIndex != nil && *r.RuleIndex >= 0 && *r.RuleIndex < len(run.Tool.Driver.Rules) {
				ruleID = run.Tool.Driver.Rules[*r.RuleIndex].ID
			}
			if ruleID != "" {
				rule = rules[ruleID]
			}
			if rule == nil && r.RuleIndex != nil && *r.RuleIndex >= 0 && *r.RuleIndex < len(run.Tool.Driver.Rules) {
				rule = &run.Tool.Driver.Rules[*r.RuleIndex]
			}
			var ruleProps map[string]any
			var in Input
			in.Source = tool
			in.RuleID = ruleID
			in.Kind = "code"
			msg := r.Message.Text
			if msg == "" {
				msg = r.Message.Markdown
			}
			if rule != nil {
				ruleProps = rule.Properties
				switch {
				case rule.ShortDescription != nil && rule.ShortDescription.Text != "":
					in.Title = firstLine(rule.ShortDescription.Text, 160)
				case rule.Name != "":
					in.Title = rule.Name
				}
				if rule.FullDescription != nil {
					in.Description = rule.FullDescription.Text
				}
				if rule.Help != nil {
					in.Remediation = rule.Help.Text
				}
				if rule.HelpURI != "" {
					in.References = append(in.References, rule.HelpURI)
				}
			}
			if in.Title == "" {
				in.Title = firstLine(msg, 160)
			}
			if msg != "" && msg != in.Title {
				if in.Description != "" {
					in.Description = msg + "\n\n" + in.Description
				} else {
					in.Description = msg
				}
			}
			// Severity: Kestiro's own value, then security-severity, then level.
			level := r.Level
			if level == "" && rule != nil && rule.DefaultConfiguration != nil {
				level = rule.DefaultConfiguration.Level
			}
			if sv := propString(r.Properties, propSeverity); sv != "" {
				if s, err := core.ParseSeverity(sv); err == nil {
					in.Severity = s
				}
			}
			if in.Severity == "" {
				if s, ok := severityFromScore(propString(ruleProps, "security-severity")); ok {
					in.Severity = s
				} else if s, ok := severityFromScore(propString(r.Properties, "security-severity")); ok {
					in.Severity = s
				} else {
					in.Severity = severityFromLevel(level)
				}
			}
			in.CWE = cweFromProps(r.Properties, ruleProps)
			if len(r.Locations) > 0 && r.Locations[0].PhysicalLocation != nil {
				pl := r.Locations[0].PhysicalLocation
				if al := pl.ArtifactLocation; al != nil {
					uri := al.URI
					if base, ok := bases[al.URIBaseID]; ok && base != "" && !strings.Contains(uri, "://") {
						uri = strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(uri, "/")
					}
					in.Location.File = uri
				}
				if rg := pl.Region; rg != nil {
					in.Location.StartLine = rg.StartLine
					in.Location.EndLine = rg.EndLine
					if rg.Snippet != nil {
						in.Location.Snippet = rg.Snippet.Text
					}
				}
			}
			if len(r.CodeFlows) > 0 && len(r.CodeFlows[0].ThreadFlows) > 0 {
				for _, tl := range r.CodeFlows[0].ThreadFlows[0].Locations {
					if tl.Location == nil {
						continue
					}
					var step FlowStep
					if m := tl.Location.Message; m != nil {
						step.Text = CleanText(m.Text, false)
					}
					if pl := tl.Location.PhysicalLocation; pl != nil && pl.ArtifactLocation != nil {
						step.File = pl.ArtifactLocation.URI
						if u, err := url.PathUnescape(step.File); err == nil {
							step.File = u
						}
						if rg := pl.Region; rg != nil {
							step.Line = rg.StartLine
						}
						if step.Line <= 0 && step.Text == "" {
							step.Text = step.File
						}
					}
					if t := step.String(); t != "" {
						in.DataFlow = append(in.DataFlow, t)
					}
				}
			}
			// Kestiro round-trip properties.
			if _, own := r.Properties[propID]; own {
				// Kestiro's own SARIF: the message is "KST-n: title" and the
				// rule holds the text of the first finding written for it;
				// per-result properties hold what differs.
				in.Title, in.Description, in.Remediation = "", "", ""
				if rule != nil {
					in.Title, in.Description, in.Remediation = msgText(rule.ShortDescription), msgText(rule.FullDescription), msgText(rule.Help)
				}
				for k, dst := range map[string]*string{propTitle: &in.Title, propDescription: &in.Description, propRemediation: &in.Remediation} {
					if v, ok := r.Properties[k].(string); ok {
						*dst = v
					}
				}
				if in.Title == "" {
					_, t, found := strings.Cut(msg, ": ")
					if !found {
						t = msg
					}
					in.Title = firstLine(t, 160)
				}
				if refs, ok := r.Properties[propReferences]; ok {
					in.References = anyStrings(refs)
				}
			}
			if v := NormalizeCWE(propString(r.Properties, propCWE)); v != "" {
				in.CWE = v
			}
			in.DataFlowHash = propString(r.Properties, propDataFlowHash)
			if c, ok := r.Properties[propContext].(map[string]any); ok {
				b := func(k string) bool { v, _ := c[k].(bool); return v }
				in.Context = ContextFactors{Reachable: b("reachable"), InternetExposed: b("internetExposed"), HandlesMoneyOrPII: b("handlesMoneyOrPersonalData")}
			}
			if v := propString(r.Properties, propKind); v != "" {
				in.Kind = v
			}
			if v := propString(r.Properties, propSource); v != "" {
				in.Source = v
			}
			if v := propString(r.Properties, propCVSS); v != "" {
				in.CVSSVector = v
			}
			if f, ok := propFloat(r.Properties, propConfidence); ok {
				in.Confidence = f
			}
			in.Label = core.LabelLead // one tool, one signal
			if v := propString(r.Properties, propLabel); v != "" {
				if l, err := ParseLabel(v); err == nil {
					in.Label = l
				}
			}
			in.EvidenceRef = propString(r.Properties, propEvidence)
			if v := propString(r.Properties, propStatus); v != "" {
				if st, err := ParseStatus(v); err == nil {
					in.Status = st
				}
			}
			if acc, ok := r.Properties[propAcceptance].(map[string]any); ok && in.Status == core.StatusAccepted {
				a := &Acceptance{Reason: propString(acc, "reason"), Approver: propString(acc, "approver")}
				a.ExpiresAt, _ = time.Parse(time.RFC3339, propString(acc, "expiresAt"))
				a.AcceptedAt, _ = time.Parse(time.RFC3339, propString(acc, "acceptedAt"))
				in.Acceptance = a
			}
			if in.Status == "" && len(r.Suppressions) > 0 {
				sp := r.Suppressions[0]
				if sp.Status == "" || sp.Status == "accepted" {
					in.Status = core.StatusNotReproduced
				}
			}
			out = append(out, in)
		}
	}
	if skippedPass > 0 {
		warnings = append(warnings, fmt.Sprintf("%d results were passes or no longer present and were not imported", skippedPass))
	}
	tool := "SARIF import"
	if len(tools) > 0 {
		tool = strings.Join(uniq(tools), ", ")
	}
	return out, tool, warnings, nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---- Nuclei (JSON array or JSON Lines)

type nucleiResult struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	Info        struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Reference      any    `json:"reference"`
		Tags           any    `json:"tags"`
		Classification struct {
			CWEID       any    `json:"cwe-id"`
			CVSSMetrics string `json:"cvss-metrics"`
		} `json:"classification"`
	} `json:"info"`
	Timestamp string `json:"timestamp"`
}

func anyStrings(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, ",") {
			var out []string
			for _, p := range strings.Split(x, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
			return out
		}
		if x != "" {
			return []string{x}
		}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func parseNuclei(b []byte) ([]Input, string, error) {
	var results []nucleiResult
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &results); err != nil {
			return nil, "", invalid("the Nuclei file is not valid JSON: %v", err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(t))
		sc.Buffer(make([]byte, 64*1024), 16<<20)
		n := 0
		for sc.Scan() {
			n++
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var r nucleiResult
			if err := json.Unmarshal(line, &r); err != nil {
				return nil, "", invalid("line %d of the Nuclei file is not valid JSON: %v", n, err)
			}
			results = append(results, r)
		}
		if err := sc.Err(); err != nil {
			return nil, "", fmt.Errorf("read Nuclei file: %w", err)
		}
	}
	out := make([]Input, 0, len(results))
	for _, r := range results {
		var in Input
		in.Source = "Nuclei"
		in.Kind = "web"
		in.RuleID = r.TemplateID
		if r.MatcherName != "" {
			in.RuleID += ":" + r.MatcherName
		}
		in.Title = r.Info.Name
		if in.Title == "" {
			in.Title = r.TemplateID
		}
		in.Description = r.Info.Description
		in.Remediation = r.Info.Remediation
		in.References = anyStrings(r.Info.Reference)
		sev := strings.ToLower(r.Info.Severity)
		if s, err := core.ParseSeverity(sev); err == nil {
			in.Severity = s
		} else {
			in.Severity = core.SevInfo
		}
		for _, c := range anyStrings(r.Info.Classification.CWEID) {
			if n := NormalizeCWE(c); n != "" {
				in.CWE = n
				break
			}
		}
		if strings.HasPrefix(r.Info.Classification.CVSSMetrics, "CVSS:4.0/") {
			in.CVSSVector = r.Info.Classification.CVSSMetrics
		}
		in.Location.File = r.MatchedAt
		if in.Location.File == "" {
			in.Location.File = r.Host
		}
		in.Label = core.LabelLead
		if ts, err := time.Parse(time.RFC3339Nano, r.Timestamp); err == nil {
			in.FirstSeen = ts
		}
		in.Context.InternetExposed = strings.HasPrefix(in.Location.File, "http")
		out = append(out, in)
	}
	return out, "Nuclei", nil
}

// ---- GitHub code scanning alerts (REST API list response)

type ghCodeAlert struct {
	Number int    `json:"number"`
	State  string `json:"state"`
	URL    string `json:"html_url"`
	Rule   struct {
		ID                    string   `json:"id"`
		Name                  string   `json:"name"`
		Severity              string   `json:"severity"`
		SecuritySeverityLevel string   `json:"security_severity_level"`
		Description           string   `json:"description"`
		FullDescription       string   `json:"full_description"`
		Help                  string   `json:"help"`
		Tags                  []string `json:"tags"`
	} `json:"rule"`
	Tool struct {
		Name string `json:"name"`
	} `json:"tool"`
	Instance struct {
		Location struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		} `json:"location"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
	} `json:"most_recent_instance"`
	DismissedReason  string `json:"dismissed_reason"`
	DismissedComment string `json:"dismissed_comment"`
	CreatedAt        string `json:"created_at"`
}

func parseCodeScanning(b []byte) ([]Input, string, []string, error) {
	var alerts []ghCodeAlert
	if err := json.Unmarshal(b, &alerts); err != nil {
		return nil, "", nil, invalid("the GitHub code scanning file is not valid: %v", err)
	}
	var out []Input
	var warnings []string
	tools := []string{}
	for _, a := range alerts {
		var in Input
		tool := a.Tool.Name
		if tool == "" {
			tool = "GitHub code scanning"
		}
		tools = append(tools, tool)
		in.Source = tool
		in.Kind = "code"
		in.RuleID = a.Rule.ID
		in.Title = a.Rule.Description
		if in.Title == "" {
			in.Title = a.Rule.Name
		}
		if in.Title == "" {
			in.Title = firstLine(a.Instance.Message.Text, 160)
		}
		in.Description = a.Instance.Message.Text
		if a.Rule.FullDescription != "" {
			in.Description = strings.TrimSpace(in.Description + "\n\n" + a.Rule.FullDescription)
		}
		in.Remediation = a.Rule.Help
		if s, err := core.ParseSeverity(a.Rule.SecuritySeverityLevel); err == nil {
			in.Severity = s
		} else {
			in.Severity = severityFromLevel(a.Rule.Severity)
		}
		for _, t := range a.Rule.Tags {
			if c := NormalizeCWE(t); c != "" {
				in.CWE = c
				break
			}
		}
		in.Location.File = a.Instance.Location.Path
		in.Location.StartLine = a.Instance.Location.StartLine
		in.Location.EndLine = a.Instance.Location.EndLine
		if a.URL != "" {
			in.References = []string{a.URL}
		}
		if t, err := time.Parse(time.RFC3339, a.CreatedAt); err == nil {
			in.FirstSeen = t
		}
		in.Label = core.LabelLead
		switch a.State {
		case "fixed":
			in.Status = core.StatusFixed
		case "dismissed":
			if a.DismissedReason == "false positive" {
				in.Status = core.StatusNotReproduced
			} else {
				in.Status = core.StatusOpen
				warnings = append(warnings, fmt.Sprintf("GitHub alert %d was dismissed (%s); it is open here until someone accepts the risk with an approver and an expiry",
					a.Number, a.DismissedReason))
			}
		default:
			in.Status = core.StatusOpen
		}
		out = append(out, in)
	}
	tool := "GitHub code scanning"
	if len(tools) > 0 {
		tool = strings.Join(uniq(tools), ", ")
	}
	return out, tool, warnings, nil
}

// ---- Dependabot alerts (REST API list response)

type ghDependabotAlert struct {
	Number     int    `json:"number"`
	State      string `json:"state"`
	URL        string `json:"html_url"`
	Dependency struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		ManifestPath string `json:"manifest_path"`
	} `json:"dependency"`
	Advisory struct {
		GHSAID      string `json:"ghsa_id"`
		CVEID       string `json:"cve_id"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		References  []struct {
			URL string `json:"url"`
		} `json:"references"`
		CWEs []struct {
			CWEID string `json:"cwe_id"`
		} `json:"cwes"`
		CVSSSeverities struct {
			V4 struct {
				Vector string `json:"vector_string"`
			} `json:"cvss_v4"`
		} `json:"cvss_severities"`
	} `json:"security_advisory"`
	Vulnerability struct {
		Range        string `json:"vulnerable_version_range"`
		FirstPatched *struct {
			Identifier string `json:"identifier"`
		} `json:"first_patched_version"`
	} `json:"security_vulnerability"`
	DismissedReason string `json:"dismissed_reason"`
	CreatedAt       string `json:"created_at"`
}

func parseDependabot(b []byte) ([]Input, string, []string, error) {
	var alerts []ghDependabotAlert
	if err := json.Unmarshal(b, &alerts); err != nil {
		return nil, "", nil, invalid("the Dependabot file is not valid: %v", err)
	}
	var out []Input
	var warnings []string
	for _, a := range alerts {
		var in Input
		in.Source = "Dependabot"
		in.Kind = "deps"
		in.RuleID = a.Advisory.GHSAID
		if in.RuleID == "" {
			in.RuleID = a.Advisory.CVEID
		} else if a.Advisory.CVEID != "" {
			in.Aliases = []string{a.Advisory.CVEID}
		}
		pkg := a.Dependency.Package.Name
		in.Title = a.Advisory.Summary
		if pkg != "" {
			in.Title = pkg + ": " + a.Advisory.Summary
		}
		in.Description = a.Advisory.Description
		if a.Vulnerability.FirstPatched != nil && a.Vulnerability.FirstPatched.Identifier != "" {
			in.Remediation = fmt.Sprintf("Upgrade %s to %s or later.", pkg, a.Vulnerability.FirstPatched.Identifier)
		}
		in.Severity = core.SevMedium // "moderate" and unknown values
		if s, err := core.ParseSeverity(a.Advisory.Severity); err == nil {
			in.Severity = s
		}
		if len(a.Advisory.CWEs) > 0 {
			in.CWE = NormalizeCWE(a.Advisory.CWEs[0].CWEID)
		}
		in.CVSSVector = a.Advisory.CVSSSeverities.V4.Vector
		for _, r := range a.Advisory.References {
			in.References = append(in.References, r.URL)
		}
		if a.URL != "" {
			in.References = append(in.References, a.URL)
		}
		in.Location.File = a.Dependency.ManifestPath
		// The package name keys the finding together with the advisory, so
		// it meets Kestiro's own finding for the same package (DET-023).
		in.Location.Snippet = pkg
		if t, err := time.Parse(time.RFC3339, a.CreatedAt); err == nil {
			in.FirstSeen = t
		}
		in.Label = core.LabelLead
		switch a.State {
		case "fixed":
			in.Status = core.StatusFixed
		case "dismissed", "auto_dismissed":
			if a.DismissedReason == "inaccurate" {
				in.Status = core.StatusNotReproduced
			} else {
				in.Status = core.StatusOpen
				warnings = append(warnings, fmt.Sprintf("Dependabot alert %d was dismissed (%s); it is open here until someone accepts the risk with an approver and an expiry",
					a.Number, a.DismissedReason))
			}
		default:
			in.Status = core.StatusOpen
		}
		out = append(out, in)
	}
	return out, "Dependabot", warnings, nil
}
