// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Imports from other scanners in the formats they write themselves (CMP-008):
// Snyk, Semgrep, SonarQube, Trivy, Checkmarx, Veracode, Socket, Burp Suite and
// ZAP. Tools that only export tables (Wiz, Zafran, ArmorCode and others) come
// in through importcsv.go. Every parser fills in the same Input, so a flaw two
// tools report is one finding here.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/codefreex/kestiro/pkg/core"
)

// Formats of single tools.
const (
	FormatSnyk      ImportFormat = "snyk"
	FormatSemgrep   ImportFormat = "semgrep"
	FormatSonar     ImportFormat = "sonarqube"
	FormatTrivy     ImportFormat = "trivy"
	FormatCheckmarx ImportFormat = "checkmarx"
	FormatVeracode  ImportFormat = "veracode"
	FormatSocket    ImportFormat = "socket"
	FormatBurp      ImportFormat = "burp"
	FormatZAP       ImportFormat = "zap"
	FormatCSV       ImportFormat = "csv"
)

type toolParser struct {
	format ImportFormat
	parse  func([]byte) ([]Input, []string, error)
	tool   string
}

var toolParsers = []toolParser{
	{FormatSnyk, parseSnyk, "Snyk"},
	{FormatSemgrep, parseSemgrep, "Semgrep"},
	{FormatSonar, parseSonar, "SonarQube"},
	{FormatTrivy, parseTrivy, "Trivy"},
	{FormatCheckmarx, parseCheckmarx, "Checkmarx"},
	{FormatVeracode, parseVeracode, "Veracode"},
	{FormatSocket, parseSocket, "Socket"},
	{FormatBurp, parseBurp, "Burp Suite"},
	{FormatZAP, parseZAP, "ZAP"},
}

// formatNames are other names people type for a format.
var formatNames = map[ImportFormat]ImportFormat{
	"json": FormatKestiro, "github": FormatCodeScan, "code-scanning": FormatCodeScan, "ghas": FormatCodeScan, "codeql": FormatSARIF,
	"sonar": FormatSonar, "sonarcloud": FormatSonar, "cx": FormatCheckmarx, "burpsuite": FormatBurp, "owasp-zap": FormatZAP, "zaproxy": FormatZAP,
	"table": FormatCSV, "wiz": FormatCSV, "zafran": FormatCSV, "armorcode": FormatCSV,
}

// detectTool recognises a tool by what only its files have.
func detectTool(t []byte) ImportFormat {
	if len(t) == 0 {
		return ""
	}
	if t[0] == '<' {
		head := string(t[:min(len(t), 4096)])
		switch {
		case strings.Contains(head, "<CxXMLResults"):
			return FormatCheckmarx
		case strings.Contains(head, "<OWASPZAPReport"):
			return FormatZAP
		case strings.Contains(head, "burpVersion="):
			return FormatBurp
		case strings.Contains(head, "<detailedreport") || strings.Contains(head, "veracode.com"):
			return FormatVeracode
		}
		return ""
	}
	first := t
	if t[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(t, &arr) != nil || len(arr) == 0 {
			return ""
		}
		first = arr[0]
	} else if t[0] != '{' {
		if looksCSV(t) {
			return FormatCSV
		}
		return ""
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(first, &o) != nil {
		return ""
	}
	has := func(ks ...string) bool {
		for _, k := range ks {
			if o[k] == nil {
				return false
			}
		}
		return true
	}
	list := func(k string) map[string]json.RawMessage {
		var a []map[string]json.RawMessage
		if json.Unmarshal(o[k], &a) != nil || len(a) == 0 {
			return map[string]json.RawMessage{}
		}
		return a[0]
	}
	switch {
	case has("vulnerabilities", "ok"), has("vulnerabilities", "packageManager"), has("infrastructureAsCodeIssues"):
		return FormatSnyk
	case has("Results") && (has("SchemaVersion") || has("ArtifactName")):
		return FormatTrivy
	case has("site") && (has("@version") || list("site")["alerts"] != nil):
		return FormatZAP
	case has("issues") && (has("components") || has("paging") || list("issues")["component"] != nil):
		return FormatSonar
	case has("results") && list("results")["check_id"] != nil:
		return FormatSemgrep
	case has("results") && (has("scanID") || has("scanId") || list("results")["similarityId"] != nil):
		return FormatCheckmarx
	case has("findings") && (has("pipeline_scan") || has("scan_id") || list("findings")["cwe_id"] != nil):
		return FormatVeracode
	case has("issues") && list("issues")["pkgName"] != nil, has("alerts", "purl"), has("artifacts") && has("healthy"):
		return FormatSocket
	}
	return ""
}

// ---------------------------------------------------------------- helpers

func sevOf(s string, other core.Severity) core.Severity {
	switch k := strings.ToLower(strings.TrimSpace(s)); k {
	case "critical", "blocker", "urgent", "very high", "very_high", "5":
		return core.SevCritical
	case "high", "error", "major", "important", "serious", "4":
		return core.SevHigh
	case "medium", "moderate", "warning", "warn", "3":
		return core.SevMedium
	case "low", "minor", "2":
		return core.SevLow
	case "info", "informational", "information", "note", "none", "negligible", "unknown", "very low", "1", "0":
		return core.SevInfo
	default:
		if v, ok := severityFromScore(k); ok {
			return v
		}
	}
	return other
}

func cvss4(vs ...string) string {
	for _, v := range vs {
		if strings.HasPrefix(v, "CVSS:4.0/") {
			return v
		}
	}
	for _, v := range vs {
		if strings.HasPrefix(v, "CVSS:3") {
			return v
		}
	}
	return ""
}

var advisoryRe = regexp.MustCompile(`(?i)\b(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,7})\b`)

// advisory picks the id findings meet by: the GitHub advisory, then the CVE,
// then the tool's own. The rest are other names of the same advisory.
func advisory(own string, ids ...string) (id string, aliases []string) {
	var ghsa, cve string
	for _, s := range append([]string{own}, ids...) {
		for _, m := range advisoryRe.FindAllString(s, -1) {
			if u := strings.ToUpper(m); strings.HasPrefix(u, "CVE") {
				if cve == "" {
					cve = u
				}
			} else if ghsa == "" {
				ghsa = "GHSA" + strings.ToLower(m[4:])
			}
		}
	}
	for _, s := range []string{ghsa, cve, own} {
		switch {
		case s == "":
		case id == "":
			id = s
		case !strings.EqualFold(s, id):
			aliases = append(aliases, s)
		}
	}
	return id, aliases
}

func pkgAt(name, version string) string {
	if name == "" || version == "" {
		return name
	}
	return name + "@" + version
}

func upgrade(pkg string, versions ...string) string {
	var v []string
	for _, x := range versions {
		if x = strings.TrimSpace(x); x != "" {
			v = append(v, x)
		}
	}
	if len(v) == 0 || pkg == "" {
		return ""
	}
	return fmt.Sprintf("Upgrade %s to %s or later.", pkg, strings.Join(v, " or "))
}

func when(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05", "2006-01-02", "1/2/2006 3:04:05 PM", "1/2/2006", time.RFC1123, time.RFC1123Z, "Mon, 2 Jan 2006 15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// plain turns the HTML many scanners write in descriptions into text.
func plain(s string) string {
	if !strings.ContainsAny(s, "<&") {
		return strings.TrimSpace(s)
	}
	var b strings.Builder
	z := html.NewTokenizer(strings.NewReader(s))
	skip := 0
	for {
		switch z.Next() {
		case html.ErrorToken:
			out := strings.TrimSpace(b.String())
			for strings.Contains(out, "\n\n\n") {
				out = strings.ReplaceAll(out, "\n\n\n", "\n\n")
			}
			return out
		case html.TextToken:
			if skip == 0 {
				b.WriteString(string(z.Text()))
			}
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			t := z.Token()
			switch t.Data {
			case "script", "style":
				if t.Type == html.StartTagToken {
					skip++
				} else if t.Type == html.EndTagToken && skip > 0 {
					skip--
				}
			case "li":
				if t.Type == html.StartTagToken {
					b.WriteString("\n- ")
				}
			case "p", "br", "div", "ul", "ol", "tr", "h1", "h2", "h3", "h4", "pre":
				b.WriteString("\n")
			}
		}
	}
}

// webPlace is where a finding about a running app is: the address without
// what follows the ?, and the parameter in words.
func webPlace(raw, param string) (file, snippet string) {
	file = strings.TrimSpace(raw)
	if u, err := url.Parse(file); err == nil && u.Host != "" {
		u.RawQuery, u.Fragment, u.User = "", "", nil
		if u.Path == "" {
			u.Path = "/"
		}
		file = u.String()
	}
	if param = strings.TrimSpace(param); param != "" {
		snippet = "parameter: " + param
	}
	return file, snippet
}

func notValid(tool string, err error) error {
	return invalid("the %s file is not valid: %v", tool, err)
}

// ---------------------------------------------------------------- Snyk

type snykIssue struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	PackageName string   `json:"packageName"`
	Version     string   `json:"version"`
	FixedIn     []string `json:"fixedIn"`
	From        []string `json:"from"`
	CVSSv3      string   `json:"CVSSv3"`
	CVSSDetails []struct {
		Vector string `json:"cvssV4Vector"`
		V3     string `json:"cvssV3Vector"`
	} `json:"cvssDetails"`
	CVSSSources []struct {
		Vector string `json:"vector"`
	} `json:"cvssSources"`
	Identifiers map[string][]string `json:"identifiers"`
	References  []struct {
		URL string `json:"url"`
	} `json:"references"`
	Created string `json:"creationTime"`
	// Infrastructure as code
	PublicID string   `json:"publicId"`
	Path     []string `json:"path"`
	Line     int      `json:"lineNumber"`
	Impact   string   `json:"impact"`
	Resolve  string   `json:"resolve"`
	Type     string   `json:"type"`
}

func parseSnyk(b []byte) ([]Input, []string, error) {
	type project struct {
		Vulns  []snykIssue `json:"vulnerabilities"`
		IaC    []snykIssue `json:"infrastructureAsCodeIssues"`
		File   string      `json:"displayTargetFile"`
		Target string      `json:"targetFile"`
	}
	ps, err := oneOrMany[project](b)
	if err != nil {
		return nil, nil, notValid("Snyk", err)
	}
	var out []Input
	seen := map[string]bool{}
	for _, p := range ps {
		file := p.File
		if file == "" {
			file = p.Target
		}
		for _, v := range p.Vulns {
			// Snyk repeats an issue for every way the package gets in.
			k := file + "\x00" + v.ID + "\x00" + v.PackageName + "@" + v.Version
			if seen[k] {
				continue
			}
			seen[k] = true
			in := Input{}
			in.Kind, in.Source, in.Label = "deps", "Snyk", core.LabelLead
			ids := append(append([]string{}, v.Identifiers["GHSA"]...), v.Identifiers["CVE"]...)
			in.RuleID, in.Aliases = advisory(v.ID, ids...)
			in.Title = v.PackageName + ": " + v.Title
			in.Description, in.Severity = v.Description, sevOf(v.Severity, core.SevMedium)
			if v.Type == "license" {
				in.Kind, in.Severity = "deps", core.SevInfo
			}
			if c := v.Identifiers["CWE"]; len(c) > 0 {
				in.CWE = c[0]
			}
			vs := []string{v.CVSSv3}
			for _, c := range v.CVSSSources {
				vs = append(vs, c.Vector)
			}
			in.CVSSVector = cvss4(vs...)
			in.Remediation = upgrade(v.PackageName, v.FixedIn...)
			for _, r := range v.References {
				in.References = append(in.References, r.URL)
			}
			in.Location = core.Location{File: file, Snippet: pkgAt(v.PackageName, v.Version)}
			in.FirstSeen = when(v.Created)
			out = append(out, in)
		}
		for _, v := range p.IaC {
			in := Input{}
			in.Kind, in.Source, in.Label = "config", "Snyk", core.LabelLead
			in.RuleID = v.PublicID
			if in.RuleID == "" {
				in.RuleID = v.ID
			}
			in.Title, in.Severity, in.Remediation = v.Title, sevOf(v.Severity, core.SevMedium), v.Resolve
			in.Description = strings.TrimSpace(v.Description + "\n" + v.Impact)
			in.Location = core.Location{File: file, StartLine: v.Line, EndLine: v.Line}
			if len(v.Path) > 0 {
				in.Location.Snippet = strings.Join(v.Path, ".")
			}
			out = append(out, in)
		}
	}
	return out, nil, nil
}

func oneOrMany[T any](b []byte) ([]T, error) {
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '[' {
		var l []T
		return l, json.Unmarshal(t, &l)
	}
	var v T
	err := json.Unmarshal(t, &v)
	return []T{v}, err
}

// ---------------------------------------------------------------- Semgrep

func parseSemgrep(b []byte) ([]Input, []string, error) {
	var doc struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			End struct {
				Line int `json:"line"`
			} `json:"end"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Lines    string `json:"lines"`
				Fix      string `json:"fix"`
				Ignored  bool   `json:"is_ignored"`
				Metadata struct {
					CWE        any    `json:"cwe"`
					References any    `json:"references"`
					Impact     string `json:"impact"`
					Confidence string `json:"confidence"`
					Category   string `json:"category"`
					Vuln       any    `json:"vulnerability_class"`
					Source     string `json:"source"`
				} `json:"metadata"`
				Dataflow json.RawMessage `json:"dataflow_trace"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, nil, notValid("Semgrep", err)
	}
	var out []Input
	skipped := 0
	for _, r := range doc.Results {
		if c := r.Extra.Metadata.Category; c != "" && c != "security" {
			skipped++
			continue
		}
		in := Input{}
		in.Kind, in.Source, in.Label = "code", "Semgrep", core.LabelLead
		in.RuleID = r.CheckID
		if strings.Contains(r.CheckID, "secrets") {
			in.Kind = "secrets"
		}
		in.Description = r.Extra.Message
		in.Title = firstLine(r.Extra.Message, 120)
		if v := anyStrings(r.Extra.Metadata.Vuln); len(v) > 0 {
			in.Title = v[0]
		}
		in.Severity = sevOf(r.Extra.Severity, core.SevMedium)
		if strings.EqualFold(r.Extra.Severity, "INFO") {
			in.Severity = core.SevLow
		}
		for _, c := range anyStrings(r.Extra.Metadata.CWE) {
			if in.CWE = NormalizeCWE(c); in.CWE != "" {
				break
			}
		}
		in.References = append(anyStrings(r.Extra.Metadata.References), anyStrings(r.Extra.Metadata.Source)...)
		switch strings.ToUpper(r.Extra.Metadata.Confidence) {
		case "HIGH":
			in.Confidence = 0.9
		case "MEDIUM":
			in.Confidence = 0.6
		case "LOW":
			in.Confidence = 0.3
		}
		if r.Extra.Fix != "" {
			in.Remediation = "Semgrep suggests: " + r.Extra.Fix
		}
		if r.Extra.Ignored {
			in.Status = core.StatusNotReproduced
		}
		code := r.Extra.Lines
		if code == "requires login" { // what the open source version prints
			code = ""
		}
		in.Location = core.Location{File: r.Path, StartLine: r.Start.Line, EndLine: r.End.Line, Snippet: code}
		in.DataFlow = semgrepFlow(r.Extra.Dataflow)
		out = append(out, in)
	}
	var warn []string
	if skipped > 0 {
		warn = append(warn, fmt.Sprintf("%d results about style or correctness were left out", skipped))
	}
	return out, warn, nil
}

// semgrepFlow reads the places in a data flow. Its shape differs between
// versions, so every location in it is taken, in order.
func semgrepFlow(raw json.RawMessage) []string {
	var v struct {
		Source json.RawMessage `json:"taint_source"`
		Mid    json.RawMessage `json:"intermediate_vars"`
		Sink   json.RawMessage `json:"taint_sink"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(x any)
	walk = func(x any) {
		switch x := x.(type) {
		case []any:
			for _, y := range x {
				walk(y)
			}
		case map[string]any:
			p, _ := x["path"].(string)
			st, _ := x["start"].(map[string]any)
			if n, ok := st["line"].(float64); ok && p != "" {
				if step := p + ":" + strconv.Itoa(int(n)); len(out) == 0 || out[len(out)-1] != step {
					out = append(out, step)
				}
				return
			}
			for _, k := range sortedKeysOf(x) {
				walk(x[k])
			}
		}
	}
	for _, r := range []json.RawMessage{v.Source, v.Mid, v.Sink} {
		var x any
		if len(r) > 0 && json.Unmarshal(r, &x) == nil {
			walk(x)
		}
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// ---------------------------------------------------------------- SonarQube

func parseSonar(b []byte) ([]Input, []string, error) {
	var doc struct {
		Issues []struct {
			Key       string `json:"key"`
			Rule      string `json:"rule"`
			Severity  string `json:"severity"`
			Component string `json:"component"`
			Line      int    `json:"line"`
			Message   string `json:"message"`
			Status    string `json:"status"`
			State     string `json:"issueStatus"`
			Outcome   string `json:"resolution"`
			Type      string `json:"type"`
			Created   string `json:"creationDate"`
			Range     struct {
				Start int `json:"startLine"`
				End   int `json:"endLine"`
			} `json:"textRange"`
			Impacts []struct {
				Quality  string `json:"softwareQuality"`
				Severity string `json:"severity"`
			} `json:"impacts"`
			Flows []struct {
				Locations []struct {
					Component string `json:"component"`
					Range     struct {
						Start int `json:"startLine"`
					} `json:"textRange"`
				} `json:"locations"`
			} `json:"flows"`
			Tags []string `json:"tags"`
		} `json:"issues"`
		Hotspots []struct {
			Key         string `json:"key"`
			Component   string `json:"component"`
			Category    string `json:"securityCategory"`
			Probability string `json:"vulnerabilityProbability"`
			Status      string `json:"status"`
			Resolution  string `json:"resolution"`
			Line        int    `json:"line"`
			Message     string `json:"message"`
			Created     string `json:"creationDate"`
			Rule        string `json:"ruleKey"`
		} `json:"hotspots"`
		Components []struct {
			Key  string `json:"key"`
			Path string `json:"path"`
		} `json:"components"`
		Rules []struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, nil, notValid("SonarQube", err)
	}
	paths, rules := map[string]string{}, map[string]string{}
	for _, c := range doc.Components {
		paths[c.Key] = c.Path
	}
	for _, r := range doc.Rules {
		rules[r.Key] = r.Name
	}
	file := func(c string) string {
		if p := paths[c]; p != "" {
			return p
		}
		_, p, _ := strings.Cut(c, ":")
		return p
	}
	var out []Input
	other := 0
	for _, i := range doc.Issues {
		security := i.Type == "VULNERABILITY" || i.Type == "SECURITY_HOTSPOT"
		sev := i.Severity
		for _, x := range i.Impacts {
			if x.Quality == "SECURITY" {
				security, sev = true, x.Severity
			}
		}
		if !security {
			other++
			continue
		}
		in := Input{}
		in.Kind, in.Source, in.Label, in.RuleID = "code", "SonarQube", core.LabelLead, i.Rule
		in.Title, in.Description = i.Message, i.Message
		if n := rules[i.Rule]; n != "" {
			in.Title = n
		}
		// In SonarQube, critical is the second of five levels.
		if strings.EqualFold(sev, "CRITICAL") {
			sev = "high"
		} else if strings.EqualFold(sev, "MAJOR") {
			sev = "medium"
		}
		in.Severity = sevOf(sev, core.SevMedium)
		for _, t := range i.Tags {
			if c := NormalizeCWE(t); c != "" && in.CWE == "" {
				in.CWE = c
			}
		}
		start, end := i.Range.Start, i.Range.End
		if start == 0 {
			start, end = i.Line, i.Line
		}
		in.Location = core.Location{File: file(i.Component), StartLine: start, EndLine: end}
		if len(i.Flows) > 0 {
			ls := i.Flows[0].Locations
			for k := len(ls) - 1; k >= 0; k-- { // Sonar starts at the sink
				in.DataFlow = append(in.DataFlow, file(ls[k].Component)+":"+strconv.Itoa(ls[k].Range.Start))
			}
			if len(in.DataFlow) < 2 {
				in.DataFlow = nil
			}
		}
		in.FirstSeen = when(i.Created)
		switch {
		case i.Outcome == "FALSE-POSITIVE" || i.State == "FALSE_POSITIVE":
			in.Status = core.StatusNotReproduced
		case i.Outcome == "FIXED" || i.State == "FIXED" || i.Status == "CLOSED":
			in.Status = core.StatusFixed
		}
		out = append(out, in)
	}
	for _, h := range doc.Hotspots {
		in := Input{}
		in.Kind, in.Source, in.Label, in.RuleID = "code", "SonarQube", core.LabelLead, h.Rule
		if in.RuleID == "" {
			in.RuleID = h.Category
		}
		in.Title, in.Description, in.Severity = h.Message, h.Message, sevOf(h.Probability, core.SevMedium)
		in.Location = core.Location{File: file(h.Component), StartLine: h.Line, EndLine: h.Line}
		in.FirstSeen = when(h.Created)
		if h.Status == "REVIEWED" && h.Resolution == "SAFE" {
			in.Status = core.StatusNotReproduced
		} else if h.Status == "REVIEWED" && h.Resolution == "FIXED" {
			in.Status = core.StatusFixed
		}
		out = append(out, in)
	}
	var warn []string
	if other > 0 {
		warn = append(warn, fmt.Sprintf("%d issues about code quality were left out; only security issues come in", other))
	}
	return out, warn, nil
}

// ---------------------------------------------------------------- Trivy

func parseTrivy(b []byte) ([]Input, []string, error) {
	var doc struct {
		Results []struct {
			Target string `json:"Target"`
			Class  string `json:"Class"`
			Vulns  []struct {
				ID         string   `json:"VulnerabilityID"`
				VendorIDs  []string `json:"VendorIDs"`
				Pkg        string   `json:"PkgName"`
				Version    string   `json:"InstalledVersion"`
				Fixed      string   `json:"FixedVersion"`
				Title      string   `json:"Title"`
				Text       string   `json:"Description"`
				Severity   string   `json:"Severity"`
				CWEs       []string `json:"CweIDs"`
				References []string `json:"References"`
				URL        string   `json:"PrimaryURL"`
				CVSS       map[string]struct {
					V3 string `json:"V3Vector"`
					V4 string `json:"V40Vector"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
			Misconf []struct {
				ID         string   `json:"ID"`
				AVD        string   `json:"AVDID"`
				Title      string   `json:"Title"`
				Text       string   `json:"Description"`
				Message    string   `json:"Message"`
				Resolution string   `json:"Resolution"`
				Severity   string   `json:"Severity"`
				URL        string   `json:"PrimaryURL"`
				References []string `json:"References"`
				Status     string   `json:"Status"`
				Cause      struct {
					Resource string `json:"Resource"`
					Start    int    `json:"StartLine"`
					End      int    `json:"EndLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
			Secrets []struct {
				Rule     string `json:"RuleID"`
				Title    string `json:"Title"`
				Severity string `json:"Severity"`
				Start    int    `json:"StartLine"`
				End      int    `json:"EndLine"`
				Match    string `json:"Match"`
			} `json:"Secrets"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, nil, notValid("Trivy", err)
	}
	var out []Input
	for _, r := range doc.Results {
		for _, v := range r.Vulns {
			in := Input{}
			in.Kind, in.Source, in.Label = "deps", "Trivy", core.LabelLead
			in.RuleID, in.Aliases = advisory(v.ID, append(append([]string{}, v.VendorIDs...), v.References...)...)
			in.Title = v.Pkg + ": " + v.Title
			if v.Title == "" {
				in.Title = v.Pkg + ": " + v.ID
			}
			in.Description, in.Severity = v.Text, sevOf(v.Severity, core.SevMedium)
			if len(v.CWEs) > 0 {
				in.CWE = v.CWEs[0]
			}
			var vs []string
			for _, k := range sortedKeysOf(v.CVSS) {
				vs = append(vs, v.CVSS[k].V4, v.CVSS[k].V3)
			}
			in.CVSSVector = cvss4(vs...)
			in.Remediation = upgrade(v.Pkg, strings.Split(v.Fixed, ",")...)
			in.References = uniq(append([]string{v.URL}, v.References...))
			in.Location = core.Location{File: r.Target, Snippet: pkgAt(v.Pkg, v.Version)}
			out = append(out, in)
		}
		for _, m := range r.Misconf {
			if m.Status == "PASS" {
				continue
			}
			in := Input{}
			in.Kind, in.Source, in.Label, in.RuleID = "config", "Trivy", core.LabelLead, m.ID
			if in.RuleID == "" {
				in.RuleID = m.AVD
			}
			in.Title, in.Remediation, in.Severity = m.Title, m.Resolution, sevOf(m.Severity, core.SevMedium)
			in.Description = strings.TrimSpace(m.Text + "\n" + m.Message)
			in.References = uniq(append([]string{m.URL}, m.References...))
			in.Location = core.Location{File: r.Target, StartLine: m.Cause.Start, EndLine: m.Cause.End}
			if m.Cause.Start == 0 {
				in.Location.Snippet = m.Cause.Resource
			}
			out = append(out, in)
		}
		for _, x := range r.Secrets {
			in := Input{}
			in.Kind, in.Source, in.Label, in.RuleID, in.CWE = "secrets", "Trivy", core.LabelLead, x.Rule, "CWE-798"
			in.Title, in.Severity = x.Title, sevOf(x.Severity, core.SevHigh)
			in.Description = "A key or password is written in the file."
			in.Remediation = "Replace the key at its service, then take it out of the file and its history."
			in.Location = core.Location{File: strings.TrimPrefix(r.Target, "/"), StartLine: x.Start, EndLine: x.End, Snippet: x.Match}
			out = append(out, in)
		}
	}
	return out, nil, nil
}

// ---------------------------------------------------------------- Checkmarx

func parseCheckmarx(b []byte) ([]Input, []string, error) {
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '<' {
		return parseCheckmarxXML(t)
	}
	var doc struct {
		Results []struct {
			Type        string `json:"type"`
			ID          string `json:"id"`
			Similarity  any    `json:"similarityId"`
			Status      string `json:"status"`
			State       string `json:"state"`
			Severity    string `json:"severity"`
			Found       string `json:"firstFoundAt"`
			Description string `json:"description"`
			Data        struct {
				Query       string `json:"queryName"`
				Nodes       []cxOneNode
				Package     string `json:"packageIdentifier"`
				Recommended string `json:"recommendedVersion"`
				File        string `json:"filename"`
				FileOther   string `json:"fileName"`
				Line        int    `json:"line"`
				Issue       string `json:"issueType"`
				Expected    string `json:"expectedValue"`
				Rule        string `json:"ruleName"`
			} `json:"data"`
			Vuln struct {
				CWE any    `json:"cweId"`
				CVE string `json:"cveName"`
			} `json:"vulnerabilityDetails"`
		} `json:"results"`
	}
	if err := json.Unmarshal(t, &doc); err != nil {
		return nil, nil, notValid("Checkmarx", err)
	}
	var out []Input
	for _, r := range doc.Results {
		in := Input{}
		in.Source, in.Label, in.Severity, in.Description = "Checkmarx", core.LabelLead, sevOf(r.Severity, core.SevMedium), plain(r.Description)
		in.FirstSeen, in.CWE = when(r.Found), cweAny(r.Vuln.CWE)
		in.Kind, in.RuleID, in.Title = "code", r.Data.Query, words(r.Data.Query)
		file := r.Data.File
		if file == "" {
			file = r.Data.FileOther
		}
		file = strings.TrimPrefix(file, "/")
		switch strings.ToLower(r.Type) {
		case "sca", "sca-container", "containers":
			in.Kind = "deps"
			in.RuleID, in.Aliases = advisory(r.ID, r.Vuln.CVE)
			name, ver := cxPackage(r.Data.Package)
			in.Title = name + ": " + in.RuleID
			in.Location = core.Location{File: file, Snippet: pkgAt(name, ver)}
			in.Remediation = upgrade(name, r.Data.Recommended)
		case "kics", "iac", "infrastructure":
			in.Kind, in.Location = "config", core.Location{File: file, StartLine: r.Data.Line, EndLine: r.Data.Line}
			in.Remediation = r.Data.Expected
		case "sscs-secret-detection":
			in.Kind, in.CWE, in.RuleID, in.Title = "secrets", "CWE-798", r.Data.Rule, "Key in the code: "+words(r.Data.Rule)
			in.Location = core.Location{File: file, StartLine: r.Data.Line, EndLine: r.Data.Line}
		default:
			if n := len(r.Data.Nodes); n > 0 {
				first := r.Data.Nodes[0]
				in.Location = core.Location{File: strings.TrimPrefix(first.File, "/"), StartLine: first.Line, EndLine: first.Line}
				if n > 1 {
					for _, x := range r.Data.Nodes {
						in.DataFlow = append(in.DataFlow, strings.TrimPrefix(x.File, "/")+":"+strconv.Itoa(x.Line))
					}
				}
			}
		}
		if in.RuleID == "" {
			in.RuleID = r.ID
		}
		if in.Title == "" {
			in.Title = in.RuleID
		}
		in.Status = cxState(r.State)
		if strings.EqualFold(r.Status, "FIXED") {
			in.Status = core.StatusFixed
		}
		out = append(out, in)
	}
	return out, nil, nil
}

type cxOneNode struct {
	File string `json:"fileName"`
	Line int    `json:"line"`
}

func cxState(s string) core.FindingStatus {
	if k := strings.ToLower(strings.ReplaceAll(s, "_", " ")); k == "not exploitable" || k == "1" {
		return core.StatusNotReproduced
	}
	return core.StatusOpen // "proposed" and "urgent" still wait for a person
}

func cxPackage(id string) (name, version string) { // Npm-lodash-4.17.20
	p := strings.SplitN(id, "-", 2)
	if len(p) < 2 {
		return id, ""
	}
	if i := strings.LastIndex(p[1], "-"); i > 0 {
		return p[1][:i], p[1][i+1:]
	}
	return p[1], ""
}

func words(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "_", " ")) }

func cweAny(v any) string {
	switch v := v.(type) {
	case float64:
		if v > 0 {
			return "CWE-" + strconv.Itoa(int(v))
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return "CWE-" + strconv.Itoa(n)
		}
		return NormalizeCWE(v)
	}
	return ""
}

func decodeXML(tool string, b []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		if c := strings.ToLower(charset); c == "utf-8" || c == "us-ascii" || c == "ascii" {
			return in, nil
		}
		if c := strings.ToLower(charset); c == "iso-8859-1" || c == "windows-1252" || c == "latin1" {
			raw, err := io.ReadAll(in)
			r := make([]rune, len(raw))
			for i, x := range raw {
				r[i] = rune(x)
			}
			return strings.NewReader(string(r)), err
		}
		return nil, fmt.Errorf("the text encoding %s is not supported; save the file as UTF-8", charset)
	}
	d.Entity = xml.HTMLEntity
	if err := d.Decode(v); err != nil {
		return notValid(tool, err)
	}
	return nil
}

func parseCheckmarxXML(b []byte) ([]Input, []string, error) {
	var doc struct {
		Queries []struct {
			ID      string `xml:"id,attr"`
			Name    string `xml:"name,attr"`
			CWE     string `xml:"cweId,attr"`
			Results []struct {
				File     string `xml:"FileName,attr"`
				Line     int    `xml:"Line,attr"`
				Severity string `xml:"Severity,attr"`
				State    string `xml:"state,attr"`
				Hidden   string `xml:"FalsePositive,attr"`
				Link     string `xml:"DeepLink,attr"`
				Found    string `xml:"DetectionDate,attr"`
				Path     struct {
					Nodes []struct {
						File string `xml:"FileName"`
						Line int    `xml:"Line"`
						Code string `xml:"Snippet>Line>Code"`
					} `xml:"PathNode"`
				} `xml:"Path"`
			} `xml:"Result"`
		} `xml:"Query"`
	}
	if err := decodeXML("Checkmarx", b, &doc); err != nil {
		return nil, nil, err
	}
	var out []Input
	for _, q := range doc.Queries {
		for _, r := range q.Results {
			in := Input{}
			in.Kind, in.Source, in.Label = "code", "Checkmarx", core.LabelLead
			in.RuleID, in.Title, in.CWE = q.Name, words(q.Name), cweAny(q.CWE)
			in.Severity, in.FirstSeen = sevOf(r.Severity, core.SevMedium), when(r.Found)
			in.Location = core.Location{File: strings.ReplaceAll(r.File, `\`, "/"), StartLine: r.Line, EndLine: r.Line}
			if r.Link != "" {
				in.References = []string{r.Link}
			}
			if n := r.Path.Nodes; len(n) > 0 {
				in.Location.Snippet = strings.TrimSpace(n[0].Code)
				if len(n) > 1 {
					for _, x := range n {
						in.DataFlow = append(in.DataFlow, strings.ReplaceAll(x.File, `\`, "/")+":"+strconv.Itoa(x.Line))
					}
				}
			}
			in.Status = cxState(r.State)
			if strings.EqualFold(r.Hidden, "true") {
				in.Status = core.StatusNotReproduced
			}
			out = append(out, in)
		}
	}
	return out, nil, nil
}

// ---------------------------------------------------------------- Veracode

func veracodeSeverity(n int) core.Severity {
	switch {
	case n >= 5:
		return core.SevCritical
	case n == 4:
		return core.SevHigh
	case n == 3:
		return core.SevMedium
	case n >= 1:
		return core.SevLow
	}
	return core.SevInfo
}

func parseVeracode(b []byte) ([]Input, []string, error) {
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '<' {
		var doc struct {
			Severities []struct {
				Categories []struct {
					Name string `xml:"categoryname,attr"`
					Fix  []struct {
						Text string `xml:"text,attr"`
					} `xml:"recommendations>para"`
					CWEs []struct {
						ID     string `xml:"cweid,attr"`
						Name   string `xml:"cwename,attr"`
						Static []struct {
							Severity int    `xml:"severity,attr"`
							Text     string `xml:"description,attr"`
							File     string `xml:"sourcefile,attr"`
							Path     string `xml:"sourcefilepath,attr"`
							Line     int    `xml:"line,attr"`
							Status   string `xml:"remediation_status,attr"`
							First    string `xml:"date_first_occurrence,attr"`
							Issue    string `xml:"issueid,attr"`
						} `xml:"staticflaws>flaw"`
						Dynamic []struct {
							Severity int    `xml:"severity,attr"`
							Text     string `xml:"description,attr"`
							URL      string `xml:"url,attr"`
							Param    string `xml:"vuln_parameter,attr"`
							Status   string `xml:"remediation_status,attr"`
							First    string `xml:"date_first_occurrence,attr"`
						} `xml:"dynamicflaws>flaw"`
					} `xml:"cwe"`
				} `xml:"category"`
			} `xml:"severity"`
		}
		if err := decodeXML("Veracode", t, &doc); err != nil {
			return nil, nil, err
		}
		var out []Input
		add := func(name, cwe, text, status, first, fix string, sev int) *Input {
			in := Input{}
			in.Kind, in.Source, in.Label = "code", "Veracode", core.LabelLead
			in.RuleID, in.CWE, in.Title, in.Description, in.Remediation = "veracode-cwe-"+cwe, cweAny(cwe), name, plain(text), fix
			in.Severity, in.FirstSeen = veracodeSeverity(sev), when(first)
			if strings.EqualFold(status, "Fixed") {
				in.Status = core.StatusFixed
			}
			out = append(out, in)
			return &out[len(out)-1]
		}
		for _, s := range doc.Severities {
			for _, c := range s.Categories {
				var fix []string
				for _, p := range c.Fix {
					fix = append(fix, p.Text)
				}
				for _, w := range c.CWEs {
					name := w.Name
					if name == "" {
						name = c.Name
					}
					for _, f := range w.Static {
						in := add(name, w.ID, f.Text, f.Status, f.First, strings.Join(fix, "\n"), f.Severity)
						in.Location = core.Location{File: strings.TrimPrefix(f.Path+f.File, "/"), StartLine: f.Line, EndLine: f.Line}
					}
					for _, f := range w.Dynamic {
						in := add(name, w.ID, f.Text, f.Status, f.First, strings.Join(fix, "\n"), f.Severity)
						in.Kind, in.Context.InternetExposed = "web", true
						in.Location.File, in.Location.Snippet = webPlace(f.URL, f.Param)
					}
				}
			}
		}
		return out, nil, nil
	}
	var doc struct {
		Findings []struct {
			Title    string `json:"title"`
			Type     string `json:"issue_type"`
			TypeID   string `json:"issue_type_id"`
			CWE      any    `json:"cwe_id"`
			Text     string `json:"display_text"`
			Severity int    `json:"severity"`
			Files    struct {
				Source struct {
					File string `json:"file"`
					Line int    `json:"line"`
				} `json:"source_file"`
			} `json:"files"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(t, &doc); err != nil {
		return nil, nil, notValid("Veracode", err)
	}
	var out []Input
	for _, f := range doc.Findings {
		in := Input{}
		in.Kind, in.Source, in.Label = "code", "Veracode", core.LabelLead
		in.RuleID, in.CWE, in.Title, in.Description = f.TypeID, cweAny(f.CWE), f.Type, plain(f.Text)
		if in.Title == "" {
			in.Title = f.Title
		}
		if in.RuleID == "" {
			in.RuleID = "veracode-" + strings.ToLower(in.CWE)
		}
		in.Severity = veracodeSeverity(f.Severity)
		in.Location = core.Location{File: f.Files.Source.File, StartLine: f.Files.Source.Line, EndLine: f.Files.Source.Line}
		out = append(out, in)
	}
	return out, nil, nil
}

// ---------------------------------------------------------------- Socket

func parseSocket(b []byte) ([]Input, []string, error) {
	type alert struct {
		Type     string         `json:"type"`
		Key      string         `json:"key"`
		Severity string         `json:"severity"`
		Category string         `json:"category"`
		File     string         `json:"file"`
		Start    int            `json:"start"`
		Props    map[string]any `json:"props"`
		// The command line tool names the package on each issue.
		PkgName   string `json:"pkgName"`
		PkgVer    string `json:"pkgVersion"`
		Value     any    `json:"value"`
		Manifests any    `json:"manifestFiles"`
	}
	type pkg struct {
		Name      string  `json:"name"`
		Namespace string  `json:"namespace"`
		Version   string  `json:"version"`
		Alerts    []alert `json:"alerts"`
		Issues    []alert `json:"issues"`
		Manifests []struct {
			File string `json:"file"`
		} `json:"manifestFiles"`
	}
	ps, err := oneOrMany[pkg](b)
	if err != nil {
		// One package on each line.
		ps = nil
		for _, l := range bytes.Split(b, []byte("\n")) {
			if l = bytes.TrimSpace(l); len(l) == 0 {
				continue
			}
			var p pkg
			if e := json.Unmarshal(l, &p); e != nil {
				return nil, nil, notValid("Socket", err)
			}
			ps = append(ps, p)
		}
	}
	var out []Input
	for _, p := range ps {
		name := strings.Trim(p.Namespace+"/"+p.Name, "/")
		file := "package.json"
		if len(p.Manifests) > 0 {
			file = p.Manifests[0].File
		}
		for _, a := range append(p.Alerts, p.Issues...) {
			n, v := name, p.Version
			if a.PkgName != "" {
				n, v = a.PkgName, a.PkgVer
			}
			in := Input{}
			in.Kind, in.Source, in.Label = "deps", "Socket", core.LabelLead
			title := propString(a.Props, "title")
			in.RuleID, in.Aliases = advisory("socket-"+a.Type, propString(a.Props, "ghsaId"), propString(a.Props, "cveId"))
			if title == "" {
				title = splitCamel(a.Type)
			}
			in.Title = n + ": " + title
			in.Description = propString(a.Props, "note")
			if in.Description == "" {
				in.Description = propString(a.Props, "description")
			}
			if s := propString(a.Props, "cwes"); s != "" {
				in.CWE = NormalizeCWE(s)
			}
			in.Severity = sevOf(strings.Replace(a.Severity, "middle", "medium", 1), core.SevMedium)
			in.Remediation = upgrade(n, propString(a.Props, "firstPatchedVersionIdentifier"))
			in.Location = core.Location{File: file, Snippet: pkgAt(n, v)}
			out = append(out, in)
		}
	}
	return out, nil, nil
}

func splitCamel(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte(' ')
			r += 'a' - 'A'
		} else if i == 0 && r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---------------------------------------------------------------- Burp Suite

func parseBurp(b []byte) ([]Input, []string, error) {
	var doc struct {
		Exported string `xml:"exportTime,attr"`
		Issues   []struct {
			Type       string `xml:"type"`
			Name       string `xml:"name"`
			Host       string `xml:"host"`
			Path       string `xml:"path"`
			Location   string `xml:"location"`
			Severity   string `xml:"severity"`
			Confidence string `xml:"confidence"`
			Background string `xml:"issueBackground"`
			Fix        string `xml:"remediationBackground"`
			FixDetail  string `xml:"remediationDetail"`
			Detail     string `xml:"issueDetail"`
			References string `xml:"references"`
			Classes    string `xml:"vulnerabilityClassifications"`
		} `xml:"issue"`
	}
	if err := decodeXML("Burp Suite", b, &doc); err != nil {
		return nil, nil, err
	}
	var out []Input
	for _, i := range doc.Issues {
		in := Input{}
		in.Kind, in.Source, in.Label, in.RuleID = "web", "Burp Suite", core.LabelLead, "burp-"+i.Type
		in.Title, in.Severity = i.Name, sevOf(i.Severity, core.SevInfo)
		if strings.EqualFold(i.Severity, "False positive") {
			in.Severity, in.Status = core.SevInfo, core.StatusNotReproduced
		}
		in.Description = strings.TrimSpace(plain(i.Detail) + "\n\n" + plain(i.Background))
		in.Remediation = strings.TrimSpace(plain(i.FixDetail) + "\n\n" + plain(i.Fix))
		in.CWE = NormalizeCWE(i.Classes)
		in.References = hrefs(i.References)
		switch strings.ToLower(i.Confidence) {
		case "certain":
			in.Confidence = 0.9
		case "firm":
			in.Confidence = 0.6
		case "tentative":
			in.Confidence = 0.3
		}
		param := ""
		if m := burpParam.FindStringSubmatch(i.Location); m != nil {
			param = m[1]
		}
		in.Location.File, in.Location.Snippet = webPlace(strings.TrimRight(i.Host, "/")+i.Path, param)
		in.Context.InternetExposed = publicHost(in.Location.File)
		in.FirstSeen = when(strings.Join(dropZone(strings.Fields(doc.Exported)), " "))
		out = append(out, in)
	}
	return out, nil, nil
}

// "/search [q parameter]", "/a [q request parameter]"
var burpParam = regexp.MustCompile(`\[(.+?) (?:[a-zA-Z]+ )?(?:parameter|cookie|header)\]`)

func dropZone(f []string) []string { return f }

var hrefRe = regexp.MustCompile(`href="(https?://[^"\s]+)"`)

func hrefs(s string) []string {
	var out []string
	for _, m := range hrefRe.FindAllStringSubmatch(s, 20) {
		out = append(out, m[1])
	}
	return out
}

// publicHost: an address people outside can open. Local and private ones
// say nothing about the internet.
func publicHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(u.Scheme, "http") {
		return false
	}
	h := u.Hostname()
	if h == "" || h == "localhost" || !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".test") {
		return false
	}
	for _, p := range []string{"127.", "10.", "192.168.", "169.254."} {
		if strings.HasPrefix(h, p) {
			return false
		}
	}
	if strings.HasPrefix(h, "172.") {
		n, _ := strconv.Atoi(strings.Split(h, ".")[1])
		return n < 16 || n > 31
	}
	return true
}

// ---------------------------------------------------------------- ZAP

type zapAlert struct {
	Plugin     string `json:"pluginid" xml:"pluginid"`
	Ref        string `json:"alertRef" xml:"alertRef"`
	Name       string `json:"alert" xml:"alert"`
	NameOther  string `json:"name" xml:"name"`
	Risk       string `json:"riskcode" xml:"riskcode"`
	Confidence string `json:"confidence" xml:"confidence"`
	Desc       string `json:"desc" xml:"desc"`
	Solution   string `json:"solution" xml:"solution"`
	Reference  string `json:"reference" xml:"reference"`
	CWE        string `json:"cweid" xml:"cweid"`
	Instances  []struct {
		URI    string `json:"uri" xml:"uri"`
		Method string `json:"method" xml:"method"`
		Param  string `json:"param" xml:"param"`
	} `json:"instances" xml:"instances>instance"`
}

func parseZAP(b []byte) ([]Input, []string, error) {
	t := bytes.TrimSpace(b)
	var alerts []zapAlert
	var at string
	if len(t) > 0 && t[0] == '<' {
		var doc struct {
			Generated string `xml:"generated,attr"`
			Sites     []struct {
				Alerts []zapAlert `xml:"alerts>alertitem"`
			} `xml:"site"`
		}
		if err := decodeXML("ZAP", t, &doc); err != nil {
			return nil, nil, err
		}
		for _, s := range doc.Sites {
			alerts = append(alerts, s.Alerts...)
		}
		at = doc.Generated
	} else {
		var doc struct {
			Generated string `json:"@generated"`
			Sites     []struct {
				Alerts []zapAlert `json:"alerts"`
			} `json:"site"`
		}
		if err := json.Unmarshal(t, &doc); err != nil {
			return nil, nil, notValid("ZAP", err)
		}
		for _, s := range doc.Sites {
			alerts = append(alerts, s.Alerts...)
		}
		at = doc.Generated
	}
	var out []Input
	seen := map[string]bool{}
	for _, a := range alerts {
		sev := map[string]core.Severity{"3": core.SevHigh, "2": core.SevMedium, "1": core.SevLow, "0": core.SevInfo}[a.Risk]
		if sev == "" {
			sev = core.SevMedium
		}
		name := a.Name
		if name == "" {
			name = a.NameOther
		}
		for _, i := range a.Instances {
			in := Input{}
			in.Kind, in.Source, in.Label, in.RuleID = "web", "ZAP", core.LabelLead, "zap-"+a.Plugin
			in.Title, in.Severity, in.CWE = name, sev, cweAny(a.CWE)
			in.Description, in.Remediation = plain(a.Desc), plain(a.Solution)
			for _, r := range strings.Fields(plain(a.Reference)) {
				if strings.HasPrefix(r, "http") {
					in.References = append(in.References, r)
				}
			}
			switch a.Confidence {
			case "3", "4":
				in.Confidence = 0.8
			case "2":
				in.Confidence = 0.6
			case "1":
				in.Confidence = 0.3
			case "0": // ZAP's own word for "a person said it is wrong"
				in.Status = core.StatusNotReproduced
			}
			in.Location.File, in.Location.Snippet = webPlace(i.URI, i.Param)
			in.Context.InternetExposed = publicHost(in.Location.File)
			in.FirstSeen = when(at)
			if k := in.RuleID + "\x00" + in.Location.File + "\x00" + in.Location.Snippet; !seen[k] {
				seen[k] = true
				out = append(out, in)
			}
		}
	}
	return out, nil, nil
}
