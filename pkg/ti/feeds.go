// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Feed is what one source document contains after parsing.
type Feed struct {
	Source     string     `json:"source"`
	Advisories []Advisory `json:"advisories,omitempty"`
	KEV        []KEV      `json:"kev,omitempty"`
	EPSS       []EPSS     `json:"epss,omitempty"`
}

// maxFeedBytes caps any single feed document (the full KEV catalogue is
// about 2 MB, an EPSS daily CSV about 10 MB uncompressed).
const maxFeedBytes = 256 << 20

// ParseFeed reads a source document. source is one of the built-in source
// names, or "" to detect it from the content. Gzip input is accepted.
func ParseFeed(source string, data []byte) (*Feed, error) {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("read gzip feed: %w", err)
		}
		dec, err := io.ReadAll(io.LimitReader(zr, maxFeedBytes))
		if err != nil {
			return nil, fmt.Errorf("read gzip feed: %w", err)
		}
		data = dec
	}
	if source == "" {
		source = DetectFeed(data)
		if source == "" {
			return nil, fmt.Errorf("could not tell which source this file comes from; name it with --source (osv, github, nvd, cisa-kev or epss)")
		}
	}
	f := &Feed{Source: source}
	var err error
	switch source {
	case SourceOSV:
		f.Advisories, err = parseOSV(data)
	case SourceGHSA:
		f.Advisories, err = parseGHSA(data)
	case SourceNVD:
		f.Advisories, err = parseNVD(data)
	case SourceKEV:
		f.KEV, err = parseKEV(data)
	case SourceEPSS:
		f.EPSS, err = parseEPSS(data)
	default:
		return nil, fmt.Errorf("unknown source %q", source)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// DetectFeed guesses the source of a document from its shape.
func DetectFeed(data []byte) string {
	t := bytes.TrimSpace(data)
	if len(t) == 0 {
		return ""
	}
	if t[0] != '{' && t[0] != '[' {
		if bytes.HasPrefix(t, []byte("#model_version")) || bytes.HasPrefix(t, []byte("cve,epss")) {
			return SourceEPSS
		}
		return ""
	}
	head := string(t[:min(len(t), 4096)])
	switch {
	case strings.Contains(head, `"catalogVersion"`) || strings.Contains(head, `"cveID"`):
		return SourceKEV
	case strings.Contains(head, `"ghsa_id"`):
		return SourceGHSA
	case strings.Contains(head, `"cvssMetricV`) || strings.Contains(head, `"vulnStatus"`) || strings.Contains(head, `"NVD_CVE"`):
		return SourceNVD
	case strings.Contains(head, `"epss"`) && strings.Contains(head, `"percentile"`):
		return SourceEPSS
	case strings.Contains(head, `"affected"`) || strings.Contains(head, `"vulns"`) || strings.Contains(head, `"modified"`):
		return SourceOSV
	}
	return ""
}

var timeLayouts = []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05", "2006-01-02"}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// ---------------------------------------------------------------- OSV

type osvVuln struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string  `json:"type"`
			Events []Event `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func parseOSV(data []byte) ([]Advisory, error) {
	t := bytes.TrimSpace(data)
	var list []osvVuln
	switch {
	case len(t) > 0 && t[0] == '[':
		if err := json.Unmarshal(t, &list); err != nil {
			return nil, fmt.Errorf("read OSV list: %w", err)
		}
	default:
		var wrap struct {
			Vulns []osvVuln `json:"vulns"`
		}
		if err := json.Unmarshal(t, &wrap); err == nil && len(wrap.Vulns) > 0 {
			list = wrap.Vulns
		} else {
			var one osvVuln
			if err := json.Unmarshal(t, &one); err != nil {
				return nil, fmt.Errorf("read OSV record: %w", err)
			}
			if one.ID != "" {
				list = []osvVuln{one}
			}
		}
	}
	out := make([]Advisory, 0, len(list))
	for _, v := range list {
		if v.ID == "" {
			continue
		}
		a := Advisory{
			Summary: v.Summary, Details: v.Details,
			Published: parseTime(v.Published), Modified: parseTime(v.Modified), Withdrawn: parseTime(v.Withdrawn),
			Severity: normSeverity(v.DatabaseSpecific.Severity), CWEs: v.DatabaseSpecific.CWEIDs,
			Sources: []string{SourceOSV},
		}
		ids := []string{canonicalID(v.ID)}
		for _, al := range v.Aliases {
			ids = append(ids, canonicalID(al))
		}
		a.ID = PreferredID(ids)
		a.Aliases = removeString(uniqStrings(ids), a.ID)
		for _, s := range v.Severity {
			if strings.HasPrefix(s.Score, "CVSS:3") {
				if sc, err := CVSS3BaseScore(s.Score); err == nil && sc >= a.CVSSScore {
					a.CVSSVector, a.CVSSScore = s.Score, sc
				}
			} else if strings.HasPrefix(s.Score, "CVSS:4") && a.CVSSVector == "" {
				a.CVSSVector = s.Score
			}
		}
		if a.Severity == "" && a.CVSSScore > 0 {
			a.Severity = string(severityFromScore(a.CVSSScore))
		}
		for _, af := range v.Affected {
			x := Affected{Ecosystem: NormalizeEcosystem(af.Package.Ecosystem), Package: af.Package.Name, Versions: af.Versions}
			for _, r := range af.Ranges {
				x.Ranges = append(x.Ranges, Range{Type: strings.ToUpper(r.Type), Events: r.Events})
			}
			a.Affected = append(a.Affected, x)
		}
		for _, r := range v.References {
			a.References = append(a.References, r.URL)
		}
		out = append(out, a)
	}
	return out, nil
}

// ---------------------------------------------------------------- GitHub

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	HTMLURL     string `json:"html_url"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	References  []json.RawMessage `json:"references"`
	PublishedAt string            `json:"published_at"`
	UpdatedAt   string            `json:"updated_at"`
	WithdrawnAt string            `json:"withdrawn_at"`
	Vulns       []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range        string          `json:"vulnerable_version_range"`
		FirstPatched json.RawMessage `json:"first_patched_version"`
	} `json:"vulnerabilities"`
	CVSS struct {
		Vector string  `json:"vector_string"`
		Score  float64 `json:"score"`
	} `json:"cvss"`
	CWEs []struct {
		ID string `json:"cwe_id"`
	} `json:"cwes"`
}

func rawString(r json.RawMessage) string {
	if len(r) == 0 || string(r) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	var o struct {
		Identifier string `json:"identifier"`
		URL        string `json:"url"`
	}
	if json.Unmarshal(r, &o) == nil {
		if o.Identifier != "" {
			return o.Identifier
		}
		return o.URL
	}
	return ""
}

func parseGHSA(data []byte) ([]Advisory, error) {
	t := bytes.TrimSpace(data)
	var list []ghsaAdvisory
	if len(t) > 0 && t[0] == '{' {
		var one ghsaAdvisory
		if err := json.Unmarshal(t, &one); err != nil {
			return nil, fmt.Errorf("read GitHub advisory: %w", err)
		}
		list = []ghsaAdvisory{one}
	} else if err := json.Unmarshal(t, &list); err != nil {
		return nil, fmt.Errorf("read GitHub advisories: %w", err)
	}
	out := make([]Advisory, 0, len(list))
	for _, g := range list {
		if g.GHSAID == "" {
			continue
		}
		ids := []string{canonicalID(g.GHSAID)}
		if g.CVEID != "" {
			ids = append(ids, canonicalID(g.CVEID))
		}
		for _, id := range g.Identifiers {
			ids = append(ids, canonicalID(id.Value))
		}
		a := Advisory{
			ID: canonicalID(g.GHSAID), Summary: g.Summary, Details: g.Description,
			Severity:  normSeverity(g.Severity),
			Published: parseTime(g.PublishedAt), Modified: parseTime(g.UpdatedAt), Withdrawn: parseTime(g.WithdrawnAt),
			Sources: []string{SourceGHSA},
		}
		a.Aliases = removeString(uniqStrings(ids), a.ID)
		if g.CVSS.Vector != "" {
			a.CVSSVector, a.CVSSScore = g.CVSS.Vector, g.CVSS.Score
			if a.CVSSScore == 0 {
				a.CVSSScore, _ = CVSS3BaseScore(g.CVSS.Vector)
			}
		}
		for _, c := range g.CWEs {
			a.CWEs = append(a.CWEs, c.ID)
		}
		if g.HTMLURL != "" {
			a.References = append(a.References, g.HTMLURL)
		}
		for _, r := range g.References {
			if s := rawString(r); s != "" {
				a.References = append(a.References, s)
			}
		}
		a.References = uniqStrings(a.References)
		for _, v := range g.Vulns {
			eco := NormalizeEcosystem(v.Package.Ecosystem)
			af := Affected{Ecosystem: eco, Package: v.Package.Name}
			if strings.TrimSpace(v.Range) != "" {
				af.Ranges = []Range{{Type: RangeConstraint, Expr: v.Range, Fixed: rawString(v.FirstPatched)}}
			}
			a.Affected = mergeAffected(a.Affected, []Affected{af})
		}
		out = append(out, a)
	}
	return out, nil
}

// ---------------------------------------------------------------- NVD

type nvdDoc struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			VulnStatus   string `json:"vulnStatus"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				CVSSData struct {
					Vector       string  `json:"vectorString"`
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssData"`
				BaseSeverity string `json:"baseSeverity"`
				Type         string `json:"type"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func parseNVD(data []byte) ([]Advisory, error) {
	var d nvdDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("read NVD document: %w", err)
	}
	var out []Advisory
	for _, v := range d.Vulnerabilities {
		c := v.CVE
		if c.ID == "" {
			continue
		}
		a := Advisory{ID: canonicalID(c.ID), Published: parseTime(c.Published), Modified: parseTime(c.LastModified), Sources: []string{SourceNVD}}
		if strings.EqualFold(c.VulnStatus, "Rejected") {
			a.Withdrawn = a.Modified
		}
		for _, ds := range c.Descriptions {
			if ds.Lang == "en" {
				a.Details = ds.Value
				break
			}
		}
		// Prefer the newest CVSS version with a score.
		for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			ms := c.Metrics[key]
			if len(ms) == 0 {
				continue
			}
			m := ms[0]
			for _, x := range ms {
				if x.Type == "Primary" {
					m = x
					break
				}
			}
			a.CVSSVector, a.CVSSScore = m.CVSSData.Vector, m.CVSSData.BaseScore
			sev := m.CVSSData.BaseSeverity
			if sev == "" {
				sev = m.BaseSeverity
			}
			a.Severity = normSeverity(sev)
			if a.Severity == "" {
				a.Severity = string(severityFromScore(a.CVSSScore))
			}
			break
		}
		for _, w := range c.Weaknesses {
			for _, ds := range w.Description {
				if strings.HasPrefix(ds.Value, "CWE-") {
					a.CWEs = append(a.CWEs, ds.Value)
				}
			}
		}
		a.CWEs = uniqStrings(a.CWEs)
		for _, r := range c.References {
			a.References = append(a.References, r.URL)
		}
		a.References = uniqStrings(a.References)
		out = append(out, a)
	}
	return out, nil
}

// ---------------------------------------------------------------- KEV

func parseKEV(data []byte) ([]KEV, error) {
	var d struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			Short      string `json:"shortDescription"`
			Action     string `json:"requiredAction"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
			Notes      string `json:"notes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("read KEV catalogue: %w", err)
	}
	out := make([]KEV, 0, len(d.Vulnerabilities))
	for _, v := range d.Vulnerabilities {
		if !strings.HasPrefix(strings.ToUpper(v.CVE), "CVE-") {
			continue
		}
		out = append(out, KEV{
			CVE: strings.ToUpper(v.CVE), VendorProject: v.Vendor, Product: v.Product, Name: v.Name,
			DateAdded: v.DateAdded, DueDate: v.DueDate, RequiredAction: v.Action, ShortDescription: v.Short,
			KnownRansomware: strings.EqualFold(v.Ransomware, "Known"),
		})
	}
	return out, nil
}

// ---------------------------------------------------------------- EPSS

func parseEPSS(data []byte) ([]EPSS, error) {
	t := bytes.TrimSpace(data)
	if len(t) > 0 && t[0] == '{' {
		var d struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
				Date       string `json:"date"`
			} `json:"data"`
		}
		if err := json.Unmarshal(t, &d); err != nil {
			return nil, fmt.Errorf("read EPSS response: %w", err)
		}
		out := make([]EPSS, 0, len(d.Data))
		for _, x := range d.Data {
			s, err1 := strconv.ParseFloat(x.EPSS, 64)
			p, err2 := strconv.ParseFloat(x.Percentile, 64)
			if err1 != nil || err2 != nil || !strings.HasPrefix(strings.ToUpper(x.CVE), "CVE-") {
				continue
			}
			out = append(out, EPSS{CVE: strings.ToUpper(x.CVE), Score: s, Percentile: p, Date: x.Date})
		}
		return out, nil
	}
	// CSV: "#model_version:...,score_date:2026-12-19T00:00:00+0000", then "cve,epss,percentile".
	var out []EPSS
	date := ""
	sc := bufio.NewScanner(bytes.NewReader(t))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if i := strings.Index(line, "score_date:"); i >= 0 {
				date = strings.TrimSpace(line[i+len("score_date:"):])
				if len(date) >= 10 {
					date = date[:10]
				}
			}
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || strings.EqualFold(f[0], "cve") {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		p, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, EPSS{CVE: strings.ToUpper(f[0]), Score: s, Percentile: p, Date: date})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read EPSS file: %w", err)
	}
	return out, nil
}
