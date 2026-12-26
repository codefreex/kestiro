// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// SourceKind classifies where intelligence comes from. Only public sources
// and the customer's own telemetry are allowed (17 section 8).
type SourceKind string

const (
	KindPublicAdvisoryDB  SourceKind = "public_advisory_database"
	KindPublicExploitList SourceKind = "public_exploited_list"
	KindPublicScore       SourceKind = "public_score"
	KindPublicVulnDB      SourceKind = "public_vulnerability_database"
	KindOwnTelemetry      SourceKind = "own_telemetry"
	// KindPublicIncidentList is a public list of companies that were broken
	// into. It holds no data of the victims.
	KindPublicIncidentList SourceKind = "public_incident_list"
)

// allowedKinds is the closed list of source kinds Kestiro accepts. Paid
// exploit brokers, stolen data, and intrusion into systems the customer does
// not own can never be added: there is no kind for them.
var allowedKinds = map[SourceKind]bool{
	KindPublicAdvisoryDB:   true,
	KindPublicExploitList:  true,
	KindPublicScore:        true,
	KindPublicVulnDB:       true,
	KindOwnTelemetry:       true,
	KindPublicIncidentList: true,
}

// forbiddenWords catch attempts to describe a disallowed source with an
// allowed kind.
var forbiddenWords = []string{"exploit broker", "buy exploit", "purchased exploit", "paid exploit", "zero-day market",
	"0day market", "stolen", "leaked database", "breach dump", "unauthorized", "intrusion", "dark web market"}

// Source describes one intelligence feed. Every source appears on the data
// flow page (DataFlow) with what leaves the machine when it is used.
type Source struct {
	Name     string     `json:"name"`
	Title    string     `json:"title"`
	Kind     SourceKind `json:"kind"`
	Tier     string     `json:"tier"` // A confirmed, B leading indicator, C own telemetry
	URL      string     `json:"url"`
	Sends    string     `json:"sends"`    // what Kestiro sends to the source
	Receives string     `json:"receives"` // what comes back
	Default  bool       `json:"enabled_by_default"`
}

// ValidateSource refuses sources Kestiro must never use.
func ValidateSource(s Source) error {
	if strings.TrimSpace(s.Name) == "" || strings.ContainsAny(s.Name, " /\\") {
		return fmt.Errorf("a source needs a short name without spaces")
	}
	if !allowedKinds[s.Kind] {
		return fmt.Errorf("source %q has kind %q, which is not allowed: only public advisory, vulnerability, exploited-list and score sources, or your own telemetry, may be used", s.Name, s.Kind)
	}
	text := strings.ToLower(s.Title + " " + s.URL + " " + s.Sends + " " + s.Receives)
	for _, w := range forbiddenWords {
		if strings.Contains(text, w) {
			return fmt.Errorf("source %q looks like a paid-exploit, stolen-data or intrusion source (%q); these are never allowed", s.Name, w)
		}
	}
	if s.Kind != KindOwnTelemetry && !strings.HasPrefix(s.URL, "https://") {
		return fmt.Errorf("source %q must be reached over HTTPS", s.Name)
	}
	if strings.TrimSpace(s.Sends) == "" {
		return fmt.Errorf("source %q must say what Kestiro sends to it", s.Name)
	}
	return nil
}

var (
	srcMu   sync.RWMutex
	sources = map[string]Source{}
)

// RegisterSource adds a source after validation. Built-in sources register
// in init(); a later module (for example own telemetry) may add more.
func RegisterSource(s Source) error {
	if err := ValidateSource(s); err != nil {
		return err
	}
	srcMu.Lock()
	defer srcMu.Unlock()
	if _, dup := sources[s.Name]; dup {
		return fmt.Errorf("source %q is already registered", s.Name)
	}
	sources[s.Name] = s
	return nil
}

// Sources lists every registered source in name order.
func Sources() []Source {
	srcMu.RLock()
	defer srcMu.RUnlock()
	out := make([]Source, 0, len(sources))
	for _, s := range sources {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SourceByName returns a registered source.
func SourceByName(name string) (Source, bool) {
	srcMu.RLock()
	defer srcMu.RUnlock()
	s, ok := sources[name]
	return s, ok
}

// Built-in source names.
const (
	SourceOSV  = "osv"
	SourceGHSA = "github"
	SourceNVD  = "nvd"
	SourceKEV  = "cisa-kev"
	SourceEPSS = "epss"
)

func init() {
	for _, s := range []Source{
		{Name: SourceOSV, Title: "OSV.dev open source vulnerability database", Kind: KindPublicAdvisoryDB, Tier: "A",
			URL: "https://api.osv.dev", Sends: "Package names, ecosystems and versions from your lockfiles",
			Receives: "Advisories that affect those packages", Default: true},
		{Name: SourceGHSA, Title: "GitHub Advisory Database", Kind: KindPublicAdvisoryDB, Tier: "A",
			URL: "https://api.github.com/advisories", Sends: "Package names and versions from your lockfiles; your GitHub token only if GITHUB_TOKEN is set",
			Receives: "Reviewed GitHub security advisories", Default: true},
		{Name: SourceNVD, Title: "NIST National Vulnerability Database", Kind: KindPublicVulnDB, Tier: "A",
			URL: "https://services.nvd.nist.gov/rest/json/cves/2.0", Sends: "Nothing when imported from a file; CVE identifiers when fetched",
			Receives: "CVE records with scores and weakness types", Default: true},
		{Name: SourceKEV, Title: "CISA Known Exploited Vulnerabilities catalogue", Kind: KindPublicExploitList, Tier: "A",
			URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", Sends: "Nothing but the download request",
			Receives: "The list of vulnerabilities known to be exploited in the wild", Default: true},
		{Name: SourceEPSS, Title: "FIRST Exploit Prediction Scoring System", Kind: KindPublicScore, Tier: "A",
			URL: "https://api.first.org/data/v1/epss", Sends: "CVE identifiers of advisories that match your dependencies",
			Receives: "The chance each CVE is exploited in the next 30 days", Default: true},
	} {
		if err := RegisterSource(s); err != nil {
			panic(err)
		}
	}
}

// DataFlow renders the data-flow page: every source, its kind, what Kestiro
// sends and receives. The list is generated from the same registry the
// engine uses, so the page and the code cannot drift apart.
func DataFlow(enabled map[string]bool) string {
	var b strings.Builder
	b.WriteString("# Where threat information comes from\n\n")
	b.WriteString("Kestiro uses only public sources and your own systems. It never buys exploits, never uses stolen data and never scans systems you do not own.\n\n")
	b.WriteString("| Source | Kind | On | Kestiro sends | Kestiro receives |\n| --- | --- | --- | --- | --- |\n")
	for _, s := range Sources() {
		on := "yes"
		if enabled != nil && !enabled[s.Name] {
			on = "no"
		}
		fmt.Fprintf(&b, "| %s (%s) | %s | %s | %s | %s |\n", s.Title, s.URL, KindLabel(s.Kind), on, s.Sends, s.Receives)
	}
	b.WriteString("\nTurn a source off with `kestiro coverage intel sources disable <name>`.\n")
	return b.String()
}

// KindLabel is the customer-facing name of a source kind.
func KindLabel(k SourceKind) string {
	switch k {
	case KindPublicAdvisoryDB:
		return "Public advisory database"
	case KindPublicExploitList:
		return "Public list of exploited flaws"
	case KindPublicScore:
		return "Public exploit likelihood score"
	case KindPublicVulnDB:
		return "Public vulnerability database"
	case KindOwnTelemetry:
		return "Your own systems"
	case KindPublicIncidentList:
		return "Public list of break-ins"
	}
	return string(k)
}
