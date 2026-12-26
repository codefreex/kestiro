// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Domain is one of the twelve areas of the coverage map (20 section 2).
type Domain struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Attacks   string `json:"attacks"`
	OwnLayer  string `json:"kestiro_layer"`
	Responses string `json:"example_responses"`
}

// Domains lists the coverage map's areas in order.
var Domains = []Domain{
	{"code", "Code and supply chain", "Vulnerable code, malicious packages, leaked secrets", "Scanning, proof, fixes, package firewall", "Fix pull request, block package, rotate secret"},
	{"cicd", "CI/CD and build", "Poisoned workflows, stolen runner tokens", "Workflow checks, signed builds", "Pin actions, cut token scope, block run"},
	{"apps", "Applications and APIs", "Injection, auth bypass, logic abuse", "Temporary block rules at the edge", "Temporary block rule, rate limit, block client"},
	{"agents", "AI agents and models", "Prompt injection, tool misuse, memory poisoning", "Guard and model tests", "Deny, approve, quarantine, stop agents"},
	{"identity", "Identity", "Phishing, MFA fatigue, token theft, over-privileged accounts", "Identity checks", "Sign out everywhere, suspend account, revoke app access"},
	{"cloud", "Cloud and Kubernetes", "Public buckets, admin keys, privileged pods", "Cloud checks, admission control", "Fix pull request, deny pod, disable key"},
	{"endpoints", "Endpoints and servers", "Malware, shells, miners, ransomware", "Runtime monitoring, hardening", "Isolate host, stop process, snapshot"},
	{"network", "Network and edge", "Command-and-control traffic, data theft, scanning", "Outbound rules from Guard", "Block domain or IP with a time limit"},
	{"data", "Data stores and SaaS", "Mass export, deletion, encryption", "Recovery, data discovery", "Stop session, snapshot, restore"},
	{"email", "Email and domains", "Spoofing, lookalike domains, takeover", "Domain checks", "Email authentication fix, takedown request draft"},
	{"backups", "Backups and recovery", "Backup deletion, ransomware", "Backup checks and restore tests", "Lock snapshot, test restore"},
	{"third_parties", "Third parties", "Vendor breach, exposed vendor integrations", "Supplier watch", "Revoke vendor tokens, cut scopes"},
}

// Control modes declared in the controls file.
const (
	ModeOwned     = "owned"     // a Kestiro layer is active (Guard, Recovery, ...)
	ModeCommanded = "commanded" // a connected vendor control Kestiro can act through
	ModeWatched   = "watched"   // visibility only
)

// Coverage states (20 section 2), customer words from the gap analysis.
const (
	CovProtected  = "protected"
	CovCanAct     = "can_act"
	CovMonitored  = "monitored"
	CovNotCovered = "not_covered"
)

// CoverageText is the customer-facing state.
func CoverageText(s string) string {
	switch s {
	case CovProtected:
		return "Protected"
	case CovCanAct:
		return "Kestiro can act"
	case CovMonitored:
		return "Monitored only"
	}
	return "Not covered"
}

// Control is one declared control.
type Control struct {
	Name       string    `yaml:"name" json:"name"`
	Domain     string    `yaml:"domain" json:"domain"`
	Mode       string    `yaml:"mode" json:"mode"`
	Vendor     string    `yaml:"vendor,omitempty" json:"vendor,omitempty"`
	Healthy    *bool     `yaml:"healthy,omitempty" json:"healthy,omitempty"`
	VerifiedAt time.Time `yaml:"verified_at,omitempty" json:"verified_at,omitzero"`
	Note       string    `yaml:"note,omitempty" json:"note,omitempty"`
}

// CriticalSystem is a system the organization declared critical.
type CriticalSystem struct {
	Name    string   `yaml:"name" json:"name"`
	Domains []string `yaml:"domains" json:"domains"`
}

// ControlsFile is ~/.kestiro/coverage/controls.yaml.
type ControlsFile struct {
	CriticalSystems []CriticalSystem `yaml:"critical_systems" json:"critical_systems"`
	Controls        []Control        `yaml:"controls" json:"controls"`
}

// ParseControls reads and checks a controls file.
func ParseControls(data []byte) (*ControlsFile, error) {
	var f ControlsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read controls file: %w", err)
	}
	for i, c := range f.Controls {
		if strings.TrimSpace(c.Name) == "" {
			return nil, fmt.Errorf("control %d has no name", i+1)
		}
		if _, ok := domainByKey(c.Domain); !ok {
			return nil, fmt.Errorf("control %s: unknown domain %q (use %s)", c.Name, c.Domain, strings.Join(DomainKeys(), ", "))
		}
		switch c.Mode {
		case ModeOwned, ModeCommanded, ModeWatched:
		default:
			return nil, fmt.Errorf("control %s: mode must be owned, commanded or watched", c.Name)
		}
	}
	for _, s := range f.CriticalSystems {
		for _, d := range s.Domains {
			if _, ok := domainByKey(d); !ok {
				return nil, fmt.Errorf("critical system %s: unknown domain %q", s.Name, d)
			}
		}
	}
	return &f, nil
}

// LoadControls reads a controls file; a missing file means nothing is
// declared (every domain shows "Not covered").
func LoadControls(path string) (*ControlsFile, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &ControlsFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseControls(b)
}

// DomainKeys lists the domain keys.
func DomainKeys() []string {
	out := make([]string, len(Domains))
	for i, d := range Domains {
		out[i] = d.Key
	}
	return out
}

func domainByKey(k string) (Domain, bool) {
	for _, d := range Domains {
		if d.Key == k {
			return d, true
		}
	}
	return Domain{}, false
}

// HealthWindow: a commanded control counts only if verified healthy this recently.
const HealthWindow = 24 * time.Hour

// DomainCoverage is one row of the coverage map.
type DomainCoverage struct {
	Domain   Domain    `json:"domain"`
	State    string    `json:"state"`
	Reason   string    `json:"reason"`
	Controls []Control `json:"controls,omitempty"`
}

// CoverageReport is the whole map.
type CoverageReport struct {
	Domains   []DomainCoverage `json:"domains"`
	Counts    map[string]int   `json:"counts"`
	Critical  []CriticalCover  `json:"critical_systems,omitempty"`
	CheckedAt time.Time        `json:"checked_at"`
}

// CriticalCover says whether every domain of a critical system is
// protected or one where Kestiro can act.
type CriticalCover struct {
	Name    string   `json:"name"`
	Covered bool     `json:"covered"`
	Gaps    []string `json:"gaps,omitempty"`
}

// Coverage computes the coverage map from the declared controls. Gaps are
// never hidden: a domain with nothing healthy is "Not covered" with the
// reason.
func Coverage(f *ControlsFile, now time.Time) *CoverageReport {
	rep := &CoverageReport{Counts: map[string]int{}, CheckedAt: now}
	byDomain := map[string][]Control{}
	for _, c := range f.Controls {
		byDomain[c.Domain] = append(byDomain[c.Domain], c)
	}
	state := map[string]string{}
	for _, d := range Domains {
		row := DomainCoverage{Domain: d, Controls: byDomain[d.Key], State: CovNotCovered, Reason: "No control is declared for this area"}
		best := 0
		var stale []string
		for _, c := range byDomain[d.Key] {
			healthy := c.Healthy == nil || *c.Healthy
			fresh := !c.VerifiedAt.IsZero() && now.Sub(c.VerifiedAt) <= HealthWindow
			switch {
			case c.Mode == ModeOwned && healthy && best < 3:
				best, row.State, row.Reason = 3, CovProtected, c.Name+" is active"
			case c.Mode == ModeCommanded && healthy && fresh && best < 2:
				best, row.State, row.Reason = 2, CovCanAct, c.Name+" is connected and was confirmed healthy "+ago(now.Sub(c.VerifiedAt))
			case c.Mode == ModeCommanded && best < 1:
				why := "has not been confirmed healthy in the last 24 hours"
				if !healthy {
					why = "is reporting a problem"
				}
				stale = append(stale, c.Name+" "+why)
				best, row.State, row.Reason = 1, CovMonitored, c.Name+" "+why
			case c.Mode == ModeWatched && best < 1:
				best, row.State, row.Reason = 1, CovMonitored, c.Name+" gives visibility only"
			case c.Mode == ModeOwned && !healthy && best < 1:
				best, row.State, row.Reason = 1, CovMonitored, c.Name+" is reporting a problem"
			}
		}
		if row.State == CovNotCovered && len(byDomain[d.Key]) > 0 {
			row.Reason = "Every declared control here is unhealthy"
		}
		state[d.Key] = row.State
		rep.Counts[row.State]++
		rep.Domains = append(rep.Domains, row)
	}
	for _, s := range f.CriticalSystems {
		cc := CriticalCover{Name: s.Name, Covered: true}
		for _, d := range s.Domains {
			if st := state[d]; st != CovProtected && st != CovCanAct {
				cc.Covered = false
				dd, _ := domainByKey(d)
				cc.Gaps = append(cc.Gaps, dd.Title+": "+CoverageText(st))
			}
		}
		rep.Critical = append(rep.Critical, cc)
	}
	sort.SliceStable(rep.Critical, func(i, j int) bool { return rep.Critical[i].Name < rep.Critical[j].Name })
	return rep
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d/time.Minute))
	}
	return fmt.Sprintf("%d hours ago", int(d/time.Hour))
}

// ExampleControls is written by `kestiro coverage map --init`.
const ExampleControls = `# Controls Kestiro can see or act through. Edit to match your organization.
# mode: owned (a Kestiro layer is active), commanded (a vendor control Kestiro
# can act through), watched (visibility only).
critical_systems:
  - name: payments-db
    domains: [data, backups, identity]
controls:
  - name: Kestiro Guard
    domain: agents
    mode: owned
  - name: Cloudflare WAF
    domain: apps
    mode: commanded
    vendor: cloudflare
    healthy: true
    verified_at: 2026-01-01T00:00:00Z
  - name: Okta
    domain: identity
    mode: watched
    vendor: okta
`
