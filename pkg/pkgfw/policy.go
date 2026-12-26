// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package pkgfw is the package firewall (MON-013): a registry proxy for npm,
// PyPI, Go, Maven, crates.io and Packagist that refuses releases listed as
// malicious (OSV MAL- reports, or the built-in list) and releases younger
// than a set age, before they reach a developer machine or a CI runner. It
// also checks single packages and lockfiles, and watches project
// dependencies for new advisories (MON-010).
package pkgfw

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("pkgfw", 1, `
CREATE TABLE pkgfw_decisions(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	at         TEXT NOT NULL,
	ecosystem  TEXT NOT NULL,
	name       TEXT NOT NULL,
	version    TEXT NOT NULL DEFAULT '',
	verdict    TEXT NOT NULL,
	reasons    TEXT NOT NULL,
	advisory   TEXT NOT NULL DEFAULT '',
	client_ip  TEXT NOT NULL DEFAULT '',
	source     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX pkgfw_decisions_at ON pkgfw_decisions(at);
`)
}

// Verdict is the outcome for one release.
type Verdict string

const (
	Allow Verdict = "allow"
	Warn  Verdict = "warn"
	Block Verdict = "block"
)

// Label is the customer-facing word.
func (v Verdict) Label() string {
	switch v {
	case Allow:
		return "Allowed"
	case Warn:
		return "Allowed with a warning"
	case Block:
		return "Blocked"
	}
	return string(v)
}

// Reason codes.
const (
	ReasonMalicious     = "malicious"
	ReasonTooNew        = "too_new"
	ReasonInstallScript = "install_script"
	ReasonLookAlike     = "look_alike"
	ReasonNotFound      = "not_found"
	ReasonUnknownAge    = "unknown_age"
	ReasonAllowListed   = "allow_listed"
)

// Reason explains a verdict.
type Reason struct {
	Code     string `json:"code"`
	Text     string `json:"text"`
	Advisory string `json:"advisory,omitempty"`
	URL      string `json:"url,omitempty"`
	Blocks   bool   `json:"blocks"`
}

// Package is one release to judge.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	// Metadata from the registry, when known.
	PublishedAt      *time.Time `json:"published_at,omitempty"`
	HasInstallScript bool       `json:"has_install_script,omitempty"`
	// Missing is true when the registry has no such package.
	Missing bool `json:"missing,omitempty"`
}

// String is eco:name@version.
func (p Package) String() string {
	sep := "@"
	if p.Ecosystem == PyPI {
		sep = "=="
	}
	s := strings.ToLower(p.Ecosystem) + ":" + p.Name
	if p.Version != "" {
		s += sep + p.Version
	}
	return s
}

// Decision is the verdict for one release with its reasons.
type Decision struct {
	Package
	Verdict Verdict  `json:"verdict"`
	Reasons []Reason `json:"reasons,omitempty"`
}

// Summary is a one-line explanation for people (and for install errors).
func (d Decision) Summary() string {
	var parts []string
	for _, r := range d.Reasons {
		if d.Verdict == Block && !r.Blocks {
			continue
		}
		parts = append(parts, r.Text)
	}
	if len(parts) == 0 {
		return d.Verdict.Label()
	}
	return strings.Join(parts, "; ")
}

// Policy configures the firewall.
type Policy struct {
	// MinAge refuses releases published more recently than this (0 turns
	// the check off). New releases are where hijacked versions hide.
	MinAge time.Duration `json:"min_age"`
	// BlockInstallScripts refuses npm releases that run code on install,
	// except the names in AllowInstallScripts.
	BlockInstallScripts bool     `json:"block_install_scripts"`
	AllowInstallScripts []string `json:"allow_install_scripts,omitempty"`
	// BlockLookAlikes refuses names that imitate a popular package
	// (otherwise they are allowed with a warning).
	BlockLookAlikes bool `json:"block_look_alikes"`
	// Allow lists name or name@version entries exempt from the age, script
	// and look-alike checks. Malicious releases are refused regardless,
	// unless the exact name@version is listed.
	Allow []string `json:"allow,omitempty"`
	// FailOpen lets a release through when its age cannot be found.
	FailOpen bool `json:"fail_open"`
	// RecordOnly reports what would be refused and lets it through.
	RecordOnly bool `json:"record_only,omitempty"`
}

// DefaultMinAge is the default minimum release age.
const DefaultMinAge = 48 * time.Hour

// DefaultPolicy is the starting policy.
func DefaultPolicy() Policy { return Policy{MinAge: DefaultMinAge, FailOpen: true} }

func (p Policy) allowed(eco, name, version string) (exact, any bool) {
	n := NormalizeName(eco, name)
	for _, a := range p.Allow {
		a = strings.TrimSpace(a)
		if e, rest, ok := strings.Cut(a, ":"); ok {
			if ce, err := ParseEcosystem(e); err == nil {
				if ce != eco {
					continue
				}
				a = rest
			}
		}
		an, av := splitNameVersion(eco, a)
		if NormalizeName(eco, an) != n {
			continue
		}
		if av == "" {
			any = true
		} else if version != "" && SameVersion(eco, av, version) {
			exact, any = true, true
		}
	}
	return exact, any
}

// splitNameVersion splits "name@1.2.3", "@scope/name@1.2.3" or "name==1.2.3".
func splitNameVersion(eco, s string) (string, string) {
	if i := strings.Index(s, "=="); i > 0 {
		return s[:i], s[i+2:]
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// Checker judges releases.
type Checker struct {
	DB     *DB
	Policy Policy
	// Live returns the policy in force. When set it replaces Policy, so the
	// settings can change while the firewall runs.
	Live func() Policy
	Now  func() time.Time
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func ageText(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func (c *Checker) policy() Policy {
	if c.Live != nil {
		return c.Live()
	}
	return c.Policy
}

// Decide judges one release.
func (c *Checker) Decide(p Package) Decision {
	pol := c.policy()
	d := Decision{Package: p, Verdict: Allow}
	exact, anyAllow := pol.allowed(p.Ecosystem, p.Name, p.Version)
	if p.Missing {
		d.Reasons = append(d.Reasons, Reason{Code: ReasonNotFound, Blocks: true,
			Text: fmt.Sprintf("%s does not exist on the registry (it may be a name an AI assistant made up; someone could register it later)", p.Name)})
	}
	if c.DB != nil && !p.Missing {
		for _, o := range c.DB.Malicious(p.Ecosystem, p.Name, p.Version) {
			text := "listed as malicious"
			blocks := !exact
			if p.Version == "" && !o.coversAll(p.Ecosystem, p.Name) {
				text, blocks = "some versions are listed as malicious", false
			}
			if o.Summary != "" {
				text += ": " + o.Summary
			}
			d.Reasons = append(d.Reasons, Reason{Code: ReasonMalicious, Text: text, Advisory: AdvisoryLabel(o.DisplayID()), URL: o.URL(), Blocks: blocks})
		}
	}
	if anyAllow {
		d.Reasons = append(d.Reasons, Reason{Code: ReasonAllowListed, Text: "on your allow list"})
	} else if !p.Missing {
		if pol.MinAge > 0 && p.Version != "" {
			if p.PublishedAt == nil {
				d.Reasons = append(d.Reasons, Reason{Code: ReasonUnknownAge, Blocks: !pol.FailOpen,
					Text: "the release date could not be found"})
			} else if age := c.now().Sub(*p.PublishedAt); age < pol.MinAge {
				d.Reasons = append(d.Reasons, Reason{Code: ReasonTooNew, Blocks: true,
					Text: fmt.Sprintf("released %s ago; releases younger than %s are held back", ageText(age), ageText(pol.MinAge))})
			}
		}
		if p.HasInstallScript && pol.BlockInstallScripts && !containsName(p.Ecosystem, pol.AllowInstallScripts, p.Name) {
			d.Reasons = append(d.Reasons, Reason{Code: ReasonInstallScript, Blocks: true,
				Text: "runs a script when installed"})
		}
		if like := LookAlike(p.Ecosystem, p.Name); like != "" {
			d.Reasons = append(d.Reasons, Reason{Code: ReasonLookAlike, Blocks: pol.BlockLookAlikes,
				Text: fmt.Sprintf("the name looks like the popular package %s", like)})
		}
	}
	for i := range d.Reasons {
		r := &d.Reasons[i]
		if r.Blocks && pol.RecordOnly {
			r.Blocks = false
			r.Text += " (would be refused in block mode)"
		}
		if r.Blocks {
			d.Verdict = Block
			break
		}
		if r.Code != ReasonAllowListed {
			d.Verdict = Warn
		}
	}
	return d
}

func containsName(eco string, list []string, name string) bool {
	n := NormalizeName(eco, name)
	for _, x := range list {
		if NormalizeName(eco, x) == n {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Decision log

// Log records blocked and warned releases in the local database.
type Log struct {
	DB  *sql.DB
	Now func() time.Time
}

// Record stores one decision. Allowed releases are not stored.
func (l *Log) Record(ctx context.Context, d Decision, client, source string) error {
	if l == nil || l.DB == nil || d.Verdict == Allow {
		return nil
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	adv := ""
	var texts []string
	for _, r := range d.Reasons {
		texts = append(texts, r.Code+": "+r.Text)
		if r.Advisory != "" && adv == "" {
			adv = r.Advisory
		}
	}
	_, err := l.DB.ExecContext(ctx, `INSERT INTO pkgfw_decisions(at, ecosystem, name, version, verdict, reasons, advisory, client_ip, source)
		VALUES(?,?,?,?,?,?,?,?,?)`, now().UTC().Format(time.RFC3339Nano), d.Ecosystem, d.Name, d.Version,
		string(d.Verdict), strings.Join(texts, "\n"), adv, client, source)
	if err != nil {
		return fmt.Errorf("record package decision: %w", err)
	}
	return nil
}

// LogEntry is one stored decision.
type LogEntry struct {
	At        time.Time `json:"at"`
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Verdict   Verdict   `json:"verdict"`
	Reasons   string    `json:"reasons"`
	Advisory  string    `json:"advisory,omitempty"`
	ClientIP  string    `json:"client_ip,omitempty"`
	Source    string    `json:"source"`
}

// Recent returns the newest stored decisions.
func (l *Log) Recent(ctx context.Context, limit int) ([]LogEntry, error) {
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	rows, err := l.DB.QueryContext(ctx, `SELECT at, ecosystem, name, version, verdict, reasons, advisory, client_ip, source
		FROM pkgfw_decisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read package decisions: %w", err)
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		var at, v string
		if err := rows.Scan(&at, &e.Ecosystem, &e.Name, &e.Version, &v, &e.Reasons, &e.Advisory, &e.ClientIP, &e.Source); err != nil {
			return nil, err
		}
		e.At, _ = time.Parse(time.RFC3339Nano, at)
		e.Verdict = Verdict(v)
		out = append(out, e)
	}
	return out, rows.Err()
}
