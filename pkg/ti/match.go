// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// Reach says whether a dependency is used by the project's own code.
type Reach string

const (
	ReachImported    Reach = "imported"
	ReachNotImported Reach = "not_imported"
	ReachUnknown     Reach = "unknown"
)

// Exposure is what the user declared about the project.
type Exposure struct {
	InternetExposed   bool `json:"internet_exposed"`
	HandlesMoneyOrPII bool `json:"handles_money_or_personal_data"`
}

// Factor is one explained part of an exposure score.
type Factor struct {
	Name   string  `json:"name"`
	Effect float64 `json:"effect"` // points added (or multiplier applied, see Kind)
	Kind   string  `json:"kind"`   // "add" or "multiply"
	Detail string  `json:"detail"`
}

// Match is one advisory that affects one dependency.
type Match struct {
	Advisory     Advisory      `json:"advisory"`
	Component    Component     `json:"component"`
	FixedVersion string        `json:"fixed_version,omitempty"`
	Reach        Reach         `json:"reach"`
	Score        float64       `json:"exposure_score"`
	Factors      []Factor      `json:"factors"`
	Severity     core.Severity `json:"severity"`
	Priority     string        `json:"priority"` // P0..P3
	Upgrade      string        `json:"upgrade,omitempty"`
	// upgradeTo has the fixes of every advisory that affects the component.
	upgradeTo string
}

// MatchOptions tune matching.
type MatchOptions struct {
	Exposure Exposure
	// Reach returns how a component is used; nil means unknown for all.
	Reach func(Component) Reach
	// IncludeDev also matches development-only dependencies.
	IncludeDev bool
}

// Match finds every stored advisory that affects the components and
// returns the matches ranked by exposure score, highest first (TI-002,
// TI-003).
func (d *DB) Match(ctx context.Context, comps []Component, o MatchOptions) ([]Match, error) {
	var out []Match
	cache := map[string][]Advisory{}
	for _, c := range comps {
		if c.Dev && !o.IncludeDev {
			continue
		}
		key := c.Ecosystem + "\x00" + NormalizePackage(c.Ecosystem, c.Name)
		advs, ok := cache[key]
		if !ok {
			var err error
			advs, err = d.ForPackage(ctx, c.Ecosystem, c.Name)
			if err != nil {
				return nil, err
			}
			cache[key] = advs
		}
		to := upgradeTo(c, advs)
		for _, a := range advs {
			if !a.Withdrawn.IsZero() {
				continue
			}
			hit, fix := a.Affects(c.Ecosystem, c.Name, c.Version)
			if !hit {
				continue
			}
			reach := ReachUnknown
			if o.Reach != nil {
				reach = o.Reach(c)
			}
			m := Match{Advisory: a, Component: c, FixedVersion: fix, Reach: reach}
			m.Score, m.Factors = ExposureScore(a, c, reach, o.Exposure)
			m.Severity = a.SeverityOf()
			if a.KEV != nil {
				m.Severity = core.SevCritical
			}
			m.Priority = priorityOf(m)
			if fix != "" {
				m.upgradeTo = to
			}
			m.Upgrade = UpgradeCommand(c, m.upgradeTo)
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Advisory.ID != out[j].Advisory.ID {
			return out[i].Advisory.ID < out[j].Advisory.ID
		}
		return out[i].Component.Name < out[j].Component.Name
	})
	return out, nil
}

// upgradeTo is the lowest version of c with the fixes of all the advisories
// that affect it.
func upgradeTo(c Component, advs []Advisory) string {
	var flaws []func(string) string
	for _, a := range advs {
		if a.Withdrawn.IsZero() {
			flaws = append(flaws, func(v string) string {
				_, fix := a.Affects(c.Ecosystem, c.Name, v)
				return fix
			})
		}
	}
	return deps.UpgradeTo(c.Version, func(a, b string) bool { return CompareVersions(c.Ecosystem, a, b) > 0 }, flaws)
}

// ExposureScore combines the advisory's severity with how this project is
// exposed (17 section 3, "Score exposure"). The result is 0..10 and every
// step is listed so a person can check it.
func ExposureScore(a Advisory, c Component, reach Reach, e Exposure) (float64, []Factor) {
	var fs []Factor
	base := a.CVSSScore
	if base <= 0 {
		base = map[core.Severity]float64{core.SevCritical: 9.5, core.SevHigh: 8, core.SevMedium: 5.5, core.SevLow: 3, core.SevInfo: 1}[a.SeverityOf()]
		fs = append(fs, Factor{Name: "Severity", Effect: base, Kind: "add", Detail: "No score was published; based on the " + string(a.SeverityOf()) + " rating"})
	} else {
		fs = append(fs, Factor{Name: "Severity", Effect: base, Kind: "add", Detail: fmt.Sprintf("Published score %.1f", base)})
	}
	score := base
	switch reach {
	case ReachImported:
		fs = append(fs, Factor{Name: "Used by your code", Effect: 1, Kind: "multiply", Detail: "Your code imports this package"})
	case ReachNotImported:
		score *= 0.5
		fs = append(fs, Factor{Name: "Not imported", Effect: 0.5, Kind: "multiply", Detail: "No import of this package was found in your code; it is only pulled in by other packages"})
	default:
		score *= 0.75
		fs = append(fs, Factor{Name: "Use not checked", Effect: 0.75, Kind: "multiply", Detail: "Kestiro could not tell whether your code uses this package"})
	}
	if !c.Direct {
		score *= 0.9
		fs = append(fs, Factor{Name: "Indirect dependency", Effect: 0.9, Kind: "multiply", Detail: "Installed because another package needs it"})
	}
	if e.InternetExposed {
		score += 1.5
		fs = append(fs, Factor{Name: "Reachable from the internet", Effect: 1.5, Kind: "add", Detail: "You said this project is exposed to the internet"})
	}
	if e.HandlesMoneyOrPII {
		score += 1
		fs = append(fs, Factor{Name: "Handles money or personal data", Effect: 1, Kind: "add", Detail: "You said this project handles money or personal data"})
	}
	if a.KEV != nil {
		score += 2.5
		fs = append(fs, Factor{Name: "Exploited in the wild", Effect: 2.5, Kind: "add", Detail: "On the CISA known exploited list since " + a.KEV.DateAdded})
	}
	if a.EPSS != nil && a.EPSS.Score > 0 {
		add := math.Round(a.EPSS.Score*2*100) / 100
		score += add
		fs = append(fs, Factor{Name: "Exploit likelihood", Effect: add, Kind: "add", Detail: fmt.Sprintf("%.1f%% chance of exploitation in the next 30 days (EPSS)", a.EPSS.Score*100)})
	}
	if n := len(a.Sources); n >= 2 {
		score += 0.2
		fs = append(fs, Factor{Name: "Confirmed by several sources", Effect: 0.2, Kind: "add", Detail: strings.Join(a.Sources, ", ")})
	}
	if score > 10 {
		score = 10
	}
	return math.Round(score*10) / 10, fs
}

func priorityOf(m Match) string {
	switch {
	case m.Advisory.KEV != nil:
		return "P0"
	case m.Severity == core.SevCritical || m.Score >= 9:
		return "P1"
	case m.Severity == core.SevHigh || m.Score >= 7:
		return "P2"
	}
	return "P3"
}

// PriorityText is the customer-facing priority.
func PriorityText(p string) string {
	switch p {
	case "P0":
		return "Act now (exploited in the wild)"
	case "P1":
		return "Urgent"
	case "P2":
		return "High"
	}
	return "Normal"
}

// UpgradeCommand drafts the command that moves a dependency to the fixed
// version (TI-006 draft; the fix pipeline turns it into a pull request).
//
// The package name comes from the project's lockfile and the version from
// an advisory feed; neither is trusted. A command is only drafted when both
// are plain package and version tokens, so a crafted name or "fixed"
// version can never turn the suggestion into a different shell command.
func UpgradeCommand(c Component, fixed string) string {
	if fixed == "" {
		return ""
	}
	if !safePkgToken.MatchString(c.Name) || !safeVersionToken.MatchString(fixed) {
		return fmt.Sprintf("upgrade %q to version %q by hand (the name or version has unusual characters, so no command was drafted)", c.Name, fixed)
	}
	switch c.Ecosystem {
	case EcoNPM:
		switch {
		case strings.HasSuffix(c.File, "yarn.lock"):
			return fmt.Sprintf("yarn up %s@%s", c.Name, fixed)
		case strings.HasSuffix(c.File, "pnpm-lock.yaml"):
			return fmt.Sprintf("pnpm update %s@%s", c.Name, fixed)
		}
		if !c.Direct {
			return fmt.Sprintf("npm install %s@%s  (or add an \"overrides\" entry, since it is an indirect dependency)", c.Name, fixed)
		}
		return fmt.Sprintf("npm install %s@%s", c.Name, fixed)
	case EcoPyPI:
		switch {
		case strings.HasSuffix(c.File, "poetry.lock"):
			return fmt.Sprintf("poetry add %s@^%s", c.Name, fixed)
		case strings.HasSuffix(c.File, "uv.lock"):
			return fmt.Sprintf("uv add \"%s>=%s\"", c.Name, fixed)
		case strings.HasSuffix(c.File, "Pipfile.lock"):
			return fmt.Sprintf("pipenv install \"%s>=%s\"", c.Name, fixed)
		}
		return fmt.Sprintf("set %s==%s in %s", c.Name, fixed, c.File)
	case EcoGo:
		v := fixed
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", c.Name, v)
	case EcoCrates:
		return fmt.Sprintf("cargo update -p %s --precise %s", c.Name, fixed)
	case EcoPackagist:
		return fmt.Sprintf("composer require %s:^%s", c.Name, fixed)
	case EcoRubyGems:
		return fmt.Sprintf("bundle update %s --conservative  (to %s or later)", c.Name, fixed)
	case EcoNuGet:
		return fmt.Sprintf("dotnet add package %s --version %s", c.Name, fixed)
	case EcoMaven:
		return fmt.Sprintf("set %s to %s in your build file, then refresh the lockfile", c.Name, fixed)
	}
	return fmt.Sprintf("upgrade %s to %s", c.Name, fixed)
}

var (
	safePkgToken     = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@/._+:~-]{0,213}$`)
	safeVersionToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
)

// FindingInputs turns matches into findings for the finding store. Each
// match is one finding: the advisory ID is the rule, the lockfile line is
// the location. A version match is "likely": nothing was reproduced.
func FindingInputs(ms []Match) []findings.Input {
	out := make([]findings.Input, 0, len(ms))
	for _, m := range ms {
		a := m.Advisory
		title := fmt.Sprintf("%s %s has a known security flaw (%s)", m.Component.Name, m.Component.Version, a.ID)
		if a.Summary != "" {
			title = fmt.Sprintf("%s %s: %s (%s)", m.Component.Name, m.Component.Version, a.Summary, a.ID)
		}
		var desc strings.Builder
		if a.Details != "" {
			desc.WriteString(trimText(a.Details, 1500))
			desc.WriteString("\n\n")
		}
		fmt.Fprintf(&desc, "Affected dependency: %s %s (%s) in %s.\n", m.Component.Name, m.Component.Version, m.Component.Ecosystem, m.Component.File)
		if len(a.Aliases) > 0 {
			fmt.Fprintf(&desc, "Also known as: %s.\n", strings.Join(a.Aliases, ", "))
		}
		if a.KEV != nil {
			fmt.Fprintf(&desc, "Exploited in the wild: on the CISA known exploited list since %s.", a.KEV.DateAdded)
			if a.KEV.KnownRansomware {
				desc.WriteString(" Used in ransomware campaigns.")
			}
			desc.WriteString("\n")
		}
		fmt.Fprintf(&desc, "Exposure score %.1f of 10, priority: %s.\n", m.Score, PriorityText(m.Priority))
		for _, f := range m.Factors {
			fmt.Fprintf(&desc, "- %s: %s\n", f.Name, f.Detail)
		}
		rem := "No fixed version has been published yet. Watch the advisory and consider removing or replacing the package."
		if m.FixedVersion != "" {
			to := m.upgradeTo
			if to == "" {
				to = m.FixedVersion
			}
			rem = fmt.Sprintf("Upgrade %s to %s or later: %s", m.Component.Name, to, m.Upgrade)
			if note := deps.AloneNote(m.FixedVersion, to); note != "" {
				rem += "\n" + strings.TrimSpace(note)
			}
		}
		cwe := ""
		if len(a.CWEs) > 0 {
			cwe = a.CWEs[0]
		}
		in := findings.Input{
			Finding: core.Finding{
				Kind: "deps", RuleID: a.ID, CWE: cwe, Title: title, Description: desc.String(),
				Severity: m.Severity, Label: core.LabelLikely, Confidence: 0.9,
				// name@version makes it the same finding as the one of a scan.
				Location:    core.Location{File: m.Component.File, StartLine: m.Component.Line, Snippet: m.Component.Name + "@" + m.Component.Version},
				Remediation: rem, References: a.References,
			},
			Context: findings.ContextFactors{
				Reachable: m.Reach == ReachImported, InternetExposed: false, HandlesMoneyOrPII: false,
			},
			Source:  "kestiro",
			Aliases: deps.OtherNames(a.ID, a.IDs()),
		}
		for _, f := range m.Factors {
			switch f.Name {
			case "Reachable from the internet":
				in.Context.InternetExposed = true
			case "Handles money or personal data":
				in.Context.HandlesMoneyOrPII = true
			}
		}
		if strings.HasPrefix(a.CVSSVector, "CVSS:4.0/") {
			in.CVSSVector = a.CVSSVector
		}
		out = append(out, in)
	}
	return out
}

func trimText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

// Alert is one early-warning alert: a new or newly dangerous advisory that
// affects a project's dependency.
type Alert struct {
	ID        string    `json:"id"`
	Priority  string    `json:"priority"`
	Project   string    `json:"project"`
	Advisory  string    `json:"advisory"`
	Ecosystem string    `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	Title     string    `json:"title"`
	Reason    string    `json:"reason"`
	SignalAt  time.Time `json:"signal_at"`
	CreatedAt time.Time `json:"created_at"`
	AckedAt   time.Time `json:"acknowledged_at,omitzero"`
}

// RaiseAlerts records one alert per match that is not already alerted at
// the same or a higher priority, and returns the new ones. A match whose
// advisory later lands on the KEV list alerts again as P0 (TI-007).
func (d *DB) RaiseAlerts(ctx context.Context, project string, ms []Match, minPriority string) ([]Alert, error) {
	now := d.now()
	var out []Alert
	for _, m := range ms {
		if prioRank(m.Priority) > prioRank(minPriority) {
			continue
		}
		base := strings.Join([]string{project, m.Advisory.ID, m.Component.Ecosystem, NormalizePackage(m.Component.Ecosystem, m.Component.Name), m.Component.Version}, "|")
		dedupe := base + "|" + m.Priority
		// Already alerted at this or a more urgent priority: a score that
		// drifts down (for example a lower exploit score) is not news.
		var keys []any
		for _, p := range []string{"P0", "P1", "P2", "P3"} {
			if prioRank(p) <= prioRank(m.Priority) {
				keys = append(keys, base+"|"+p)
			}
		}
		var seen int
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ti_alerts WHERE dedupe IN (`+strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")+`)`, keys...).Scan(&seen); err != nil {
			return nil, fmt.Errorf("read alerts: %w", err)
		}
		if seen > 0 {
			continue
		}
		signal := m.Advisory.Modified
		reason := "A published advisory affects this dependency"
		if m.Advisory.KEV != nil {
			reason = "This flaw is being exploited in the wild (CISA known exploited list)"
			for _, cve := range m.Advisory.CVEs() {
				if t, ok := d.KEVSeenAt(ctx, cve); ok {
					signal = t
					break
				}
			}
		}
		if signal.IsZero() {
			signal = now
		}
		a := Alert{ID: core.NewID("alr"), Priority: m.Priority, Project: project, Advisory: m.Advisory.ID,
			Ecosystem: m.Component.Ecosystem, Package: m.Component.Name, Version: m.Component.Version,
			Title: fmt.Sprintf("%s %s is affected by %s", m.Component.Name, m.Component.Version, m.Advisory.ID), Reason: reason,
			SignalAt: signal, CreatedAt: now}
		res, err := d.db.ExecContext(ctx, `INSERT OR IGNORE INTO ti_alerts(id,dedupe,priority,project,advisory,ecosystem,package,version,title,reason,signal_at,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, a.ID, dedupe, a.Priority, a.Project, a.Advisory, a.Ecosystem, a.Package, a.Version, a.Title, a.Reason, fmtTS(a.SignalAt), fmtTS(a.CreatedAt))
		if err != nil {
			return nil, fmt.Errorf("save alert: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out = append(out, a)
		}
	}
	return out, nil
}

func prioRank(p string) int {
	switch p {
	case "P0":
		return 0
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3", "":
		return 3
	}
	return 3
}

// Alerts lists alerts, newest first.
func (d *DB) Alerts(ctx context.Context, project string, includeAcked bool, limit int) ([]Alert, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT id,priority,project,advisory,ecosystem,package,version,title,reason,signal_at,created_at,COALESCE(acked_at,'') FROM ti_alerts WHERE 1=1`
	var args []any
	if project != "" {
		q += ` AND project=?`
		args = append(args, project)
	}
	if !includeAcked {
		q += ` AND acked_at IS NULL`
	}
	q += ` ORDER BY created_at DESC, priority LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("read alerts: %w", err)
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		var sig, cr, ack string
		if err := rows.Scan(&a.ID, &a.Priority, &a.Project, &a.Advisory, &a.Ecosystem, &a.Package, &a.Version, &a.Title, &a.Reason, &sig, &cr, &ack); err != nil {
			return nil, err
		}
		a.SignalAt, a.CreatedAt, a.AckedAt = parseTS(sig), parseTS(cr), parseTS(ack)
		out = append(out, a)
	}
	return out, rows.Err()
}

// AckAlert marks an alert as seen.
func (d *DB) AckAlert(ctx context.Context, id string) error {
	res, err := d.db.ExecContext(ctx, `UPDATE ti_alerts SET acked_at=? WHERE id=? AND acked_at IS NULL`, fmtTS(d.now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return core.Usage("no open alert %s", id)
	}
	return nil
}
