// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// FindingSource is recorded as the source of findings made from live attacks.
const FindingSource = "kestiro-runtime"

// cweFor maps an attack category to the weakness it targets.
func cweFor(c Category) string {
	switch c {
	case CatSQLi:
		return "CWE-89"
	case CatXSS:
		return "CWE-79"
	case CatTraversal:
		return "CWE-22"
	case CatCmdi:
		return "CWE-78"
	case CatSSRF:
		return "CWE-918"
	case CatXXE:
		return "CWE-611"
	case CatSmuggling:
		return "CWE-444"
	}
	return ""
}

// promotable says which events become findings. Bots, rate limits and
// temporary-rule hits (which already have a finding) do not.
func promotable(e Event) bool {
	switch e.Category {
	case CatSQLi, CatXSS, CatTraversal, CatCmdi, CatSSRF, CatXXE, CatSmuggling, CatTripwire, CatHost, CatAbuse:
		return e.Action == ActionBlocked || e.Action == ActionLogged || e.Action == ActionAlert
	}
	return false
}

// Promoter turns detected attacks into findings in the shared finding store
// (MON-005). Each attack on a route becomes one finding (repeats are
// recorded as seen again), labelled Unconfirmed: an attempt shows the route
// is being probed, not that it is vulnerable. The verify step decides that.
type Promoter struct {
	Findings  *findings.Store
	ProjectID string
	// Window suppresses repeat writes for the same rule and route.
	Window time.Duration
	// MaxPerWindow caps how many new findings are made in one window
	// (default 200). Paths are chosen by the attacker, so without a cap a
	// scan over random paths would add one finding per request.
	MaxPerWindow int
	Now          func() time.Time

	mu          sync.Mutex
	seen        map[string]time.Time
	scan        string
	windowStart time.Time
	inWindow    int
	suppressed  int64
}

// maxSeen bounds the memory used to remember recent promotions.
const maxSeen = 10000

// Suppressed returns how many attacks were not recorded as findings because
// the per-window cap was reached (they are still stored as events).
func (p *Promoter) Suppressed() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.suppressed
}

func (p *Promoter) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func eventRoute(e Event) string {
	switch e.Source {
	case SourceProxy, SourceApp, SourceLog:
		host := e.Host
		if host == "" {
			host = "localhost"
		}
		return "http://" + host + e.Path
	}
	return e.Path
}

// Promote records e as a finding. It returns the finding ID (KST-n), or ""
// when the event is not promotable or was promoted recently.
func (p *Promoter) Promote(ctx context.Context, e Event) (string, error) {
	if p.Findings == nil || p.ProjectID == "" || !promotable(e) {
		return "", nil
	}
	route := eventRoute(e)
	key := e.RuleID + "|" + e.Method + "|" + route
	window := p.Window
	if window <= 0 {
		window = 10 * time.Minute
	}
	limit := p.MaxPerWindow
	if limit <= 0 {
		limit = 200
	}
	p.mu.Lock()
	now := p.now()
	if p.seen == nil {
		p.seen = map[string]time.Time{}
	}
	if last, ok := p.seen[key]; ok && now.Sub(last) < window {
		p.mu.Unlock()
		return "", nil
	}
	if now.Sub(p.windowStart) >= window {
		p.windowStart, p.inWindow = now, 0
	}
	if p.inWindow >= limit {
		p.suppressed++
		p.mu.Unlock()
		return "", nil
	}
	if len(p.seen) >= maxSeen {
		for k, t := range p.seen {
			if now.Sub(t) >= window {
				delete(p.seen, k)
			}
		}
		if len(p.seen) >= maxSeen {
			p.seen = map[string]time.Time{}
		}
	}
	p.inWindow++
	p.seen[key] = now
	scanID := p.scan
	p.mu.Unlock()

	if scanID == "" {
		sc, err := p.Findings.StartScan(ctx, p.ProjectID, findings.ScanStart{Kinds: []string{"runtime"}, Source: FindingSource})
		if err != nil {
			return "", err
		}
		scanID = sc.ID
		p.mu.Lock()
		p.scan = scanID
		p.mu.Unlock()
	}
	verb := "recorded"
	switch e.Action {
	case ActionBlocked:
		verb = "blocked"
	case ActionAlert:
		verb = "detected"
	}
	what := e.Category.Label()
	where := strings.TrimSpace(e.Method + " " + e.Path)
	if where == "" {
		where = e.Path
	}
	title := fmt.Sprintf("Live attack: %s attempt on %s", what, where)
	if e.Category == CatTripwire {
		title = e.Title
	}
	if e.Category == CatHost || e.Category == CatAbuse {
		title = e.Title
	}
	desc := fmt.Sprintf("Runtime monitoring %s activity that matched %q", verb, e.Title)
	if e.Location != "" {
		desc += " in the request " + e.Location
		if e.Param != "" {
			desc += " " + e.Param
		}
	}
	if e.ClientIP != "" {
		desc += ", from " + e.ClientIP
	}
	desc += ". This shows the route is being probed; it does not prove the route is vulnerable. Run a verification to confirm before fixing."
	in := findings.Input{
		Finding: core.Finding{
			Kind:        "runtime",
			RuleID:      e.RuleID,
			CWE:         cweFor(e.Category),
			Title:       title,
			Description: desc,
			Severity:    e.Severity,
			Label:       core.LabelLead,
			Confidence:  0.5,
			Location:    core.Location{File: route, Snippet: e.Sample},
			Remediation: "Confirm whether the route is exploitable. If it is, fix the code and, until the fix ships, add a temporary block rule: kestiro runtime rules add --finding <id>.",
			References:  []string{"request " + e.RequestID},
		},
		DataFlow: []string{strings.TrimSpace("request " + e.Location + " " + e.Param), where},
		Context:  findings.ContextFactors{InternetExposed: e.Source == SourceProxy},
		Source:   FindingSource,
	}
	if e.Severity == "" {
		in.Severity = core.SevMedium
	}
	res, err := p.Findings.Ingest(ctx, p.ProjectID, scanID, []findings.Input{in}, findings.IngestOptions{Actor: "runtime monitoring"})
	if err != nil {
		return "", err
	}
	if len(res.IDs) == 0 {
		return "", nil
	}
	return res.IDs[0], nil
}

// Close finishes the scan record that groups promoted findings.
func (p *Promoter) Close(ctx context.Context) error {
	p.mu.Lock()
	id := p.scan
	p.scan = ""
	p.mu.Unlock()
	if id == "" || p.Findings == nil {
		return nil
	}
	_, err := p.Findings.FinishScan(ctx, id, findings.ScanFinish{Status: findings.ScanComplete,
		Note: "findings made from live attacks seen by runtime monitoring"})
	return err
}
