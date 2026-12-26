// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
)

// WatchSource marks the scans a continuous intel run records, so they are
// told apart from a manual `kestiro coverage intel check --save`.
const WatchSource = "kestiro-intel-watch"

// DefaultWatchInterval is how often the continuous runner checks for new
// advisories when the caller sets no interval: a new advisory becomes a
// finding and an alert within one interval (PRD 17, MON-010).
const DefaultWatchInterval = 30 * time.Minute

// Runner performs one threat-intelligence round and can be called repeatedly
// to watch a project continuously. One round updates the advisory database
// from the enabled sources, matches advisories against the project's pinned
// dependencies, raises an early-warning alert for each new or newly dangerous
// match (a flaw being exploited in the wild is raised to "Act now"), and
// records each match as a dependency finding.
//
// It adds no scheduler of its own and reuses the on-demand pipeline (Sync,
// Match, RaiseAlerts, FindingInputs): a caller drives RunOnce on whatever
// interval it chooses. Each recorded dependency finding is what the
// automation layer turns into a scheduled-job trigger, so a registered job
// reacts to a new advisory without this runner knowing anything about jobs.
//
// Privacy: a round only reads the project's lockfiles and, when it syncs,
// sends package names and versions to the enabled sources; it respects each
// source's on/off switch, and Offline skips the network entirely so an
// imported offline bundle still raises alerts.
type Runner struct {
	DB *DB
	// Fetcher contacts the enabled sources. When nil (or when Offline is set)
	// a round matches against advisories already stored and contacts nothing.
	Fetcher *Fetcher
	// Findings records each match as a dependency finding. When nil, or when
	// ProjectID is empty, a round raises alerts but records no findings.
	Findings  *findings.Store
	ProjectID string
	// Root is the project folder whose lockfiles are read; it is also the key
	// alerts are grouped under.
	Root string

	Exposure   Exposure
	IncludeDev bool
	NVDLimit   int
	// MinPriority is the least urgent priority that raises an alert (default
	// "P2": High and above). KEV matches are always P0 and always alert.
	MinPriority string
	// Actor is recorded on the findings a round opens.
	Actor string
	// Offline skips the network sync; matching and alerts still run against
	// stored advisories.
	Offline bool
	Now     func() time.Time
}

// RunReport is what one round found.
type RunReport struct {
	At           time.Time    `json:"at"`
	Dependencies int          `json:"dependencies"`
	Matches      []Match      `json:"matches"`
	NewAlerts    []Alert      `json:"new_alerts"`
	FindingIDs   []string     `json:"finding_ids,omitempty"`
	Sync         []SyncResult `json:"sync,omitempty"`
	Warnings     []string     `json:"warnings,omitempty"`
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) minPriority() string {
	if r.MinPriority == "" {
		return "P2"
	}
	return r.MinPriority
}

func (r *Runner) actor() string {
	if r.Actor == "" {
		return "advisory watch"
	}
	return r.Actor
}

// RunOnce performs a single round. It contacts no source when Offline is set
// or Fetcher is nil.
func (r *Runner) RunOnce(ctx context.Context) (*RunReport, error) {
	rep := &RunReport{At: r.now()}
	comps, warns, err := FindComponents(r.Root)
	if err != nil {
		return nil, err
	}
	rep.Warnings = warns
	rep.Dependencies = len(comps)
	if !r.Offline && r.Fetcher != nil {
		rep.Sync = r.DB.Sync(ctx, r.Fetcher, comps, SyncOptions{NVDLimit: r.NVDLimit})
	}
	ix := BuildImportIndex(r.Root)
	ms, err := r.DB.Match(ctx, comps, MatchOptions{Reach: ix.Reach, Exposure: r.Exposure, IncludeDev: r.IncludeDev})
	if err != nil {
		return nil, err
	}
	rep.Matches = ms
	alerts, err := r.DB.RaiseAlerts(ctx, r.Root, ms, r.minPriority())
	if err != nil {
		return nil, err
	}
	rep.NewAlerts = alerts
	if r.Findings != nil && r.ProjectID != "" && len(ms) > 0 {
		ids, err := r.record(ctx, ms)
		if err != nil {
			return nil, err
		}
		rep.FindingIDs = ids
	}
	return rep, nil
}

// record opens one dependency finding per match (recorded as seen again on a
// repeat run), the same way `kestiro coverage intel check --save` does.
func (r *Runner) record(ctx context.Context, ms []Match) ([]string, error) {
	scan, err := r.Findings.StartScan(ctx, r.ProjectID, findings.ScanStart{Kinds: []string{"deps"}, Source: WatchSource})
	if err != nil {
		return nil, err
	}
	res, err := r.Findings.Ingest(ctx, r.ProjectID, scan.ID, FindingInputs(ms), findings.IngestOptions{Actor: r.actor()})
	if err != nil {
		_, _ = r.Findings.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: findings.ScanFailed, Note: "saving advisory matches failed"})
		return nil, err
	}
	if _, err := r.Findings.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "dependency advisories"}); err != nil {
		return nil, err
	}
	return res.IDs, nil
}
