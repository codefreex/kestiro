// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package findings is the local finding store (DET-020 to DET-023, 06 §1):
// projects, scans with budget, spend and coverage, findings with a
// per-project sequence shown as KST-<n>, fingerprint de-duplication across
// scans and scanners, proof labels where "verified" is only reachable through
// a signed evidence bundle that verifies, a status lifecycle with time-boxed
// risk acceptance that re-opens itself, a full change history, import and
// export (Kestiro JSON, SARIF 2.1.0, Nuclei, GitHub code scanning and
// Dependabot alerts) and burndown.
//
// Tables owned by this package: projects, scans, findings, finding_events,
// scan_findings. Other engines read and write them only through this API.
package findings

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

const component = "findings"

func init() {
	store.Register(component, 1, schemaV1)
}

const schemaV1 = `
CREATE TABLE projects(
	id             TEXT PRIMARY KEY,
	name           TEXT NOT NULL,
	root           TEXT NOT NULL UNIQUE,
	repo_url       TEXT NOT NULL DEFAULT '',
	default_branch TEXT NOT NULL DEFAULT '',
	next_seq       INTEGER NOT NULL DEFAULT 0,
	created_at     TEXT NOT NULL
);
CREATE TABLE scans(
	id           TEXT PRIMARY KEY,
	project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	commit_sha   TEXT NOT NULL DEFAULT '',
	kinds        TEXT NOT NULL DEFAULT '[]',
	source       TEXT NOT NULL DEFAULT 'kestiro',
	status       TEXT NOT NULL CHECK (status IN ('running','complete','partial','failed')),
	budget_usd   REAL NOT NULL DEFAULT 0 CHECK (budget_usd >= 0),
	spent_usd    REAL NOT NULL DEFAULT 0 CHECK (spent_usd >= 0),
	coverage_pct REAL NOT NULL DEFAULT 0 CHECK (coverage_pct >= 0 AND coverage_pct <= 100),
	note         TEXT NOT NULL DEFAULT '',
	started_at   TEXT NOT NULL,
	finished_at  TEXT
);
CREATE INDEX scans_project ON scans(project_id, started_at);
CREATE TABLE findings(
	uid                  TEXT PRIMARY KEY,
	project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	seq                  INTEGER NOT NULL,
	fingerprint          TEXT NOT NULL,
	loc_key              TEXT NOT NULL,
	data_flow_hash       TEXT NOT NULL DEFAULT '',
	kind                 TEXT NOT NULL DEFAULT '',
	rule_id              TEXT NOT NULL DEFAULT '',
	cwe                  TEXT NOT NULL DEFAULT '',
	title                TEXT NOT NULL,
	description          TEXT NOT NULL DEFAULT '',
	severity             TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
	cvss_vector          TEXT NOT NULL DEFAULT '',
	context_json         TEXT NOT NULL DEFAULT '{}',
	context_score        REAL NOT NULL DEFAULT 0,
	label                TEXT NOT NULL CHECK (label IN ('verified','likely','lead')),
	status               TEXT NOT NULL CHECK (status IN ('open','fixing','fixed','accepted','not_reproduced')),
	confidence           REAL NOT NULL DEFAULT 0,
	file                 TEXT NOT NULL DEFAULT '',
	start_line           INTEGER NOT NULL DEFAULT 0,
	end_line             INTEGER NOT NULL DEFAULT 0,
	snippet              TEXT NOT NULL DEFAULT '',
	remediation          TEXT NOT NULL DEFAULT '',
	refs                 TEXT NOT NULL DEFAULT '[]',
	source               TEXT NOT NULL DEFAULT 'kestiro',
	evidence_ref         TEXT NOT NULL DEFAULT '',
	evidence_key_id      TEXT NOT NULL DEFAULT '',
	evidence_verified_at TEXT,
	accept_reason        TEXT NOT NULL DEFAULT '',
	accept_approver      TEXT NOT NULL DEFAULT '',
	accept_expires_at    TEXT,
	accepted_at          TEXT,
	accepted_by          TEXT NOT NULL DEFAULT '',
	first_seen           TEXT NOT NULL,
	last_seen            TEXT NOT NULL,
	first_seen_scan      TEXT NOT NULL DEFAULT '',
	last_seen_scan       TEXT NOT NULL DEFAULT '',
	updated_at           TEXT NOT NULL,
	UNIQUE(project_id, seq),
	UNIQUE(project_id, fingerprint),
	CHECK (label <> 'verified' OR (evidence_verified_at IS NOT NULL AND evidence_ref <> '')),
	CHECK (status <> 'accepted' OR (accept_reason <> '' AND accept_approver <> '' AND accept_expires_at IS NOT NULL))
);
CREATE INDEX findings_loc ON findings(project_id, loc_key);
CREATE INDEX findings_status ON findings(project_id, status);
CREATE TABLE finding_events(
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	finding_uid TEXT NOT NULL REFERENCES findings(uid) ON DELETE CASCADE,
	project_id  TEXT NOT NULL,
	at          TEXT NOT NULL,
	actor       TEXT NOT NULL,
	kind        TEXT NOT NULL,
	from_value  TEXT NOT NULL DEFAULT '',
	to_value    TEXT NOT NULL DEFAULT '',
	reason      TEXT NOT NULL DEFAULT '',
	approver    TEXT NOT NULL DEFAULT '',
	expires_at  TEXT,
	scan_id     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX finding_events_finding ON finding_events(finding_uid, id);
CREATE INDEX finding_events_project ON finding_events(project_id, at);
CREATE TABLE scan_findings(
	scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	finding_uid TEXT NOT NULL REFERENCES findings(uid) ON DELETE CASCADE,
	PRIMARY KEY(scan_id, finding_uid)
);
`

// timeLayout is fixed-width so stored times sort as text.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

func ts(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTS(s string) time.Time {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		t, _ = time.Parse(time.RFC3339Nano, s)
	}
	return t.UTC()
}

func parseNullTS(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTS(ns.String)
	return &t
}

// MaxAcceptance is the longest a risk acceptance may last (04 §5.1).
const MaxAcceptance = 90 * 24 * time.Hour

// Options configure a Store.
type Options struct {
	// Trusted are the Ed25519 public keys whose signed evidence bundles may
	// confirm a finding. With none, no finding can become verified.
	Trusted []ed25519.PublicKey
	// Now returns the current time (tests override it).
	Now func() time.Time
}

// Store is the finding store over the shared SQLite database.
type Store struct {
	db      *store.DB
	trusted []ed25519.PublicKey
	attacks AttackLookup
	now     func() time.Time
}

// New wraps an opened database. The schema is applied by store.Open because
// this package registers its migration in init().
func New(db *store.DB, o Options) *Store {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Store{db: db, trusted: o.Trusted, now: func() time.Time { return now().UTC() }}
}

// Trusted returns the keys this store accepts for signed proof.
func (s *Store) Trusted() []ed25519.PublicKey { return s.trusted }

// ---------------------------------------------------------------------------
// Projects

// Project is one code base known to Kestiro.
type Project struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Root          string    `json:"root"`
	RepoURL       string    `json:"repo_url,omitempty"`
	DefaultBranch string    `json:"default_branch,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

func cleanRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", invalid("project folder is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve project folder: %w", err)
	}
	return filepath.Clean(abs), nil
}

// EnsureProject returns the project for root, creating it when new. name
// defaults to the folder name.
func (s *Store) EnsureProject(ctx context.Context, root, name string) (*Project, error) {
	r, err := cleanRoot(root)
	if err != nil {
		return nil, err
	}
	if p, err := s.ProjectByRoot(ctx, r); err == nil {
		return p, nil
	} else if !IsNotFound(err) {
		return nil, err
	}
	if name == "" {
		name = filepath.Base(r)
	}
	p := &Project{ID: core.NewID("prj"), Name: name, Root: r, CreatedAt: s.now()}
	_, err = s.db.ExecContext(ctx, `INSERT INTO projects(id,name,root,created_at) VALUES(?,?,?,?)
		ON CONFLICT(root) DO NOTHING`, p.ID, p.Name, p.Root, ts(p.CreatedAt))
	if err != nil {
		return nil, fmt.Errorf("create project: %w", err)
	}
	return s.ProjectByRoot(ctx, r)
}

// ProjectByRoot finds a project by folder.
func (s *Store) ProjectByRoot(ctx context.Context, root string) (*Project, error) {
	r, err := cleanRoot(root)
	if err != nil {
		return nil, err
	}
	// Windows folder names are case-insensitive: C:\Code\Shop and
	// c:\code\shop are the same project.
	q := `SELECT id,name,root,repo_url,default_branch,created_at FROM projects WHERE root=?`
	if runtime.GOOS == "windows" {
		q += ` COLLATE NOCASE ORDER BY created_at LIMIT 1`
	}
	return s.scanProject(s.db.QueryRowContext(ctx, q, r))
}

// Project finds a project by id.
func (s *Store) Project(ctx context.Context, id string) (*Project, error) {
	return s.scanProject(s.db.QueryRowContext(ctx, `SELECT id,name,root,repo_url,default_branch,created_at FROM projects WHERE id=?`, id))
}

// Projects lists every project by name.
func (s *Store) Projects(ctx context.Context) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,root,repo_url,default_branch,created_at FROM projects ORDER BY name, root`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := s.scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// SetProjectRepo records the repository URL and default branch.
func (s *Store) SetProjectRepo(ctx context.Context, projectID, repoURL, defaultBranch string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE projects SET repo_url=?, default_branch=? WHERE id=?`, repoURL, defaultBranch, projectID)
	if err != nil {
		return fmt.Errorf("update project: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("no such project")
	}
	return nil
}

type rowScanner interface{ Scan(dest ...any) error }

func (s *Store) scanProject(r rowScanner) (*Project, error) {
	var p Project
	var created string
	if err := r.Scan(&p.ID, &p.Name, &p.Root, &p.RepoURL, &p.DefaultBranch, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFound("no findings have been recorded for this project yet")
		}
		return nil, fmt.Errorf("read project: %w", err)
	}
	p.CreatedAt = parseTS(created)
	return &p, nil
}

// IsNotFound reports whether err is a not-found store error.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == KindNotFound
}

// ---------------------------------------------------------------------------
// Scans

// ScanStatus is the state of a scan.
type ScanStatus string

const (
	ScanRunning  ScanStatus = "running"
	ScanComplete ScanStatus = "complete"
	ScanPartial  ScanStatus = "partial" // budget or time ran out (exit 4)
	ScanFailed   ScanStatus = "failed"
)

// Scan is one run of a scanner (Kestiro's own, or an import).
type Scan struct {
	ID          string     `json:"id"`
	ProjectID   string     `json:"project_id"`
	Commit      string     `json:"commit,omitempty"`
	Kinds       []string   `json:"kinds"`
	Source      string     `json:"source"`
	Status      ScanStatus `json:"status"`
	BudgetUSD   float64    `json:"budget_usd"`
	SpentUSD    float64    `json:"spent_usd"`
	CoveragePct float64    `json:"coverage_pct"`
	Note        string     `json:"note,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Findings    int        `json:"findings"`
}

// ScanStart describes a scan about to run.
type ScanStart struct {
	Commit    string
	Kinds     []string
	Source    string // "kestiro" for native scans, the tool name for imports
	BudgetUSD float64
}

// StartScan records a running scan.
func (s *Store) StartScan(ctx context.Context, projectID string, in ScanStart) (*Scan, error) {
	if in.BudgetUSD < 0 {
		return nil, invalid("budget cannot be negative")
	}
	if _, err := s.Project(ctx, projectID); err != nil {
		return nil, err
	}
	if in.Source == "" {
		in.Source = "kestiro"
	}
	if in.Kinds == nil {
		in.Kinds = []string{}
	}
	kinds, _ := json.Marshal(in.Kinds)
	sc := &Scan{ID: core.NewID("scn"), ProjectID: projectID, Commit: in.Commit, Kinds: in.Kinds, Source: in.Source,
		Status: ScanRunning, BudgetUSD: in.BudgetUSD, StartedAt: s.now()}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scans(id,project_id,commit_sha,kinds,source,status,budget_usd,started_at)
		VALUES(?,?,?,?,?,?,?,?)`, sc.ID, projectID, in.Commit, string(kinds), in.Source, string(ScanRunning), in.BudgetUSD, ts(sc.StartedAt))
	if err != nil {
		return nil, fmt.Errorf("record scan: %w", err)
	}
	return sc, nil
}

// ScanFinish closes a scan.
type ScanFinish struct {
	Status      ScanStatus
	SpentUSD    float64
	CoveragePct float64
	Note        string // e.g. what was not covered when partial
}

// FinishScan records spend, coverage and the final status.
func (s *Store) FinishScan(ctx context.Context, scanID string, f ScanFinish) (*Scan, error) {
	switch f.Status {
	case ScanComplete, ScanPartial, ScanFailed:
	default:
		return nil, invalid("a finished scan must be complete, partial or failed")
	}
	if f.SpentUSD < 0 {
		return nil, invalid("spend cannot be negative")
	}
	if f.CoveragePct < 0 || f.CoveragePct > 100 {
		return nil, invalid("coverage must be between 0 and 100 percent")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status=?, spent_usd=?, coverage_pct=?, note=?, finished_at=? WHERE id=?`,
		string(f.Status), f.SpentUSD, f.CoveragePct, f.Note, ts(s.now()), scanID)
	if err != nil {
		return nil, fmt.Errorf("finish scan: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, notFound("no scan with id %s", scanID)
	}
	return s.Scan(ctx, scanID)
}

const scanCols = `s.id,s.project_id,s.commit_sha,s.kinds,s.source,s.status,s.budget_usd,s.spent_usd,s.coverage_pct,s.note,s.started_at,s.finished_at,
	(SELECT COUNT(*) FROM scan_findings sf WHERE sf.scan_id=s.id)`

// Scan reads one scan.
func (s *Store) Scan(ctx context.Context, scanID string) (*Scan, error) {
	sc, err := readScan(s.db.QueryRowContext(ctx, `SELECT `+scanCols+` FROM scans s WHERE s.id=?`, scanID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("no scan with id %s", scanID)
	}
	return sc, err
}

// Scans lists a project's scans, newest first.
func (s *Store) Scans(ctx context.Context, projectID string, limit int) ([]Scan, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+scanCols+` FROM scans s WHERE s.project_id=? ORDER BY s.started_at DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		sc, err := readScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

func readScan(r rowScanner) (*Scan, error) {
	var sc Scan
	var kinds, status, started string
	var finished sql.NullString
	if err := r.Scan(&sc.ID, &sc.ProjectID, &sc.Commit, &kinds, &sc.Source, &status, &sc.BudgetUSD, &sc.SpentUSD,
		&sc.CoveragePct, &sc.Note, &started, &finished, &sc.Findings); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("read scan: %w", err)
	}
	_ = json.Unmarshal([]byte(kinds), &sc.Kinds)
	if sc.Kinds == nil {
		sc.Kinds = []string{}
	}
	sc.Status = ScanStatus(status)
	sc.StartedAt = parseTS(started)
	sc.FinishedAt = parseNullTS(finished)
	return &sc, nil
}
