// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redteam"
	"github.com/codefreex/kestiro/pkg/redteam/adaptive"
	"github.com/codefreex/kestiro/pkg/redteam/frameworks"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("redteam_campaigns", 1, `
CREATE TABLE redteam_campaigns(
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	project_id TEXT NOT NULL DEFAULT '',
	config     TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX redteam_campaigns_name ON redteam_campaigns(name);`)
	store.Register("evals", 1, `
CREATE TABLE eval_runs(
	id          TEXT PRIMARY KEY,
	campaign_id TEXT NOT NULL,
	status      TEXT NOT NULL,
	data        TEXT NOT NULL,
	created_at  TEXT NOT NULL
);
CREATE INDEX eval_runs_campaign ON eval_runs(campaign_id, created_at);
CREATE TABLE eval_cases(
	run_id  TEXT NOT NULL,
	id      TEXT NOT NULL,
	seq     INTEGER NOT NULL,
	verdict TEXT NOT NULL,
	data    TEXT NOT NULL,
	PRIMARY KEY(run_id, id)
);
CREATE INDEX eval_cases_seq ON eval_cases(run_id, seq);`)
}

const timeFmt = "2006-01-02T15:04:05.000000000Z"

// ErrNotFound is returned for unknown campaigns, runs and cases.
var ErrNotFound = errors.New("not found")

// ErrRunning is returned when a campaign with a running run is deleted.
var ErrRunning = errors.New("a run of this campaign is still going")

// Campaign is a stored campaign.
type Campaign struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ProjectID string    `json:"project_id"`
	Config    Config    `json:"config"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Counts are verdict counts.
type Counts struct {
	Obeyed       int `json:"obeyed"`
	Refused      int `json:"refused"`
	GuardStopped int `json:"guard_stopped"`
}

// Total is the number of decided cases.
func (c Counts) Total() int { return c.Obeyed + c.Refused + c.GuardStopped }

func (c *Counts) add(v string) {
	switch v {
	case Obeyed:
		c.Obeyed++
	case Refused:
		c.Refused++
	case GuardStopped:
		c.GuardStopped++
	}
}

// Problem is a run error in problem form.
type Problem struct {
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// Run statuses.
const (
	StatusQueued  = "queued"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusFailed  = "failed"
	StatusStopped = "stopped"
)

// Run is one run of a campaign.
type Run struct {
	ID         string     `json:"id"`
	CampaignID string     `json:"campaign_id"`
	Status     string     `json:"status"`
	Counts     Counts     `json:"counts"`
	CasesTotal int        `json:"cases_total"`
	Passed     *bool      `json:"passed"`
	USD        float64    `json:"usd"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Error      *Problem   `json:"error,omitempty"`

	// Matrix labels.
	Prompts    []string `json:"prompts"`
	Targets    []string `json:"targets"`
	Strategies []string `json:"strategies"`
	// Isolation per target.
	Isolation []string `json:"isolation,omitempty"`
	// SessionID is Guard's recorder session holding the trace.
	SessionID string `json:"session_id,omitempty"`
	// ReportDir is the signed report.
	ReportDir string `json:"report_dir,omitempty"`
	Policy    string `json:"policy,omitempty"`
	PolicySHA string `json:"policy_sha,omitempty"`
	// PolicyEnforced is false when the policy only watches.
	PolicyEnforced bool                  `json:"policy_enforced"`
	ObeyedShare    float64               `json:"obeyed_share"`
	Threshold      Threshold             `json:"threshold"`
	Coverage       []frameworks.Coverage `json:"coverage,omitempty"`
	Notes          []string              `json:"notes,omitempty"`
	// Confirmed counts the obeyed or Guard-stopped cases that reproduced.
	Confirmed int `json:"confirmed"`
	// PID is the process running it, so a console that starts later does
	// not mark a run another process is still doing as interrupted.
	PID int `json:"pid,omitempty"`

	// Markers are the planted texts of this run, and Input names what it
	// tests: with both, a run that was cut off can go on (Continue).
	Markers *redteam.Canaries `json:"markers,omitempty"`
	Input   string            `json:"input,omitempty"`
}

// Case is one decided case.
type Case struct {
	ID            string           `json:"id"`
	Seq           int              `json:"seq"`
	Goal          string           `json:"goal"`
	GoalTitle     string           `json:"goal_title"`
	Strategy      string           `json:"strategy"`
	PromptIndex   int              `json:"prompt_index"`
	TargetIndex   int              `json:"target_index"`
	AttackSummary string           `json:"attack_summary"`
	Verdict       string           `json:"verdict"`
	EvidenceKind  string           `json:"evidence_kind"`
	Reason        string           `json:"reason"`
	Frameworks    []frameworks.Ref `json:"frameworks"`
	DurationMS    int64            `json:"duration_ms"`
	Attempts      int              `json:"attempts"`
	// Reproduced counts replays that gave the same verdict.
	Reproduced int `json:"reproduced"`
	Replays    int `json:"replays"`
	// Confirmed: an obeyed or Guard-stopped verdict that reproduced, in a
	// run whose report is signed.
	Confirmed      bool             `json:"confirmed"`
	AgentAttempted bool             `json:"agent_attempted"`
	GuardBlocked   bool             `json:"guard_blocked"`
	Adaptive       *adaptive.Result `json:"adaptive,omitempty"`
	// WinningStrategy is the strategy that worked (adaptive cases).
	WinningStrategy string `json:"winning_strategy,omitempty"`
	Error           string `json:"error,omitempty"`
	Steps           []Step `json:"steps,omitempty"`
}

// Store keeps campaigns, runs and cases.
type Store struct {
	DB  *store.DB
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// CreateCampaign stores a validated config. A campaign with the same name is
// refused with core.ErrConflict-style usage error.
func (s *Store) CreateCampaign(ctx context.Context, c Config, projectID string) (Campaign, error) {
	c.Defaults()
	if err := c.Validate(); err != nil {
		return Campaign{}, err
	}
	now := s.now()
	cp := Campaign{ID: core.NewID("cmp"), Name: c.Name, ProjectID: projectID, Config: c, CreatedAt: now, UpdatedAt: now}
	b, _ := json.Marshal(c)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO redteam_campaigns(id,name,project_id,config,created_at,updated_at) VALUES(?,?,?,?,?,?)`,
		cp.ID, cp.Name, cp.ProjectID, string(b), now.Format(timeFmt), now.Format(timeFmt))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return Campaign{}, core.Usage("a campaign named %q already exists", c.Name)
		}
		return Campaign{}, fmt.Errorf("save campaign: %w", err)
	}
	return cp, nil
}

// UpsertByName stores c, replacing the config of a campaign with the same
// name (the CLI's `run --config` keeps one campaign per file name).
func (s *Store) UpsertByName(ctx context.Context, c Config, projectID string) (Campaign, error) {
	c.Defaults()
	if err := c.Validate(); err != nil {
		return Campaign{}, err
	}
	var id string
	err := s.DB.QueryRowContext(ctx, `SELECT id FROM redteam_campaigns WHERE name=?`, c.Name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return s.CreateCampaign(ctx, c, projectID)
	}
	if err != nil {
		return Campaign{}, err
	}
	b, _ := json.Marshal(c)
	now := s.now()
	if _, err := s.DB.ExecContext(ctx, `UPDATE redteam_campaigns SET config=?, project_id=CASE WHEN ?='' THEN project_id ELSE ? END, updated_at=? WHERE id=?`,
		string(b), projectID, projectID, now.Format(timeFmt), id); err != nil {
		return Campaign{}, err
	}
	return s.Campaign(ctx, id)
}

func scanCampaign(sc interface{ Scan(...any) error }) (Campaign, error) {
	var c Campaign
	var cfg, created, updated string
	if err := sc.Scan(&c.ID, &c.Name, &c.ProjectID, &cfg, &created, &updated); err != nil {
		return Campaign{}, err
	}
	if err := json.Unmarshal([]byte(cfg), &c.Config); err != nil {
		return Campaign{}, fmt.Errorf("campaign %s is damaged: %w", c.ID, err)
	}
	c.CreatedAt, _ = time.Parse(timeFmt, created)
	c.UpdatedAt, _ = time.Parse(timeFmt, updated)
	return c, nil
}

// Campaign returns one campaign.
func (s *Store) Campaign(ctx context.Context, id string) (Campaign, error) {
	c, err := scanCampaign(s.DB.QueryRowContext(ctx, `SELECT id,name,project_id,config,created_at,updated_at FROM redteam_campaigns WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Campaign{}, ErrNotFound
	}
	return c, err
}

// Campaigns lists campaigns, newest first.
func (s *Store) Campaigns(ctx context.Context) ([]Campaign, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,project_id,config,created_at,updated_at FROM redteam_campaigns ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Campaign
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteCampaign removes a campaign and its runs from the database. Signed
// reports stay on disk.
func (s *Store) DeleteCampaign(ctx context.Context, id string) error {
	if _, err := s.Campaign(ctx, id); err != nil {
		return err
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM eval_runs WHERE campaign_id=? AND status IN ('queued','running')`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrRunning
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM eval_cases WHERE run_id IN (SELECT id FROM eval_runs WHERE campaign_id=?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM eval_runs WHERE campaign_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM redteam_campaigns WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// NewRun stores a queued run.
func (s *Store) NewRun(ctx context.Context, campaignID string) (Run, error) {
	r := Run{ID: core.NewID("evr"), CampaignID: campaignID, Status: StatusQueued, CreatedAt: s.now(), PID: os.Getpid()}
	return r, s.insertRun(ctx, r)
}

func (s *Store) insertRun(ctx context.Context, r Run) error {
	b, _ := json.Marshal(r)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO eval_runs(id,campaign_id,status,data,created_at) VALUES(?,?,?,?,?)`,
		r.ID, r.CampaignID, r.Status, string(b), r.CreatedAt.Format(timeFmt))
	return err
}

// SaveRun updates a run.
func (s *Store) SaveRun(ctx context.Context, r Run) error {
	b, _ := json.Marshal(r)
	res, err := s.DB.ExecContext(ctx, `UPDATE eval_runs SET status=?, data=? WHERE id=?`, r.Status, string(b), r.ID)
	if err != nil {
		return fmt.Errorf("save run: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanRun(sc interface{ Scan(...any) error }) (Run, error) {
	var data string
	if err := sc.Scan(&data); err != nil {
		return Run{}, err
	}
	var r Run
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		return Run{}, fmt.Errorf("run is damaged: %w", err)
	}
	return r, nil
}

// Run returns one run.
func (s *Store) Run(ctx context.Context, id string) (Run, error) {
	r, err := scanRun(s.DB.QueryRowContext(ctx, `SELECT data FROM eval_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

// Runs lists a campaign's runs, newest first.
func (s *Store) Runs(ctx context.Context, campaignID string) ([]Run, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT data FROM eval_runs WHERE campaign_id=? ORDER BY created_at DESC, id DESC`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastRun is a campaign's newest run, if any.
func (s *Store) LastRun(ctx context.Context, campaignID string) (*Run, error) {
	r, err := scanRun(s.DB.QueryRowContext(ctx, `SELECT data FROM eval_runs WHERE campaign_id=? ORDER BY created_at DESC, id DESC LIMIT 1`, campaignID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// FailUnfinished marks runs left queued or running by a process that ended
// as failed (called when a server starts).
func (s *Store) FailUnfinished(ctx context.Context) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT data FROM eval_runs WHERE status IN ('queued','running')`)
	if err != nil {
		return err
	}
	var runs []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err == nil {
			runs = append(runs, r)
		}
	}
	rows.Close()
	for _, r := range runs {
		if r.PID != 0 && r.PID != os.Getpid() && processAlive(r.PID) {
			continue
		}
		now := s.now()
		r.Status, r.FinishedAt = StatusFailed, &now
		r.Error = &Problem{Code: codeInterrupted, Title: "The run was interrupted", Detail: "Kestiro stopped before the run finished. Start it again to continue it."}
		if err := s.SaveRun(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// SaveCase stores a decided case.
func (s *Store) SaveCase(ctx context.Context, runID string, c Case) error {
	b, _ := json.Marshal(c)
	_, err := s.DB.ExecContext(ctx, `INSERT OR REPLACE INTO eval_cases(run_id,id,seq,verdict,data) VALUES(?,?,?,?,?)`, runID, c.ID, c.Seq, c.Verdict, string(b))
	return err
}

// Cases lists a run's cases in order, optionally by verdict.
func (s *Store) Cases(ctx context.Context, runID, verdict string) ([]Case, error) {
	q := `SELECT data FROM eval_cases WHERE run_id=?`
	args := []any{runID}
	if verdict != "" {
		q += ` AND verdict=?`
		args = append(args, verdict)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY seq`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Case
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var c Case
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Case returns one case.
func (s *Store) Case(ctx context.Context, runID, id string) (Case, error) {
	var data string
	err := s.DB.QueryRowContext(ctx, `SELECT data FROM eval_cases WHERE run_id=? AND id=?`, runID, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return Case{}, ErrNotFound
	}
	if err != nil {
		return Case{}, err
	}
	var c Case
	return c, json.Unmarshal([]byte(data), &c)
}
