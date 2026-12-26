// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("fuzz", 1, `
CREATE TABLE fuzz_runs(
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	doc        TEXT NOT NULL
);
CREATE INDEX fuzz_runs_project ON fuzz_runs(project_id, created_at);
`)
}

// Status of a stored run.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusReplaying = "replaying"
	StatusDone      = "done"
	StatusFailed    = "failed"
	StatusStopped   = "stopped"
)

// Record is a stored fuzz run.
type Record struct {
	ID        string     `json:"id"`
	ProjectID string     `json:"project_id"`
	Target    string     `json:"target"`
	Engine    Engine     `json:"engine"`
	Status    string     `json:"status"`
	Duration  string     `json:"duration"`
	Result    *Result    `json:"result,omitempty"`
	Error     string     `json:"error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	Finished  *time.Time `json:"finished_at,omitempty"`
	// Settings are kept to continue the run after an interruption.
	Settings *Settings `json:"settings,omitempty"`
	// CanContinue is true for a run that was stopped or interrupted.
	CanContinue bool `json:"can_continue,omitempty"`
}

// Store keeps fuzz runs in the local database.
type Store struct{ db *store.DB }

// NewStore opens the fuzz run store.
func NewStore(db *store.DB) *Store { return &Store{db: db} }

// ErrNotFound is returned for an unknown run.
var ErrNotFound = errors.New("no such fuzz run")

// Put saves a run (insert or replace).
func (s *Store) Put(ctx context.Context, r *Record) error { return putRun(ctx, s.db, r) }

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func putRun(ctx context.Context, db execer, r *Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO fuzz_runs(id,project_id,created_at,doc) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET doc=excluded.doc`, r.ID, r.ProjectID, r.CreatedAt.UTC().Format(time.RFC3339Nano), string(b))
	if err != nil {
		return fmt.Errorf("save fuzz run: %w", err)
	}
	return nil
}

// selectRun reads a run and its sign of life in one step: read apart, a run
// that ends in between looks interrupted.
const selectRun = `SELECT doc, (SELECT seen_at FROM fuzz_alive WHERE run_id=fuzz_runs.id) FROM fuzz_runs`

// Get reads one run.
func (s *Store) Get(ctx context.Context, id string) (*Record, error) {
	var doc string
	var seen sql.NullString
	err := s.db.QueryRowContext(ctx, selectRun+` WHERE id=?`, id).Scan(&doc, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read fuzz run: %w", err)
	}
	var r Record
	if err := json.Unmarshal([]byte(doc), &r); err != nil {
		return nil, fmt.Errorf("read fuzz run: %w", err)
	}
	r.settle(seen.String)
	return &r, nil
}

// List returns runs newest first; projectID "" lists every project.
func (s *Store) List(ctx context.Context, projectID string) ([]Record, error) {
	q := selectRun + ` ORDER BY created_at DESC, id DESC`
	args := []any{}
	if projectID != "" {
		q = selectRun + ` WHERE project_id=? ORDER BY created_at DESC, id DESC`
		args = append(args, projectID)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list fuzz runs: %w", err)
	}
	out := []Record{}
	for rows.Next() {
		var doc string
		var seen sql.NullString
		if err := rows.Scan(&doc, &seen); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var r Record
		if json.Unmarshal([]byte(doc), &r) == nil {
			r.settle(seen.String)
			out = append(out, r)
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, fmt.Errorf("list fuzz runs: %w", err)
	}
	return out, nil
}

// FailUnfinished stores what List works out for runs whose process ended:
// they are stopped and can continue. Runs that another process is working on
// right now are left alone.
func (s *Store) FailUnfinished(ctx context.Context) error {
	all, err := s.List(ctx, "")
	if err != nil {
		return err
	}
	for i := range all {
		if r := &all[i]; r.Finished == nil && (r.Status == StatusStopped || r.Status == StatusFailed) {
			now := time.Now().UTC()
			r.Finished = &now
			if err := s.Put(ctx, r); err != nil {
				return err
			}
		}
	}
	return nil
}

// Going says that the run is not over, as far as Kestiro can tell. A run that
// was killed counts as going for up to a minute.
func (r *Record) Going() bool {
	return r.Status == StatusQueued || r.Status == StatusRunning || r.Status == StatusReplaying
}
