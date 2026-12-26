// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package checkpoint lets a long job continue after a crash, a reboot or
// Ctrl+C (INT-009). The job saves the result of each finished step in the
// local database; when it starts again it reads them back instead of doing
// (and paying for) them a second time.
//
//	run, err := checkpoint.Open(ctx, db, checkpoint.Job{Kind: "fix", ProjectID: p, Subject: "KST-12", Fingerprint: head})
//	plan, reused, err := checkpoint.Step(ctx, run, "root cause", func(ctx context.Context) (RootCause, error) { ... })
//	...
//	run.Finish(ctx) // the job is done, forget its steps
//
// A step is saved even while the job is being cancelled, because by then the
// model answer has been paid for. Steps are only reused while Fingerprint is
// the same, so a result for old code is never used on new code.
package checkpoint

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("checkpoint", 1, `
CREATE TABLE checkpoints (
	id          TEXT PRIMARY KEY,
	kind        TEXT NOT NULL,
	project_id  TEXT NOT NULL,
	subject     TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	started_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	UNIQUE(kind, project_id, subject)
);
CREATE TABLE checkpoint_steps (
	checkpoint_id TEXT NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
	step          TEXT NOT NULL,
	value         TEXT NOT NULL,
	saved_at      TEXT NOT NULL,
	PRIMARY KEY (checkpoint_id, step)
);
`)
}

// Job identifies one piece of work.
type Job struct {
	// Kind is what runs: verify, scan-verify, fix, fuzz.
	Kind      string
	ProjectID string
	// Subject is what it runs on: a finding, a scan.
	Subject string
	// Fingerprint names the input (a commit, a content hash). Steps saved
	// for another fingerprint are dropped.
	Fingerprint string
}

// Run is an open checkpoint. A nil Run is valid and saves nothing, so
// callers without a database need no special case.
type Run struct {
	db *store.DB
	id string
	// Resumed is true when steps of an earlier, unfinished run were found.
	Resumed bool
	// StartedAt is when the job first started.
	StartedAt time.Time
}

// Open finds the unfinished run of a job, or starts a new one.
func Open(ctx context.Context, db *store.DB, j Job) (*Run, error) {
	if db == nil {
		return nil, nil
	}
	if j.Kind == "" || j.Subject == "" {
		return nil, errors.New("open checkpoint: the job has no kind or subject")
	}
	var id, fp, started string
	err := db.QueryRowContext(ctx, `SELECT id, fingerprint, started_at FROM checkpoints WHERE kind=? AND project_id=? AND subject=?`,
		j.Kind, j.ProjectID, j.Subject).Scan(&id, &fp, &started)
	switch {
	case err == nil && fp == j.Fingerprint:
		r := &Run{db: db, id: id}
		r.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM checkpoint_steps WHERE checkpoint_id=?`, id).Scan(&n); err != nil {
			return nil, fmt.Errorf("read checkpoint: %w", err)
		}
		r.Resumed = n > 0
		return r, nil
	case err == nil:
		if err := remove(ctx, db, id); err != nil {
			return nil, err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("read checkpoint: %w", err)
	}
	r := &Run{db: db, id: core.NewID("chk"), StartedAt: time.Now().UTC()}
	now := r.StartedAt.Format(time.RFC3339Nano)
	res, err := db.ExecContext(ctx, `INSERT INTO checkpoints(id, kind, project_id, subject, fingerprint, started_at, updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(kind, project_id, subject) DO NOTHING`, r.id, j.Kind, j.ProjectID, j.Subject, j.Fingerprint, now, now)
	if err != nil {
		return nil, fmt.Errorf("save checkpoint: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return Open(ctx, db, j) // another process opened the same job in this moment
	}
	return r, nil
}

// Load reads a saved step into v and reports whether there was one.
func (r *Run) Load(ctx context.Context, step string, v any) (bool, error) {
	if r == nil {
		return false, nil
	}
	var raw string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM checkpoint_steps WHERE checkpoint_id=? AND step=?`, r.id, step).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read checkpoint: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		return false, nil // written by another version: do the step again
	}
	return true, nil
}

// Save stores the result of a finished step. It works while ctx is being
// cancelled.
func (r *Run) Save(ctx context.Context, step string, v any) error {
	if r == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := r.db.ExecContext(sctx, `INSERT INTO checkpoint_steps(checkpoint_id, step, value, saved_at) VALUES(?,?,?,?)
		ON CONFLICT(checkpoint_id, step) DO UPDATE SET value=excluded.value, saved_at=excluded.saved_at`, r.id, step, string(raw), now); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	if _, err := r.db.ExecContext(sctx, `UPDATE checkpoints SET updated_at=? WHERE id=?`, now, r.id); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	return nil
}

// Forget removes one saved step. It works while ctx is being cancelled.
func (r *Run) Forget(ctx context.Context, step string) error {
	if r == nil {
		return nil
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := r.db.ExecContext(sctx, `DELETE FROM checkpoint_steps WHERE checkpoint_id=? AND step=?`, r.id, step); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	return nil
}

// Steps names the saved steps, in the order they were first saved.
func (r *Run) Steps(ctx context.Context) ([]string, error) {
	if r == nil {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT step FROM checkpoint_steps WHERE checkpoint_id=? ORDER BY rowid`, r.id)
	if err != nil {
		return nil, fmt.Errorf("read checkpoint: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("read checkpoint: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Finish forgets the job's steps: it is done, or it should start over.
func (r *Run) Finish(ctx context.Context) error {
	if r == nil {
		return nil
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return remove(sctx, r.db, r.id)
}

func remove(ctx context.Context, db *store.DB, id string) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM checkpoint_steps WHERE checkpoint_id=?`, id); err != nil {
		return fmt.Errorf("clear checkpoint: %w", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM checkpoints WHERE id=?`, id); err != nil {
		return fmt.Errorf("clear checkpoint: %w", err)
	}
	return nil
}

// Step returns the saved result of a step, or runs do and saves what it
// returns. reused is true when do was not needed. A step that fails is not
// saved.
func Step[T any](ctx context.Context, r *Run, step string, do func(ctx context.Context) (T, error)) (v T, reused bool, err error) {
	if ok, err := r.Load(ctx, step, &v); err != nil {
		return v, false, err
	} else if ok {
		return v, true, nil
	}
	if v, err = do(ctx); err != nil {
		return v, false, err
	}
	return v, false, r.Save(ctx, step, v)
}

// Info describes an unfinished job.
type Info struct {
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Steps     int       `json:"steps"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Unfinished lists the jobs of a kind that stopped early, newest first.
func Unfinished(ctx context.Context, db *store.DB, projectID, kind string) ([]Info, error) {
	rows, err := db.QueryContext(ctx, `SELECT c.kind, c.subject, c.started_at, c.updated_at, (SELECT COUNT(*) FROM checkpoint_steps s WHERE s.checkpoint_id=c.id)
		FROM checkpoints c WHERE c.project_id=? AND c.kind=? ORDER BY c.updated_at DESC LIMIT 100`, projectID, kind)
	if err != nil {
		return nil, fmt.Errorf("list checkpoints: %w", err)
	}
	defer rows.Close()
	var out []Info
	for rows.Next() {
		var i Info
		var s, u string
		if err := rows.Scan(&i.Kind, &i.Subject, &s, &u, &i.Steps); err != nil {
			return nil, fmt.Errorf("list checkpoints: %w", err)
		}
		i.StartedAt, _ = time.Parse(time.RFC3339Nano, s)
		i.UpdatedAt, _ = time.Parse(time.RFC3339Nano, u)
		out = append(out, i)
	}
	return out, rows.Err()
}
