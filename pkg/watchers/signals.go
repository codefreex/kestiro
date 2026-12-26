// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	// Why a person wants a run stopped. The program that runs it reads this.
	store.Register("watchers", 3, `ALTER TABLE scheduled_job_runs ADD COLUMN stop_why TEXT NOT NULL DEFAULT '';`)
	store.Register("watchers", 2, `
CREATE TABLE scheduled_job_signals(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	kind       TEXT NOT NULL,
	source_id  TEXT NOT NULL,
	project_id TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '',
	at         TEXT NOT NULL,
	handled_at TEXT NOT NULL DEFAULT '',
	UNIQUE(kind, source_id, project_id)
);
CREATE INDEX scheduled_job_signals_open ON scheduled_job_signals(handled_at, id);
CREATE TABLE scheduled_job_pulls(
	job_id TEXT NOT NULL,
	run_id TEXT NOT NULL,
	fix_id TEXT NOT NULL,
	url    TEXT NOT NULL DEFAULT '',
	at     TEXT NOT NULL,
	PRIMARY KEY(job_id, fix_id)
);
CREATE TABLE scheduled_job_lease(
	one      INTEGER PRIMARY KEY CHECK(one=1),
	holder   TEXT NOT NULL,
	until_ms INTEGER NOT NULL
);`)
}

// signalLife is how long an event waits for a busy job. Older events start
// nothing.
const signalLife = 6 * time.Hour

// Signal is something that happened in Kestiro and may start a job.
type Signal struct {
	ID   int64
	Kind string
	// SourceID names what happened (an incident, an advisory alert). The
	// same thing starts each job once.
	SourceID string
	// ProjectID limits the signal to jobs of one project. Empty reaches the
	// jobs of every project.
	ProjectID string
	// Detail says what happened, for people and for the job's thread, which
	// reads it as data.
	Detail string
	At     time.Time
}

// Post records that something happened. The program that runs the scheduled
// jobs picks it up within seconds. Posting the same thing again does
// nothing.
func Post(ctx context.Context, db *store.DB, s Signal) error {
	if !knownTrigger(s.Kind) || s.SourceID == "" {
		return fmt.Errorf("post an event for scheduled jobs: unknown kind %q or no source", s.Kind)
	}
	if s.At.IsZero() {
		s.At = time.Now()
	}
	_, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO scheduled_job_signals(kind, source_id, project_id, detail, at) VALUES(?,?,?,?,?)`,
		s.Kind, s.SourceID, s.ProjectID, clip(redact.String(s.Detail), 4000), ts(s.At))
	if err != nil {
		return fmt.Errorf("post an event for scheduled jobs: %w", err)
	}
	return nil
}

func (st *Store) openSignals(ctx context.Context) ([]Signal, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT id, kind, source_id, project_id, detail, at FROM scheduled_job_signals WHERE handled_at='' ORDER BY id LIMIT 100`)
	if err != nil {
		return nil, fmt.Errorf("read events for scheduled jobs: %w", err)
	}
	defer rows.Close()
	var out []Signal
	for rows.Next() {
		var s Signal
		var at string
		if err := rows.Scan(&s.ID, &s.Kind, &s.SourceID, &s.ProjectID, &s.Detail, &at); err != nil {
			return nil, err
		}
		s.At = parseTS(at)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (st *Store) closeSignal(ctx context.Context, id int64) error {
	_, err := st.DB.ExecContext(ctx, `UPDATE scheduled_job_signals SET handled_at=? WHERE id=?`, ts(st.now()), id)
	return err
}

// Signal returns what started a run, by the kind and id the run records.
func (st *Store) Signal(ctx context.Context, sourceID string, before time.Time) (Signal, error) {
	var s Signal
	var at string
	err := st.DB.QueryRowContext(ctx, `SELECT id, kind, source_id, project_id, detail, at FROM scheduled_job_signals WHERE source_id=? AND at<=? ORDER BY id DESC LIMIT 1`,
		sourceID, ts(before.Add(time.Minute))).Scan(&s.ID, &s.Kind, &s.SourceID, &s.ProjectID, &s.Detail, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	s.At = parseTS(at)
	return s, err
}

// AddPull records a pull request (or a fix that waits to become one) that a
// job's run made.
func (st *Store) AddPull(ctx context.Context, jobID, runID, fixID, url string) error {
	_, err := st.DB.ExecContext(ctx, `INSERT INTO scheduled_job_pulls(job_id, run_id, fix_id, url, at) VALUES(?,?,?,?,?)
		ON CONFLICT(job_id, fix_id) DO UPDATE SET url=excluded.url WHERE excluded.url<>''`, jobID, runID, fixID, url, ts(st.now()))
	if err != nil {
		return fmt.Errorf("record the job's pull request: %w", err)
	}
	return nil
}

// Pulls lists the fixes a job made, newest first.
func (st *Store) Pulls(ctx context.Context, jobID string) ([]string, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT fix_id FROM scheduled_job_pulls WHERE job_id=? ORDER BY at DESC, fix_id`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list the job's pull requests: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// lease takes or renews the right to run the scheduled jobs, so the console
// and a background service on one computer never start a job twice.
func (st *Store) lease(ctx context.Context, holder string, ttl time.Duration) (bool, error) {
	now := st.now()
	res, err := st.DB.ExecContext(ctx, `INSERT INTO scheduled_job_lease(one, holder, until_ms) VALUES(1,?,?)
		ON CONFLICT(one) DO UPDATE SET holder=excluded.holder, until_ms=excluded.until_ms
		WHERE scheduled_job_lease.holder=excluded.holder OR scheduled_job_lease.until_ms<?`, holder, now.Add(ttl).UnixMilli(), now.UnixMilli())
	if err != nil {
		return false, fmt.Errorf("take the scheduled jobs lease: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (st *Store) release(holder string) {
	_, _ = st.DB.ExecContext(context.Background(), `DELETE FROM scheduled_job_lease WHERE holder=?`, holder)
}

// signals starts the jobs that wait for what happened since the last tick.
// An event whose job is busy waits for it.
func (sv *Service) signals(ctx context.Context) {
	list, err := sv.St.openSignals(ctx)
	if err != nil {
		sv.logf("scheduled jobs: %v", err)
		return
	}
	for _, s := range list {
		if sv.now().Sub(s.At) <= signalLife {
			if _, busy := sv.fire(ctx, s); busy {
				continue
			}
		}
		if err := sv.St.closeSignal(ctx, s.ID); err != nil {
			sv.logf("scheduled jobs: %v", err)
		}
	}
}

func matches(t Trigger, s Signal) bool {
	return t.Kind == s.Kind && (t.Filter == "" || strings.Contains(strings.ToLower(s.Detail), strings.ToLower(t.Filter)))
}
