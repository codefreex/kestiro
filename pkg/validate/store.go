// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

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
	store.Register("validate", 1, `
CREATE TABLE validate_plans(
	id         TEXT PRIMARY KEY,
	made_at    TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used_at    TEXT NOT NULL DEFAULT '',
	doc        TEXT NOT NULL
);
CREATE TABLE validate_runs(
	id          TEXT PRIMARY KEY,
	started_at  TEXT NOT NULL,
	finished_at TEXT NOT NULL DEFAULT '',
	state       TEXT NOT NULL,
	schedule_id TEXT NOT NULL DEFAULT '',
	doc         TEXT NOT NULL
);
CREATE INDEX validate_runs_at ON validate_runs(started_at);
CREATE TABLE validate_passed(
	key     TEXT PRIMARY KEY,
	run_id  TEXT NOT NULL,
	at      TEXT NOT NULL
);
CREATE TABLE validate_schedules(
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	options     TEXT NOT NULL,
	every_s     INTEGER NOT NULL,
	next_at     TEXT NOT NULL,
	last_run    TEXT NOT NULL DEFAULT '',
	last_note   TEXT NOT NULL DEFAULT '',
	created_by  TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL,
	lease_until TEXT NOT NULL DEFAULT ''
);
CREATE TABLE validate_controls(
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	log_path      TEXT NOT NULL,
	stopped_words TEXT NOT NULL DEFAULT '[]',
	tests         TEXT NOT NULL DEFAULT '[]',
	created_at    TEXT NOT NULL,
	created_by    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE layer_limits(
	layer    TEXT PRIMARY KEY,
	doc      TEXT NOT NULL,
	set_at   TEXT NOT NULL,
	set_by   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE layer_wrong_alarms(
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	layer   TEXT NOT NULL,
	ref     TEXT NOT NULL,
	source  TEXT NOT NULL,
	note    TEXT NOT NULL DEFAULT '',
	at      TEXT NOT NULL,
	by      TEXT NOT NULL DEFAULT '',
	counted INTEGER NOT NULL DEFAULT 0,
	UNIQUE(layer, ref)
);
CREATE INDEX layer_wrong_alarms_at ON layer_wrong_alarms(layer, at);
CREATE TABLE layer_reverts(
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	layer    TEXT NOT NULL,
	at       TEXT NOT NULL,
	from_mode TEXT NOT NULL,
	to_mode  TEXT NOT NULL,
	reason   TEXT NOT NULL,
	wrong    INTEGER NOT NULL,
	checked  INTEGER NOT NULL
);`)
	// blocking says that the alarm really stopped somebody, or would now;
	// event is the event it is about.
	store.Register("validate", 2, `
ALTER TABLE layer_wrong_alarms ADD COLUMN blocking INTEGER NOT NULL DEFAULT 1;
ALTER TABLE layer_wrong_alarms ADD COLUMN event TEXT NOT NULL DEFAULT '';
ALTER TABLE layer_reverts ADD COLUMN note TEXT NOT NULL DEFAULT '';
UPDATE layer_wrong_alarms SET event = ref WHERE source = 'person';`)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func readTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func timePtr(s string) *time.Time {
	t := readTime(s)
	if t.IsZero() {
		return nil
	}
	return &t
}

// ErrNotFound means there is no such plan, run, schedule or tool.
var ErrNotFound = errors.New("not found")

func (e *Engine) savePlan(ctx context.Context, p *Plan) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := e.DB.ExecContext(ctx, `DELETE FROM validate_plans WHERE expires_at < ?`, stamp(e.now().Add(-24*time.Hour))); err != nil {
		return fmt.Errorf("save the plan: %w", err)
	}
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO validate_plans(id, made_at, expires_at, doc) VALUES(?,?,?,?)`,
		p.ID, stamp(p.MadeAt), stamp(p.ExpiresAt), string(b)); err != nil {
		return fmt.Errorf("save the plan: %w", err)
	}
	return nil
}

// usePlan returns a plan and marks it used, so that one plan is one run.
func (e *Engine) usePlan(ctx context.Context, id string) (*Plan, error) {
	var doc, expires, used string
	err := e.DB.QueryRowContext(ctx, `SELECT doc, expires_at, used_at FROM validate_plans WHERE id = ?`, id).Scan(&doc, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("plan %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read the plan: %w", err)
	}
	if used != "" {
		return nil, refusef("this plan was already run. Make a new one, so that you see what happens now")
	}
	if !readTime(expires).After(e.now()) {
		return nil, refusef("this plan is more than %d minutes old. Make a new one, so that you see what happens now", int(PlanValid.Minutes()))
	}
	r, err := e.DB.ExecContext(ctx, `UPDATE validate_plans SET used_at = ? WHERE id = ? AND used_at = ''`, stamp(e.now()), id)
	if err != nil {
		return nil, fmt.Errorf("start the plan: %w", err)
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return nil, refusef("this plan was already run. Make a new one, so that you see what happens now")
	}
	var p Plan
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return nil, fmt.Errorf("read the plan: %w", err)
	}
	return &p, nil
}

func (e *Engine) saveRun(ctx context.Context, r *Run) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	fin := ""
	if r.FinishedAt != nil {
		fin = stamp(*r.FinishedAt)
	}
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO validate_runs(id, started_at, finished_at, state, schedule_id, doc) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET finished_at = excluded.finished_at, state = excluded.state, doc = excluded.doc`,
		r.ID, stamp(r.StartedAt), fin, r.State, r.ScheduleID, string(b)); err != nil {
		return fmt.Errorf("save the protection test: %w", err)
	}
	return nil
}

// Runs returns the latest runs, newest first.
func (e *Engine) Runs(ctx context.Context, limit int) ([]Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT doc FROM validate_runs ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read the protection tests: %w", err)
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		var r Run
		if err := json.Unmarshal([]byte(doc), &r); err != nil {
			return nil, fmt.Errorf("read a protection test: %w", err)
		}
		out = append(out, e.settle(r))
	}
	return out, rows.Err()
}

// settle says that a run ended without a result when the program that ran
// it is gone.
func (e *Engine) settle(r Run) Run {
	if r.State == RunGoing && e.now().Sub(r.StartedAt) > maxRun {
		r.State, r.Note = RunBroken, "The program that ran this test ended before the test did."
	}
	return r
}

// Run returns one run.
func (e *Engine) RunByID(ctx context.Context, id string) (*Run, error) {
	var doc string
	err := e.DB.QueryRowContext(ctx, `SELECT doc FROM validate_runs WHERE id = ?`, id).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("protection test %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read the protection test: %w", err)
	}
	var r Run
	if err := json.Unmarshal([]byte(doc), &r); err != nil {
		return nil, fmt.Errorf("read the protection test: %w", err)
	}
	r = e.settle(r)
	return &r, nil
}

// passedBefore reports whether a test worked earlier, which is how Kestiro
// knows that a protection that is gone now used to be there.
func (e *Engine) passedBefore(ctx context.Context, key string) (bool, error) {
	var n int
	if err := e.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM validate_passed WHERE key = ?`, key).Scan(&n); err != nil {
		return false, fmt.Errorf("read earlier protection tests: %w", err)
	}
	return n > 0, nil
}

func (e *Engine) markPassed(ctx context.Context, key, run string) error {
	_, err := e.DB.ExecContext(ctx, `INSERT INTO validate_passed(key, run_id, at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET run_id = excluded.run_id, at = excluded.at`, key, run, stamp(e.now()))
	if err != nil {
		return fmt.Errorf("save the protection test: %w", err)
	}
	return nil
}
