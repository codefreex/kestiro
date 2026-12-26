// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("watchers", 1, `
CREATE TABLE scheduled_jobs(
	id         TEXT PRIMARY KEY,
	data       TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE scheduled_job_runs(
	id          TEXT PRIMARY KEY,
	job_id      TEXT NOT NULL,
	cause       TEXT NOT NULL,
	status      TEXT NOT NULL,
	task_id     TEXT NOT NULL DEFAULT '',
	source_id   TEXT NOT NULL DEFAULT '',
	usd         REAL NOT NULL DEFAULT 0,
	detail      TEXT NOT NULL DEFAULT '',
	started_at  TEXT NOT NULL,
	finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX scheduled_job_runs_job ON scheduled_job_runs(job_id, started_at);
CREATE TABLE scheduled_job_journal(
	seq    INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id TEXT NOT NULL,
	run_id TEXT NOT NULL DEFAULT '',
	at     TEXT NOT NULL,
	text   TEXT NOT NULL
);
CREATE INDEX scheduled_job_journal_job ON scheduled_job_journal(job_id, seq);
CREATE TABLE scheduled_job_seen(
	job_id TEXT NOT NULL,
	key    TEXT NOT NULL,
	at     TEXT NOT NULL,
	PRIMARY KEY(job_id, key)
);`)
}

// Run is one run of a job.
type Run struct {
	ID         string    `json:"id"`
	JobID      string    `json:"job_id"`
	Cause      string    `json:"cause"`
	Status     string    `json:"status"`
	TaskID     string    `json:"task_id,omitempty"`
	SourceID   string    `json:"source_id,omitempty"`
	USD        float64   `json:"usd"`
	Detail     string    `json:"detail,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// Note is one journal entry of a job's memory.
type Note struct {
	Seq   int64     `json:"seq"`
	RunID string    `json:"run_id,omitempty"`
	At    time.Time `json:"at"`
	Text  string    `json:"text"`
}

// Store keeps jobs, runs and journals.
type Store struct {
	DB  *store.DB
	Now func() time.Time
}

func (st *Store) now() time.Time {
	if st.Now != nil {
		return st.Now().UTC()
	}
	return time.Now().UTC()
}

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// Jobs lists jobs, newest first.
func (st *Store) Jobs(ctx context.Context) ([]Job, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT data FROM scheduled_jobs ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list scheduled jobs: %w", err)
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var j Job
		if err := json.Unmarshal([]byte(data), &j); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Job returns one job.
func (st *Store) Job(ctx context.Context, id string) (Job, error) {
	var data string
	err := st.DB.QueryRowContext(ctx, `SELECT data FROM scheduled_jobs WHERE id=?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	var j Job
	return j, json.Unmarshal([]byte(data), &j)
}

// Insert stores a new job.
func (st *Store) Insert(ctx context.Context, j Job) error {
	b, _ := json.Marshal(j)
	_, err := st.DB.ExecContext(ctx, `INSERT INTO scheduled_jobs(id, data, created_at) VALUES(?,?,?)`, j.ID, string(b), ts(j.CreatedAt))
	if err != nil {
		return fmt.Errorf("save the scheduled job: %w", err)
	}
	return nil
}

// Save replaces a job.
func (st *Store) Save(ctx context.Context, j Job) error {
	b, _ := json.Marshal(j)
	res, err := st.DB.ExecContext(ctx, `UPDATE scheduled_jobs SET data=? WHERE id=?`, string(b), j.ID)
	if err != nil {
		return fmt.Errorf("save the scheduled job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes a job and its memory. Its runs stay for the record.
func (st *Store) Delete(ctx context.Context, id string) error {
	res, err := st.DB.ExecContext(ctx, `DELETE FROM scheduled_jobs WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("delete the scheduled job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, _ = st.DB.ExecContext(ctx, `DELETE FROM scheduled_job_journal WHERE job_id=?`, id)
	_, _ = st.DB.ExecContext(ctx, `DELETE FROM scheduled_job_seen WHERE job_id=?`, id)
	_, _ = st.DB.ExecContext(ctx, `DELETE FROM scheduled_job_pulls WHERE job_id=?`, id)
	return nil
}

// InsertRun records a run.
func (st *Store) InsertRun(ctx context.Context, r Run) error {
	_, err := st.DB.ExecContext(ctx, `INSERT INTO scheduled_job_runs(id, job_id, cause, status, task_id, source_id, usd, detail, started_at, finished_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.JobID, r.Cause, r.Status, r.TaskID, r.SourceID, r.USD, r.Detail, ts(r.StartedAt), ts(r.FinishedAt))
	if err != nil {
		return fmt.Errorf("record the run: %w", err)
	}
	return nil
}

// SaveRun updates a run.
func (st *Store) SaveRun(ctx context.Context, r Run) error {
	_, err := st.DB.ExecContext(ctx, `UPDATE scheduled_job_runs SET status=?, task_id=?, usd=?, detail=?, finished_at=? WHERE id=?`,
		r.Status, r.TaskID, r.USD, r.Detail, ts(r.FinishedAt), r.ID)
	if err != nil {
		return fmt.Errorf("record the run: %w", err)
	}
	return nil
}

// FinishRun writes how a run ended. It reports false when the run was
// already finished by another program.
func (st *Store) FinishRun(ctx context.Context, r Run) (bool, error) {
	res, err := st.DB.ExecContext(ctx, `UPDATE scheduled_job_runs SET status=?, usd=?, detail=?, finished_at=? WHERE id=? AND status=?`,
		r.Status, r.USD, r.Detail, ts(r.FinishedAt), r.ID, RunRunning)
	if err != nil {
		return false, fmt.Errorf("record the run: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// AskStop asks the program that runs a job's runs to stop them.
func (st *Store) AskStop(ctx context.Context, jobID, why string) error {
	if _, err := st.DB.ExecContext(ctx, `UPDATE scheduled_job_runs SET stop_why=? WHERE job_id=? AND status=?`, why, jobID, RunRunning); err != nil {
		return fmt.Errorf("stop the run: %w", err)
	}
	return nil
}

// StopsAsked returns the runs to stop and why.
func (st *Store) StopsAsked(ctx context.Context) (map[string]string, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT id, stop_why FROM scheduled_job_runs WHERE status=? AND stop_why<>''`, RunRunning)
	if err != nil {
		return nil, fmt.Errorf("list the runs to stop: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, why string
		if err := rows.Scan(&id, &why); err != nil {
			return nil, err
		}
		out[id] = why
	}
	return out, rows.Err()
}

const runCols = `id, job_id, cause, status, task_id, source_id, usd, detail, started_at, finished_at`

func scanRun(row interface{ Scan(...any) error }) (Run, error) {
	var r Run
	var st, fin string
	err := row.Scan(&r.ID, &r.JobID, &r.Cause, &r.Status, &r.TaskID, &r.SourceID, &r.USD, &r.Detail, &st, &fin)
	r.StartedAt, r.FinishedAt = parseTS(st), parseTS(fin)
	return r, err
}

// Runs lists a job's runs, newest first.
func (st *Store) Runs(ctx context.Context, jobID string) ([]Run, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT `+runCols+` FROM scheduled_job_runs WHERE job_id=? ORDER BY started_at DESC, id DESC`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Running lists runs still marked running.
func (st *Store) Running(ctx context.Context) ([]Run, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT `+runCols+` FROM scheduled_job_runs WHERE status=?`, RunRunning)
	if err != nil {
		return nil, fmt.Errorf("list running runs: %w", err)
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

// Spent sums what a job's runs cost since a time.
func (st *Store) Spent(ctx context.Context, jobID string, since time.Time) (float64, error) {
	var v sql.NullFloat64
	err := st.DB.QueryRowContext(ctx, `SELECT SUM(usd) FROM scheduled_job_runs WHERE job_id=? AND started_at>=?`, jobID, ts(since)).Scan(&v)
	return v.Float64, err
}

// AddNote appends to a job's journal.
func (st *Store) AddNote(ctx context.Context, jobID, runID, text string) error {
	_, err := st.DB.ExecContext(ctx, `INSERT INTO scheduled_job_journal(job_id, run_id, at, text) VALUES(?,?,?,?)`, jobID, runID, ts(st.now()), text)
	return err
}

// Notes returns a job's journal, newest first, at most limit entries.
func (st *Store) Notes(ctx context.Context, jobID string, limit int) ([]Note, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := st.DB.QueryContext(ctx, `SELECT seq, run_id, at, text FROM scheduled_job_journal WHERE job_id=? ORDER BY seq DESC LIMIT ?`, jobID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Note{}
	for rows.Next() {
		var n Note
		var at string
		if err := rows.Scan(&n.Seq, &n.RunID, &at, &n.Text); err != nil {
			return nil, err
		}
		n.At = parseTS(at)
		out = append(out, n)
	}
	return out, rows.Err()
}

// Seen reports whether a trigger source was recorded for a job.
func (st *Store) Seen(ctx context.Context, jobID, key string) (bool, error) {
	var n int
	err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM scheduled_job_seen WHERE job_id=? AND key=?`, jobID, key).Scan(&n)
	return n > 0, err
}

// MarkSeen records a trigger source once; it reports false when it was
// already seen.
func (st *Store) MarkSeen(ctx context.Context, jobID, key string) (bool, error) {
	res, err := st.DB.ExecContext(ctx, `INSERT OR IGNORE INTO scheduled_job_seen(job_id, key, at) VALUES(?,?,?)`, jobID, key, ts(st.now()))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// seen reports whether MarkSeen recorded a key.
func (st *Store) seen(ctx context.Context, jobID, key string) bool {
	var n int
	err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM scheduled_job_seen WHERE job_id=? AND key=?`, jobID, key).Scan(&n)
	return err == nil && n > 0
}

// unsee forgets a trigger source whose run did not start.
func (st *Store) unsee(ctx context.Context, jobID, key string) error {
	_, err := st.DB.ExecContext(ctx, `DELETE FROM scheduled_job_seen WHERE job_id=? AND key=?`, jobID, key)
	return err
}
