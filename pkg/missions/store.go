// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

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
	store.Register("missions", 1, `
CREATE TABLE IF NOT EXISTS missions(
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	status     TEXT NOT NULL,
	created_at TEXT NOT NULL,
	data       TEXT NOT NULL,
	history    TEXT NOT NULL DEFAULT '[]',
	run_opts   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS missions_created ON missions(created_at);
CREATE TABLE IF NOT EXISTS mission_turns(
	mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
	no         INTEGER NOT NULL,
	data       TEXT NOT NULL,
	PRIMARY KEY(mission_id, no)
);
CREATE TABLE IF NOT EXISTS mission_calls(
	id         TEXT PRIMARY KEY,
	mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
	started_at TEXT NOT NULL,
	data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS mission_calls_mission ON mission_calls(mission_id, started_at);
CREATE TABLE IF NOT EXISTS mission_spans(
	id         TEXT PRIMARY KEY,
	mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
	started_at TEXT NOT NULL,
	data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS mission_spans_mission ON mission_spans(mission_id, started_at);
CREATE TABLE IF NOT EXISTS mission_events(
	mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
	seq        INTEGER NOT NULL,
	kind       TEXT NOT NULL,
	at         TEXT NOT NULL,
	data       TEXT NOT NULL,
	PRIMARY KEY(mission_id, seq)
);`)
}

// Store keeps missions in the local database. Everything written here was
// redacted by the engine first.
type Store struct {
	db *store.DB
}

// NewStore opens the mission store.
func NewStore(db *store.DB) *Store { return &Store{db: db} }

const tsFormat = "2006-01-02T15:04:05.000000Z07:00"

// record is the stored mission row.
type record struct {
	Detail  Detail
	History []historyMsg
	Opts    RunOptions
}

type historyMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (s *Store) save(ctx context.Context, r *record) error {
	d := r.Detail
	d.Turns, d.Spans = nil, nil
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	hist, _ := json.Marshal(r.History)
	opts, _ := json.Marshal(r.Opts)
	_, err = s.db.ExecContext(ctx, `INSERT INTO missions(id,project_id,status,created_at,data,history,run_opts) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data, history=excluded.history, run_opts=excluded.run_opts`,
		d.ID, d.ProjectID, string(d.Status), d.CreatedAt.UTC().Format(tsFormat), string(data), string(hist), string(opts))
	if err != nil {
		return fmt.Errorf("save thread: %w", err)
	}
	return nil
}

func (s *Store) load(ctx context.Context, id string) (*record, error) {
	var data, hist, opts string
	err := s.db.QueryRowContext(ctx, `SELECT data,history,run_opts FROM missions WHERE id=?`, id).Scan(&data, &hist, &opts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrUnknownMission, id)
	}
	if err != nil {
		return nil, fmt.Errorf("read thread: %w", err)
	}
	r := &record{}
	if err := json.Unmarshal([]byte(data), &r.Detail); err != nil {
		return nil, fmt.Errorf("read thread: %w", err)
	}
	_ = json.Unmarshal([]byte(hist), &r.History)
	_ = json.Unmarshal([]byte(opts), &r.Opts)
	if r.Detail.Plan == nil {
		r.Detail.Plan = []PlanStep{}
	}
	if r.Detail.Findings == nil {
		r.Detail.Findings = []FindingRef{}
	}
	if r.Detail.RunsOn == "" {
		r.Detail.RunsOn = RunsOnThisComputer
	}
	return r, nil
}

func (s *Store) saveTurn(ctx context.Context, missionID string, t Turn) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO mission_turns(mission_id,no,data) VALUES(?,?,?)
		ON CONFLICT(mission_id,no) DO UPDATE SET data=excluded.data`, missionID, t.No, string(b))
	if err != nil {
		return fmt.Errorf("save turn: %w", err)
	}
	return nil
}

func (s *Store) turns(ctx context.Context, missionID string) ([]Turn, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM mission_turns WHERE mission_id=? ORDER BY no`, missionID)
	if err != nil {
		return nil, fmt.Errorf("read turns: %w", err)
	}
	defer rows.Close()
	out := []Turn{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var t Turn
		if json.Unmarshal([]byte(b), &t) == nil {
			out = append(out, t)
		}
	}
	return out, rows.Err()
}

func (s *Store) saveCall(ctx context.Context, missionID string, c ToolCall) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO mission_calls(id,mission_id,started_at,data) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data`, c.ID, missionID, c.StartedAt.UTC().Format(tsFormat), string(b))
	if err != nil {
		return fmt.Errorf("save tool call: %w", err)
	}
	return nil
}

// ToolCalls lists a mission's tool calls, oldest first.
func (s *Store) ToolCalls(ctx context.Context, missionID string) ([]ToolCall, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM mission_calls WHERE mission_id=? ORDER BY started_at, rowid`, missionID)
	if err != nil {
		return nil, fmt.Errorf("read tool calls: %w", err)
	}
	defer rows.Close()
	out := []ToolCall{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var c ToolCall
		if json.Unmarshal([]byte(b), &c) == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func (s *Store) saveSpan(ctx context.Context, missionID string, sp Span) error {
	b, err := json.Marshal(sp)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO mission_spans(id,mission_id,started_at,data) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data`, sp.ID, missionID, sp.StartedAt.UTC().Format(tsFormat), string(b))
	if err != nil {
		return fmt.Errorf("save span: %w", err)
	}
	return nil
}

func (s *Store) spans(ctx context.Context, missionID string) ([]Span, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM mission_spans WHERE mission_id=? ORDER BY started_at, rowid`, missionID)
	if err != nil {
		return nil, fmt.Errorf("read spans: %w", err)
	}
	defer rows.Close()
	out := []Span{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var sp Span
		if json.Unmarshal([]byte(b), &sp) == nil {
			out = append(out, sp)
		}
	}
	return out, rows.Err()
}

func (s *Store) appendEvent(ctx context.Context, missionID string, ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO mission_events(mission_id,seq,kind,at,data) VALUES(?,?,?,?,?)`,
		missionID, ev.Seq, ev.Kind, ev.At.UTC().Format(tsFormat), string(b))
	if err != nil {
		return fmt.Errorf("save thread event: %w", err)
	}
	return nil
}

func (s *Store) lastSeq(ctx context.Context, missionID string) (int64, error) {
	var n sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(seq) FROM mission_events WHERE mission_id=?`, missionID).Scan(&n); err != nil {
		return 0, err
	}
	return n.Int64, nil
}

// Events lists a mission's events after seq, oldest first.
func (s *Store) Events(ctx context.Context, missionID string, after int64, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM mission_events WHERE mission_id=? AND seq>? ORDER BY seq LIMIT ?`, missionID, after, limit)
	if err != nil {
		return nil, fmt.Errorf("read thread events: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var ev Event
		if json.Unmarshal([]byte(b), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, rows.Err()
}

// Filter narrows List.
type Filter struct {
	Status    Status
	ProjectID string
}

// List returns missions, newest first.
func (s *Store) List(ctx context.Context, f Filter) ([]Mission, error) {
	q := `SELECT data FROM missions WHERE 1=1`
	var args []any
	if f.Status != "" {
		q += ` AND status=?`
		args = append(args, string(f.Status))
	}
	if f.ProjectID != "" {
		q += ` AND project_id=?`
		args = append(args, f.ProjectID)
	}
	q += ` ORDER BY created_at DESC, rowid DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list threads: %w", err)
	}
	defer rows.Close()
	out := []Mission{}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var d Detail
		if json.Unmarshal([]byte(b), &d) == nil {
			if d.RunsOn == "" {
				d.RunsOn = RunsOnThisComputer
			}
			out = append(out, d.Mission)
		}
	}
	return out, rows.Err()
}

// Detail returns one mission with turns and spans.
func (s *Store) Detail(ctx context.Context, id string) (*Detail, error) {
	// The sequence is read first: everything up to it is in the snapshot,
	// and events after it may be too (they are safe to apply again).
	seq, err := s.lastSeq(ctx, id)
	if err != nil {
		return nil, err
	}
	r, err := s.load(ctx, id)
	if err != nil {
		return nil, err
	}
	d := r.Detail
	d.LastSeq = seq
	if d.Turns, err = s.turns(ctx, id); err != nil {
		return nil, err
	}
	if d.Spans, err = s.spans(ctx, id); err != nil {
		return nil, err
	}
	return &d, nil
}

// unfinished lists missions a crashed process left active.
func (s *Store) unfinished(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM missions WHERE status IN ('queued','running','waiting_for_approval')`)
	if err != nil {
		return nil, err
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

func tp(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}
