// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Tables owned by the local API. Engines keep their own tables; these hold
// what only the console needs: the event history behind the stream, the
// audit log of console writes, settings that have no home in an engine yet
// (automation levels, notification choices, preferences), saved views, and
// records of fixes, reports, recoveries and agent modes started here.
func init() {
	store.Register("localapi", 1, `
CREATE TABLE api_events(
	id TEXT PRIMARY KEY,
	ts TEXT NOT NULL,
	source TEXT NOT NULL,
	kind TEXT NOT NULL,
	actor_kind TEXT NOT NULL,
	agent_id TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL
);
CREATE INDEX api_events_ts ON api_events(ts);
CREATE TABLE api_audit(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	actor TEXT NOT NULL,
	request_id TEXT NOT NULL,
	method TEXT NOT NULL,
	path TEXT NOT NULL,
	action TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	data TEXT NOT NULL DEFAULT ''
);
CREATE TABLE api_kv(
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE api_views(
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	query TEXT NOT NULL,
	sort TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE TABLE api_records(
	kind TEXT NOT NULL,
	id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	body TEXT NOT NULL,
	PRIMARY KEY(kind, id)
);
CREATE INDEX api_records_kind_created ON api_records(kind, created_at);
`)
	store.Register("localapi", 2, `
CREATE TABLE api_jobs(
	id TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	body TEXT NOT NULL
);
CREATE INDEX api_jobs_created ON api_jobs(created_at);
`)
}

// ---------------------------------------------------------------- key/value settings

func (s *Server) kvGet(ctx context.Context, key string, v any) (bool, error) {
	var raw string
	err := s.o.DB.QueryRowContext(ctx, `SELECT value FROM api_kv WHERE key=?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

func (s *Server) kvPut(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.o.DB.ExecContext(ctx, `INSERT INTO api_kv(key, value, updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, string(b), s.now().Format(time.RFC3339Nano))
	return err
}

// ---------------------------------------------------------------- records (fixes, reports, recoveries, agent modes)

func (s *Server) recPut(ctx context.Context, kind, id string, created time.Time, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.o.DB.ExecContext(ctx, `INSERT INTO api_records(kind, id, created_at, body) VALUES(?,?,?,?)
		ON CONFLICT(kind, id) DO UPDATE SET body=excluded.body`, kind, id, created.UTC().Format(time.RFC3339Nano), string(b))
	return err
}

func (s *Server) recGet(ctx context.Context, kind, id string, v any) (bool, error) {
	var raw string
	err := s.o.DB.QueryRowContext(ctx, `SELECT body FROM api_records WHERE kind=? AND id=?`, kind, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// recList returns every record of a kind, newest first.
func recList[T any](ctx context.Context, s *Server, kind string) ([]T, error) {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT body FROM api_records WHERE kind=? ORDER BY created_at DESC, id DESC`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var v T
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			continue
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- audit

// audit records a console write with the actor and the request id. Detail
// and data are redacted; a failure to write the audit line is logged, never
// shown to people.
func (s *Server) audit(r *http.Request, action, detail string, data any) {
	raw := ""
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			raw = redact.String(string(b))
		}
	}
	method, path := "", ""
	if r != nil {
		method, path = r.Method, r.URL.Path
	}
	_, err := s.o.DB.ExecContext(context.Background(), `INSERT INTO api_audit(at, actor, request_id, method, path, action, detail, data) VALUES(?,?,?,?,?,?,?,?)`,
		s.now().Format(time.RFC3339Nano), s.o.Actor, requestID(r), method, path, action, redact.String(detail), raw)
	if err != nil {
		s.logf("could not write the audit entry for %s: %v", action, err)
	}
}

// auditCount is used by tests.
func (s *Server) auditCount(ctx context.Context, action string) int {
	var n int
	_ = s.o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_audit WHERE action=?`, action).Scan(&n)
	return n
}
