// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package runlog records sandbox runs in the local database so proofs can
// point at the run that produced them (proof.sandbox_run_id). It stores the
// backend, isolation level, limits hit and SHA-256 digests of the output,
// never the output itself (it may contain secrets from the project).
package runlog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("sandbox", 1, `
CREATE TABLE sandbox_runs (
	id            TEXT PRIMARY KEY,
	purpose       TEXT NOT NULL,
	runner        TEXT NOT NULL,
	isolation     INTEGER NOT NULL,
	image         TEXT NOT NULL DEFAULT '',
	network       TEXT NOT NULL,
	exit_code     INTEGER NOT NULL,
	timed_out     INTEGER NOT NULL DEFAULT 0,
	oom_killed    INTEGER NOT NULL DEFAULT 0,
	limit_hit     TEXT NOT NULL DEFAULT '',
	truncated     INTEGER NOT NULL DEFAULT 0,
	stdout_sha256 TEXT NOT NULL,
	stderr_sha256 TEXT NOT NULL,
	stdout_bytes  INTEGER NOT NULL,
	stderr_bytes  INTEGER NOT NULL,
	started_at    TEXT NOT NULL,
	duration_ms   INTEGER NOT NULL
);
CREATE INDEX sandbox_runs_started ON sandbox_runs(started_at);
`)
}

// Run is one recorded sandbox run.
type Run struct {
	ID           string          `json:"id"`
	Purpose      sandbox.Purpose `json:"purpose"`
	Runner       string          `json:"runner"`
	Isolation    sandbox.Level   `json:"isolation"`
	Image        string          `json:"image,omitempty"`
	Network      string          `json:"network"`
	ExitCode     int             `json:"exit_code"`
	TimedOut     bool            `json:"timed_out"`
	OOMKilled    bool            `json:"oom_killed"`
	LimitHit     string          `json:"limit_hit,omitempty"`
	Truncated    bool            `json:"truncated"`
	StdoutSHA256 string          `json:"stdout_sha256"`
	StderrSHA256 string          `json:"stderr_sha256"`
	StdoutBytes  int             `json:"stdout_bytes"`
	StderrBytes  int             `json:"stderr_bytes"`
	StartedAt    time.Time       `json:"started_at"`
	Duration     time.Duration   `json:"duration"`
}

// ErrNotFound is returned by Get for an unknown id.
var ErrNotFound = errors.New("sandbox run not found")

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// FromResult converts a sandbox result into a record.
func FromResult(p sandbox.Purpose, r sandbox.Result) Run {
	return Run{
		ID: r.ID, Purpose: p, Runner: r.Runner, Isolation: r.Isolation, Image: r.Image, Network: string(r.Network),
		ExitCode: r.ExitCode, TimedOut: r.TimedOut, OOMKilled: r.OOMKilled, LimitHit: r.LimitHit, Truncated: r.Truncated,
		StdoutSHA256: digest(r.Stdout), StderrSHA256: digest(r.Stderr), StdoutBytes: len(r.Stdout), StderrBytes: len(r.Stderr),
		StartedAt: r.Started.UTC(), Duration: r.Duration,
	}
}

// Record stores a run and returns the record.
func Record(ctx context.Context, db *store.DB, p sandbox.Purpose, r sandbox.Result) (Run, error) {
	run := FromResult(p, r)
	if run.ID == "" {
		return run, errors.New("record sandbox run: result has no id")
	}
	_, err := db.ExecContext(ctx, `INSERT INTO sandbox_runs(id, purpose, runner, isolation, image, network, exit_code,
		timed_out, oom_killed, limit_hit, truncated, stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes, started_at, duration_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		run.ID, string(run.Purpose), run.Runner, int(run.Isolation), run.Image, run.Network, run.ExitCode,
		b2i(run.TimedOut), b2i(run.OOMKilled), run.LimitHit, b2i(run.Truncated), run.StdoutSHA256, run.StderrSHA256,
		run.StdoutBytes, run.StderrBytes, run.StartedAt.Format(time.RFC3339Nano), run.Duration.Milliseconds())
	if err != nil {
		return run, fmt.Errorf("record sandbox run: %w", err)
	}
	return run, nil
}

// Get reads one run.
func Get(ctx context.Context, db *store.DB, id string) (Run, error) {
	var run Run
	var purpose, started string
	var iso, to, oom, tr int
	var durMS int64
	err := db.QueryRowContext(ctx, `SELECT id, purpose, runner, isolation, image, network, exit_code, timed_out, oom_killed,
		limit_hit, truncated, stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes, started_at, duration_ms
		FROM sandbox_runs WHERE id=?`, id).Scan(&run.ID, &purpose, &run.Runner, &iso, &run.Image, &run.Network, &run.ExitCode,
		&to, &oom, &run.LimitHit, &tr, &run.StdoutSHA256, &run.StderrSHA256, &run.StdoutBytes, &run.StderrBytes, &started, &durMS)
	if errors.Is(err, sql.ErrNoRows) {
		return run, ErrNotFound
	}
	if err != nil {
		return run, fmt.Errorf("read sandbox run: %w", err)
	}
	run.Purpose, run.Isolation = sandbox.Purpose(purpose), sandbox.Level(iso)
	run.TimedOut, run.OOMKilled, run.Truncated = to == 1, oom == 1, tr == 1
	run.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
	run.Duration = time.Duration(durMS) * time.Millisecond
	return run, nil
}
