// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	// Where the automatic check of each scan is, so the console can show it,
	// also for a scan that was started in a terminal.
	store.Register("verify_auto", 2, `
CREATE TABLE verify_auto_state (
	project_id TEXT NOT NULL,
	scan_id    TEXT NOT NULL,
	state      TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (project_id, scan_id)
);
`)
}

// Status values of an AutoState.
const (
	AutoRunning = "running"
	AutoDone    = "done"
	AutoStopped = "stopped" // Stopped and Why say why
)

const (
	autoBeat  = 15 * time.Second
	autoStale = time.Minute
)

// AutoState is where the automatic check of one scan is, or how it ended.
type AutoState struct {
	Status string `json:"status"`
	AutoProgress
	// Left are findings that were not checked yet.
	Left []string `json:"left,omitempty"`
	// Secrets are findings that need a live check with the provider.
	Secrets []string `json:"secrets,omitempty"`
	Stopped Stopped  `json:"stopped,omitempty"`
	Why     string   `json:"why,omitempty"`
}

// LoadAutoState returns the state of a scan's automatic check, or nil when
// there was none. A check whose program ended without saying so, for example
// after a crash, is reported as interrupted.
func LoadAutoState(ctx context.Context, db *store.DB, projectID, scanID string) (*AutoState, error) {
	if db == nil {
		return nil, nil
	}
	var raw string
	var at int64
	err := db.QueryRowContext(ctx, `SELECT state, updated_at FROM verify_auto_state WHERE project_id=? AND scan_id=?`, projectID, scanID).Scan(&raw, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the state of the check: %w", err)
	}
	var s AutoState
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, fmt.Errorf("read the state of the check: %w", err)
	}
	if s.Status == AutoRunning && time.Since(time.Unix(at, 0)) > autoStale {
		s.Status, s.Stopped, s.Why, s.Current = AutoStopped, StoppedInterrupted, "it was interrupted", ""
	}
	return &s, nil
}

// autoKeeper saves the state while a check runs.
type autoKeeper struct {
	db            *store.DB
	project, scan string
	log           func(string, ...any)

	mu    sync.Mutex
	state AutoState
	stop  chan struct{}
	done  chan struct{}
}

func keepAutoState(ctx context.Context, db *store.DB, o *AutoOptions) *autoKeeper {
	k := &autoKeeper{db: db, project: o.ProjectID, scan: o.ScanID, log: o.log, state: AutoState{Status: AutoRunning}}
	if db == nil || o.ScanID == "" {
		k.db = nil
		return k
	}
	k.stop, k.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(k.done)
		t := time.NewTicker(autoBeat)
		defer t.Stop()
		for {
			select {
			case <-k.stop:
				return
			case <-t.C:
				k.save(ctx)
			}
		}
	}()
	return k
}

func (k *autoKeeper) progress(ctx context.Context, p AutoProgress, left []string) {
	k.mu.Lock()
	k.state.AutoProgress, k.state.Left = p, left
	k.mu.Unlock()
	k.save(ctx)
}

// finish writes how the check ended.
func (k *autoKeeper) finish(ctx context.Context, r *AutoResult, err error) {
	if k.db == nil {
		return
	}
	close(k.stop)
	<-k.done
	k.mu.Lock()
	k.state.Status, k.state.Current = AutoDone, ""
	if r != nil {
		k.state.Left, k.state.Secrets, k.state.Stopped, k.state.Why = r.Left, r.Secrets, r.Stopped, r.Why
	}
	if err != nil {
		k.state.Stopped, k.state.Why = StoppedErrors, "it ran into a problem"
	}
	if k.state.Stopped != "" || len(k.state.Left) > 0 {
		k.state.Status = AutoStopped
	}
	k.mu.Unlock()
	k.save(ctx)
}

func (k *autoKeeper) save(ctx context.Context) {
	if k.db == nil {
		return
	}
	k.mu.Lock()
	raw, err := json.Marshal(k.state)
	k.mu.Unlock()
	if err != nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := k.db.ExecContext(sctx, `INSERT INTO verify_auto_state(project_id, scan_id, state, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(project_id, scan_id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at`,
		k.project, k.scan, string(raw), time.Now().Unix()); err != nil {
		k.log("The progress could not be saved: %v", err)
	}
}
