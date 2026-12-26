// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
)

const (
	beat = 20 * time.Second
	// lost is the silence after which the process that made a fix is gone.
	lost = 2 * time.Minute
)

// MakeRun is one fix to make and record.
type MakeRun struct {
	// ID is the id of the new record ("" for a new one).
	ID      string
	Finding *findings.Finding
	Origin  string
	By      string
	Root    string
	// Protected are the project's protected branch patterns.
	Protected []string
	// Package is the upgrade a watcher asked for.
	Package string
	// Began is called with the new record before the work starts.
	Began func(*Record)
	// Run makes the fix. Its context saves every step as it happens.
	Run func(ctx context.Context) (*fix.Result, error)
}

// Make records a fix from its first step to its result. The error is the one
// of the run; the record then says the same.
func (s *Service) Make(ctx context.Context, m MakeRun) (*Record, *fix.Result, error) {
	if m.Finding.Status == core.StatusFixed || m.Finding.Status == core.StatusAccepted {
		res, err := m.Run(ctx) // it says why there is nothing to do
		return nil, res, err
	}
	// One fix at a time for a finding, whoever asks for it.
	busy, err := s.List(ctx, Filter{FindingUID: m.Finding.UID, Statuses: []Status{StatusMaking, StatusTesting}})
	if err != nil {
		return nil, nil, err
	}
	if len(busy) > 0 {
		if err := s.Interrupted(ctx); err != nil {
			return nil, nil, err
		}
		if busy, err = s.List(ctx, Filter{FindingUID: m.Finding.UID, Statuses: []Status{StatusMaking, StatusTesting}}); err != nil {
			return nil, nil, err
		}
		if len(busy) > 0 {
			return busy[0], nil, core.Usage("a fix for %s is being made already (started by %s)", m.Finding.ID, busy[0].StartedBy)
		}
	}
	if m.ID == "" {
		m.ID = core.NewID("fix")
	}
	r, err := s.begin(ctx, m.ID, m.Finding, orText(m.Origin, OriginPerson), m.By, true)
	if errors.Is(err, errMaking) { // somebody else asked in the same moment
		if busy, err := s.List(ctx, Filter{FindingUID: m.Finding.UID, Statuses: []Status{StatusMaking, StatusTesting}}); err == nil && len(busy) > 0 {
			return busy[0], nil, core.Usage("a fix for %s is being made already (started by %s)", m.Finding.ID, busy[0].StartedBy)
		}
		return nil, nil, core.Usage("a fix for %s is being made already", m.Finding.ID)
	}
	if err != nil {
		return nil, nil, err
	}
	if m.Package != "" {
		if r, err = s.Update(ctx, r.ID, func(r *Record) error { r.Package = m.Package; return nil }); err != nil {
			return nil, nil, err
		}
	}
	if m.Began != nil {
		m.Began(r)
	}
	quiet := s.alive(r.ID)
	res, runErr := m.Run(fix.WithSteps(ctx, func(st fix.Step) { _ = s.Step(context.WithoutCancel(ctx), r.ID, st) }))
	quiet()
	if r, err = s.Finish(ctx, r.ID, m.Root, m.Protected, res, runErr); err != nil {
		return nil, res, errors.Join(runErr, err)
	}
	return r, res, runErr
}

// alive tells other processes that this fix is still being made.
func (s *Service) alive(id string) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(s.every())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = s.DB.ExecContext(ctx, `UPDATE fix_records SET updated_at=? WHERE id=?`, s.now().Format(ts), id)
			}
		}
	}()
	return func() { cancel(); <-done }
}

// Interrupted marks the fixes whose process ended while it was making them.
func (s *Service) Interrupted(ctx context.Context) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM fix_records WHERE status IN (?,?) AND updated_at<?`, string(StatusMaking), string(StatusTesting), s.now().Add(-lost).Format(ts))
	if err != nil {
		return fmt.Errorf("list fixes: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("list fixes: %w", err)
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("list fixes: %w", err)
	}
	for _, id := range ids {
		was := false
		r, err := s.Update(ctx, id, func(r *Record) error {
			if was = r.Status.Running(); !was {
				return nil
			}
			r.Status, r.Error = StatusStopped, "Kestiro ended before this fix was finished. Start it again to continue where it was."
			end := s.now()
			for i := range r.Steps {
				if r.Steps[i].State == fix.StepRunning {
					r.Steps[i].State, r.Steps[i].Detail, r.Steps[i].EndedAt = fix.StepFailed, "Not finished", &end
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if was {
			if err := s.event(ctx, r, Kestiro, "stopped", "The fix for "+r.FindingID+" was not finished"); err != nil {
				return err
			}
		}
	}
	return nil
}
