// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
)

// Schedule repeats a set of tests. What it does was shown to a person as a
// plan when it was made. Every cycle makes a fresh plan, so a system whose
// proof of ownership ended is no longer tested.
type Schedule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Options   Options   `json:"options"`
	EveryS    int64     `json:"every_seconds"`
	NextAt    time.Time `json:"next_at"`
	LastRun   string    `json:"last_run,omitempty"`
	LastNote  string    `json:"last_note,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func (s Schedule) every() time.Duration { return time.Duration(s.EveryS) * time.Second }

// Limits for how often a schedule runs.
const (
	MinEvery     = 15 * time.Minute
	MaxEvery     = 31 * 24 * time.Hour
	DefaultEvery = 24 * time.Hour
)

// AddSchedule repeats the tests of a plan that a person saw.
func (e *Engine) AddSchedule(ctx context.Context, name string, planID string, every time.Duration) (*Schedule, error) {
	if every == 0 {
		every = DefaultEvery
	}
	if every < MinEvery || every > MaxEvery {
		return nil, core.Usage("tests can repeat every 15 minutes at most and every 31 days at least")
	}
	if name = strings.TrimSpace(name); name == "" {
		name = "Protection tests"
	}
	if len(name) > 80 || strings.ContainsAny(name, "\r\n") {
		return nil, core.Usage("give a name of at most 80 characters")
	}
	p, err := e.usePlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	if p.WillRun() == 0 {
		return nil, refusef("none of these tests can run here, so there is nothing to repeat")
	}
	o := p.Options
	// The tests are named, so that a newer Kestiro does not start tests
	// that nobody agreed to.
	o.Tests = nil
	for _, s := range p.Steps {
		if s.Will {
			o.Tests = append(o.Tests, s.ID)
		}
	}
	now := e.now().UTC()
	s := &Schedule{ID: core.NewID("every"), Name: name, Options: o, EveryS: int64(every / time.Second), NextAt: now, CreatedBy: e.Actor, CreatedAt: now}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO validate_schedules(id, name, options, every_s, next_at, created_by, created_at) VALUES(?,?,?,?,?,?,?)`,
		s.ID, s.Name, string(b), s.EveryS, stamp(s.NextAt), s.CreatedBy, stamp(s.CreatedAt)); err != nil {
		return nil, fmt.Errorf("save the schedule: %w", err)
	}
	return s, nil
}

// Schedules lists the repeated tests.
func (e *Engine) Schedules(ctx context.Context) ([]Schedule, error) {
	rows, err := e.DB.QueryContext(ctx, `SELECT id, name, options, every_s, next_at, last_run, last_note, created_by, created_at FROM validate_schedules ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("read the schedules: %w", err)
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		var s Schedule
		var o, next, at string
		if err := rows.Scan(&s.ID, &s.Name, &o, &s.EveryS, &next, &s.LastRun, &s.LastNote, &s.CreatedBy, &at); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(o), &s.Options); err != nil {
			return nil, fmt.Errorf("read a schedule: %w", err)
		}
		s.NextAt, s.CreatedAt = readTime(next), readTime(at)
		out = append(out, s)
	}
	return out, rows.Err()
}

// RemoveSchedule ends the repetition. Earlier results stay.
func (e *Engine) RemoveSchedule(ctx context.Context, id string) error {
	r, err := e.DB.ExecContext(ctx, `DELETE FROM validate_schedules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("remove the schedule: %w", err)
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return fmt.Errorf("schedule %s: %w", id, ErrNotFound)
	}
	return nil
}

// RunDue runs every schedule whose time has come. Several Kestiro programs
// can call it: only one of them gets each cycle.
func (e *Engine) RunDue(ctx context.Context) ([]*Run, error) {
	list, err := e.Schedules(ctx)
	if err != nil {
		return nil, err
	}
	var out []*Run
	var errs []error
	for _, s := range list {
		now := e.now().UTC()
		if s.NextAt.After(now) || ctx.Err() != nil {
			continue
		}
		if e.stopped() {
			return out, nil // the cycle stays due until the agents go on
		}
		r, err := e.DB.ExecContext(ctx, `UPDATE validate_schedules SET lease_until = ? WHERE id = ? AND next_at = ? AND lease_until < ?`,
			stamp(now.Add(maxRun+time.Minute)), s.ID, stamp(s.NextAt), stamp(now))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if n, _ := r.RowsAffected(); n != 1 {
			continue
		}
		run, note, err := e.cycle(ctx, &s)
		if errors.Is(err, errBusy) || errors.Is(err, ErrStopped) {
			// Not this moment, but the cycle stays due.
			if _, err := e.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE validate_schedules SET lease_until = '' WHERE id = ?`, s.ID); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if run != nil {
			out = append(out, run)
			s.LastRun = run.ID
			if note == "" {
				note = run.Note
			}
		}
		if _, err := e.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE validate_schedules SET next_at = ?, last_run = ?, last_note = ?, lease_until = '' WHERE id = ?`,
			stamp(now.Add(s.every())), s.LastRun, note, s.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return out, errors.Join(errs...)
}

func (e *Engine) cycle(ctx context.Context, s *Schedule) (*Run, string, error) {
	p, err := e.Plan(ctx, s.Options)
	if err == nil {
		var run *Run
		if run, err = e.run(ctx, p.ID, s.ID); err == nil {
			return run, "", nil
		}
	}
	if errors.Is(err, errBusy) || errors.Is(err, ErrStopped) {
		return nil, "", err
	}
	if e.Tell != nil && ctx.Err() == nil {
		_ = e.Tell(context.WithoutCancel(ctx), "protection-schedule:"+s.ID+":"+e.now().UTC().Format("2006-01-02"), notify.Event{ID: s.ID, Type: notify.EventControlUnhealthy, Time: e.now(),
			Severity: core.SevMedium, Title: "The protection tests " + s.Name + " did not run", Summary: err.Error(), Link: "/protection-tests"})
	}
	return nil, "This cycle could not run: " + err.Error(), err
}

// Loop runs due schedules and watches the wrong-alarm limits until ctx ends.
func (e *Engine) Loop(ctx context.Context, look time.Duration, onError func(error)) {
	if look <= 0 {
		look = 30 * time.Second
	}
	t := time.NewTicker(look)
	defer t.Stop()
	for {
		if _, err := e.RunDue(ctx); err != nil && ctx.Err() == nil && onError != nil {
			onError(err)
		}
		if err := e.CheckLimits(ctx); err != nil && ctx.Err() == nil && onError != nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
