// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

// advisoryLook is how often the advisories on this computer are compared
// with what changed. A new entry on the exploited list reaches people well
// within five minutes (TI-007).
const advisoryLook = time.Minute

// AdvisoryWatch checks every project on this computer again when advisories
// changed, and brings new advisories in from the sources a person allows.
type AdvisoryWatch struct {
	DB       *store.DB
	Findings *findings.Store
	// Fetcher contacts the enabled sources. Nil contacts nothing: only
	// advisories that are already on this computer count.
	Fetcher func() *ti.Fetcher
	// Every is how often the sources are asked (default 30 minutes).
	Every time.Duration
	Now   func() time.Time
	Logf  func(format string, args ...any)

	mu     sync.Mutex
	going  bool
	done   sync.WaitGroup
	stamp  string
	synced time.Time
}

func (w *AdvisoryWatch) now() time.Time {
	if w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

// changed is a short text that differs when an advisory, an exploited flaw
// or a project was added or changed.
func (w *AdvisoryWatch) changed(ctx context.Context) (string, error) {
	var out string
	err := w.DB.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*)||'/'||COALESCE(MAX(seen_at),'') FROM ti_kev)||'|'||
		(SELECT COUNT(*)||'/'||COALESCE(MAX(updated_at),'') FROM ti_advisories)||'|'||
		(SELECT COUNT(*) FROM projects)`).Scan(&out)
	if err != nil {
		return "", fmt.Errorf("look at the advisories: %w", err)
	}
	return out, nil
}

// Start looks in the background, so reading a large project never delays
// another alert. online lets it ask the sources when that is due. It returns
// at once when the last look is still going.
func (w *AdvisoryWatch) Start(ctx context.Context, online bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.going {
		return
	}
	w.going = true
	w.done.Add(1)
	go func() {
		defer w.done.Done()
		if err := w.Look(ctx, online); err != nil && ctx.Err() == nil && w.Logf != nil {
			w.Logf("Advisories: %v", err)
		}
		w.mu.Lock()
		w.going = false
		w.mu.Unlock()
	}()
}

// Wait returns when nothing is going any more.
func (w *AdvisoryWatch) Wait() { w.done.Wait() }

// Look checks the projects if advisories changed since the last look. What
// it finds is recorded as alerts, which the hub then sends.
func (w *AdvisoryWatch) Look(ctx context.Context, online bool) error {
	every := w.Every
	if every <= 0 {
		every = ti.DefaultWatchInterval
	}
	sync := online && w.Fetcher != nil && w.now().Sub(w.synced) >= every
	now, err := w.changed(ctx)
	if err != nil {
		return err
	}
	if !sync && now == w.stamp {
		return nil
	}
	projects, err := w.Findings.Projects(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range projects {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if st, err := os.Stat(p.Root); err != nil || !st.IsDir() {
			continue
		}
		if err := w.project(ctx, p, sync); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name, err))
		}
	}
	if sync {
		w.synced = w.now()
	}
	// Read before the sync brought more in, unless there was one: what
	// arrives while projects are read is looked at next time.
	if sync {
		if now, err = w.changed(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	w.stamp = now
	return errors.Join(errs...)
}

func (w *AdvisoryWatch) project(ctx context.Context, p findings.Project, sync bool) error {
	comps, _, err := ti.FindComponents(p.Root)
	if err != nil || len(comps) == 0 {
		return err
	}
	r := &ti.Runner{DB: ti.Open(w.DB), Root: p.Root, Offline: !sync, Now: w.Now}
	if sync {
		r.Fetcher = w.Fetcher()
	}
	rep, err := r.RunOnce(ctx)
	if err != nil || len(rep.NewAlerts) == 0 {
		return err
	}
	// Something new: record the findings too, so there is a page to open and
	// a finding to fix.
	r.Offline, r.Fetcher, r.Findings, r.ProjectID = true, nil, w.Findings, p.ID
	_, err = r.RunOnce(ctx)
	return err
}
