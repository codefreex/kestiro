// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Clean-up on schedule (REC-015). Every long-running part of Kestiro (the
// console, the Guard gateway and database proxies, a store listener and
// kestiro recover watch) runs a Janitor. Each database and store remembers
// when it was cleaned last, so several of them side by side do the work once.

func init() {
	store.Register("rewind", 3, `
CREATE TABLE rewind_cleanups(
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	cleaned_at TEXT,
	removed INTEGER NOT NULL DEFAULT 0,
	keep_seconds INTEGER NOT NULL DEFAULT 0,
	problem TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(kind, name)
);`)
}

// CleanupEvery is how often old history is removed.
const CleanupEvery = 6 * time.Hour

// The kinds of place a Janitor looks after.
const (
	CleanupDatabase = "database"
	CleanupStore    = "store"
)

// Cleanup is the clean-up state of one database or store.
type Cleanup struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Keep is how long history is kept.
	Keep      time.Duration `json:"keep"`
	CheckedAt time.Time     `json:"checked_at"`
	CleanedAt *time.Time    `json:"cleaned_at,omitempty"`
	NextAt    *time.Time    `json:"next_at,omitempty"`
	// Removed is how many records the last clean-up that found any removed.
	Removed int64  `json:"removed"`
	Problem string `json:"problem,omitempty"`
}

// Cleanups returns the clean-up state of every database and store.
func (l *Local) Cleanups(ctx context.Context) ([]Cleanup, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT kind, name, checked_at, COALESCE(cleaned_at, ''), removed, keep_seconds, problem FROM rewind_cleanups c
		WHERE EXISTS (SELECT 1 FROM rewind_sources s WHERE c.kind = 'database' AND s.name = c.name)
		   OR EXISTS (SELECT 1 FROM rewind_store_sources s WHERE c.kind = 'store' AND s.name = c.name) ORDER BY kind, name`)
	if err != nil {
		return nil, fmt.Errorf("read the clean-up state: %w", err)
	}
	defer rows.Close()
	var out []Cleanup
	for rows.Next() {
		var c Cleanup
		var checked, cleaned string
		var keep int64
		if err := rows.Scan(&c.Kind, &c.Name, &checked, &cleaned, &c.Removed, &keep, &c.Problem); err != nil {
			return nil, err
		}
		c.CheckedAt, c.Keep = parseTimeText(checked), time.Duration(keep)*time.Second
		if t := parseTimeText(cleaned); !t.IsZero() {
			next := t.Add(CleanupEvery)
			c.CleanedAt, c.NextAt = &t, &next
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (l *Local) saveCleanup(ctx context.Context, c Cleanup) error {
	var cleaned any
	if c.CleanedAt != nil {
		cleaned = c.CleanedAt.UTC().Format(timeFormat)
	}
	_, err := l.db.ExecContext(ctx, `INSERT INTO rewind_cleanups(kind, name, checked_at, cleaned_at, removed, keep_seconds, problem) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(kind, name) DO UPDATE SET checked_at=excluded.checked_at, cleaned_at=COALESCE(excluded.cleaned_at, cleaned_at),
		removed=CASE WHEN excluded.removed > 0 THEN excluded.removed ELSE removed END, keep_seconds=CASE WHEN excluded.keep_seconds > 0 THEN excluded.keep_seconds ELSE keep_seconds END, problem=excluded.problem`,
		c.Kind, c.Name, c.CheckedAt.UTC().Format(timeFormat), cleaned, c.Removed, int64(c.Keep/time.Second), c.Problem)
	if err != nil {
		return fmt.Errorf("save the clean-up state: %w", err)
	}
	return nil
}

// Janitor removes old change history from every captured database and store,
// makes recording follow changed tables, and reads PostgreSQL's log for
// databases that are recorded from it.
type Janitor struct {
	Local *Local
	// Every is how often each place is cleaned (default CleanupEvery).
	Every time.Duration
	// Look is how often to look for new databases and due work (default one
	// minute).
	Look time.Duration
	// OnErr hears about problems; it may be nil. A problem with one database
	// never stops the others, and is kept for Cleanups.
	OnErr func(name string, err error)
}

func (j *Janitor) report(name string, err error) {
	if j.OnErr != nil && err != nil {
		j.OnErr(name, err)
	}
}

// Run works until ctx ends.
func (j *Janitor) Run(ctx context.Context) {
	look := j.Look
	if look <= 0 {
		look = time.Minute
	}
	type watched struct {
		dsn  string
		stop context.CancelFunc
	}
	open := map[string]watched{}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		if _, err := j.stores(ctx, false); err != nil && ctx.Err() == nil {
			j.report("", err)
		}
		for name, err := range j.Local.LookAtPlaces(ctx) {
			if ctx.Err() == nil {
				j.report(name, err)
			}
		}
		srcs, err := j.Local.Sources(ctx)
		if err != nil && ctx.Err() == nil {
			j.report("", err)
		}
		if err == nil {
			have := map[string]bool{}
			for _, s := range srcs {
				have[s.Name] = true
				if w, ok := open[s.Name]; ok {
					if w.dsn == s.DSN {
						continue
					}
					w.stop()
				}
				c, stop := context.WithCancel(ctx)
				open[s.Name] = watched{s.DSN, stop}
				wg.Add(1)
				go func() { defer wg.Done(); defer stop(); j.watch(c, s, look) }()
			}
			for n, w := range open {
				if !have[n] {
					w.stop()
					delete(open, n)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(look):
		}
	}
}

// watch looks after one database.
func (j *Janitor) watch(ctx context.Context, s Source, look time.Duration) {
	for ctx.Err() == nil {
		t, err := Open(ctx, s.Engine, s.DSN, s.Name)
		if err == nil {
			fctx, stop := context.WithCancel(ctx)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { // reading the log cannot wait for the next look
				defer wg.Done()
				said := ""
				t.Follow(fctx, 0, func(err error) {
					if m := err.Error(); m != said {
						said = m
						j.report(s.Name, err)
					}
				})
			}()
			for ctx.Err() == nil && err == nil {
				_, err = j.database(ctx, t, false)
				wait(ctx, look)
			}
			stop()
			wg.Wait()
			t.Close()
		}
		if err != nil && ctx.Err() == nil {
			j.failed(ctx, CleanupDatabase, s.Name, err)
			wait(ctx, look)
		}
	}
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (j *Janitor) failed(ctx context.Context, kind, name string, err error) Cleanup {
	c := Cleanup{Kind: kind, Name: name, CheckedAt: j.Local.now(), Problem: redact.String(err.Error())}
	j.report(name, err)
	j.report(name, j.Local.saveCleanup(ctx, c))
	return c
}

func (j *Janitor) every() time.Duration {
	if j.Every > 0 {
		return j.Every
	}
	return CleanupEvery
}

// database cleans one database when it is due.
func (j *Janitor) database(ctx context.Context, t *Target, force bool) (*Cleanup, error) {
	c := Cleanup{Kind: CleanupDatabase, Name: t.Name, CheckedAt: j.Local.now()}
	s, err := t.Settings(ctx)
	if errors.Is(err, ErrNotCaptured) {
		c.Problem = "Nothing is recorded here any more. Start again with: kestiro recover capture"
		return &c, j.Local.saveCleanup(ctx, c)
	}
	if err != nil {
		return nil, err
	}
	c.Keep = s.Retention
	if _, err := t.Renew(ctx); err != nil {
		return nil, err
	}
	due := j.every()
	if force {
		due = 0
	}
	rep, err := t.PurgeIfDue(ctx, due)
	if err != nil {
		return nil, err
	}
	if rep != nil {
		c.Removed = rep.Total()
	}
	if last, err := getSetting(ctx, t.d, t.DB, "last_purge"); err == nil {
		if at := parseTimeText(last); !at.IsZero() {
			c.CleanedAt = &at
		}
	}
	return &c, j.Local.saveCleanup(ctx, c)
}

func (j *Janitor) stores(ctx context.Context, force bool) ([]Cleanup, error) {
	list, err := j.Local.Stores(ctx)
	if err != nil {
		return nil, err
	}
	known, err := j.Local.Cleanups(ctx)
	if err != nil {
		return nil, err
	}
	last := map[string]time.Time{}
	for _, k := range known {
		if k.Kind == CleanupStore && k.CleanedAt != nil {
			last[k.Name] = *k.CleanedAt
		}
	}
	var out []Cleanup
	for _, s := range list {
		now := j.Local.now()
		if !force && now.Sub(last[s.Name]) < j.every() {
			continue
		}
		c := &StoreCapture{Src: s, l: j.Local}
		n, err := c.Purge(ctx)
		if err != nil {
			out = append(out, j.failed(ctx, CleanupStore, s.Name, err))
			continue
		}
		x := Cleanup{Kind: CleanupStore, Name: s.Name, Keep: c.keep(), CheckedAt: now, CleanedAt: &now, Removed: n}
		if err := j.Local.saveCleanup(ctx, x); err != nil {
			return out, err
		}
		out = append(out, x)
	}
	return out, nil
}

// Once cleans every database and store now, whether it is due or not.
func (j *Janitor) Once(ctx context.Context) ([]Cleanup, error) {
	out, err := j.stores(ctx, true)
	if err != nil {
		return nil, err
	}
	srcs, err := j.Local.Sources(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range srcs {
		t, err := Open(ctx, s.Engine, s.DSN, s.Name)
		if err != nil {
			out = append(out, j.failed(ctx, CleanupDatabase, s.Name, err))
			continue
		}
		c, err := j.database(ctx, t, true)
		t.Close()
		if err != nil {
			out = append(out, j.failed(ctx, CleanupDatabase, s.Name, err))
			continue
		}
		out = append(out, *c)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Kind+out[a].Name < out[b].Kind+out[b].Name })
	return out, nil
}
