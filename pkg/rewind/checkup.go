// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// A checkup says whether the changes of one place (a database or a store)
// are being recorded, so that a recovery is possible. The result is kept, so
// the programs on a computer do not all ask the same database.

func init() {
	store.Register("rewind", 6, `
CREATE TABLE rewind_checkups(
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	recording INTEGER NOT NULL,
	problem TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(kind, name)
);`)
}

const (
	// checkupWait is how long one place may take to answer.
	checkupWait = 20 * time.Second
	// storeReadEvery is how old the last complete look at a store may be: its
	// history has holes when nothing looks (kestiro recover store listen
	// looks every 15 minutes unless it is told otherwise).
	storeReadEvery = 48 * time.Hour
)

// Checkup is the last check of one database or store.
type Checkup struct {
	Kind      string    `json:"kind"` // CleanupDatabase or CleanupStore
	Name      string    `json:"name"`
	CheckedAt time.Time `json:"checked_at"`
	// Recording is true when changes are recorded and nothing needs
	// attention.
	Recording bool   `json:"recording"`
	Problem   string `json:"problem,omitempty"`
}

// CheckupOf is the checkup that a health check of a database amounts to.
func (h *Health) CheckupOf(at time.Time) Checkup {
	c := Checkup{Kind: CleanupDatabase, Name: h.Source, CheckedAt: at}
	n := 0
	for _, t := range h.Tables {
		if t.Recording && !t.ShapeChanged {
			n++
		}
	}
	switch {
	case !h.OK():
		c.Problem = h.Problems[0]
	case n == 0:
		c.Problem = "No table is recorded. Run kestiro recover capture again."
	default:
		c.Recording = true
	}
	return c
}

// SaveCheckup keeps the result of a check.
func (l *Local) SaveCheckup(ctx context.Context, c Checkup) error {
	_, err := l.db.ExecContext(ctx, `INSERT INTO rewind_checkups(kind, name, checked_at, recording, problem) VALUES (?,?,?,?,?)
		ON CONFLICT(kind, name) DO UPDATE SET checked_at=excluded.checked_at, recording=excluded.recording, problem=excluded.problem`,
		c.Kind, c.Name, c.CheckedAt.UTC().Format(timeFormat), c.Recording, c.Problem)
	if err != nil {
		return fmt.Errorf("save the check of %s: %w", c.Name, err)
	}
	return nil
}

// Places counts the databases and stores Recovery is set up for.
func Places(ctx context.Context, db *store.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM rewind_sources) + (SELECT COUNT(*) FROM rewind_store_sources)`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the recorded places: %w", err)
	}
	return n, nil
}

func (l *Local) checkups(ctx context.Context) (map[string]Checkup, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT kind, name, checked_at, recording, problem FROM rewind_checkups`)
	if err != nil {
		return nil, fmt.Errorf("read the checks of recorded places: %w", err)
	}
	defer rows.Close()
	out := map[string]Checkup{}
	for rows.Next() {
		var c Checkup
		var at string
		if err := rows.Scan(&c.Kind, &c.Name, &at, &c.Recording, &c.Problem); err != nil {
			return nil, err
		}
		c.CheckedAt = parseTimeText(at)
		out[c.Kind+"\x00"+c.Name] = c
	}
	return out, rows.Err()
}

// Checkups returns the state of every recorded database and store. A place
// that was checked less than fresh ago, and not set up again since, is not
// asked again.
func (l *Local) Checkups(ctx context.Context, fresh time.Duration) ([]Checkup, error) {
	known, err := l.checkups(ctx)
	if err != nil {
		return nil, err
	}
	srcs, err := l.Sources(ctx)
	if err != nil {
		return nil, err
	}
	stores, err := l.Stores(ctx)
	if err != nil {
		return nil, err
	}
	out := []Checkup{}
	for _, s := range srcs {
		c, ok := known[CleanupDatabase+"\x00"+s.Name]
		if now := l.now(); !ok || now.Sub(c.CheckedAt) >= fresh || c.CheckedAt.After(now) || c.CheckedAt.Before(s.UpdatedAt) {
			c = checkDatabase(ctx, s)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c.Kind, c.Name, c.CheckedAt = CleanupDatabase, s.Name, now
			if err := l.SaveCheckup(ctx, c); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	for _, s := range stores {
		// A complete snapshot is the check of a store (see Snapshot).
		c, ok := known[CleanupStore+"\x00"+s.Name]
		switch {
		case !ok:
			c = Checkup{Kind: CleanupStore, Name: s.Name, Problem: "The store was never read. Run: kestiro recover store snapshot " + s.Name}
		case l.now().Sub(c.CheckedAt) > storeReadEvery:
			c.Recording, c.Problem = false, "Nothing looked at the store for two days. Run: kestiro recover store listen "+s.Name
		}
		out = append(out, c)
	}
	return out, nil
}

func checkDatabase(ctx context.Context, s Source) Checkup {
	ctx, cancel := context.WithTimeout(ctx, checkupWait)
	defer cancel()
	bad := func(err error) Checkup { return Checkup{Problem: redact.String(err.Error())} }
	if s.Engine == SQLite {
		// Opening a file that is gone would create an empty one.
		if _, err := os.Stat(strings.TrimPrefix(s.DSN, "sqlite://")); err != nil {
			return bad(errors.New("the database file cannot be read"))
		}
	}
	t, err := Open(ctx, s.Engine, s.DSN, s.Name)
	if err != nil {
		return bad(err)
	}
	defer t.Close()
	h, err := t.Health(ctx)
	if errors.Is(err, ErrNotCaptured) {
		return Checkup{Problem: "Nothing is recorded here any more. Start again with: kestiro recover capture"}
	}
	if err != nil {
		return bad(err)
	}
	return h.CheckupOf(time.Time{})
}
