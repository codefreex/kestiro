// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// The console, a background service and a command in a terminal can run
// threads on one computer at the same time. Each program says that it is
// alive and which threads are its own, so that another one leaves them alone
// when it looks for threads that a crash left behind.
func init() {
	store.Register("missions", 2, `
CREATE TABLE mission_programs(
	id       TEXT PRIMARY KEY,
	until_ms INTEGER NOT NULL
);
CREATE TABLE mission_owners(
	mission_id TEXT PRIMARY KEY REFERENCES missions(id) ON DELETE CASCADE,
	program    TEXT NOT NULL,
	stop       INTEGER NOT NULL DEFAULT 0
);`)
}

// CodeInterrupted is the problem code of a thread whose program ended before
// the thread did.
const CodeInterrupted = "interrupted"

const (
	// aliveEvery is how often a program says that it is alive, and aliveFor
	// how long the others believe it.
	aliveEvery = 5 * time.Second
	aliveFor   = 30 * time.Second
	// stopWait is how long Stop waits for a thread of another program.
	stopWait = 5 * time.Second
)

func (s *Store) alive(ctx context.Context, program string, until time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mission_programs(id,until_ms) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET until_ms=excluded.until_ms`,
		program, until.UnixMilli())
	if err != nil {
		return fmt.Errorf("say that this program runs threads: %w", err)
	}
	return nil
}

func (s *Store) gone(program string) {
	_, _ = s.db.ExecContext(context.Background(), `DELETE FROM mission_programs WHERE id=? OR until_ms<?`, program, time.Now().Add(-24*time.Hour).UnixMilli())
}

func (s *Store) own(ctx context.Context, id, program string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mission_owners(mission_id,program,stop) VALUES(?,?,0)
		ON CONFLICT(mission_id) DO UPDATE SET program=excluded.program, stop=0`, id, program)
	if err != nil {
		return fmt.Errorf("record who runs the thread: %w", err)
	}
	return nil
}

func (s *Store) disown(id, program string) {
	_, _ = s.db.ExecContext(context.Background(), `DELETE FROM mission_owners WHERE mission_id=? AND program=?`, id, program)
}

// elsewhere reports whether another program that is alive runs the thread.
func (s *Store) elsewhere(ctx context.Context, id, program string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mission_owners o JOIN mission_programs p ON p.id=o.program
		JOIN missions m ON m.id=o.mission_id
		WHERE o.mission_id=? AND o.program<>? AND p.until_ms>? AND m.status IN ('queued','running','waiting_for_approval')`,
		id, program, time.Now().UnixMilli()).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read who runs the thread: %w", err)
	}
	return n > 0, nil
}

func (s *Store) askStop(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mission_owners SET stop=1 WHERE mission_id=?`, id)
	if err != nil {
		return fmt.Errorf("ask the program that runs the thread to stop it: %w", err)
	}
	return nil
}

func (s *Store) stopsAsked(ctx context.Context, program string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT mission_id FROM mission_owners WHERE program=? AND stop=1`, program)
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

// tending is what tend remembers between two looks. tend says that this one is
// alive, stops the threads another program was asked to stop, and closes
// threads whose program is gone.
type tending struct {
	said, looked time.Time
	missing      map[string]bool
}

func (e *Engine) tend(ctx context.Context, t *tending) {
	now := time.Now()
	if now.Sub(t.said) >= aliveEvery {
		if err := e.o.Store.alive(ctx, e.self, now.Add(aliveFor)); err != nil {
			if ctx.Err() == nil {
				e.logf("%v", err)
			}
		} else {
			t.said = now
		}
	}
	e.mu.Lock()
	n := len(e.runs)
	e.mu.Unlock()
	if n > 0 {
		ids, _ := e.o.Store.stopsAsked(ctx, e.self)
		for _, id := range ids {
			e.mu.Lock()
			if r := e.runs[id]; r != nil {
				r.cancel(errStopped)
			}
			e.mu.Unlock()
		}
	}
	if now.Sub(t.looked) < aliveFor/2 {
		return
	}
	t.looked = now
	// A computer that slept wakes up with every program looking gone, so a
	// thread is closed only when it was without one twice in a row.
	left, err := e.orphans(ctx)
	if err != nil {
		return
	}
	missing := map[string]bool{}
	for _, id := range left {
		if t.missing[id] {
			e.interrupted(ctx, id)
		} else {
			missing[id] = true
		}
	}
	t.missing = missing
}

// orphans lists the unfinished threads that no program runs.
func (e *Engine) orphans(ctx context.Context) ([]string, error) {
	ids, err := e.o.Store.unfinished(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if e.Running(id) {
			continue
		}
		other, err := e.o.Store.elsewhere(ctx, id, e.self)
		if err != nil {
			return nil, err
		}
		if !other {
			out = append(out, id)
		}
	}
	return out, nil
}

// stopElsewhere stops a thread that another program runs and waits for it.
func (e *Engine) stopElsewhere(ctx context.Context, id string) error {
	other, err := e.o.Store.elsewhere(ctx, id, e.self)
	if err != nil || !other {
		return err
	}
	if err := e.o.Store.askStop(ctx, id); err != nil {
		return err
	}
	for end := time.Now().Add(stopWait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if other, err = e.o.Store.elsewhere(ctx, id, e.self); err != nil || !other {
			return err
		}
	}
	return fmt.Errorf("%w: the program that runs this thread did not answer", ErrBusy)
}
