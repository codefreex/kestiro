// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// An agent's request to a store is recorded in three steps (REC-003):
//   - Begin notes that a write is under way, which makes other agents'
//     writes to the same objects wait, reads what the request may change
//     and records any difference from the last state seen as somebody
//     else's work;
//   - the request goes to the store;
//   - Finish reads the same objects again, and those the request created,
//     and records the differences for the agent's session.
//
// The note outlives a crash between the last two steps, so the change is
// still recorded for the agent when Kestiro runs again (FinishWrites).

func init() {
	store.Register("rewind", 4, `
CREATE TABLE rewind_store_writes(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source TEXT NOT NULL,
	session_id TEXT NOT NULL,
	what TEXT NOT NULL,
	objects TEXT NOT NULL,
	creates INTEGER NOT NULL DEFAULT 0,
	started_at TEXT NOT NULL
);
CREATE INDEX rewind_store_writes_source ON rewind_store_writes(source, id);
`)
	// The last change recorded when the request was sent: only later ones
	// can be the request's own.
	store.Register("rewind", 5, `ALTER TABLE rewind_store_writes ADD COLUMN after_change INTEGER NOT NULL DEFAULT 0;`)
}

// StoreRef names one object of a store. Refund ids are "<order>/<refund>".
type StoreRef struct {
	Object string `json:"object"`
	ID     string `json:"id"`
}

// StoreWrite is an agent's request to a store that is under way.
type StoreWrite struct {
	SessionID string
	What      string // for people, e.g. "update order 12"
	Refs      []StoreRef
	Creates   bool // it makes a new object, whose id is known afterwards

	c     *StoreCapture
	conn  StoreConnector
	id    int64
	after int64
}

// BeginWrite records the state an agent's request finds.
func (c *StoreCapture) BeginWrite(ctx context.Context, conn StoreConnector, w StoreWrite) (*StoreWrite, error) {
	if strings.TrimSpace(w.SessionID) == "" {
		return nil, errors.New("an agent write needs the agent's session id")
	}
	w.c, w.conn = c, conn
	if err := w.claim(ctx); err != nil {
		return nil, err
	}
	fail := func(err error) (*StoreWrite, error) {
		_ = w.Cancel(context.WithoutCancel(ctx))
		return nil, err
	}
	for _, r := range w.Refs {
		row, ok, err := conn.Get(ctx, r.Object, r.ID)
		if err != nil {
			return fail(err)
		}
		if _, err := c.Observe(ctx, Observation{Object: r.Object, ID: r.ID, Row: row, Deleted: !ok, Actor: c.Unattributed}); err != nil {
			return fail(err)
		}
	}
	// From here on the request may reach the store.
	if err := c.l.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM rewind_store_changes`).Scan(&w.after); err != nil {
		return fail(fmt.Errorf("note a store write: %w", err))
	}
	if _, err := c.l.db.ExecContext(ctx, `UPDATE rewind_store_writes SET what = ?, started_at = ?, after_change = ? WHERE id = ?`, w.What, c.now().Format(timeFormat), w.after, w.id); err != nil {
		return fail(fmt.Errorf("note a store write: %w", err))
	}
	return &w, nil
}

// claim notes the write as soon as no other one that is under way, in this
// or another Kestiro process, names the same object. Until the request is
// sent the note has no text.
func (w *StoreWrite) claim(ctx context.Context) error {
	if w.What == "" {
		w.What = "change the store"
	}
	refs, err := json.Marshal(w.Refs)
	if err != nil {
		return err
	}
	if len(w.Refs) == 0 {
		refs = []byte("[]")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, 250*time.Millisecond) {
		// One statement, so two processes cannot both find the objects free.
		res, err := w.c.l.db.ExecContext(ctx, `INSERT INTO rewind_store_writes(source, session_id, what, objects, creates, started_at)
			SELECT ?1, ?2, '', ?3, ?4, ?5 WHERE NOT EXISTS (
				SELECT 1 FROM rewind_store_writes o, json_each(o.objects) a, json_each(?3) b
				WHERE o.source = ?1 AND json_extract(a.value, '$.object') = json_extract(b.value, '$.object')
					AND json_extract(a.value, '$.id') = json_extract(b.value, '$.id'))`,
			w.c.Src.Name, w.SessionID, string(refs), w.Creates, w.c.now().Format(timeFormat))
		if err != nil {
			return fmt.Errorf("note a store write: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 1 {
			w.id, err = res.LastInsertId()
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for another agent's change of the same object: %w", ctx.Err())
		case <-time.After(wait):
		}
	}
}

// Finish records what the request changed, including the objects it made,
// and returns how many objects that were.
func (w *StoreWrite) Finish(ctx context.Context, made ...StoreRef) (int, error) {
	n := 0
	seen := map[StoreRef]bool{}
	for _, r := range append(append([]StoreRef(nil), w.Refs...), made...) {
		if seen[r] {
			continue
		}
		seen[r] = true
		row, ok, err := w.conn.Get(ctx, r.Object, r.ID)
		if err != nil {
			return n, err
		}
		changed, err := w.c.recordAgentWrite(ctx, w.SessionID, r.Object, r.ID, nil, row, !ok, w.after)
		if err != nil {
			return n, err
		}
		if changed {
			n++
		}
	}
	return n, w.Cancel(ctx)
}

// Cancel forgets a write that never reached the store.
func (w *StoreWrite) Cancel(ctx context.Context) error {
	if _, err := w.c.l.db.ExecContext(ctx, `DELETE FROM rewind_store_writes WHERE id = ?`, w.id); err != nil {
		return fmt.Errorf("note a store write: %w", err)
	}
	return nil
}

// FinishWrites completes the record of writes that were interrupted before
// Kestiro could read their result: those that started before "before". It
// returns how many it completed and what a person should look at.
func (c *StoreCapture) FinishWrites(ctx context.Context, conn StoreConnector, before time.Time) (int, []string, error) {
	rows, err := c.l.db.QueryContext(ctx, `SELECT id, session_id, what, objects, creates, started_at, after_change FROM rewind_store_writes WHERE source = ? AND started_at < ? ORDER BY id`,
		c.Src.Name, before.UTC().Format(timeFormat))
	if err != nil {
		return 0, nil, err
	}
	var open []*StoreWrite
	var at []time.Time
	for rows.Next() {
		w := &StoreWrite{c: c, conn: conn}
		var refs, started string
		if err := rows.Scan(&w.id, &w.SessionID, &w.What, &refs, &w.Creates, &started, &w.after); err != nil {
			rows.Close()
			return 0, nil, err
		}
		if err := json.Unmarshal([]byte(refs), &w.Refs); err != nil {
			rows.Close()
			return 0, nil, fmt.Errorf("read a noted store write: %w", err)
		}
		open, at = append(open, w), append(at, parseTimeText(started))
	}
	if err := rows.Close(); err != nil {
		return 0, nil, err
	}
	var notes []string
	for i, w := range open {
		if w.What == "" { // the request was never sent
			if err := w.Cancel(ctx); err != nil {
				return i, notes, err
			}
			continue
		}
		if _, err := w.Finish(ctx); err != nil {
			return i, notes, err
		}
		if w.Creates {
			notes = append(notes, fmt.Sprintf("Kestiro stopped while an agent (session %s) sent a request to %s at %s. If the store created something then, it is recorded as somebody else's.",
				w.SessionID, w.What, at[i].Local().Format("2006-01-02 15:04:05")))
		}
	}
	return len(open), notes, nil
}
