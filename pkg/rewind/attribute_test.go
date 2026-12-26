// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// noted is a proxy's record of transactions.
type noted struct{ open, done []Work }

func (n *noted) Open(context.Context) ([]Work, error) { return slices.Clone(n.open), nil }

func (n *noted) Done(_ context.Context, w []Work) error {
	n.done = append(n.done, w...)
	n.open = slices.DeleteFunc(n.open, func(x Work) bool {
		return slices.ContainsFunc(w, func(y Work) bool { return x.TxID == y.TxID })
	})
	return nil
}

// GRD-017 and PRD 08 B1: changes that lost the mark of their session get it
// back from the proxy's record, a recovery that left them alone does not
// count them as put back, and they can be recovered afterwards.
func TestREQ_GRD017_ChangesFindTheirSession(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.seed(5, 40, 5)
	x.capture(nil)
	start := x.dumpAll()

	// One transaction of the session changed two orders and lost the mark
	// before the second.
	run := func(clear bool, qs ...string) int64 {
		t.Helper()
		tx, err := x.tg.DB.BeginTx(x.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var id int64
		if err := tx.QueryRowContext(x.ctx, `SELECT txid_current() FROM (SELECT set_config('kestiro.session_id', 'ses_a', true), set_config('kestiro.actor', 'agent', true)) x`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for i, q := range qs {
			if clear && i == len(qs)-1 {
				if _, err := tx.ExecContext(x.ctx, `SELECT set_config('kestiro.session_id', '', true), set_config('kestiro.actor', '', true)`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ExecContext(x.ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := time.Now()
	hidden := run(true, `UPDATE orders SET status = 'refunded' WHERE id = 1`, `UPDATE orders SET status = 'refunded' WHERE id = 2`)
	person := run(true, `UPDATE orders SET status = 'cancelled' WHERE id = 3`)

	// Without the record, the recovery takes one change and leaves the other.
	_, first := x.apply([]string{"ses_a"}, nil)
	if n := x.scalar(`SELECT count(*) FROM orders WHERE status = 'refunded' AND id IN (1, 2)`); n != 1 {
		t.Fatalf("%d orders still refunded", n)
	}

	n := &noted{open: []Work{
		{SessionID: "ses_a", TxID: hidden, Started: now},
		{SessionID: "ses_a", TxID: person + 1_000_000, Started: now},             // another server's number
		{SessionID: "ses_a", TxID: person, Started: now.Add(5 * 24 * time.Hour)}, // the number of a server this one was moved from
	}}
	x.tg.Work = n
	s := x.session("ses_a")
	if s.RecoveryID != first.ID || s.NewChanges != 1 || s.Changes != 2 {
		t.Fatalf("%+v", s)
	}
	if len(n.open) != 0 || len(n.done) != 3 {
		t.Fatalf("%+v", n)
	}
	if c := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE txid = ` + fmt.Sprint(person) + ` AND session_id IS NULL AND actor = 'human'`); c != 1 {
		t.Fatal("the change of a person was given to the session")
	}
	p, second := x.apply([]string{"ses_a"}, nil)
	if len(p.Steps) != 1 {
		t.Fatalf("%+v", p.Steps)
	}
	if _, err := x.tg.DB.ExecContext(x.ctx, `UPDATE orders SET status = (SELECT status FROM orders WHERE id = 4) WHERE id = 99999`); err != nil {
		t.Fatal(err)
	}
	if n := x.scalar(`SELECT count(*) FROM orders WHERE status = 'refunded' AND id IN (1, 2)`); n != 0 {
		t.Fatalf("%d orders still refunded", n)
	}
	for _, id := range []string{second.ID, first.ID} {
		if err := x.undo(id); err != nil {
			t.Fatal(err)
		}
	}
	x.apply([]string{"ses_a"}, nil)
	run(false, `UPDATE orders SET status = (SELECT before_image ->> 'status' FROM kestiro_changes WHERE txid = `+fmt.Sprint(person)+`) WHERE id = 3`)
	if got := x.dumpAll(); got != start {
		t.Fatal(diffLines(start, got))
	}
}

// Attribution waits for a recovery that runs, and a recovery waits for it.
func TestREQ_GRD017_AttributionAndRecoveryTakeTurns(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.seed(5, 40, 5)
	if _, err := x.tg.Capture(x.ctx, CaptureOptions{Method: MethodTriggers}); err != nil {
		t.Fatal(err)
	}
	before, err := x.tg.Place(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := x.tg.DB.Conn(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int64
	if err := conn.QueryRowContext(x.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(x.ctx, `UPDATE orders SET status = 'refunded' WHERE id < 5`); err != nil {
		t.Fatal(err)
	}
	upto, err := x.tg.Place(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(x.ctx, `UPDATE orders SET status = 'cancelled' WHERE id = 5`); err != nil {
		t.Fatal(err)
	}
	work := []Work{{SessionID: "ses_a", Conn: pid, After: before, Upto: upto}}
	tx, err := x.tg.DB.BeginTx(x.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := x.tg.lockAttribution(x.ctx, tx, false); err != nil {
		t.Fatal(err)
	}
	if _, err := x.tg.Attribute(x.ctx, work, 200*time.Millisecond); err == nil {
		t.Fatal("it did not wait")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.tg.Attribute(x.ctx, work, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if s := x.session("ses_a"); s.Changes != 4 {
		t.Fatalf("%+v", s)
	}
}
