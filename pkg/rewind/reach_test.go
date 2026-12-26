// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (x *h) session(id string) SessionSummary {
	x.t.Helper()
	list, err := x.tg.Sessions(x.ctx, time.Time{})
	if err != nil {
		x.t.Fatal(err)
	}
	for _, s := range list {
		if s.SessionID == id {
			return s
		}
	}
	x.t.Fatalf("session %s is not listed", id)
	return SessionSummary{}
}

func (x *h) undo(id string) error {
	_, err := x.tg.Undo(x.ctx, id, UndoOptions{ApprovedBy: "owner"})
	return err
}

// REC-001: what a session changes after it was recovered is recovered on its
// own, without undoing the first recovery, and undoing goes newest first.
func TestREQ_REC001_WorkAfterARecoveryIsRecoveredToo(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 40, 5)
		x.capture(nil)
		start := x.dumpAll()
		x.agent("ses_a", st(`UPDATE orders SET status = 'refunded' WHERE id <= 10`), st(`DELETE FROM order_items WHERE id = 3`),
			st(`INSERT INTO notes(id, body) VALUES (1, 'first')`))
		damaged1 := x.dumpAll()
		if s := x.session("ses_a"); s.RecoveryID != "" || s.NewChanges != 0 {
			t.Fatalf("%+v", s)
		}
		_, first := x.apply([]string{"ses_a"}, nil)
		if got := x.dumpAll(); got != start {
			t.Fatal(diffLines(start, got))
		}
		if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 0 {
			t.Fatalf("%+v", s)
		}
		if _, err := x.tg.Preview(x.ctx, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) || !strings.Contains(err.Error(), first.ID) {
			t.Fatal(err)
		}

		// The agent goes on: rows it had changed before, and others.
		x.agent("ses_a", st(`UPDATE orders SET status = 'cancelled' WHERE id BETWEEN 8 AND 12`), st(`DELETE FROM order_items WHERE id = 3`),
			st(`INSERT INTO notes(id, body) VALUES (2, 'second')`))
		x.exec(`UPDATE orders SET note = 'call back' WHERE id = 9`)
		damaged2 := x.dumpAll()
		s := x.session("ses_a")
		if s.RecoveryID != first.ID || s.NewChanges != 7 {
			t.Fatalf("%+v", s)
		}
		p, second := x.apply([]string{"ses_a"}, nil)
		if p.Summary.RowsWritten != 7 || len(p.Activity) != 3 || p.Activity[2].Updates != 5 {
			t.Fatalf("%+v %+v", p.Summary, p.Activity)
		}
		if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], first.ID) || !strings.Contains(p.Warnings[0], "only what the session changed after that") {
			t.Fatalf("%q", p.Warnings)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status = 'pending'`); n != 40 {
			t.Fatalf("%d orders are back", n)
		}
		if x.text(`SELECT note FROM orders WHERE id = 9`) != "call back" || x.scalar(`SELECT COUNT(*) FROM notes`) != 0 || x.scalar(`SELECT COUNT(*) FROM order_items`) != 40 {
			t.Fatal(x.dumpAll())
		}
		if s := x.session("ses_a"); s.RecoveryID != second.ID || s.NewChanges != 0 {
			t.Fatalf("%+v", s)
		}
		if _, err := x.tg.Preview(x.ctx, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) || !strings.Contains(err.Error(), second.ID) {
			t.Fatal(err)
		}

		// The newest recovery is undone first, and nobody is asked otherwise.
		if err := x.tg.MayUndo(x.ctx, first); !errors.Is(err, ErrUndoLaterFirst) || !strings.Contains(err.Error(), second.ID) {
			t.Fatal(err)
		}
		if err := x.tg.MayUndo(x.ctx, second); err != nil {
			t.Fatal(err)
		}
		if err := x.undo(first.ID); !errors.Is(err, ErrUndoLaterFirst) || !strings.Contains(err.Error(), second.ID) {
			t.Fatal(err)
		}
		if err := x.undo(second.ID); err != nil {
			t.Fatal(err)
		}
		if got := x.dumpAll(); got != damaged2 {
			t.Fatal(diffLines(damaged2, got))
		}
		if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 7 {
			t.Fatalf("%+v", s)
		}
		// Rows of the first recovery changed since, so it stays.
		if err := x.undo(first.ID); !errors.Is(err, ErrChangedSince) {
			t.Fatal(err)
		}
		_, third := x.apply([]string{"ses_a"}, nil)
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status = 'pending'`); n != 40 {
			t.Fatalf("%d orders are back", n)
		}
		if err := x.undo(third.ID); err != nil {
			t.Fatal(err)
		}
		if got := x.dumpAll(); got != damaged2 {
			t.Fatal(diffLines(damaged2, got))
		}
		// Put back by hand, the first recovery can be undone as well, and then
		// one recovery takes everything.
		x.exec(`UPDATE orders SET status = 'pending', note = '' WHERE id BETWEEN 8 AND 12`)
		x.exec(`DELETE FROM notes`)
		x.exec(`INSERT INTO order_items(id, order_id, sku, qty) VALUES (3, 3, 'sku-3', 1)`)
		if err := x.undo(first.ID); err != nil {
			t.Fatal(err)
		}
		if got := x.dumpAll(); got != damaged1 {
			t.Fatal(diffLines(damaged1, got))
		}
		if s := x.session("ses_a"); s.RecoveryID != "" || s.NewChanges != 0 {
			t.Fatalf("%+v", s)
		}
	})
}

// REC-001: a transaction that was still open during a recovery holds changes
// with lower numbers than some the recovery saw. They are not lost.
func TestREQ_REC001_LateCommitIsNotLost(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		if x.tg.Engine == SQLite {
			t.Skip("SQLite has one writer at a time")
		}
		x.schema()
		x.seed(5, 40, 5)
		x.capture(nil)
		start := x.dumpAll()
		x.agent("ses_a", st(`UPDATE orders SET status = 'one' WHERE id = 1`))
		open, err := x.tg.BeginAttributed(x.ctx, Attribution{SessionID: "ses_a", Actor: ActorAgent})
		if err != nil {
			t.Fatal(err)
		}
		defer open.Rollback()
		if _, err := open.ExecContext(x.ctx, `UPDATE orders SET status = 'two' WHERE id IN (20, 21)`); err != nil {
			t.Fatal(err)
		}
		x.agent("ses_a", st(`UPDATE orders SET status = 'three' WHERE id = 3`))
		p, first := x.apply([]string{"ses_a"}, nil)
		if p.Summary.RowsWritten != 2 {
			t.Fatalf("%+v", p.Summary)
		}
		if err := open.Commit(); err != nil {
			t.Fatal(err)
		}
		if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 2 {
			t.Fatalf("%+v", s)
		}
		p, second := x.apply([]string{"ses_a"}, nil)
		if p.Summary.RowsWritten != 2 {
			t.Fatalf("%+v", p.Summary)
		}
		if got := x.dumpAll(); got != start {
			t.Fatal(diffLines(start, got))
		}
		if err := x.undo(second.ID); err != nil {
			t.Fatal(err)
		}
		if err := x.undo(first.ID); err != nil {
			t.Fatal(err)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status IN ('one', 'two', 'three')`); n != 4 {
			t.Fatalf("%d rows hold the agent's values", n)
		}
	})
}

// REC-001: a recovery from before Kestiro noted how far one goes counts for
// the whole session, and the refusal says so.
func TestREQ_REC001_RecoveryOfAnEarlierVersion(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 10, 3)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET status = 'one' WHERE id = 1`))
		_, rec := x.apply([]string{"ses_a"}, nil)
		x.exec(`ALTER TABLE kestiro_recoveries DROP COLUMN covers`)
		x.exec(`UPDATE kestiro_settings SET value = '5' WHERE ` + x.tg.d.quote("key") + ` = 'version'`)
		x.agent("ses_a", st(`UPDATE orders SET status = 'two' WHERE id = 2`))
		if _, err := x.tg.Preview(x.ctx, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) || !strings.Contains(err.Error(), "earlier version") {
			t.Fatal(err)
		}
		if err := x.undo(rec.ID); err != nil {
			t.Fatal(err)
		}
		x.apply([]string{"ses_a"}, nil)
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status = 'pending'`); n != 10 {
			t.Fatalf("%d orders are back", n)
		}
	})
}

// REC-001: a session that is recovered again and again, with other people at
// work, gets the same plan as a new session with the same later changes
// would, row by row and in pieces.
func TestREQ_REC001_LaterWorkIsPlannedLikeANewSession(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.statements(webSchema)
		for i := 1; i <= 20; i++ {
			x.exec(`INSERT INTO customers(id, email, tier) VALUES (?,?,?)`, i, fmt.Sprintf("c%d@example.com", i), "basic")
		}
		for i := 1; i <= 60; i++ {
			x.exec(`INSERT INTO orders(id, customer_id, status, total) VALUES (?,?,?,?)`, i, i%20+1, "paid", 100+i)
			x.exec(`INSERT INTO items(id, line, sku, qty) VALUES (?,1,'a',1), (?,2,'b',2)`, i, i)
		}
		x.exec(`INSERT INTO tree(id, name) VALUES (1, 'root')`)
		for i := 2; i <= 40; i++ {
			x.exec(`INSERT INTO tree(id, parent, name) VALUES (?,?,?)`, i, i/2, fmt.Sprintf("n%d", i))
		}
		x.capture(nil)
		seeds := 4
		if testing.Short() {
			seeds = 1
		}
		if n, _ := strconv.Atoi(os.Getenv("KESTIRO_TEST_SEEDS")); n > 0 {
			seeds = n
		}
		written := 0
		for seed := range seeds {
			r := rand.New(rand.NewPCG(uint64(seed), 23))
			ses := fmt.Sprintf("ses_%d", seed)
			who := []string{ses, ses, ses}
			if seed%2 == 1 {
				who = append(who, "", "other")
			}
			var done []string
			var states []string
			for round := range 4 {
				x.scramble(r, who, 15)
				before := x.web()
				inPieces(t, false)
				if (seed+round)%2 == 1 {
					bigFrom, bigTable, bigPiece = 1, 0, 7
				}
				p, res := x.settled([]string{ses})
				if round > 0 {
					held, err := x.tg.holders(x.ctx, x.tg.DB)
					if err != nil || held[ses] == nil || held[ses].id != done[len(done)-1] {
						t.Fatalf("held by %+v %v", held[ses], err)
					}
					upto := held[ses].reach.Rows.Upto
					x.exec(`UPDATE kestiro_changes SET session_id = 'ses_new' WHERE session_id = ? AND id > ?`, ses, upto)
					q, err := x.tg.Preview(x.ctx, []string{"ses_new"}, PlanOptions{Resolutions: res})
					if err != nil {
						t.Fatal(err)
					}
					x.exec(`UPDATE kestiro_changes SET session_id = ? WHERE session_id = 'ses_new'`, ses)
					a, b := *p, *q
					for _, c := range []*Plan{&a, &b} {
						c.Sessions, c.Digest, c.GeneratedAt, c.big, c.Warnings = nil, "", time.Time{}, nil, nil
					}
					ja, _ := json.MarshalIndent(a, "", " ")
					jb, _ := json.MarshalIndent(b, "", " ")
					if string(ja) != string(jb) {
						t.Fatalf("seed %d round %d: the plans differ:\n%s", seed, round, diffLines(string(jb), string(ja)))
					}
				}
				rec, err := x.tg.Apply(x.ctx, []string{ses}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", Resolutions: res})
				if err != nil {
					t.Fatalf("seed %d round %d: %v", seed, round, err)
				}
				written += p.Summary.RowsWritten
				done, states = append(done, rec.ID), append(states, before)
			}
			if err := x.undo(done[0]); !errors.Is(err, ErrUndoLaterFirst) {
				t.Fatal(err)
			}
			if err := x.undo(done[3]); err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
			if got := x.web(); got != states[3] {
				t.Fatalf("seed %d: undo left something else:\n%s", seed, diffLines(states[3], got))
			}
			if err := x.undo(done[2]); err != nil && !errors.Is(err, ErrChangedSince) {
				t.Fatalf("seed %d: %v", seed, err)
			}
			inPieces(t, false)
		}
		if written < seeds*20 {
			t.Errorf("only %d rows were written", written)
		}
	})
}

// GAP-078: schema changes after a recovery are put back on their own too.
func TestREQ_GAP078_SchemaChangesAfterARecovery(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		if x.tg.Engine == SQLite {
			t.Skip("SQLite schema changes are not recorded")
		}
		x.schema()
		x.seed(5, 40, 5)
		x.capture(&Settings{Hold: HoldOff})
		drop := func(q, tag, table string) {
			if isMySQL(x.tg.d) { // saved by the Guard database proxy
				x.alter(SchemaChange{SessionID: "ses_a", Tag: tag, Statement: q, Tables: []string{table}, Rows: true})
				return
			}
			x.agent("ses_a", st(q))
		}
		start := x.dumpAll()
		drop(`DROP TABLE notes`, "DROP TABLE", "notes")
		x.agent("ses_a", st(`UPDATE orders SET status = 'x' WHERE id = 1`))
		_, first := x.apply([]string{"ses_a"}, nil)
		if got := x.dumpAll(); got != start {
			t.Fatal(diffLines(start, got))
		}
		x.exec(`INSERT INTO notes(id, body) VALUES (7, 'by a person')`)
		between := x.dumpAll()
		drop(`ALTER TABLE products DROP COLUMN price_cents`, "ALTER TABLE", "products")
		drop(`DROP TABLE notes`, "DROP TABLE", "notes")
		if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 2 {
			t.Fatalf("%+v", s)
		}
		p, second := x.apply([]string{"ses_a"}, nil)
		if len(p.Schema) != 2 || len(p.Steps) != 0 || len(p.SchemaChanges) != 2 {
			t.Fatalf("%+v %+v %v", p.Schema, p.Steps, p.SchemaChanges)
		}
		if got := x.dumpAll(); got != between {
			t.Fatal(diffLines(between, got))
		}
		if err := x.undo(first.ID); !errors.Is(err, ErrUndoLaterFirst) {
			t.Fatal(err)
		}
		if err := x.undo(second.ID); err != nil {
			t.Fatal(err)
		}
		x.apply([]string{"ses_a"}, nil)
		if got := x.dumpAll(); got != between {
			t.Fatal(diffLines(between, got))
		}
	})
}

func TestIDRange(t *testing.T) {
	r := idRange{From: 10, Upto: 50, Gaps: [][2]int64{{12, 14}, {20, 20}, {49, 49}}}
	for id, want := range map[int64]bool{9: false, 10: true, 11: true, 12: false, 14: false, 15: true, 19: true, 20: false, 21: true, 48: true, 49: false, 50: true, 51: false} {
		if r.has(id) != want {
			t.Errorf("has(%d) = %v", id, !want)
		}
	}
	if (idRange{}).has(0) {
		t.Error("an empty range has nothing")
	}
}
