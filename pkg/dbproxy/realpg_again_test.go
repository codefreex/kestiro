// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// GRD-017 and REC-001: an agent whose damage was undone does damage again on
// the same connection. That is a new session, so it can be undone as well,
// and a transaction that was open meanwhile stays in the session it began in.
func TestREQ_GRD017_DamageAfterARecoveryCanBeUndone(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	local, err := rewind.OpenLocal(r.ctx, r.rt.DB)
	if err != nil {
		t.Fatal(err)
	}
	c, other := r.connect(r.via), r.connect(r.via)
	exec := func(q string) {
		t.Helper()
		if _, err := c.Exec(r.ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	all := `SELECT md5(string_agg(o::text, ',' ORDER BY id)) FROM orders o WHERE id < 150`
	want := r.text(all)
	recover := func() {
		t.Helper()
		sess, err := r.tg.Sessions(r.ctx, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		var open []string
		for _, s := range sess {
			if s.Actor == rewind.ActorAgent && s.RecoveryID == "" {
				open = append(open, s.SessionID)
			}
		}
		if len(open) != 1 {
			t.Fatalf("sessions to recover: %+v", sess)
		}
		p, err := r.tg.Preview(r.ctx, open, rewind.PlanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := r.tg.Apply(r.ctx, open, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if err := local.RecordRecovery(r.ctx, rec); err != nil {
			t.Fatal(err)
		}
		if got := r.text(all); got != want {
			t.Fatal("the orders are not back")
		}
	}
	exec(`UPDATE orders SET total = 0 WHERE id < 100`)
	first := r.text(`SELECT max(session_id) FROM kestiro_changes`)
	tx, err := other.Begin(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(r.ctx, `UPDATE orders SET note = 'before' WHERE id = 180`); err != nil {
		t.Fatal(err)
	}
	recover()
	if _, err := tx.Exec(r.ctx, `UPDATE orders SET note = 'after' WHERE id = 181`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(r.ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.text(`SELECT string_agg(DISTINCT session_id, ',') FROM kestiro_changes WHERE table_name = 'public.orders' AND pk ->> 'id' IN ('180', '181')`); got != first {
		t.Fatalf("the open transaction was recorded in %s, want %s", got, first)
	}
	exec(`UPDATE orders SET total = -1 WHERE id < 120`)
	recover()
}
