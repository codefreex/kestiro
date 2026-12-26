// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// GAP-078: an approved TRUNCATE of a recorded table is one event in the
// history, and the preview does not list it among the things Recovery cannot
// undo while it puts the rows back.
func TestREQ_GAP078_ApprovedTruncateIsNotCalledLost(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	c := r.connect(r.via)
	want := r.text(`SELECT count(*) || ':' || md5(string_agg(o::text, ',' ORDER BY id)) FROM orders o`)
	r.heldThenApproved(c, `TRUNCATE orders CASCADE`, "Recovery can undo this")
	sess, err := r.tg.Sessions(r.ctx, time.Time{})
	if err != nil || len(sess) != 1 {
		t.Fatalf("sessions %+v %v", sess, err)
	}
	p, err := r.tg.Preview(r.ctx, []string{sess[0].SessionID}, rewind.PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.CannotUndo {
		if strings.Contains(s, "TRUNCATE") {
			t.Errorf("the preview says a truncate it undoes is lost: %s", s)
		}
	}
	if _, err := r.tg.Apply(r.ctx, []string{sess[0].SessionID}, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if got := r.text(`SELECT count(*) || ':' || md5(string_agg(o::text, ',' ORDER BY id)) FROM orders o`); got != want {
		t.Fatalf("orders are %s, want %s", got, want)
	}
}
