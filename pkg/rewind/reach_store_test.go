// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func (x *storeFixture) session(id string) SessionSummary {
	x.t.Helper()
	list, err := x.c.Sessions(x.ctx, time.Time{})
	if err != nil {
		x.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(s SessionSummary) bool { return s.SessionID == id })
	if i < 0 {
		x.t.Fatalf("session %s is not listed", id)
	}
	return list[i]
}

func (x *storeFixture) field(object, id, name string) string {
	x.t.Helper()
	r, ok := x.shop.get(object, id)
	if !ok {
		x.t.Fatalf("%s/%s does not exist", object, id)
	}
	return displayValue(r[name])
}

// REC-003: what a session changes in a store after it was recovered is
// recovered on its own, and undoing goes newest first.
func TestREQ_REC003_WorkAfterARecoveryIsRecoveredToo(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			for _, id := range []string{"1", "2", "3"} {
				x.shop.put(ObjectCustomers, id, Row{"email": "c" + id + "@example.com", "first_name": "Ann", "last_name": "Lee", "note": ""})
			}
			x.snapshot()
			x.agentPut("ses_a", ObjectCustomers, "1", Row{"first_name": "One"})
			x.agentPut("ses_a", ObjectCustomers, "2", Row{"first_name": "One"})
			first, err := x.apply(x.preview("ses_a"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 0 {
				t.Fatalf("%+v", s)
			}
			// The agent goes on, and a person works on the same customer.
			x.agentPut("ses_a", ObjectCustomers, "2", Row{"first_name": "Two"})
			x.agentPut("ses_a", ObjectCustomers, "3", Row{"first_name": "Two"})
			x.humanEdit(ObjectCustomers, "2", Row{"last_name": "Smith"})
			if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 2 {
				t.Fatalf("%+v", s)
			}
			p := x.preview("ses_a")
			if len(p.Steps) != 2 || p.Summary.RowsWritten != 2 || !strings.Contains(strings.Join(p.Warnings, " "), "recovered before (recovery "+first.ID+")") {
				t.Fatalf("%+v %+v %q", p.Summary, p.Steps, p.Warnings)
			}
			second, err := x.apply(p, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"1", "2", "3"} {
				if got := x.field(ObjectCustomers, id, "first_name"); got != "Ann" {
					t.Errorf("customer %s is %s", id, got)
				}
			}
			if got := x.field(ObjectCustomers, "2", "last_name"); got != "Smith" {
				t.Errorf("the person's change is gone: %s", got)
			}
			if _, err := x.c.Preview(x.ctx, x.conn, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) || !strings.Contains(err.Error(), second.ID) {
				t.Fatal(err)
			}
			undo := func(id string) error {
				_, err := x.c.Undo(x.ctx, x.conn, id, UndoOptions{ApprovedBy: "owner"})
				return err
			}
			if err := x.c.MayUndo(x.ctx, first); !errors.Is(err, ErrUndoLaterFirst) {
				t.Fatal(err)
			}
			if err := x.c.MayUndo(x.ctx, second); err != nil {
				t.Fatal(err)
			}
			if err := undo(first.ID); !errors.Is(err, ErrUndoLaterFirst) || !strings.Contains(err.Error(), second.ID) {
				t.Fatal(err)
			}
			if err := undo(second.ID); err != nil {
				t.Fatal(err)
			}
			if a, b := x.field(ObjectCustomers, "2", "first_name"), x.field(ObjectCustomers, "3", "first_name"); a != "Two" || b != "Two" {
				t.Fatalf("after the undo: %s, %s", a, b)
			}
			if s := x.session("ses_a"); s.RecoveryID != first.ID || s.NewChanges != 2 {
				t.Fatalf("%+v", s)
			}
			// Customer 2 changed since the first recovery, so that one stays.
			if err := undo(first.ID); !errors.Is(err, ErrChangedSince) {
				t.Fatal(err)
			}
			if _, err := x.apply(x.preview("ses_a"), nil); err != nil {
				t.Fatal(err)
			}
			if a, b := x.field(ObjectCustomers, "2", "first_name"), x.field(ObjectCustomers, "3", "first_name"); a != "Ann" || b != "Ann" {
				t.Fatalf("recovered again: %s, %s", a, b)
			}
		})
	}
}

// REC-003: a store message that arrived before the agent's own record is
// claimed by the session later. It counts as new, although its number is
// between two that a recovery put back.
func TestREQ_REC003_ClaimedChangesCountAsNew(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 3)
	x.snapshot()
	x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
	x.humanEdit(ObjectProducts, "2", Row{"regular_price": "2.00"})
	x.agentPut("ses_a", ObjectProducts, "3", Row{"regular_price": "3.00"})
	if _, err := x.apply(x.preview("ses_a"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := x.l.db.ExecContext(x.ctx, `UPDATE rewind_store_changes SET session_id='ses_a', actor='agent' WHERE object_id='2' AND op='update'`); err != nil {
		t.Fatal(err)
	}
	if s := x.session("ses_a"); s.NewChanges != 1 {
		t.Fatalf("%+v", s)
	}
	if _, err := x.apply(x.preview("ses_a"), nil); err != nil {
		t.Fatal(err)
	}
	if got := x.field(ObjectProducts, "2", "regular_price"); got != "10.00" {
		t.Fatalf("price %s", got)
	}
}

// REC-003: a session with a recovery that stopped halfway is not planned
// again before that recovery is finished.
func TestREQ_REC003_UnfinishedRecoveryComesFirst(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 2)
	x.snapshot()
	x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
	rec, err := x.apply(x.preview("ses_a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.l.db.ExecContext(x.ctx, `UPDATE rewind_store_recoveries SET status='applied' WHERE id=?`, rec.ID); err != nil {
		t.Fatal(err)
	}
	x.agentPut("ses_a", ObjectProducts, "2", Row{"stock_quantity": json.Number("0")})
	if _, err := x.c.Preview(x.ctx, x.conn, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) || !strings.Contains(err.Error(), "has not finished") {
		t.Fatal(err)
	}
	if s := x.session("ses_a"); !s.Unfinished || s.NewChanges != 1 {
		t.Fatalf("%+v", s)
	}
}
