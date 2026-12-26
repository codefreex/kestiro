// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// WooCommerce answers with an empty email for customers and orders that
// have no billing email, and refuses to take it back that way.
func TestREQ_REC003_AddressesWithoutAnEmail(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	addr := func(city, email string) map[string]any { return map[string]any{"city": city, "email": email} }
	for _, id := range []string{"7", "8"} {
		x.shop.put(ObjectCustomers, id, Row{"email": id + "@example.com", "billing": addr("Pune", "")})
		x.shop.put(ObjectOrders, "5"+id, Row{"status": "processing", "billing": addr("Pune", "")})
	}
	x.snapshot()
	billing := func(object, id string) string {
		r, _ := x.shop.get(object, id)
		b, _ := r["billing"].(map[string]any)
		return fmt.Sprint(b["city"], "/", b["email"])
	}
	// The agent changes a city, and adds an email where there was none.
	for _, o := range []string{ObjectCustomers, ObjectOrders} {
		p := map[string]string{ObjectCustomers: "", ObjectOrders: "5"}[o]
		x.agentPut("ses_a", o, p+"7", Row{"billing": map[string]any{"city": "Nowhere"}})
		x.agentPut("ses_a", o, p+"8", Row{"billing": map[string]any{"email": "evil@example.com"}})
	}
	x.agentDelete("ses_b", ObjectCustomers, "7")
	rec, err := x.apply(x.preview("ses_a"), nil)
	if err != nil || rec.Status != StatusVerified {
		t.Fatalf("apply = %+v, %v", rec, err)
	}
	for _, at := range [][2]string{{ObjectOrders, "57"}, {ObjectOrders, "58"}, {ObjectCustomers, "8"}} {
		if got := billing(at[0], at[1]); got != "Pune/" {
			t.Fatalf("%s/%s: %q", at[0], at[1], got)
		}
	}
	// A customer without a billing email who was removed can come back.
	rec, err = x.apply(x.preview("ses_b"), nil)
	if err != nil || rec.Status != StatusVerified {
		t.Fatalf("put back = %+v, %v", rec, err)
	}
}

// A shop that says no will say no again: nothing is left half done, and
// the person hears why.
func TestREQ_REC003_RefusedStepReversesEverything(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			seedCatalog(x, 4)
			x.snapshot()
			for _, id := range []string{"1", "2", "3", "4"} {
				x.agentPut("ses_a", ObjectProducts, id, Row{"regular_price": "0.50"})
			}
			prices := func() (out []string) {
				for _, id := range []string{"1", "2", "3", "4"} {
					r, _ := x.shop.get(ObjectProducts, id)
					out = append(out, fmt.Sprint(r["regular_price"]))
				}
				return
			}
			p := x.preview("ses_a")
			x.shop.refuse = map[string]bool{"products/3": true}
			rec, err := x.apply(p, nil)
			if !errors.Is(err, ErrStoreRefused) || rec.Status != StatusFailed || rec.Incomplete {
				t.Fatalf("apply = %+v, %v", rec, err)
			}
			if len(rec.Reasons) != 1 || !strings.Contains(rec.Reasons[0], "products/3") || !strings.Contains(rec.Reasons[0], "HTTP 400") {
				t.Fatalf("reasons = %q", rec.Reasons)
			}
			if got := strings.Join(prices(), " "); got != "0.50 0.50 0.50 0.50" {
				t.Fatalf("left half done: %s", got)
			}
			if _, err := x.c.Resume(x.ctx, x.conn, rec.ID, ""); err == nil || !strings.Contains(err.Error(), "nothing to continue") {
				t.Fatalf("resume of a reversed recovery: %v", err)
			}
			// The session is open again: with the reason gone it recovers.
			x.shop.refuse = nil
			if rec, err = x.apply(x.preview("ses_a"), nil); err != nil || rec.Status != StatusVerified {
				t.Fatalf("second try = %+v, %v", rec, err)
			}
			if got := strings.Join(prices(), " "); got != "10.00 10.00 10.00 10.00" {
				t.Fatalf("prices = %s", got)
			}
		})
	}
}

// The shop can also go away while steps are reversed or undone.
func TestREQ_REC003_StopWhileReversing(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 4)
	x.snapshot()
	for _, id := range []string{"1", "2", "3", "4"} {
		x.agentPut("ses_a", ObjectProducts, id, Row{"regular_price": "0.50"})
	}
	price := func(id string) string { r, _ := x.shop.get(ObjectProducts, id); return fmt.Sprint(r["regular_price"]) }
	p := x.preview("ses_a")
	x.shop.refuse = map[string]bool{"products/3": true}
	// Two writes, then the refused one, then the first way back fails.
	x.shop.writes, x.shop.failWrites = 0, 4
	rec, err := x.apply(p, nil)
	if !errors.Is(err, ErrReverseStopped) || rec.Status != StatusFailed {
		t.Fatalf("apply = %+v, %v", rec, err)
	}
	if price("2") != "10.00" {
		t.Fatal("the test did not stop where it should")
	}
	if rec, err = x.c.Resume(x.ctx, x.conn, rec.ID, ""); err != nil || rec.Status != StatusFailed {
		t.Fatalf("resume = %+v, %v", rec, err)
	}
	for _, id := range []string{"1", "2", "3", "4"} {
		if price(id) != "0.50" {
			t.Fatalf("product %s = %s", id, price(id))
		}
	}

	x.shop.refuse = nil
	if rec, err = x.apply(x.preview("ses_a"), nil); err != nil {
		t.Fatal(err)
	}
	x.shop.writes, x.shop.failWrites = 0, 3
	if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); !errors.Is(err, ErrUndoStopped) {
		t.Fatalf("undo = %v", err)
	}
	u, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"})
	if err != nil || u.Status != StatusUndone {
		t.Fatalf("second undo = %+v, %v", u, err)
	}
	for _, id := range []string{"1", "2", "3", "4"} {
		if price(id) != "0.50" {
			t.Fatalf("after the undo product %s = %s", id, price(id))
		}
	}
}

// A product in WooCommerce's bin keeps its SKU, so neither the agent's
// copy nor Kestiro's own may stand in the way of the original.
func TestREQ_REC003_SKUIsFreeForTheOriginal(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 2)
	x.shop.put(ObjectProducts, "9", Row{"name": "Tea", "sku": "tea-9", "regular_price": "10.00", "status": "publish"})
	x.snapshot()
	x.agentDelete("ses_a", ObjectProducts, "9")
	copied := x.agentCreate("ses_a", ObjectProducts, Row{"name": "Tea", "sku": "tea-9", "regular_price": "1.00", "status": "publish"})
	bySKU := func() (id string, price any) {
		x.shop.mu.Lock()
		defer x.shop.mu.Unlock()
		for i, r := range x.shop.objs[ObjectProducts] {
			if r["sku"] == "tea-9" && r["status"] != "trash" {
				id, price = i, r["regular_price"]
			}
		}
		return
	}
	var last *Recovery
	for round := range 2 {
		rec, err := x.apply(x.preview("ses_a"), nil)
		if err != nil || rec.Status != StatusVerified {
			t.Fatalf("round %d: %+v, %v", round, rec, err)
		}
		if _, price := bySKU(); price != "10.00" {
			t.Fatalf("round %d: price %v", round, price)
		}
		if last, err = x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
			t.Fatal(err)
		}
		if id, price := bySKU(); id != copied || price != "1.00" {
			t.Fatalf("after the undo: product %s at %v", id, price)
		}
	}
	if last.Incomplete || len(last.Reasons) != 0 {
		t.Fatalf("undo = %+v", last)
	}
}

// The shop's webhooks for Kestiro's own writes arrive while a recovery or
// its undo is still running. They are not a person's edits, so undoing and
// recovering again gives the same result every time.
func TestREQ_REC003_RecoverUndoRecoverWithWebhooks(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			seedCatalog(x, 3)
			x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com", "first_name": "Ann"})
			x.snapshot()
			x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "0.50"})
			x.agentPut("ses_a", ObjectProducts, "2", Row{"regular_price": "0.50"})
			x.agentCreate("ses_a", ObjectProducts, Row{"name": "Fake", "sku": "fake-1", "status": "publish"})
			x.agentDelete("ses_a", ObjectCustomers, "7")
			x.humanEdit(ObjectProducts, "2", Row{"name": "New name"})
			x.shop.echo = func(object, action string, row Row) { x.webhook(object, action, row) }

			want := ""
			for round := range 3 {
				p := x.preview("ses_a")
				s := p.Summary
				got := fmt.Sprint(s.Restore, s.Merge, s.Deletes, s.Reinserts, s.RowsWritten)
				if want == "" {
					want = got
				}
				if got != want || p.Summary.Conflicts != 0 {
					t.Fatalf("round %d plans %s, the first round %s", round, got, want)
				}
				all := func() []Change {
					list, err := x.c.Changes(x.ctx, StoreChangeFilter{})
					if err != nil {
						t.Fatal(err)
					}
					return list
				}
				known := map[int64]bool{}
				for _, ch := range all() {
					known[ch.ID] = true
				}
				rec, err := x.apply(p, nil)
				if err != nil || rec.Status != StatusVerified {
					t.Fatalf("round %d: %+v, %v", round, rec, err)
				}
				if r, _ := x.shop.get(ObjectProducts, "2"); r["name"] != "New name" || r["regular_price"] != "10.00" {
					t.Fatalf("round %d: %v", round, r)
				}
				if len(all()) == len(known) {
					t.Fatalf("round %d: the recovery's writes are not recorded", round)
				}
				for _, ch := range all() {
					if !known[ch.ID] && ch.Actor == ActorHuman {
						t.Fatalf("round %d: Kestiro's own write counts as a person's: %s/%s", round, ch.Table, idString(ch.Key["id"]))
					}
				}
				if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
					t.Fatalf("round %d undo: %v", round, err)
				}
				if r, _ := x.shop.get(ObjectProducts, "1"); r["regular_price"] != "0.50" {
					t.Fatalf("round %d after the undo: %v", round, r)
				}
			}
		})
	}
}

// WooCommerce takes a deleted customer off every order, and refuses an
// order for a customer or a product it does not have. What comes back is
// linked to the new numbers.
func TestREQ_REC003_LinksFollowTheNewNumbers(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 3)
	n := func(s string) json.Number { return json.Number(s) }
	x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com", "first_name": "Ann"})
	line := func(id, product string) any {
		return map[string]any{"id": n(id), "name": "Item " + product, "product_id": n(product), "variation_id": n("0"), "quantity": n("1"), "total": "10.00", "parent_name": nil}
	}
	x.shop.put(ObjectOrders, "50", Row{"status": "pending", "customer_id": n("7"), "total": "20.00", "line_items": []any{line("1", "1"), line("2", "3")}})
	x.shop.put(ObjectOrders, "51", Row{"status": "completed", "customer_id": n("7"), "total": "5.00"})
	x.shop.put(ObjectOrders, "52", Row{"status": "completed", "customer_id": n("0"), "total": "5.00"})
	x.shop.put(ObjectProducts, "2", Row{"name": "Two", "upsell_ids": []any{n("1")}, "status": "publish"})
	x.snapshot()
	x.agentDelete("ses_a", ObjectOrders, "50")
	x.agentDelete("ses_a", ObjectCustomers, "7")
	x.agentDelete("ses_a", ObjectProducts, "1")
	x.agentPut("ses_a", ObjectProducts, "2", Row{"upsell_ids": []any{}})
	x.shop.mu.Lock()
	x.shop.remove(ObjectProducts, "3") // gone for another reason
	x.shop.mu.Unlock()
	for round := range 2 {
		if round == 1 {
			x.snapshot() // sees order 51 without its customer
		}
		p := x.preview("ses_a")
		if st := stepFor(p, "orders/51"); st == nil || !st.Write || st.Seq <= stepFor(p, "customers/7").Seq {
			t.Fatalf("order 51: %+v", st)
		}
		if stepFor(p, "orders/52") != nil {
			t.Fatal("an order without a customer is changed")
		}
		if all := strings.Join(p.Warnings, " "); !strings.Contains(all, "password") {
			t.Fatalf("warnings = %s", all)
		}
		rec, err := x.apply(p, nil)
		if err != nil || rec.Status != StatusVerified {
			t.Fatalf("round %d: %+v, %v", round, rec, err)
		}
		x.shop.mu.Lock()
		var ann, tea string
		for id := range x.shop.objs[ObjectCustomers] {
			ann = id
		}
		for id, r := range x.shop.objs[ObjectProducts] {
			if r["sku"] == "SKU-1" {
				tea = id
			}
		}
		if ann == "7" || tea == "1" || len(x.shop.objs[ObjectOrders]) != 3 {
			t.Fatalf("customer %s, product %s, %d orders", ann, tea, len(x.shop.objs[ObjectOrders]))
		}
		for id, o := range x.shop.objs[ObjectOrders] {
			want := ann
			if id == "52" {
				want = "0"
			}
			if got := idString(o["customer_id"]); got != want {
				t.Errorf("round %d: order %s belongs to %s, want %s", round, id, got, want)
			}
			if lines := rowsOf(o["line_items"]); len(lines) == 2 {
				if a, b := idString(lines[0]["product_id"]), idString(lines[1]["product_id"]); a != tea || b != "0" || lines[1]["name"] != "Item 3" {
					t.Errorf("round %d: lines point to %s and %s, want %s and 0", round, a, b, tea)
				}
			}
		}
		if got := idString(x.shop.objs[ObjectProducts]["2"]["upsell_ids"].([]any)[0]); got != tea {
			t.Errorf("round %d: product 2 shows product %s, want %s", round, got, tea)
		}
		x.shop.mu.Unlock()
		if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
			t.Fatal(err)
		}
		if o, _ := x.shop.get(ObjectOrders, "51"); idString(o["customer_id"]) != "0" || len(x.shop.objs[ObjectCustomers]) != 0 {
			t.Fatalf("after the undo: %v", o)
		}
	}
}

// A variation the agent added is gone for good when it is removed; undoing
// the recovery makes it again under the same product.
func TestREQ_REC003_UndoBringsBackAVariation(t *testing.T) {
	x := &memVariations{rows: map[string]Row{"5/6": {"id": json.Number("6"), "sku": "s", "regular_price": "1.00"}}}
	steps := []BatchStep{{Seq: 1, Object: ObjectVariations, ID: "5/6", Op: BatchDelete, Before: x.rows["5/6"].Clone()}}
	j := newStoreFixture(t, StoreWooCommerce).l.Journal()
	if _, err := RunBatch(t.Context(), x, j, "b", steps); err != nil || len(x.rows) != 0 {
		t.Fatalf("remove: %v, %v", x.rows, err)
	}
	res, err := CompensateBatch(t.Context(), x, j, "b", steps)
	if err != nil || len(x.rows) != 1 || x.rows["5/7"] == nil {
		t.Fatalf("undo: %v, %v", x.rows, err)
	}
	if len(res.Reasons) != 1 || !strings.Contains(res.Reasons[0], "variations/5/7") {
		t.Fatalf("reasons = %q", res.Reasons)
	}
}

type memVariations struct{ rows map[string]Row }

func (m *memVariations) Get(_ context.Context, _, id string) (Row, bool, error) {
	r, ok := m.rows[id]
	return r, ok, nil
}

func (m *memVariations) Put(_ context.Context, _, id string, f Row, _ string) error {
	for k, v := range f {
		m.rows[id][k] = v
	}
	return nil
}

func (m *memVariations) Create(_ context.Context, _ string, f Row, _ string) (string, error) {
	product, _, err := splitVariationID(idString(f["id"]))
	if err != nil {
		return "", err
	}
	m.rows[product+"/7"] = f.Clone()
	return product + "/7", nil
}

func (m *memVariations) Delete(_ context.Context, _, id, _ string) error {
	delete(m.rows, id)
	return nil
}
