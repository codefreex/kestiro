// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// REC-003: a product the agent deleted for good comes back under a new
// number. The orders that sold it before point to it again, unless writing
// their lines could change what the customer paid.
func TestREQ_REC003_OrderLinesFollowAProductThatComesBack(t *testing.T) {
	n := func(s string) json.Number { return json.Number(s) }
	line := func(id, product, total string) any {
		return map[string]any{"id": n(id), "name": "Item " + product, "product_id": n(product), "variation_id": n("0"), "quantity": n("1"), "total": total, "sku": "SKU-" + product}
	}
	order := func(total string, lines ...any) Row {
		return Row{"status": "completed", "customer_id": n("0"), "total": total, "total_tax": "0.00", "line_items": lines,
			"shipping_lines": []any{map[string]any{"id": n("9"), "total": "4.00"}}}
	}
	setup := func(t *testing.T) *storeFixture {
		x := newStoreFixture(t, StoreWooCommerce)
		seedCatalog(x, 3)
		x.shop.put(ObjectOrders, "50", order("24.00", line("1", "1", "10.00"), line("2", "3", "10.00")))
		x.shop.put(ObjectOrders, "51", order("99.00", line("3", "1", "10.00"))) // costs something its lines do not say
		x.shop.put(ObjectOrders, "52", order("14.00", line("4", "2", "10.00")))
		x.snapshot()
		x.agentDelete("ses_a", ObjectProducts, "1")
		x.shop.mu.Lock()
		x.shop.remove(ObjectProducts, "3") // gone for another reason
		x.shop.mu.Unlock()
		return x
	}
	links := func(x *storeFixture, id string) string {
		o, _ := x.shop.get(ObjectOrders, id)
		var out []string
		for _, l := range rowsOf(o["line_items"]) {
			out = append(out, idString(l["product_id"]))
		}
		return idString(o["total"]) + " " + strings.Join(out, " ")
	}
	tea := func(x *storeFixture) string {
		x.shop.mu.Lock()
		defer x.shop.mu.Unlock()
		for id, r := range x.shop.objs[ObjectProducts] {
			if r["sku"] == "SKU-1" {
				return id
			}
		}
		return ""
	}
	t.Run("no taxes", func(t *testing.T) {
		x := setup(t)
		if got := links(x, "50"); got != "24.00 0 0" {
			t.Fatalf("order 50 before the recovery: %s", got)
		}
		for round := range 2 {
			if round == 1 {
				x.snapshot() // sees the orders without the product
			}
			p := x.preview("ses_a")
			if st := stepFor(p, "orders/50"); st == nil || !st.Write || st.Seq <= stepFor(p, "products/1").Seq || !strings.Contains(st.Note, "linked to it again") {
				t.Fatalf("order 50: %+v", st)
			}
			if stepFor(p, "orders/51") != nil || stepFor(p, "orders/52") != nil {
				t.Fatal("orders that must stay as they are are in the plan")
			}
			if all := strings.Join(p.Warnings, " "); !strings.Contains(all, "Not linked: 51.") {
				t.Fatal(all)
			}
			rec, err := x.apply(p, nil)
			if err != nil || rec.Status != StatusVerified {
				t.Fatalf("%+v, %v", rec, err)
			}
			id := tea(x)
			if id == "" || id == "1" {
				t.Fatalf("the product came back as %q", id)
			}
			if a, b := links(x, "50"), links(x, "51"); a != "24.00 "+id+" 0" || b != "99.00 0" {
				t.Fatalf("round %d: order 50 is %s, order 51 is %s", round, a, b)
			}
			if rep, err := x.c.VerifyRecovery(x.ctx, x.conn, rec.ID); err != nil || !rep.OK {
				t.Fatalf("%+v, %v", rep, err)
			}
			if rec, err = x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil || rec.Status != StatusUndone {
				t.Fatalf("%+v, %v", rec, err)
			}
			if got := links(x, "50"); got != "24.00 0 0" || tea(x) != "" {
				t.Fatalf("after the undo: %s", got)
			}
		}
	})
	t.Run("taxes", func(t *testing.T) {
		x := setup(t)
		x.shop.taxes = true
		p := x.preview("ses_a")
		if stepFor(p, "orders/50") != nil {
			t.Fatal("an order is worked out again")
		}
		if all := strings.Join(p.Warnings, " "); !strings.Contains(all, "Not linked: 51, 50.") {
			t.Fatal(all)
		}
		if rec, err := x.apply(p, nil); err != nil || rec.Status != StatusVerified {
			t.Fatalf("%+v, %v", rec, err)
		}
		if got := links(x, "50"); got != "24.00 0 0" {
			t.Fatal(got)
		}
	})
	t.Run("a change of the agent to the same order", func(t *testing.T) {
		x := newStoreFixture(t, StoreWooCommerce)
		seedCatalog(x, 3)
		x.shop.put(ObjectOrders, "50", order("24.00", line("1", "1", "10.00"), line("2", "2", "10.00")))
		x.snapshot()
		x.agentPut("ses_a", ObjectOrders, "50", Row{"customer_note": "gone"})
		x.agentDelete("ses_a", ObjectProducts, "1")
		p := x.preview("ses_a")
		if rec, err := x.apply(p, nil); err != nil || rec.Status != StatusVerified {
			t.Fatalf("%+v, %v", rec, err)
		}
		o, _ := x.shop.get(ObjectOrders, "50")
		if got := links(x, "50"); got != "24.00 "+tea(x)+" 2" || fmt.Sprint(o["customer_note"]) == "gone" {
			t.Fatalf("%s, %v", got, o["customer_note"])
		}
	})
}

func TestREQ_REC003_VariationsOnOrderLines(t *testing.T) {
	n := func(s string) json.Number { return json.Number(s) }
	l := &lostLinks{lines: map[string]lostLine{"1": {"7", "70"}, "2": {"7", "71"}, "3": {"8", "80"}, "4": {"7", "70"}}}
	cur := Row{"line_items": []any{
		map[string]any{"id": n("1"), "product_id": n("0"), "variation_id": n("0")},
		map[string]any{"id": n("2"), "product_id": n("0"), "variation_id": n("0")},
		map[string]any{"id": n("3"), "product_id": n("8"), "variation_id": n("0")},
		map[string]any{"id": n("4"), "product_id": n("9"), "variation_id": n("0")}, // someone chose another product
	}}
	got := ""
	for _, m := range rowsOf(l.linesOf(cur, map[string]int64{"products/7": 1, "variations/7/70": 1, "variations/8/80": 1})) {
		got += idString(m["product_id"]) + "/" + idString(m["variation_id"]) + " "
	}
	if got != "7/70 7/0 8/80 9/0 " {
		t.Fatal(got)
	}
	if l.linesOf(Row{"line_items": []any{map[string]any{"id": n("1"), "product_id": n("7"), "variation_id": n("70")}}}, map[string]int64{"products/7": 1}) != nil {
		t.Fatal("nothing had to change")
	}
}
