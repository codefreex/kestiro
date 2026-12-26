// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"strings"
	"testing"
)

// REC-007: the number of orders in a preview counts orders, whether or not
// somebody described the money columns, and not the rows that belong to them.
func TestREQ_REC007_OrdersAreCounted(t *testing.T) {
	for name, want := range map[string]bool{
		"public.orders": true, "wp_wc_orders": true, "sales_order": true, "shop.CustomerOrders": true, "SalesOrderHeader": true,
		"public.order_items": false, "wc_order_stats": false, "OrderLines": false, "orders_meta": false, "customers": false, "order_shop.products": false,
	} {
		if holdsOrders(name) != want {
			t.Errorf("%s: orders = %v", name, !want)
		}
	}
	eachEngine(t, func(t *testing.T, x *h) {
		x.exec(`CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, total_cents INTEGER, status VARCHAR(20))`)
		x.exec(`CREATE TABLE order_items(id INTEGER PRIMARY KEY, order_id INTEGER, amount INTEGER)`)
		x.exec(`INSERT INTO orders VALUES (1, 1, 100, 'paid'), (2, 1, 200, 'paid'), (3, 2, 300, 'new')`)
		x.exec(`INSERT INTO order_items VALUES (1, 1, 5), (2, 1, 6)`)
		x.capture(&Settings{Money: map[string]MoneySpec{x.tg.d.normalizeTable("orders"): {Amount: "total_cents", Customer: "customer_id", Status: "status"}}})
		x.agent("ses_o", st(`UPDATE orders SET status = 'refunded'`), st(`UPDATE order_items SET amount = 0`))
		if p := x.preview([]string{"ses_o"}, nil); p.Impact.Orders != 3 || p.Impact.Customers != 2 {
			t.Fatalf("impact = %+v", p.Impact)
		}
	})
}

// REC-011: amounts are never shown in a currency that nothing states without
// saying so.
func TestREQ_REC011_AssumedCurrencyIsSaid(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.exec(`CREATE TABLE invoices(id INTEGER PRIMARY KEY, amount INTEGER)`)
		x.exec(`INSERT INTO invoices(id, amount) VALUES (1, 10)`)
		said := func() bool {
			p := x.preview([]string{"ses_a"}, nil)
			if len(p.Impact.Money) != 1 {
				t.Fatalf("money = %+v", p.Impact.Money)
			}
			return strings.Contains(strings.Join(p.Warnings, " "), "Nothing in table invoices says which currency column amount is in")
		}
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE invoices SET amount = 12 WHERE id = 1`))
		if !said() {
			t.Error("the preview does not say that the currency is assumed")
		}
		x.capture(&Settings{Money: map[string]MoneySpec{x.tg.d.normalizeTable("invoices"): {Amount: "amount", DefaultCurrency: "EUR"}}})
		if said() {
			t.Error("the preview warns although the currency is set")
		}
	})
}
