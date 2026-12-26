// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// What a store lets anyone write, from the WooCommerce REST API v3 and
// Shopify Admin API references. Fields the store works out itself follow
// when the fields they come from are put back; fields the API cannot write
// are named in the plan, so nobody expects them to change.

// fieldUse says what a recovery can do with a field.
type fieldUse int

const (
	fieldWritable fieldUse = iota
	fieldDerived           // the store works it out from other fields
	fieldFixed             // the API does not change it
)

// storeDerived maps fields to the field they are worked out from; "" means
// from sales, reviews or the store itself.
var storeDerived = map[StoreKind]map[string]map[string]string{
	StoreWooCommerce: {
		ObjectProducts: {"price": "regular_price", "price_html": "regular_price", "on_sale": "regular_price", "purchasable": "regular_price", "total_sales": "",
			"average_rating": "", "rating_count": "", "related_ids": "", "backorders_allowed": "backorders", "backordered": "backorders", "shipping_required": "",
			"shipping_taxable": "", "shipping_class_id": "shipping_class", "permalink": "", "variations": "", "has_options": "", "generated_slug": "", "permalink_template": ""},
		ObjectOrders: {"total": "line_items", "total_tax": "line_items", "discount_total": "line_items", "discount_tax": "line_items", "shipping_total": "line_items",
			"shipping_tax": "line_items", "cart_tax": "line_items", "tax_lines": "line_items", "version": "", "payment_url": "", "is_editable": "", "needs_payment": "",
			"needs_processing": "", "currency_symbol": "", "date_paid": "status", "date_paid_gmt": "status", "date_completed": "status", "date_completed_gmt": "status"},
		ObjectCustomers: {"is_paying_customer": "", "avatar_url": "", "orders_count": "", "total_spent": "", "last_order": ""},
	},
	StoreShopify: {
		ObjectProducts:  {"image": "images", "published_scope": ""},
		ObjectOrders:    {"client_details": "", "order_status_url": "", "landing_site": "", "referring_site": ""},
		ObjectCustomers: {"orders_count": "", "total_spent": "", "last_order_id": "", "last_order_name": "", "state": "", "default_address": "addresses", "verified_email": ""},
	},
	StoreFiles:  {ObjectFiles: {"size": ""}},
	StoreBucket: {ObjectObjects: {"size": "", "version": ""}},
	StoreStripe: {
		ObjectCustomers: {"balance": "", "delinquent": "", "discount": "", "invoice_prefix": "", "next_invoice_sequence": "", "default_source": "", "currency": ""},
		ObjectProducts:  {"type": ""},
	},
}

// shopifyOrderWritable are the order fields Shopify lets an app change.
var shopifyOrderWritable = map[string]bool{"note": true, "note_attributes": true, "tags": true, "email": true, "phone": true, "shipping_address": true,
	"buyer_accepts_marketing": true, "customer": true, "metafields": true}

func storeFieldUse(kind StoreKind, object, field string, row Row) fieldUse {
	if object == ObjectVariations {
		object = ObjectProducts
	}
	if from, ok := storeDerived[kind][object][field]; ok {
		if _, has := row[from]; from == "" || has {
			return fieldDerived
		}
	}
	// A row as the store sends it names its lines.
	if _, full := row["line_items"]; full && kind == StoreShopify && object == ObjectOrders && !shopifyOrderWritable[field] {
		return fieldFixed
	}
	if storeReadOnly[field] || kind == StoreStripe && stripeFixed[object][field] {
		return fieldFixed
	}
	return fieldWritable
}

// cannotEmpty reports whether a field that has a value now cannot be made
// empty again.
func cannotEmpty(kind StoreKind, field string, want any) bool {
	l, list := want.([]any)
	return kind == StoreStripe && stripeStays[field] && (want == nil || list && len(l) == 0)
}

// storeNested are keys inside a row's lists that change by themselves.
var storeNested = map[string]bool{"id": true, "_links": true, "date_modified": true, "date_modified_gmt": true, "updated_at": true, "created_at": true,
	"admin_graphql_api_id": true, "old_inventory_quantity": true, "price_html": true, "parent_name": true}

// storeSame compares a value read back with the value written. Lines that
// were put back get new numbers, and may come in another order.
func storeSame(a, b any) bool {
	return valueEqual(a, b) || canonical(plainValue(a)) == canonical(plainValue(b))
}

func plainValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		_, order := t["product_id"]
		_, line := t["quantity"]
		for k, x := range t {
			// What an order line shows of its product follows the product.
			if order && line && (k == "sku" || k == "image" || k == "global_unique_id") {
				continue
			}
			// A line without extra fields and one with an empty list of
			// them are the same line.
			if l, ok := x.([]any); storeNested[k] || x == nil || ok && len(l) == 0 {
				continue
			}
			out[k] = plainValue(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		objects := false
		for i, x := range t {
			_, is := x.(map[string]any)
			objects = objects || is
			out[i] = plainValue(x)
		}
		if objects {
			sort.SliceStable(out, func(i, j int) bool { return canonical(out[i]) < canonical(out[j]) })
		}
		return out
	}
	return v
}

func rowsOf(v any) []map[string]any {
	l, _ := v.([]any)
	var out []map[string]any
	for _, x := range l {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func byID(rows []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, m := range rows {
		if id := idString(m["id"]); id != "" {
			out[id] = m
		}
	}
	return out
}

func pick(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

// wooLines are an order's lists: WooCommerce changes lines by their number,
// adds lines without one, and removes a line when its name is empty.
var wooLines = map[string]struct {
	keys []string
	none string
}{
	"line_items":     {[]string{"id", "name", "product_id", "variation_id", "quantity", "tax_class", "subtotal", "total", "meta_data"}, "quantity"},
	"shipping_lines": {[]string{"id", "method_id", "method_title", "instance_id", "total", "meta_data"}, "method_id"},
	"fee_lines":      {[]string{"id", "name", "tax_class", "tax_status", "total", "meta_data"}, "name"},
}

// orderLines turns whole lists of order lines into the changes that lead
// from the order as it is to them.
func (w *WooCommerce) orderLines(ctx context.Context, id string, fields Row) (Row, error) {
	need := false
	for k := range wooLines {
		_, ok := fields[k]
		need = need || ok
	}
	if !need {
		return linesFrom(nil, fields), nil
	}
	cur, ok, err := w.Get(ctx, ObjectOrders, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errStoreNotFound
	}
	return linesFrom(cur, fields), nil
}

// linesFrom is orderLines for an order whose lines are known; without any,
// it gives the lines of a new order.
func linesFrom(cur, fields Row) Row {
	out := fields.Clone()
	if c, ok := fields["coupon_lines"]; ok {
		codes := []any{}
		for _, m := range rowsOf(c) {
			codes = append(codes, pick(m, "code"))
		}
		out["coupon_lines"] = codes
	}
	for k, spec := range wooLines {
		want, ok := fields[k]
		if !ok {
			continue
		}
		have, keep := byID(rowsOf(cur[k])), map[string]bool{}
		lines := []any{}
		for _, m := range rowsOf(want) {
			line := pick(m, spec.keys...)
			lid := idString(m["id"])
			if have[lid] != nil {
				keep[lid] = true
			} else {
				delete(line, "id")
				line["meta_data"] = withoutIDs(line["meta_data"])
			}
			lines = append(lines, line)
		}
		for _, lid := range sortedKeys(have) {
			if !keep[lid] {
				gone := map[string]any{"id": json.Number(lid), spec.none: nil}
				if spec.none == "quantity" {
					gone[spec.none] = json.Number("0")
				}
				lines = append(lines, gone)
			}
		}
		out[k] = lines
	}
	return out
}

// wooAddresses makes an address without an email writable. WooCommerce
// itself answers with an empty email for a customer or an order that has
// none, and refuses the whole request when it is sent back that way.
func wooAddresses(object string, body Row) Row {
	b, ok := body["billing"].(map[string]any)
	if !ok {
		return body
	}
	if s, is := b["email"].(string); !is || s != "" {
		return body
	}
	out, billing := body.Clone(), map[string]any{}
	for k, v := range b {
		billing[k] = v
	}
	out["billing"] = billing
	if object == ObjectOrders {
		billing["email"] = nil
		return out
	}
	// A customer's email can only be emptied through its own field.
	delete(billing, "email")
	meta, _ := out["meta_data"].([]any)
	out["meta_data"] = append(append([]any{}, meta...), map[string]any{"key": "billing_email", "value": ""})
	return out
}

func withoutIDs(v any) any {
	out := []any{}
	for _, m := range rowsOf(v) {
		out = append(out, pick(m, "key", "value"))
	}
	return out
}

// setStock puts the stock of a Shopify product's variants back. Shopify
// keeps stock per location, outside the product.
func (s *Shopify) setStock(ctx context.Context, id string, want []map[string]any) error {
	cur, ok, err := s.Get(ctx, ObjectProducts, id)
	if err != nil || !ok {
		return err
	}
	have := byID(rowsOf(cur["variants"]))
	for _, v := range want {
		now := have[idString(v["id"])]
		if now == nil || v["inventory_quantity"] == nil || valueEqual(now["inventory_quantity"], v["inventory_quantity"]) {
			continue
		}
		item := idString(now["inventory_item_id"])
		var levels struct {
			Levels []map[string]any `json:"inventory_levels"`
		}
		if _, err := s.h.do(ctx, http.MethodGet, "inventory_levels.json", url.Values{"inventory_item_ids": {item}}, nil, &levels); err != nil {
			return err
		}
		if len(levels.Levels) != 1 {
			return &refusedErr{fmt.Sprintf("the stock of variant %s is kept at %d locations, and Shopify's history does not say at which one it changed; set it there yourself and choose skip for product %s", idString(v["id"]), len(levels.Levels), id)}
		}
		body := map[string]any{"location_id": levels.Levels[0]["location_id"], "inventory_item_id": now["inventory_item_id"], "available": v["inventory_quantity"]}
		if _, err := s.h.do(ctx, http.MethodPost, "inventory_levels/set.json", nil, body, nil); err != nil {
			return err
		}
	}
	return nil
}

// shopifyVariants leaves out what a product update may not carry.
func shopifyVariants(rows []map[string]any) []any {
	out := []any{}
	for _, m := range rows {
		c := map[string]any{}
		for k, v := range m {
			switch k {
			case "inventory_quantity", "old_inventory_quantity", "inventory_quantity_adjustment", "admin_graphql_api_id", "created_at", "updated_at":
			default:
				c[k] = v
			}
		}
		out = append(out, c)
	}
	return out
}

// Owners finds the products and orders that variants, stock items,
// deliveries, returns and payments belong to. ids are Shopify's global
// numbers (gid://shopify/ProductVariant/1); missing are those the store
// does not know.
func (s *Shopify) Owners(ctx context.Context, ids []string) (refs []StoreRef, missing []string, err error) {
	parts := map[string]string{
		"ProductVariant":   "product { id }",
		"InventoryItem":    "variant { product { id } }",
		"FulfillmentOrder": "order { id }", "Fulfillment": "order { id }", "Return": "order { id }", "OrderTransaction": "order { id }", "Refund": "order { id }",
		"CalculatedOrder": "originalOrder { id }",
	}
	kinds := map[string]bool{}
	for _, id := range ids {
		t, _, ok := cutGID(id)
		if !ok || parts[t] == "" {
			return nil, nil, fmt.Errorf("%q is not a number Kestiro can look up", id)
		}
		kinds[t] = true
	}
	q := "query($ids: [ID!]!) { nodes(ids: $ids) { id"
	for _, k := range sortedKeys(kinds) {
		q += " ... on " + k + " { " + parts[k] + " }"
	}
	q += " } }"
	seen := map[StoreRef]bool{}
	for len(ids) > 0 {
		n := min(len(ids), 100)
		var res struct {
			Data struct {
				Nodes []map[string]any `json:"nodes"`
			} `json:"data"`
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if _, err := s.h.do(ctx, http.MethodPost, "graphql.json", nil, map[string]any{"query": q, "variables": map[string]any{"ids": ids[:n]}}, &res); err != nil {
			return nil, nil, err
		}
		if len(res.Errors) > 0 {
			return nil, nil, fmt.Errorf("Shopify: %s", res.Errors[0].Message)
		}
		for i, node := range res.Data.Nodes {
			if node == nil {
				missing = append(missing, ids[i])
				continue
			}
			owner, _ := node["product"].(map[string]any)
			if v, ok := node["variant"].(map[string]any); ok {
				owner, _ = v["product"].(map[string]any)
			}
			for _, k := range []string{"order", "originalOrder"} {
				if o, ok := node[k].(map[string]any); ok {
					owner = o
				}
			}
			t, num, _ := cutGID(idString(owner["id"]))
			r := StoreRef{ID: num, Object: map[string]string{"Product": ObjectProducts, "Order": ObjectOrders}[t]}
			if r.Object != "" && !seen[r] {
				seen[r] = true
				refs = append(refs, r)
			}
		}
		ids = ids[n:]
	}
	return refs, missing, nil
}

// cutGID splits gid://shopify/Product/12?x=y into Product and 12.
func cutGID(id string) (kind, num string, ok bool) {
	rest, ok := strings.CutPrefix(id, "gid://shopify/")
	if !ok {
		return "", "", false
	}
	kind, num, ok = strings.Cut(rest, "/")
	num, _, _ = strings.Cut(num, "?")
	return kind, num, ok && kind != "" && num != "" && strings.Trim(num, "0123456789") == ""
}

// ParseGID splits one of Shopify's global numbers.
func ParseGID(id string) (kind, num string, ok bool) { return cutGID(id) }

// Money reads an order's or refund's amount.
func (c *StoreCapture) Money(object string, r Row) (minor int64, currency string, ok bool) {
	return c.moneyOf(object, r)
}
