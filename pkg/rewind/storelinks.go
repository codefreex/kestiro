// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Store objects refer to each other by number: an order to its customer and
// its products, a product to the products shown with it. An object that is
// put back as a new one has a new number, so what the same recovery writes
// about it has to name that one.

// storeLinks are the fields that name another object.
var storeLinks = []string{"customer_id", "upsell_ids", "cross_sell_ids", "grouped_products"}

// renumber gives the fields of a step with the new numbers of what this
// recovery has put back so far.
func renumber(steps []BatchStep, entries map[int]JournalEntry, s BatchStep) Row {
	now := map[string]string{}
	for _, o := range steps {
		if id := entries[o.Seq].ResultID; o.Op == BatchCreate && id != "" && id != o.ID {
			now[o.Object+"/"+o.ID] = id
		}
	}
	if len(now) == 0 {
		return s.Fields
	}
	out := s.Fields.Clone()
	number := func(object string, v any) (any, bool) {
		id, ok := now[object+"/"+idString(v)]
		if !ok {
			return v, false
		}
		if _, text := v.(string); text {
			return id, true
		}
		return json.Number(id), true
	}
	switch s.Object {
	case ObjectVariations:
		if product, variation, err := splitVariationID(s.ID); err == nil {
			if id, ok := now[ObjectProducts+"/"+product]; ok && s.Op == BatchCreate {
				out["id"] = id + "/" + variation
			}
		}
	case ObjectOrders:
		if v, ok := number(ObjectCustomers, out["customer_id"]); ok {
			out["customer_id"] = v
		}
		if m, ok := out["customer"].(map[string]any); ok { // Shopify
			if v, ok := number(ObjectCustomers, m["id"]); ok {
				out["customer"] = map[string]any{"id": v}
			}
		}
		if lines := rowsOf(out["line_items"]); lines != nil {
			list := make([]any, len(lines))
			for i, m := range lines {
				line := map[string]any{}
				for k, v := range m {
					line[k] = v
				}
				was := idString(line["product_id"])
				line["product_id"], _ = number(ObjectProducts, line["product_id"])
				if id, ok := now[ObjectVariations+"/"+was+"/"+idString(line["variation_id"])]; ok {
					if _, variation, err := splitVariationID(id); err == nil {
						line["variation_id"] = json.Number(variation)
					}
				}
				list[i] = line
			}
			out["line_items"] = list
		}
	case ObjectProducts:
		for _, f := range storeLinks {
			if ids, ok := out[f].([]any); ok {
				list := make([]any, len(ids))
				for i, v := range ids {
					list[i], _ = number(ObjectProducts, v)
				}
				out[f] = list
			}
		}
	}
	return out
}

// dropLost takes the links out of a new order that lead nowhere:
// WooCommerce refuses an order for a customer or a product it does not
// have. The names and prices on the order stay.
func (w *WooCommerce) dropLost(ctx context.Context, order Row) error {
	exists := func(path string) (bool, error) {
		_, err := w.h.do(ctx, http.MethodGet, path, nil, nil, nil)
		if errors.Is(err, errStoreNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	if id := idString(order["customer_id"]); id != "" && id != "0" {
		ok, err := exists("customers/" + url.PathEscape(id))
		if err != nil {
			return err
		}
		if !ok {
			order["customer_id"] = json.Number("0")
		}
	}
	known := map[string]bool{}
	for _, m := range rowsOf(order["line_items"]) {
		id := idString(m["product_id"])
		if id == "" || id == "0" {
			continue
		}
		path := "products/" + url.PathEscape(id)
		if v := idString(m["variation_id"]); v != "" && v != "0" {
			path += "/variations/" + url.PathEscape(v)
		}
		if _, asked := known[path]; !asked {
			ok, err := exists(path)
			if err != nil {
				return err
			}
			known[path] = ok
		}
		if !known[path] {
			m["product_id"] = json.Number("0")
			delete(m, "variation_id")
		}
	}
	return nil
}

// lostLinks is what an order named before the store took it off: its
// customer, and the product of its lines by the number of the line.
type lostLinks struct {
	customer string
	lines    map[string]lostLine
}

type lostLine struct{ product, variation string }

// mostRelinked bounds the orders whose lines are linked again: each one is
// read and written on its own.
const mostRelinked = 500

// relink adds the orders of customers and products that are put back.
// WooCommerce takes a customer off every order when it is deleted, and a
// product off every order line when it is deleted for good.
func (c *StoreCapture) relink(ctx context.Context, api StoreAPI, p *Plan) error {
	if c.Src.Kind != StoreWooCommerce {
		return nil
	}
	at := map[string]int{}
	back := map[string]int64{} // "customers/7" -> the change that removed it
	for i, s := range p.Steps {
		at[s.Ref] = i
		if s.Kind == StepReinsert && s.Write && len(s.Changes) > 0 && (s.Table == ObjectCustomers || s.Table == ObjectProducts || s.Table == ObjectVariations) {
			back[s.Ref] = s.Changes[0]
		}
	}
	if len(back) == 0 {
		return nil
	}
	links, err := c.linksTo(ctx, back)
	if err != nil {
		return err
	}
	ids := sortedKeys(links)
	sort.Slice(ids, func(i, j int) bool { return compareIDs(ids[i], ids[j]) > 0 })
	var taxed, more []string
	totalsStay, asked, linked := false, false, 0
	for _, id := range ids {
		was, ref := links[id], ObjectOrders+"/"+id
		if was.customer == "" && linked >= mostRelinked {
			more = append(more, id)
			continue
		}
		st, planned := (*Step)(nil), false
		if i, ok := at[ref]; ok {
			st, planned = &p.Steps[i], true
			if !st.Write || st.Kind == StepReinsert || st.Kind == StepDelete {
				continue
			}
		}
		cur, ok, err := api.Get(ctx, ObjectOrders, id)
		if err != nil {
			return fmt.Errorf("read %s from the store: %w", ref, err)
		}
		if !ok {
			continue
		}
		set, note := Row{}, ""
		if was.customer != "" && strings.Trim(idString(cur["customer_id"]), "0") == "" && (!planned || st.Set["customer_id"] == nil) {
			set["customer_id"] = json.Number(was.customer)
			note = fmt.Sprintf("The store took customer %s off this order when the agent deleted them; it is linked to them again.", was.customer)
		}
		if lines := was.linesOf(cur, back); lines != nil && (!planned || st.Set["line_items"] == nil) {
			if !asked {
				asked = true
				if totalsStay, err = keepsTotals(ctx, api); err != nil {
					return err
				}
			}
			if totalsStay && addsUp(cur) {
				set["line_items"] = lines
				note = strings.TrimSpace(note + " The store took a product off this order's lines when the agent deleted it; they are linked to it again.")
				linked++
			} else {
				taxed = append(taxed, id)
			}
		}
		if len(set) == 0 {
			continue
		}
		var views []FieldView
		for _, f := range sortedKeys(set) {
			views = append(views, FieldView{Field: f, Original: set[f], Agent: cur[f], Current: cur[f], Choice: "restore"})
		}
		if planned {
			for f, v := range set {
				st.Set[f], st.Result[f] = v, v
			}
			st.Fields = append(st.Fields, views...)
			continue
		}
		n := Step{Kind: StepRestore, Table: ObjectOrders, Ref: ref, Key: Row{"id": id}, Current: cur, Write: true, Set: set, Fields: views, Note: note}
		n.Original, n.Result = cur.Clone(), cur.Clone()
		for f, v := range set {
			n.Original[f], n.Result[f] = v, v
		}
		p.Steps = append(p.Steps, n)
		p.Impact.Tables[ObjectOrders]++
		p.Impact.Orders++
		p.TouchesPII = true
	}
	if len(taxed) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("Earlier orders keep the name and price of a product that comes back, but are not linked to it: WooCommerce works an order out again when a line is linked, and with taxes that could change what the customer paid. Not linked: %s.", someOf(taxed)))
	}
	if len(more) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("The %d newest orders with a product that comes back are linked to it again. Older ones keep its name and price only: %s.", mostRelinked, someOf(more)))
	}
	return nil
}

// linesOf gives the lines of an order with the products it named before, or
// nil when none has to change. A variation that does not come back is left
// out; the line still says which it was.
func (l *lostLinks) linesOf(cur Row, back map[string]int64) []any {
	var out []any
	changed := false
	for _, m := range rowsOf(cur["line_items"]) {
		line := map[string]any{}
		for k, v := range m {
			line[k] = v
		}
		was, ok := l.lines[idString(m["id"])]
		none := func(f string) bool { return strings.Trim(idString(m[f]), "0") == "" }
		_, variation := back[ObjectVariations+"/"+was.product+"/"+was.variation]
		switch {
		case !ok:
		case none("product_id"):
			line["product_id"], line["variation_id"] = json.Number(was.product), json.Number("0")
			if variation {
				line["variation_id"] = json.Number(was.variation)
			}
			changed = true
		case idString(m["product_id"]) == was.product && none("variation_id") && variation:
			line["variation_id"] = json.Number(was.variation)
			changed = true
		}
		out = append(out, line)
	}
	if !changed {
		return nil
	}
	return out
}

// keepsTotals reports whether the store writes the lines of an order without
// changing what it costs: WooCommerce works taxes out again with every line
// that is written, at the rates of today.
func keepsTotals(ctx context.Context, api StoreAPI) (bool, error) {
	w, ok := api.(interface {
		CalculatesTaxes(ctx context.Context) (bool, error)
	})
	if !ok {
		return false, nil
	}
	yes, err := w.CalculatesTaxes(ctx)
	return err == nil && !yes, err
}

// CalculatesTaxes reports whether the shop works out taxes. A key that may
// not read that counts as yes.
func (w *WooCommerce) CalculatesTaxes(ctx context.Context) (bool, error) {
	var out struct {
		Value any `json:"value"`
	}
	_, err := w.h.do(ctx, http.MethodGet, "settings/general/woocommerce_calc_taxes", nil, nil, &out)
	var no *storeError
	if errors.Is(err, errStoreNotFound) || errors.As(err, &no) && no.status < http.StatusInternalServerError {
		return true, nil
	}
	return out.Value != "no", err
}

// addsUp reports whether an order costs exactly what its lines add up to,
// so that working it out again changes nothing.
func addsUp(order Row) bool {
	amount := func(v any) (*big.Rat, bool) { return new(big.Rat).SetString(strings.TrimSpace(idString(v))) }
	total, ok := amount(order["total"])
	if !ok {
		return false
	}
	if tax, ok := amount(order["total_tax"]); !ok || tax.Sign() != 0 {
		return false
	}
	for _, f := range []string{"line_items", "shipping_lines", "fee_lines"} {
		for _, m := range rowsOf(order[f]) {
			n, ok := amount(m["total"])
			if !ok {
				return false
			}
			total.Sub(total, n)
		}
	}
	return total.Sign() == 0
}

// someOf lists the first few numbers.
func someOf(ids []string) string {
	const n = 10
	if len(ids) <= n {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:n], ", "), len(ids)-n)
}

// linksTo finds the orders that named customers, products or variations
// before they were removed.
func (c *StoreCapture) linksTo(ctx context.Context, removed map[string]int64) (map[string]*lostLinks, error) {
	out := map[string]*lostLinks{}
	of := func(id string) *lostLinks {
		if out[id] == nil {
			out[id] = &lostLinks{lines: map[string]lostLine{}}
		}
		return out[id]
	}
	add := func(id string, r Row) {
		cu := idString(r["customer_id"])
		if _, ok := removed[ObjectCustomers+"/"+cu]; ok {
			of(id).customer = cu
		}
		for _, m := range rowsOf(r["line_items"]) {
			l := lostLine{idString(m["product_id"]), idString(m["variation_id"])}
			_, product := removed[ObjectProducts+"/"+l.product]
			_, variation := removed[ObjectVariations+"/"+l.product+"/"+l.variation]
			if product || variation {
				of(id).lines[idString(m["id"])] = l
			}
		}
	}
	first := int64(-1)
	for _, n := range removed {
		if first < 0 || n < first {
			first = n
		}
	}
	changes, err := c.Changes(ctx, StoreChangeFilter{Object: ObjectOrders, AfterID: first - 1})
	if err != nil {
		return nil, err
	}
	for _, ch := range changes {
		if ch.Before != nil && ch.After != nil {
			add(idString(ch.Key["id"]), ch.Before)
		}
	}
	rows, err := c.l.db.QueryContext(ctx, `SELECT object_id, data_sealed FROM rewind_store_rows WHERE source=? AND object=?`, c.Src.Name, ObjectOrders)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var sealed sql.NullString
		if err := rows.Scan(&id, &sealed); err != nil {
			return nil, err
		}
		r, err := c.openRow(sealed)
		if err != nil {
			return nil, err
		}
		add(id, r)
	}
	return out, rows.Err()
}
