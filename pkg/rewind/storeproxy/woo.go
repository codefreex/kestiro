// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/rewind"
)

var wooVersion = regexp.MustCompile(`^v[123]$`)

const (
	undoNone   = "Kestiro cannot undo this: it is not part of the orders, products and customers it records."
	undoRefund = "A refund cannot be taken back: money goes to the customer."
	undoMoney  = "A payment cannot be taken back by Kestiro."
	// gapOutside: Kestiro sees neither what such an address or key reads
	// later, nor changes once its own webhooks are gone.
	gapOutside = "Webhooks and access tokens let others read or change the store past Kestiro for as long as they exist. A person can manage them in the store's settings."
)

// outside reports whether a request changes who gets the store's data
// without asking Kestiro.
func outside(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "")
	return strings.Contains(name, "webhook") || strings.Contains(name, "accesstoken")
}

// one names a single object: "order" for "orders".
func one(object string) string { return strings.TrimSuffix(object, "s") }

// woo reads a request to the WooCommerce REST API. WordPress matches paths
// without regard to case.
func woo(c *call) (*action, error) {
	if len(c.segs) < 3 || !strings.EqualFold(c.segs[0], "wp-json") || !strings.EqualFold(c.segs[1], "wc") || !wooVersion.MatchString(strings.ToLower(c.segs[2])) {
		return nil, refuse(http.StatusNotFound, "not_store_api", "This address answers only for the store's API", "Use paths under /wp-json/wc/v3/.")
	}
	s := make([]string, len(c.segs)-3)
	for i, x := range c.segs[3:] {
		s[i] = strings.ToLower(x)
	}
	if len(s) == 0 {
		s = []string{"api"}
	}
	area := s[0]
	id := ""
	if len(s) > 1 {
		id = numberID(s[1])
	}
	a := &action{Name: area, Fields: map[string]any{}}
	if c.read() {
		a.Read = true
		a.Name, a.What = readName(s, id)
		return a, nil
	}
	if c.doc != nil {
		a.Fields["body"] = c.doc
	}
	if area != rewind.ObjectOrders && area != rewind.ObjectProducts && area != rewind.ObjectCustomers {
		a.Name, a.What, a.Undo = area+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoNone
		a.Setup = true
		if outside(area) {
			a.Gap = gapOutside
		}
		return a, nil
	}
	body := c.object()
	switch {
	case len(s) == 1:
		if c.method != http.MethodPost {
			return nil, unknownRequest()
		}
		wooCreate(a, area, "", body)
		return a, nil
	case s[1] == "batch" && len(s) == 2:
		return a, wooBatch(a, area, "", c, body)
	case id == "":
		// products/categories, products/tags, products/reviews and so on.
		a.Name, a.What, a.Undo = area+"_"+s[1]+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoNone
		return a, nil
	case len(s) == 2:
		return a, wooChange(a, area, id, c, body)
	}
	a.Fields["id"] = id
	switch {
	case area == rewind.ObjectOrders && s[2] == "refunds":
		a.Refs = []rewind.StoreRef{{Object: rewind.ObjectOrders, ID: id}}
		a.Orders = []string{id}
		switch {
		case len(s) == 3 && c.method == http.MethodPost:
			a.Name, a.What, a.Undo, a.Creates = "refunds.create", "refund order "+id, undoRefund, true
			m, err := wooRefund(body, c.currency)
			if err != nil {
				return nil, err
			}
			a.Money = m
			a.Made = func(b []byte) []rewind.StoreRef {
				if rid := answerID(b, ""); rid != "" {
					return []rewind.StoreRef{{Object: rewind.ObjectRefunds, ID: id + "/" + rid}}
				}
				return nil
			}
			return a, nil
		case len(s) == 4 && numberID(s[3]) != "" && c.method == http.MethodDelete:
			rid := numberID(s[3])
			a.Name, a.What, a.Undo = "refunds.delete", "delete the record of refund "+rid+" of order "+id, "Kestiro does not make payment records again; you get a task instead."
			a.Refs = append(a.Refs, rewind.StoreRef{Object: rewind.ObjectRefunds, ID: id + "/" + rid})
			return a, nil
		}
		return nil, unknownRequest()
	case area == rewind.ObjectProducts && s[2] == "variations":
		parent := rewind.StoreRef{Object: rewind.ObjectProducts, ID: id}
		a.Refs = []rewind.StoreRef{parent}
		switch {
		case len(s) == 3 && c.method == http.MethodPost:
			wooCreate(a, rewind.ObjectVariations, id, body)
			return a, nil
		case len(s) == 4 && s[3] == "batch":
			return a, wooBatch(a, rewind.ObjectVariations, id, c, body)
		case len(s) == 4 && numberID(s[3]) != "":
			return a, wooChange(a, rewind.ObjectVariations, id+"/"+numberID(s[3]), c, body)
		case len(s) == 4 && s[3] == "generate":
			a.Name, a.What = "variations.create", "create every variation of product "+id
			a.Gap = "The store does not say which variations it made, so Kestiro could not record them. Create the variations you need instead."
			return a, nil
		}
		return nil, unknownRequest()
	case area == rewind.ObjectProducts && s[2] == "duplicate" && len(s) == 3 && c.method == http.MethodPost:
		wooCreate(a, area, "", nil)
		a.Family = true
		a.What = "duplicate product " + id
		return a, nil
	}
	// Notes, downloads, messages to the customer.
	a.Name, a.What, a.Undo = area+"_"+s[2]+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoNone
	a.Refs = []rewind.StoreRef{{Object: area, ID: id}}
	return a, nil
}

func unknownRequest() error {
	return refuse(http.StatusMethodNotAllowed, "unknown_request", "The store's API has no such request", "Kestiro passes on only requests whose effect it knows.")
}

func readName(s []string, id string) (name, what string) {
	parts := []string{}
	for _, x := range s {
		if numberID(x) == "" {
			parts = append(parts, x)
		}
	}
	v := ".list"
	if len(s) > 0 && numberID(s[len(s)-1]) != "" {
		v = ".get"
	}
	return strings.Join(parts, "_") + v, "read " + strings.Join(s, "/")
}

func verb(method string) string {
	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodDelete:
		return "delete"
	}
	return "update"
}

// answerID reads the number of the object in an answer, or in the part of
// the answer called key.
func answerID(b []byte, key string) string {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if dec.Decode(&m) != nil {
		return ""
	}
	if key != "" {
		m, _ = m[key].(map[string]any)
	}
	return numberID(m["id"])
}

func under(parent, id string) string {
	if parent == "" {
		return id
	}
	return parent + "/" + id
}

func wooCreate(a *action, object, parent string, body map[string]any) {
	a.Name, a.What, a.Creates = object+".create", "create "+article(one(object)), true
	if parent != "" {
		a.What += " of product " + parent
	}
	if object == rewind.ObjectOrders {
		// An order takes its goods out of stock.
		a.Refs = append(a.Refs, lineItems(body)...)
	}
	a.Made = func(b []byte) []rewind.StoreRef {
		if id := answerID(b, ""); id != "" {
			return []rewind.StoreRef{{Object: object, ID: under(parent, id)}}
		}
		return nil
	}
}

func article(s string) string {
	if strings.HasPrefix(s, "o") {
		return "an " + s
	}
	return "a " + s
}

func wooChange(a *action, object, id string, c *call, body map[string]any) error {
	a.Fields["id"] = id
	a.Refs = append(a.Refs, rewind.StoreRef{Object: object, ID: id})
	switch c.method {
	case http.MethodPut, http.MethodPatch, http.MethodPost:
		a.Name, a.What = object+".update", "update "+one(object)+" "+id
	case http.MethodDelete:
		a.Name, a.What = object+".delete", "delete "+one(object)+" "+id
		a.Family = true
		if f := c.query.Get("force"); f != "" {
			a.Fields["force"] = f
		}
	default:
		return unknownRequest()
	}
	if object == rewind.ObjectOrders {
		a.Orders = append(a.Orders, id)
		a.Refs = append(a.Refs, lineItems(body)...)
	}
	return nil
}

// wooBatch reads {"create": [...], "update": [...], "delete": [...]}.
func wooBatch(a *action, object, parent string, c *call, body map[string]any) error {
	if c.method == http.MethodDelete {
		return unknownRequest()
	}
	var kinds []string
	n := 0
	for _, k := range []string{"create", "update", "delete"} {
		v, ok := body[k]
		if !ok || v == nil {
			continue
		}
		l, ok := v.([]any)
		if !ok {
			return refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "%q must be a list.", k)
		}
		if len(l) == 0 {
			continue
		}
		kinds = append(kinds, k)
		n += len(l)
		for _, x := range l {
			m, _ := x.(map[string]any)
			if k == "create" {
				if object == rewind.ObjectOrders {
					a.Refs = append(a.Refs, lineItems(m)...)
				}
				continue
			}
			id := numberID(x)
			if m != nil {
				id = numberID(m["id"])
			}
			if id == "" {
				return refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "An entry of %q has no number.", k)
			}
			a.Refs = append(a.Refs, rewind.StoreRef{Object: object, ID: under(parent, id)})
			if object == rewind.ObjectOrders {
				a.Orders = append(a.Orders, id)
				a.Refs = append(a.Refs, lineItems(m)...)
			}
		}
	}
	switch {
	case len(kinds) == 0:
		return refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "The batch changes nothing.")
	case len(kinds) > 1:
		return refuse(http.StatusBadRequest, "mixed_batch", "Send one kind of change per batch", "This batch would %s. Send each kind in its own batch, so that each is checked against its own rules.", strings.Join(kinds, " and "))
	case n > 100:
		return refuse(http.StatusRequestEntityTooLarge, "batch_too_large", "The batch is too large", "A batch can change 100 objects at a time.")
	}
	k := kinds[0]
	a.Name, a.What = object+"."+k, fmt.Sprintf("%s %d %s", k, n, object)
	a.Fields["count"] = n
	a.Family = k == "delete"
	if k == "create" {
		a.Creates = true
		a.Made = func(b []byte) []rewind.StoreRef {
			var m struct {
				Create []map[string]any `json:"create"`
			}
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.UseNumber()
			if dec.Decode(&m) != nil {
				return nil
			}
			var out []rewind.StoreRef
			for _, x := range m.Create {
				if id := numberID(x["id"]); id != "" {
					out = append(out, rewind.StoreRef{Object: object, ID: under(parent, id)})
				}
			}
			return out
		}
	}
	return nil
}

// wooRefund reads how much a refund pays back.
func wooRefund(body map[string]any, currency string) (*engine.Money, error) {
	total, found := 0.0, false
	if v, ok := body["amount"]; ok && v != nil && v != "" {
		n, ok := amount(v)
		if !ok {
			return nil, badAmount()
		}
		total, found = n, true
	} else {
		items, _ := body["line_items"].([]any)
		if m, ok := body["line_items"].(map[string]any); ok { // keyed by line
			for _, x := range m {
				items = append(items, x)
			}
		}
		for _, it := range items {
			m, _ := it.(map[string]any)
			if v, ok := m["refund_total"]; ok {
				n, ok := amount(v)
				if !ok {
					return nil, badAmount()
				}
				total, found = total+n, true
			}
			taxes, _ := m["refund_tax"].([]any)
			for _, t := range taxes {
				tm, _ := t.(map[string]any)
				if n, ok := amount(tm["refund_total"]); ok {
					total += n
				}
			}
		}
	}
	if !found || total < 0 {
		return nil, badAmount()
	}
	return money(total, currency)
}

func badAmount() error {
	return refuse(http.StatusBadRequest, "no_amount", "Say how much to refund", "Kestiro checks the amount of every refund against your limits. Send it in the request.")
}

func money(total float64, currency string) (*engine.Money, error) {
	minor, err := policy.ToMinor(total, "major", currency)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "no_amount", "Kestiro cannot read the amount", "%v", err)
	}
	return &engine.Money{AmountMinor: minor, Currency: strings.ToUpper(currency)}, nil
}

func amount(v any) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case float64:
		return t, true
	case string:
		f, err := json.Number(strings.TrimSpace(t)).Float64()
		return f, err == nil
	}
	return 0, false
}
