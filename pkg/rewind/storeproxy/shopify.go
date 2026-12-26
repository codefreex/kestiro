// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/rewind"
)

var shopifyVersion = regexp.MustCompile(`^(20[0-9]{2}-(01|04|07|10)|unstable)$`)

const (
	undoCancel   = "Kestiro records this, but Shopify does not let anyone reopen a cancelled order."
	undoDelivery = "Kestiro records this, but a delivery that was announced to the customer cannot be called back."
)

var shopifyGID = map[string]string{"Product": rewind.ObjectProducts, "Order": rewind.ObjectOrders, "Customer": rewind.ObjectCustomers}

// shopifyPart says which numbers belong to a product or an order.
var shopifyPart = map[string]bool{"ProductVariant": true, "InventoryItem": true, "FulfillmentOrder": true, "Fulfillment": true, "Return": true,
	"OrderTransaction": true, "Refund": true, "CalculatedOrder": true}

// shopify reads a request to Shopify's Admin API, REST or GraphQL.
func shopify(c *call) (*action, error) {
	s := c.segs
	if len(s) < 2 || s[0] != "admin" {
		return nil, notShopifyAPI()
	}
	if s = s[1:]; s[0] == "api" {
		if len(s) < 3 || !shopifyVersion.MatchString(s[1]) {
			return nil, notShopifyAPI()
		}
		s = s[2:]
	}
	last, isJSON := strings.CutSuffix(s[len(s)-1], ".json")
	if !isJSON {
		return nil, notShopifyAPI()
	}
	s = append(append([]string(nil), s[:len(s)-1]...), last)
	if len(s) == 1 && s[0] == "graphql" {
		return shopifyGraphQL(c)
	}
	area, id := s[0], ""
	if len(s) > 1 {
		id = numberID(s[1])
	}
	a := &action{Name: area, Fields: map[string]any{}}
	if c.read() || s[len(s)-1] == "calculate" {
		a.Read = true
		a.Name, a.What = readName(s, id)
		return a, nil
	}
	if c.doc != nil {
		a.Fields["body"] = c.doc
	}
	if id != "" {
		a.Fields["id"] = id
	}
	known := area == rewind.ObjectOrders || area == rewind.ObjectProducts || area == rewind.ObjectCustomers
	body, _ := c.object()[one(area)].(map[string]any)
	switch {
	case known && len(s) == 1:
		if c.method != http.MethodPost {
			return nil, unknownRequest()
		}
		shopifyCreate(a, area, body)
		return a, nil
	case known && len(s) == 2 && id != "":
		a.Refs = []rewind.StoreRef{{Object: area, ID: id}}
		switch c.method {
		case http.MethodPut, http.MethodPatch:
			a.Name, a.What = area+".update", "update "+one(area)+" "+id
		case http.MethodDelete:
			a.Name, a.What = area+".delete", "delete "+one(area)+" "+id
		default:
			return nil, unknownRequest()
		}
		return a, nil
	case area == rewind.ObjectOrders && id != "":
		a.Refs = []rewind.StoreRef{{Object: area, ID: id}}
		a.Orders = []string{id}
		switch s[2] {
		case "refunds":
			if len(s) != 3 || c.method != http.MethodPost {
				return nil, unknownRequest()
			}
			m, err := shopifyMoney(asMap(c.object()["refund"])["transactions"], c.currency)
			if err != nil {
				return nil, err
			}
			a.Name, a.What, a.Undo, a.Creates, a.Money = "refunds.create", "refund order "+id, undoRefund, true, m
			a.Made = func(b []byte) []rewind.StoreRef {
				if rid := answerID(b, "refund"); rid != "" {
					return []rewind.StoreRef{{Object: rewind.ObjectRefunds, ID: id + "/" + rid}}
				}
				return nil
			}
		case "transactions":
			m, err := shopifyMoney([]any{c.object()["transaction"]}, c.currency)
			if err != nil {
				return nil, err
			}
			a.Name, a.What, a.Undo, a.Money = "payments.create", "take or change a payment of order "+id, undoMoney, m
			if m == nil { // a capture without an amount takes all of it
				a.MoneyOrder = id
			}
		case "cancel":
			a.Name, a.What, a.Undo = "orders.cancel", "cancel order "+id, undoCancel
			if b := c.object(); b["amount"] != nil || b["refund"] != nil {
				a.Undo, a.MoneyOrder = undoCancel+" "+undoRefund, id
			}
		case "close", "open":
			a.Name, a.What = "orders."+s[2], s[2]+" order "+id
		case "fulfillments":
			a.Name, a.What, a.Undo = "orders_fulfillments."+verb(c.method), "mark order "+id+" as sent", undoDelivery
		default:
			a.Name, a.What, a.Undo = "orders_"+s[2]+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoNone
		}
		return a, nil
	case known && id != "":
		a.Refs = []rewind.StoreRef{{Object: area, ID: id}}
		a.Name, a.What = area+"_"+s[2]+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/")
		switch s[2] {
		case "variants", "images", "addresses":
		default:
			a.Undo = undoNone
		}
		return a, nil
	case area == "variants" && id != "" && len(s) == 2:
		a.Name, a.What, a.Lookup = "products_variants."+verb(c.method), verb(c.method)+" variant "+id, []string{"gid://shopify/ProductVariant/" + id}
		return a, nil
	case area == "inventory_levels" || area == "inventory_items":
		item := id
		if area == "inventory_levels" {
			if item = numberID(c.object()["inventory_item_id"]); item == "" {
				item = numberID(c.query.Get("inventory_item_id"))
			}
		}
		if item == "" {
			return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "The request does not name an inventory_item_id.")
		}
		a.Name, a.What, a.Lookup = "stock."+verb(c.method), "change the stock of item "+item, []string{"gid://shopify/InventoryItem/" + item}
		if len(s) == 2 && id == "" {
			a.Name = "stock." + s[1]
		}
		return a, nil
	case area == "draft_orders" && id != "" && len(s) == 3 && s[2] == "complete":
		a.Name, a.What, a.Creates = "orders.create", "turn draft "+id+" into an order", true
		a.Made = func(b []byte) []rewind.StoreRef {
			if oid := answerField(b, "draft_order", "order_id"); oid != "" {
				return []rewind.StoreRef{{Object: rewind.ObjectOrders, ID: oid}}
			}
			return nil
		}
		return a, nil
	case area == "fulfillments" || area == "fulfillment_orders" || area == "returns":
		a.Name, a.What, a.Undo = area+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoDelivery
		kind := map[string]string{"fulfillments": "Fulfillment", "fulfillment_orders": "FulfillmentOrder", "returns": "Return"}[area]
		if id != "" {
			a.Lookup = []string{"gid://shopify/" + kind + "/" + id}
			return a, nil
		}
		by, _ := asMap(c.object()["fulfillment"])["line_items_by_fulfillment_order"].([]any)
		for _, x := range by {
			if n := numberID(asMap(x)["fulfillment_order_id"]); n != "" {
				a.Lookup = append(a.Lookup, "gid://shopify/FulfillmentOrder/"+n)
			}
		}
		if len(a.Lookup) == 0 {
			a.Gap = "The request does not name the order it changes, so Kestiro could not record it."
		}
		return a, nil
	}
	a.Name, a.What, a.Undo = area+"."+verb(c.method), verb(c.method)+" "+strings.Join(s, "/"), undoNone
	a.Setup = shopifySetup(area)
	if outside(area) {
		a.Gap = gapOutside
	}
	return a, nil
}

func notShopifyAPI() error {
	return refuse(http.StatusNotFound, "not_store_api", "This address answers only for the store's API", "Use paths under /admin/api/<version>/, ending in .json.")
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func answerField(b []byte, key, field string) string {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if dec.Decode(&m) != nil {
		return ""
	}
	return numberID(asMap(m[key])[field])
}

func shopifyCreate(a *action, area string, body map[string]any) {
	a.Name, a.What, a.Creates = area+".create", "create "+article(one(area)), true
	if area == rewind.ObjectOrders {
		items, _ := body["line_items"].([]any)
		for _, it := range items {
			if v := numberID(asMap(it)["variant_id"]); v != "" {
				a.Lookup = append(a.Lookup, "gid://shopify/ProductVariant/"+v)
			}
		}
		if cu := numberID(asMap(body["customer"])["id"]); cu != "" {
			a.Refs = append(a.Refs, rewind.StoreRef{Object: rewind.ObjectCustomers, ID: cu})
		}
	}
	a.Made = func(b []byte) []rewind.StoreRef {
		if id := answerID(b, one(area)); id != "" {
			return []rewind.StoreRef{{Object: area, ID: id}}
		}
		return nil
	}
}

// shopifyMoney adds up what a list of transactions moves. No transactions
// means no money moves.
func shopifyMoney(v any, currency string) (*engine.Money, error) {
	l, _ := v.([]any)
	total, found := 0.0, false
	for _, x := range l {
		m := asMap(x)
		if m == nil {
			continue
		}
		if k, _ := m["kind"].(string); strings.EqualFold(k, "void") {
			continue
		}
		if m["amount"] == nil {
			continue
		}
		n, ok := amount(m["amount"])
		if !ok || n < 0 {
			return nil, badAmount()
		}
		if cur, _ := m["currency"].(string); cur != "" {
			currency = cur
		}
		total, found = total+n, true
	}
	if !found {
		return nil, nil
	}
	return money(total, currency)
}

// shopifyNamed gives GraphQL changes the names the REST API's changes have,
// so one rule covers both.
var shopifyNamed = map[string]string{
	"productCreate": "products.create", "productDuplicate": "products.create", "productUpdate": "products.update", "productDelete": "products.delete",
	"productChangeStatus": "products.update",
	"orderCreate":         "orders.create", "draftOrderComplete": "orders.create", "orderUpdate": "orders.update", "orderDelete": "orders.delete", "orderCancel": "orders.cancel",
	"orderClose": "orders.close", "orderOpen": "orders.open",
	"customerCreate": "customers.create", "customerUpdate": "customers.update", "customerDelete": "customers.delete",
	"refundCreate": "refunds.create", "returnRefund": "refunds.create", "returnProcess": "refunds.create",
	"orderCapture": "payments.create", "orderCreateMandatePayment": "payments.create",
}

// shopifyMakes are changes that make an order, product, customer or refund.
// Their answer must name it, or nobody could record it.
var shopifyMakes = map[string]string{"productCreate": "product", "productDuplicate": "newProduct", "productSet": "product", "orderCreate": "order",
	"draftOrderComplete": "draftOrder { order", "customerCreate": "customer", "customerSet": "customer", "refundCreate": "refund", "returnRefund": "refund"}

// shopifyLater are changes that Shopify carries out some time after it
// answered.
var shopifyLater = map[string]bool{"bulkOperationRunMutation": true, "productDuplicateAsync": true, "productDuplicateAsyncV2": true, "productBundleCreate": true, "productBundleUpdate": true,
	"customerRequestDataErasure": true}

func shopifyGraphQL(c *call) (*action, error) {
	if _, list := c.doc.([]any); list {
		return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "Send one GraphQL request at a time.")
	}
	body := c.object()
	text, _ := body["query"].(string)
	opName, _ := body["operationName"].(string)
	vars := asMap(body["variables"])
	if s, ok := body["variables"].(string); ok && s != "" {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&vars) != nil {
			return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "The variables are not valid JSON.")
		}
	}
	d, op, err := readGraphQL(text, opName)
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "%v", err)
	}
	fields, err := d.flat(op.Sel, 0)
	if err != nil || len(fields) == 0 {
		return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "%v", err)
	}
	a := &action{Fields: map[string]any{"body": body}}
	if op.Kind != "mutation" {
		a.Read, a.Name, a.What = true, "graphql.query", "read "+fields[0].Name
		return a, nil
	}
	name := fields[0].Name
	a.Name, a.What, a.Undo = "mutation_"+name, name, undoNone
	a.Fields["mutation"] = name
	if n := shopifyNamed[name]; n != "" {
		a.Name = n
	}
	low := strings.ToLower(name)
	total := 0.0
	for _, f := range fields {
		if f.Name != name {
			return nil, refuse(http.StatusBadRequest, "mixed_batch", "Send one kind of change per request", "This request would run %s and %s. Send them separately, so that each is checked against its own rules.", name, f.Name)
		}
		args := map[string]any{}
		for k, v := range f.Args {
			args[k] = fill(v, op, vars)
		}
		if name == "productSet" {
			a.Name = "products.create"
			if asMap(args["identifier"]) != nil || asMap(args["input"])["id"] != nil {
				a.Name = "products.update"
			}
			if args["synchronous"] == false {
				a.Gap = "Shopify would make this change later and not say when, so Kestiro could not record it. Set synchronous to true."
			}
		}
		gids(args, a)
		if key := shopifyMakes[name]; key != "" {
			a.Creates, a.Undo = true, ""
			if !d.asksFor(f.Sel, "id", 0) {
				return nil, refuse(http.StatusBadRequest, "no_id", "Ask for the number of what this makes", "Add %s { id } to what %s returns, so that Kestiro can record it.%s", key, name, map[bool]string{true: " (Close both brackets.)"}[strings.Contains(key, "{")])
			}
		}
		n, order, err := shopifyPays(name, args)
		if err != nil {
			return nil, err
		}
		total += n
		if order {
			for _, r := range a.Refs {
				if r.Object == rewind.ObjectOrders {
					a.MoneyOrder = r.ID
				}
			}
		}
	}
	if len(fields) > 1 {
		a.Fields["count"] = len(fields)
	}
	if total > 0 {
		if a.Money, err = money(total, c.currency); err != nil {
			return nil, err
		}
	}
	for _, r := range a.Refs {
		if r.Object == rewind.ObjectOrders {
			a.Orders = append(a.Orders, r.ID)
		}
	}
	if len(a.Refs)+len(a.Lookup) > 0 {
		a.Undo = ""
	}
	for _, w := range []string{"metafield", "metaobject", "translation", "publish", "media", "file"} {
		if strings.Contains(low, w) {
			a.Undo = undoNone
		}
	}
	switch {
	case outside(name):
		a.Gap = gapOutside
	case shopifyLater[name]:
		a.Gap = "Shopify would make these changes later and not say which, so Kestiro could not record them. Send the changes one by one."
	case a.Name == "refunds.create":
		a.Undo = undoRefund
	case a.Name == "payments.create" || strings.HasPrefix(name, "storeCreditAccount") || strings.HasPrefix(name, "giftCard"):
		a.Undo = undoMoney
	case a.Name == "orders.cancel":
		a.Undo = undoCancel
	case strings.HasPrefix(low, "fulfillment"):
		a.Undo = undoDelivery
	}
	a.Setup = a.Undo == undoNone && len(a.Refs)+len(a.Lookup) == 0 && shopifySetup(name)
	a.Made = func(b []byte) []rewind.StoreRef {
		var v struct {
			Data any `json:"data"`
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return nil
		}
		found := &action{}
		gids(v.Data, found)
		refs := found.Refs
		// A refund's own number is only complete with its order's.
		for _, g := range found.Lookup {
			if t, rid, _ := rewind.ParseGID(g); t == "Refund" {
				for _, r := range a.Refs {
					if r.Object == rewind.ObjectOrders {
						refs = append(refs, rewind.StoreRef{Object: rewind.ObjectRefunds, ID: r.ID + "/" + rid})
					}
				}
			}
		}
		return refs
	}
	return a, nil
}

// gids collects the objects a value names.
func gids(v any, a *action) {
	switch t := v.(type) {
	case string:
		kind, num, ok := rewind.ParseGID(t)
		if !ok {
			return
		}
		if kind == "InventoryLevel" {
			if u, err := url.Parse(t); err == nil {
				if item := numberID(u.Query().Get("inventory_item_id")); item != "" {
					kind, num, t = "InventoryItem", item, "gid://shopify/InventoryItem/"+item
				}
			}
		}
		if o := shopifyGID[kind]; o != "" {
			a.Refs = append(a.Refs, rewind.StoreRef{Object: o, ID: num})
		} else if shopifyPart[kind] {
			a.Lookup = append(a.Lookup, t)
		}
	case []any:
		for _, x := range t {
			gids(x, a)
		}
	case map[string]any:
		for _, x := range t {
			gids(x, a)
		}
	}
}

// shopifyPays reads how much money a change moves; order means the total of
// the order it names.
func shopifyPays(name string, args map[string]any) (total float64, order bool, err error) {
	in := asMap(args["input"])
	switch name {
	case "refundCreate", "returnRefund", "returnProcess":
		if in == nil {
			in = asMap(args["returnRefundInput"])
		}
		var list []any
		for _, k := range []string{"transactions", "refundTransactions"} {
			l, _ := in[k].([]any)
			list = append(list, l...)
		}
		if f := asMap(in["financialTransfer"]); f != nil {
			l, _ := asMap(f["issueRefund"])["orderTransactions"].([]any)
			list = append(list, l...)
		}
		for _, x := range list {
			m := asMap(x)
			v := m["amount"]
			if v == nil {
				v = m["transactionAmount"]
			}
			if mm := asMap(v); mm != nil {
				v = mm["amount"]
			}
			n, ok := amount(v)
			if !ok || n < 0 {
				return 0, false, badAmount()
			}
			total += n
		}
	case "orderCapture":
		n, ok := amount(in["amount"])
		if !ok || n < 0 {
			return 0, false, badAmount()
		}
		total = n
	case "orderCreateMandatePayment":
		if n, ok := amount(asMap(args["amount"])["amount"]); ok {
			return n, false, nil
		}
		return 0, true, nil
	case "orderCancel":
		return 0, args["refund"] == true || asMap(args["refundMethod"]) != nil, nil
	case "storeCreditAccountCredit":
		if n, ok := amount(asMap(asMap(args["creditInput"])["creditAmount"])["amount"]); ok {
			return n, false, nil
		}
		return 0, false, badAmount()
	}
	return total, false, nil
}
