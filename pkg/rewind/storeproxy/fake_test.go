// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// shop answers like the WooCommerce REST API v3 or Shopify's Admin API, as
// their references describe: fields the store works out cannot be written,
// orders take goods out of stock, lines change by number, stock lives apart
// from Shopify's products, and a batch deletes for good.
type shop struct {
	mu    sync.Mutex
	kind  rewind.StoreKind
	objs  map[string]map[string]map[string]any // object -> id -> row
	bin   map[string]map[string]any            // orders/12, products/3
	next  int
	tick  int
	log   []string
	keys  []string // who signed in, per request
	fail  func(r *http.Request) int
	after func(r *http.Request) // after a write was carried out
}

const (
	shopKey, shopSecret   = "ck_kestiro", "cs_kestiro"
	agentKey, agentSecret = "ck_agent", "cs_agent"
	shopToken, agentToken = "shpat_kestiro", "shpat_agent"
)

func newShop(kind rewind.StoreKind) *shop {
	s := &shop{kind: kind, next: 100, objs: map[string]map[string]map[string]any{}, bin: map[string]map[string]any{}}
	for _, o := range []string{"orders", "products", "customers", "variations", "refunds"} {
		s.objs[o] = map[string]map[string]any{}
	}
	return s
}

type row = map[string]any

func clone(r row) row {
	b, _ := json.Marshal(r)
	var out row
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	_ = dec.Decode(&out)
	return out
}

func num(s string) json.Number { return json.Number(s) }

func text(v any) string { return fmt.Sprint(v) }

func whole(v any) int { n, _ := strconv.Atoi(text(v)); return n }

func (s *shop) put(object, id string, r row) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r = clone(r)
	short := id
	if i := strings.LastIndex(id, "/"); i >= 0 {
		short = id[i+1:]
	}
	r["id"] = num(short)
	s.objs[object][id] = r
	s.derive(object, id)
}

func (s *shop) get(object, id string) row {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.objs[object][id]; r != nil {
		return clone(r)
	}
	return nil
}

// derive fills in what the store works out itself.
func (s *shop) derive(object, id string) {
	r := s.objs[object][id]
	s.tick++
	stamp := fmt.Sprintf("2026-01-01T00:%02d:%02d", s.tick/60%60, s.tick%60)
	if s.kind == rewind.StoreShopify {
		r["updated_at"] = stamp
		for _, v := range list(r["variants"]) {
			v["updated_at"] = stamp
		}
		return
	}
	r["date_modified"] = stamp
	switch object {
	case "products", "variations":
		r["price"] = r["regular_price"]
		if r["sale_price"] != nil && r["sale_price"] != "" {
			r["price"] = r["sale_price"]
		}
		if r["total_sales"] == nil {
			r["total_sales"] = 0
		}
	case "orders":
		sum := 0.0
		for _, k := range []string{"line_items", "shipping_lines", "fee_lines"} {
			for _, l := range list(r[k]) {
				f, _ := strconv.ParseFloat(text(l["total"]), 64)
				sum += f
			}
		}
		r["total"] = fmt.Sprintf("%.2f", sum)
		if st := text(r["status"]); (st == "processing" || st == "completed") && r["date_paid"] == nil {
			r["date_paid"] = stamp
		}
	}
}

func list(v any) []row {
	l, _ := v.([]any)
	var out []row
	for _, x := range l {
		if m, ok := x.(row); ok {
			out = append(out, m)
		}
	}
	return out
}

var wooReadOnly = map[string]map[string]bool{
	"products": {"price": true, "total_sales": true, "date_modified": true, "on_sale": true, "variations": true},
	"orders":   {"total": true, "date_paid": true, "date_modified": true, "refunds": true},
}

func (s *shop) id() string { s.next++; return strconv.Itoa(s.next) }

// ServeHTTP implements http.Handler.
func (s *shop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body row
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&body)
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	who := ""
	if s.kind == rewind.StoreShopify {
		who = map[string]string{shopToken: "kestiro", agentToken: "agent"}[r.Header.Get("X-Shopify-Access-Token")]
	} else if k, p, ok := r.BasicAuth(); ok {
		who = map[string]string{shopKey + shopSecret: "kestiro", agentKey + agentSecret: "agent"}[k+p]
	}
	if who == "" || r.URL.Query().Has("consumer_secret") || r.URL.Query().Has("oauth_signature") {
		reply(401, row{"code": "woocommerce_rest_cannot_view", "message": "Sorry, you cannot view this resource."})
		return
	}
	s.keys = append(s.keys, who)
	if r.Method != http.MethodGet {
		s.log = append(s.log, r.Method+" "+r.URL.Path+" "+string(raw))
	}
	if s.fail != nil {
		if code := s.fail(r); code != 0 {
			reply(code, row{"message": "busy"})
			return
		}
	}
	if s.kind == rewind.StoreShopify {
		s.shopify(r, body, reply)
	} else {
		s.woo(r, body, reply)
	}
	if r.Method != http.MethodGet && s.after != nil {
		s.after(r)
	}
}

func (s *shop) woo(r *http.Request, body row, reply func(int, any)) {
	path, ok := strings.CutPrefix(r.URL.Path, "/shop/wp-json/wc/v3/")
	if !ok {
		reply(404, row{"message": "No route was found."})
		return
	}
	p := strings.Split(strings.ToLower(path), "/")
	object, id := p[0], ""
	rest := p[1:]
	switch {
	case len(p) >= 3 && p[2] == "variations":
		object, rest = "variations", p[3:]
		id = p[1] + "/"
	case len(p) >= 3 && p[2] == "refunds":
		object, rest = "refunds", p[3:]
		id = p[1] + "/"
	case len(p) >= 3:
		reply(201, row{"id": 1})
		return
	}
	if s.objs[object] == nil {
		reply(200, row{"id": 5})
		return
	}
	force := r.URL.Query().Get("force") == "true"
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		out := []row{}
		for _, k := range s.ids(object) {
			if strings.HasPrefix(k, id) && (id != "" || !strings.Contains(k, "/")) {
				out = append(out, s.objs[object][k])
			}
		}
		if r.URL.Query().Get("page") != "" && r.URL.Query().Get("page") != "1" {
			out = []row{}
		}
		reply(200, out)
	case len(rest) == 0:
		code, v := s.wooCreate(object, id, body)
		reply(code, v)
	case rest[0] == "batch":
		out := row{}
		for _, k := range []string{"create", "update", "delete"} {
			for _, x := range anys(body[k]) {
				var v any
				switch k {
				case "create":
					_, v = s.wooCreate(object, id, x.(row))
				case "update":
					_, v = s.wooUpdate(object, id+text(x.(row)["id"]), x.(row))
				default:
					_, v = s.wooDelete(object, id+text(x), true)
				}
				out[k] = append(anys(out[k]), v)
			}
		}
		reply(200, out)
	default:
		id += strings.TrimLeft(rest[0], "0")
		switch r.Method {
		case http.MethodGet:
			if b := s.bin[object+"/"+id]; b != nil {
				reply(200, b)
				return
			}
			if s.objs[object][id] == nil {
				reply(404, row{"message": "Invalid ID."})
				return
			}
			reply(200, s.objs[object][id])
		case http.MethodDelete:
			code, v := s.wooDelete(object, id, force)
			reply(code, v)
		default:
			code, v := s.wooUpdate(object, id, body)
			reply(code, v)
		}
	}
}

func anys(v any) []any { l, _ := v.([]any); return l }

func (s *shop) ids(object string) []string {
	var out []string
	for k := range s.objs[object] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sell takes an order's goods out of stock, or puts them back (dir 1).
func (s *shop) sell(order row, dir int) {
	for _, l := range list(order["line_items"]) {
		p := s.objs["products"][text(l["product_id"])]
		if v := s.objs["variations"][text(l["product_id"])+"/"+text(l["variation_id"])]; v != nil {
			p = v
		}
		if p == nil || p["stock_quantity"] == nil {
			continue
		}
		p["stock_quantity"] = whole(p["stock_quantity"]) + dir*whole(l["quantity"])
		p["total_sales"] = whole(p["total_sales"]) - dir*whole(l["quantity"])
	}
}

func (s *shop) wooCreate(object, parent string, body row) (int, any) {
	id := s.id()
	r := clone(body)
	r["id"] = num(id)
	switch object {
	case "orders":
		if r["status"] == nil {
			r["status"] = "pending"
		}
		for _, l := range list(r["line_items"]) {
			l["id"] = num(s.id())
			if l["total"] == nil {
				f, _ := strconv.ParseFloat(text(s.objs["products"][text(l["product_id"])]["price"]), 64)
				l["total"] = fmt.Sprintf("%.2f", f*float64(whole(l["quantity"])))
			}
		}
		if st := text(r["status"]); st == "processing" || st == "completed" {
			s.sell(r, -1)
		}
	case "refunds":
		o := s.objs["orders"][strings.TrimSuffix(parent, "/")]
		o["refunds"] = append(anys(o["refunds"]), row{"id": num(id), "total": "-" + text(r["amount"])})
		if r["restock_items"] != false {
			s.sell(row{"line_items": o["line_items"]}, 1)
		}
	case "variations":
		p := s.objs["products"][strings.TrimSuffix(parent, "/")]
		if p == nil {
			return 404, row{"message": "Invalid ID."}
		}
		p["variations"] = append(anys(p["variations"]), num(id))
	}
	s.objs[object][parent+id] = r
	s.derive(object, parent+id)
	return 201, r
}

func (s *shop) wooUpdate(object, id string, body row) (int, any) {
	r := s.objs[object][id]
	if b := s.bin[object+"/"+id]; b != nil {
		r = b
		s.objs[object][id] = b
		delete(s.bin, object+"/"+id)
	}
	if r == nil {
		return 404, row{"message": "Invalid ID."}
	}
	paid := func() bool { st := text(r["status"]); return st == "processing" || st == "completed" }
	was := paid()
	for k, v := range clone(body) {
		if k == "id" || wooReadOnly[object][k] {
			continue
		}
		none := map[string]string{"line_items": "quantity", "shipping_lines": "method_id", "fee_lines": "name"}[k]
		if object != "orders" || none == "" {
			r[k] = v
			continue
		}
		lines := anys(r[k])
		for _, l := range list(v) {
			lid := text(l["id"])
			at := -1
			for i, x := range lines {
				if text(x.(row)["id"]) == lid {
					at = i
				}
			}
			empty := l[none] == nil || none == "quantity" && whole(l[none]) == 0
			_, has := l[none]
			switch {
			case l["id"] != nil && at < 0:
				return 400, row{"message": "Order item ID provided is not associated with order."}
			case at >= 0 && has && empty:
				lines = append(lines[:at:at], lines[at+1:]...)
			case at >= 0:
				for f, x := range l {
					lines[at].(row)[f] = x
				}
			default:
				l["id"] = num(s.id())
				lines = append(lines, l)
			}
		}
		r[k] = lines
	}
	if object == "orders" && paid() != was {
		s.sell(r, map[bool]int{true: -1, false: 1}[paid()])
	}
	s.derive(object, id)
	return 200, r
}

func (s *shop) wooDelete(object, id string, force bool) (int, any) {
	r := s.objs[object][id]
	if r == nil {
		return 404, row{"message": "Invalid ID."}
	}
	delete(s.objs[object], id)
	if parent, _, ok := strings.Cut(id, "/"); ok && object == "variations" && force {
		p := s.objs["products"][parent]
		p["variations"] = slices.DeleteFunc(anys(p["variations"]), func(v any) bool { return parent+"/"+text(v) == id })
	}
	if !force {
		if object == "customers" || object == "variations" {
			s.objs[object][id] = r
			return 501, row{"message": "Resource does not support trashing."}
		}
		r["status"] = "trash"
		s.bin[object+"/"+id] = r
		return 200, r
	}
	for k := range s.objs["variations"] {
		if object == "products" && strings.HasPrefix(k, id+"/") {
			delete(s.objs["variations"], k)
		}
	}
	return 200, r
}

func (s *shop) shopify(r *http.Request, body row, reply func(int, any)) {
	path, ok := strings.CutPrefix(strings.TrimSuffix(r.URL.Path, ".json"), "/admin/api/2025-01/")
	if !ok {
		reply(404, row{"errors": "Not Found"})
		return
	}
	p := strings.Split(path, "/")
	switch {
	case p[0] == "graphql":
		reply(200, s.graphql(body))
	case p[0] == "inventory_levels" && r.Method == http.MethodGet:
		out := []row{}
		if v, _ := s.variant("inventory_item_id", r.URL.Query().Get("inventory_item_ids")); v != nil {
			out = append(out, row{"location_id": 9, "inventory_item_id": v["inventory_item_id"], "available": v["inventory_quantity"]})
		}
		reply(200, row{"inventory_levels": out})
	case p[0] == "inventory_levels":
		v, pid := s.variant("inventory_item_id", text(body["inventory_item_id"]))
		if v == nil {
			reply(404, row{"errors": "Not Found"})
			return
		}
		if p[1] == "set" {
			v["inventory_quantity"] = body["available"]
		} else {
			v["inventory_quantity"] = whole(v["inventory_quantity"]) + whole(body["available_adjustment"])
		}
		s.derive("products", pid)
		reply(200, row{"inventory_level": row{"available": v["inventory_quantity"]}})
	case p[0] == "variants":
		v, pid := s.variant("id", p[1])
		for k, x := range body["variant"].(row) {
			if k != "id" && k != "inventory_quantity" {
				v[k] = x
			}
		}
		s.derive("products", pid)
		reply(200, row{"variant": v})
	case len(p) == 1 && r.Method == http.MethodGet:
		out := []row{}
		for _, k := range s.ids(p[0]) {
			out = append(out, s.objs[p[0]][k])
		}
		reply(200, row{p[0]: out})
	case len(p) == 1:
		n := strings.TrimSuffix(p[0], "s")
		id := s.id()
		x := clone(body[n].(row))
		x["id"] = num(id)
		s.objs[p[0]][id] = x
		s.derive(p[0], id)
		reply(201, row{n: x})
	case len(p) >= 3 && p[2] == "refunds" && r.Method == http.MethodGet:
		x := s.objs["refunds"][p[1]+"/"+p[len(p)-1]]
		if x == nil {
			reply(404, row{"errors": "Not Found"})
			return
		}
		reply(200, row{"refund": x})
	case len(p) == 3 && p[2] == "refunds":
		reply(201, row{"refund": s.refund(p[1], body["refund"].(row))})
	case len(p) == 3 && p[2] == "cancel":
		s.objs["orders"][p[1]]["cancelled_at"] = "2026-01-01T01:00:00"
		s.derive("orders", p[1])
		reply(200, row{"order": s.objs["orders"][p[1]]})
	default:
		n := strings.TrimSuffix(p[0], "s")
		x := s.objs[p[0]][p[1]]
		if x == nil {
			reply(404, row{"errors": "Not Found"})
			return
		}
		switch r.Method {
		case http.MethodDelete:
			delete(s.objs[p[0]], p[1])
			reply(200, row{})
			return
		case http.MethodPut:
			s.change(p[0], p[1], body[n].(row))
		}
		reply(200, row{n: x})
	}
}

func (s *shop) refund(order string, r row) row {
	id := s.id()
	r = clone(r)
	r["id"], r["order_id"] = num(id), num(order)
	s.objs["refunds"][order+"/"+id] = r
	s.objs["orders"][order]["financial_status"] = "partially_refunded"
	s.derive("orders", order)
	return r
}

func (s *shop) change(object, id string, body row) {
	x := s.objs[object][id]
	for k, v := range clone(body) {
		writable := object != "orders" || k == "note" || k == "tags" || k == "email"
		if k == "id" || k == "updated_at" || !writable {
			continue
		}
		if k == "variants" {
			have := map[string]row{}
			for _, h := range list(x["variants"]) {
				have[text(h["id"])] = h
			}
			for _, n := range list(v) {
				if h := have[text(n["id"])]; h != nil {
					n["inventory_quantity"] = h["inventory_quantity"] // kept apart
				}
			}
		}
		x[k] = v
	}
	s.derive(object, id)
}

func (s *shop) variant(key, val string) (row, string) {
	for id, p := range s.objs["products"] {
		for _, v := range list(p["variants"]) {
			if text(v[key]) == val {
				return v, id
			}
		}
	}
	return nil, ""
}

var gidIn = regexp.MustCompile(`gid://shopify/(\w+)/(\d+)`)

// graphql knows the few operations the tests use.
func (s *shop) graphql(body row) any {
	q, vars := text(body["query"]), row{}
	if m, ok := body["variables"].(row); ok {
		vars = m
	}
	switch {
	case strings.Contains(q, "nodes(ids: $ids)"):
		out := []any{}
		for _, x := range anys(vars["ids"]) {
			m := gidIn.FindStringSubmatch(text(x))
			var node any
			if m[1] == "ProductVariant" {
				if v, pid := s.variant("id", m[2]); v != nil {
					node = row{"id": x, "product": row{"id": "gid://shopify/Product/" + pid}}
				}
			} else if m[1] == "InventoryItem" {
				if v, pid := s.variant("inventory_item_id", m[2]); v != nil {
					node = row{"id": x, "variant": row{"product": row{"id": "gid://shopify/Product/" + pid}}}
				}
			}
			out = append(out, node)
		}
		return row{"data": row{"nodes": out}}
	case strings.Contains(q, "productVariantsBulkUpdate"):
		for _, x := range list(vars["variants"]) {
			v, pid := s.variant("id", gidIn.FindStringSubmatch(text(x["id"]))[2])
			v["price"] = x["price"]
			s.derive("products", pid)
		}
		return row{"data": row{"productVariantsBulkUpdate": row{"userErrors": []any{}}}}
	case strings.Contains(q, "inventoryAdjustQuantities"):
		for _, x := range list(vars["input"].(row)["changes"]) {
			v, pid := s.variant("inventory_item_id", gidIn.FindStringSubmatch(text(x["inventoryItemId"]))[2])
			v["inventory_quantity"] = whole(v["inventory_quantity"]) + whole(x["delta"])
			s.derive("products", pid)
		}
		return row{"data": row{"inventoryAdjustQuantities": row{"userErrors": []any{}}}}
	case strings.Contains(q, "productDelete"):
		id := gidIn.FindStringSubmatch(q + text(vars))[2]
		delete(s.objs["products"], id)
		return row{"data": row{"productDelete": row{"deletedProductId": "gid://shopify/Product/" + id}}}
	case strings.Contains(q, "customerCreate"):
		id := s.id()
		x := clone(vars["input"].(row))
		x["id"] = num(id)
		s.objs["customers"][id] = x
		s.derive("customers", id)
		return row{"data": row{"customerCreate": row{"customer": row{"id": "gid://shopify/Customer/" + id}}}}
	case strings.Contains(q, "refundCreate"):
		in := vars["input"].(row)
		rf := s.refund(gidIn.FindStringSubmatch(text(in["orderId"]))[2], row{"transactions": in["transactions"]})
		return row{"data": row{"refundCreate": row{"refund": row{"id": "gid://shopify/Refund/" + text(rf["id"])}}}}
	}
	return row{"data": row{"shop": row{"name": "Test"}}}
}
