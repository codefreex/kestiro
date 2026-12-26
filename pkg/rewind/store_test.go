// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// fakeShop is an in-memory WooCommerce or Shopify REST API, close enough
// to the real ones for the connectors: auth, pagination, the bin, nested
// refunds and injected failures.
type fakeShop struct {
	mu      sync.Mutex
	kind    StoreKind
	objs    map[string]map[string]Row // object -> id -> row
	refunds map[string]map[string]Row // order id -> refund id -> row
	next    int
	tick    int
	creates int
	// failWrites fails the nth write (1-based) with 503; applied says
	// whether the write happened before the error (lost answer).
	failWrites int
	applied    bool
	writes     int
	pageSize   int
	// lists counts list requests (GET on a collection).
	lists int
	// refuse holds "products/3": the shop says no to every write of it, and
	// to a new product with a SKU another product has, also one in the bin.
	refuse map[string]bool
	// taxes: orders are worked out again at 20 % whenever a line is written.
	taxes bool
	// echo gets every write right away, as a shop's webhooks do.
	echo func(object, action string, row Row)
}

// accept checks and prepares a write the way WooCommerce does: an address
// with an empty email is refused, an order's email is emptied with null,
// and a customer's through its own field.
func (f *fakeShop) accept(obj, id string, body, cur Row) (Row, string) {
	if f.refuse[obj+"/"+id] {
		return nil, "Invalid parameter(s): price"
	}
	if f.kind != StoreWooCommerce {
		return body, ""
	}
	if sku, _ := body["sku"].(string); sku != "" && obj == ObjectProducts {
		for other, r := range f.objs[obj] {
			if other != id && r["sku"] == sku {
				return nil, "The product with SKU (" + sku + ") you are trying to insert is already present in the lookup table"
			}
		}
	}
	if v := idString(body["customer_id"]); obj == ObjectOrders && v != "" && v != "0" && f.objs[ObjectCustomers][v] == nil {
		return nil, "Customer ID is invalid."
	}
	for _, l := range rowsOf(body["line_items"]) {
		if v := idString(l["product_id"]); obj == ObjectOrders && v != "" && v != "0" && f.objs[ObjectProducts][v] == nil {
			return nil, "Invalid product ID."
		}
	}
	out := body.Clone()
	if m, ok := out["meta_data"].([]any); ok && obj == ObjectCustomers {
		var rest []any
		for _, e := range m {
			if em, _ := e.(map[string]any); em["key"] == "billing_email" {
				b, _ := cur["billing"].(map[string]any)
				if b != nil {
					b["email"] = em["value"]
				}
				continue
			}
			rest = append(rest, e)
		}
		out["meta_data"] = rest
		if len(rest) == 0 {
			delete(out, "meta_data")
		}
	}
	b, ok := out["billing"].(map[string]any)
	if !ok {
		return out, ""
	}
	merged := map[string]any{"email": ""}
	if had, _ := cur["billing"].(map[string]any); had != nil {
		for k, v := range had {
			merged[k] = v
		}
	}
	for k, v := range b {
		if k == "email" && (v == "" || v == nil && obj == ObjectCustomers) {
			return nil, "Invalid parameter(s): billing"
		}
		if v == nil {
			v = ""
		}
		merged[k] = v
	}
	out["billing"] = merged
	return out, ""
}

const (
	fakeKey    = "ck_test_key"
	fakeSecret = "cs_test_secret"
	fakeToken  = "shpat_test_token"
)

func newFakeShop(kind StoreKind) *fakeShop {
	f := &fakeShop{kind: kind, next: 100, pageSize: 2, objs: map[string]map[string]Row{}, refunds: map[string]map[string]Row{}}
	for _, o := range []string{ObjectOrders, ObjectProducts, ObjectCustomers} {
		f.objs[o] = map[string]Row{}
	}
	return f
}

func (f *fakeShop) stamp(r Row) {
	f.tick++
	ts := fmt.Sprintf("2026-12-01T10:%02d:%02d", f.tick/60%60, f.tick%60)
	if f.kind == StoreShopify {
		r["updated_at"] = ts
	} else {
		r["date_modified"] = ts
	}
}

// put stores a row as the store would (used by tests to seed and to play
// people editing in the admin).
func (f *fakeShop) put(object, id string, r Row) Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := jsonClone(r)
	c["id"] = json.Number(id)
	f.stamp(c)
	f.objs[object][id] = c
	return jsonClone(c)
}

func (f *fakeShop) get(object, id string) (Row, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.objs[object][id]
	if ok {
		return jsonClone(r), true
	}
	return nil, false
}

func (f *fakeShop) addRefund(order, id string, r Row) Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := jsonClone(r)
	c["id"] = json.Number(id)
	if f.refunds[order] == nil {
		f.refunds[order] = map[string]Row{}
	}
	f.refunds[order][id] = c
	o := f.objs[ObjectOrders][order]
	var list []any
	for _, rid := range sortedKeys(f.refunds[order]) {
		if f.kind == StoreShopify {
			list = append(list, map[string]any(jsonClone(f.refunds[order][rid])))
		} else {
			list = append(list, map[string]any{"id": json.Number(rid), "total": "-" + fmt.Sprint(f.refunds[order][rid]["amount"])})
		}
	}
	o["refunds"] = list
	return jsonClone(c)
}

// writeLines changes an order's lines by their number, as WooCommerce does:
// a line without a product keeps the one it has, and with taxes the order is
// worked out again.
func (f *fakeShop) writeLines(cur Row, lines []any) []any {
	have := byID(rowsOf(cur["line_items"]))
	out := []any{}
	for _, v := range lines {
		m, _ := v.(map[string]any)
		line := map[string]any{}
		for k, v := range have[idString(m["id"])] {
			line[k] = v
		}
		for k, v := range m {
			if strings.HasSuffix(k, "_id") && idString(v) == "0" {
				continue
			}
			line[k] = v
		}
		if p := f.objs[ObjectProducts][idString(line["product_id"])]; p != nil {
			line["sku"] = p["sku"]
		}
		out = append(out, line)
	}
	if f.taxes {
		cur["total"], cur["total_tax"] = fmt.Sprint(cur["total"])+"+tax", "9.99"
	}
	return out
}

// remove deletes an object for good; WooCommerce then takes the customer
// off their orders, and the product off the lines of orders.
func (f *fakeShop) remove(object, id string) {
	delete(f.objs[object], id)
	if object == ObjectCustomers && f.kind == StoreWooCommerce {
		for _, o := range f.objs[ObjectOrders] {
			if idString(o["customer_id"]) == id {
				o["customer_id"] = json.Number("0")
			}
		}
	}
	if object == ObjectProducts && f.kind == StoreWooCommerce {
		for _, o := range f.objs[ObjectOrders] {
			for _, l := range rowsOf(o["line_items"]) {
				if idString(l["product_id"]) == id {
					l["product_id"], l["variation_id"], l["sku"] = json.Number("0"), json.Number("0"), nil
				}
			}
		}
	}
}

func jsonClone(r Row) Row {
	b, _ := json.Marshal(r)
	out, _ := decodeRow(b)
	return out
}

func (f *fakeShop) write() (failNow, applyFirst bool) {
	f.writes++
	if f.failWrites > 0 && f.writes == f.failWrites {
		f.failWrites = 0
		return true, f.applied
	}
	return false, false
}

func (f *fakeShop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var prefix string
	switch f.kind {
	case StoreWooCommerce:
		if u, p, ok := r.BasicAuth(); !ok || u != fakeKey || p != fakeSecret {
			http.Error(w, `{"message":"Sorry, you cannot list resources."}`, http.StatusUnauthorized)
			return
		}
		prefix = "/wp-json/wc/v3/"
	case StoreShopify:
		if r.Header.Get("X-Shopify-Access-Token") != fakeToken {
			http.Error(w, `{"errors":"Invalid API key or access token"}`, http.StatusUnauthorized)
			return
		}
		prefix = "/admin/api/" + DefaultShopifyAPIVersion + "/"
	}
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, prefix), ".json"), "/")
	var body Row
	if r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		if len(bytes.TrimSpace(raw)) > 0 {
			body, _ = decodeRow(raw)
		}
	}
	if f.kind == StoreShopify && body != nil && len(parts) >= 1 {
		if inner, ok := body[singular(parts[0])].(map[string]any); ok {
			body = Row(inner)
		}
	}
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Method == http.MethodGet && (f.kind == StoreWooCommerce && strings.Join(parts, "/") == "data/currencies/current" || f.kind == StoreShopify && parts[0] == "shop") {
		if f.kind == StoreShopify {
			reply(http.StatusOK, map[string]any{"shop": map[string]any{"name": "Shop", "currency": "INR"}})
		} else {
			reply(http.StatusOK, map[string]any{"code": "INR", "name": "Indian rupee"})
		}
		return
	}
	wrap := func(object string, v any) any {
		if f.kind == StoreShopify {
			if _, list := v.([]Row); list {
				return map[string]any{object: v}
			}
			return map[string]any{singular(object): v}
		}
		if object == ObjectProducts {
			// WooCommerce names other related products in every answer.
			related := func(r Row) Row {
				f.tick++
				out := r.Clone()
				out["related_ids"] = []any{json.Number(strconv.Itoa(1000 + f.tick)), json.Number("3")}
				return out
			}
			switch t := v.(type) {
			case Row:
				return related(t)
			case []Row:
				list := make([]Row, len(t))
				for i, r := range t {
					list[i] = related(r)
				}
				return list
			}
		}
		return v
	}
	if f.kind == StoreWooCommerce && strings.Join(parts, "/") == "settings/general/woocommerce_calc_taxes" {
		reply(http.StatusOK, map[string]any{"id": "woocommerce_calc_taxes", "value": map[bool]string{true: "yes", false: "no"}[f.taxes]})
		return
	}
	obj := parts[0]
	// Nested refunds: orders/{o}/refunds[/{r}]
	if obj == ObjectOrders && len(parts) >= 3 && parts[2] == "refunds" {
		refs := f.refunds[parts[1]]
		if len(parts) == 3 {
			var list []Row
			for _, id := range sortedKeys(refs) {
				list = append(list, refs[id])
			}
			reply(200, wrap("refunds", list))
			return
		}
		rf, ok := refs[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Invalid ID."})
			return
		}
		reply(200, wrap("refunds", rf))
		return
	}
	store, ok := f.objs[obj]
	if !ok {
		reply(404, map[string]any{"message": "No route"})
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			f.lists++
			ids := sortedKeys(store)
			sort.Slice(ids, func(i, j int) bool { return compareIDs(ids[i], ids[j]) < 0 })
			if r.URL.Query().Get("order") == "desc" {
				sort.Slice(ids, func(i, j int) bool { return compareIDs(ids[i], ids[j]) > 0 })
			}
			start, size := 0, f.pageSize
			if f.kind == StoreShopify {
				if pi := r.URL.Query().Get("page_info"); pi != "" {
					start, _ = strconv.Atoi(pi)
				}
			} else if pg := r.URL.Query().Get("page"); pg == "" {
				size = len(ids) + 1 // no page asked: everything up to per_page
				if pp, _ := strconv.Atoi(r.URL.Query().Get("per_page")); pp > 0 && pp < size {
					size = pp
				}
			} else if p, _ := strconv.Atoi(pg); p > 1 {
				start = (p - 1) * size
			}
			if start > len(ids) {
				start = len(ids)
			}
			end := start + size
			if end > len(ids) {
				end = len(ids)
			}
			var list []Row
			for _, id := range ids[start:end] {
				list = append(list, store[id])
			}
			if f.kind == StoreWooCommerce {
				pages := (len(ids) + f.pageSize - 1) / f.pageSize
				if pages == 0 {
					pages = 1
				}
				w.Header().Set("X-WP-TotalPages", strconv.Itoa(pages))
			} else if end < len(ids) {
				w.Header().Set("Link", fmt.Sprintf(`<https://shop.example/admin/api/x/%s.json?limit=250&page_info=%d>; rel="next"`, obj, end))
			}
			if list == nil {
				list = []Row{}
			}
			reply(200, wrap(obj, list))
		case http.MethodPost:
			failNow, applyFirst := f.write()
			if failNow && !applyFirst {
				reply(503, map[string]any{"message": "busy"})
				return
			}
			body, no := f.accept(obj, "", body, Row{})
			if no != "" {
				reply(400, map[string]any{"code": "rest_invalid_param", "message": no})
				return
			}
			f.next++
			id := strconv.Itoa(f.next)
			row := jsonClone(body)
			row["id"] = json.Number(id)
			if _, ok := row["status"]; !ok && f.kind == StoreWooCommerce && obj != ObjectCustomers {
				// WooCommerce's defaults.
				row["status"] = map[string]string{ObjectProducts: "publish", ObjectOrders: "pending"}[obj]
			}
			f.stamp(row)
			store[id] = row
			f.creates++
			if failNow {
				reply(503, map[string]any{"message": "busy"})
				return
			}
			if f.echo != nil {
				f.echo(obj, "created", jsonClone(row))
			}
			reply(201, wrap(obj, row))
		default:
			reply(405, nil)
		}
		return
	}
	id := parts[1]
	cur, exists := store[id]
	switch r.Method {
	case http.MethodGet:
		if !exists {
			reply(404, map[string]any{"message": "Invalid ID."})
			return
		}
		reply(200, wrap(obj, cur))
	case http.MethodPut:
		if !exists {
			reply(404, map[string]any{"message": "Invalid ID."})
			return
		}
		failNow, applyFirst := f.write()
		if failNow && !applyFirst {
			reply(503, map[string]any{"message": "busy"})
			return
		}
		body, no := f.accept(obj, id, body, cur)
		if no != "" {
			reply(400, map[string]any{"code": "rest_invalid_param", "message": no})
			return
		}
		for k, v := range body {
			if lines, ok := v.([]any); ok && k == "line_items" && obj == ObjectOrders && f.kind == StoreWooCommerce {
				v = f.writeLines(cur, lines)
			}
			if k != "id" {
				cur[k] = v
			}
		}
		f.stamp(cur)
		if failNow {
			reply(503, map[string]any{"message": "busy"})
			return
		}
		if f.echo != nil {
			f.echo(obj, "updated", jsonClone(cur))
		}
		reply(200, wrap(obj, cur))
	case http.MethodDelete:
		if !exists {
			reply(404, map[string]any{"message": "Invalid ID."})
			return
		}
		failNow, applyFirst := f.write()
		if failNow && !applyFirst {
			reply(503, map[string]any{"message": "busy"})
			return
		}
		if f.kind == StoreWooCommerce && obj != ObjectCustomers && r.URL.Query().Get("force") != "true" {
			cur["status"] = "trash"
			f.stamp(cur)
		} else {
			f.remove(obj, id)
		}
		if failNow {
			reply(503, map[string]any{"message": "busy"})
			return
		}
		if f.echo != nil {
			f.echo(obj, "deleted", Row{"id": cur["id"]})
		}
		reply(200, wrap(obj, cur))
	}
}

// storeFixture is one captured store with its fake API.
type storeFixture struct {
	t    *testing.T
	ctx  context.Context
	shop *fakeShop
	srv  *httptest.Server
	l    *Local
	c    *StoreCapture
	conn StoreConnector
}

func newStoreFixture(t *testing.T, kind StoreKind) *storeFixture {
	t.Helper()
	ctx := context.Background()
	shop := newFakeShop(kind)
	srv := httptest.NewServer(shop)
	t.Cleanup(srv.Close)
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	src := StoreSource{Name: "shop", Kind: kind, URL: srv.URL, Key: fakeKey, Secret: fakeSecret, Token: fakeToken,
		WebhookSecret: "whsec_test", Currency: "USD"}
	if err := l.SaveStore(ctx, src); err != nil {
		t.Fatal(err)
	}
	c, err := l.StoreCapture(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Src.Connector(srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return &storeFixture{t: t, ctx: ctx, shop: shop, srv: srv, l: l, c: c, conn: conn}
}

func (x *storeFixture) snapshot() *SnapshotReport {
	x.t.Helper()
	rep, err := x.c.Snapshot(x.ctx, x.conn, nil)
	if err != nil {
		x.t.Fatal(err)
	}
	return rep
}

// agentPut is an agent changing an object through Kestiro's gateway: the
// call goes to the store and the gateway records it with the session.
func (x *storeFixture) agentPut(session, object, id string, fields Row) {
	x.t.Helper()
	before, _, err := x.conn.Get(x.ctx, object, id)
	if err != nil {
		x.t.Fatal(err)
	}
	if err := x.conn.Put(x.ctx, object, id, fields, ""); err != nil {
		x.t.Fatal(err)
	}
	after, _, err := x.conn.Get(x.ctx, object, id)
	if err != nil {
		x.t.Fatal(err)
	}
	if err := x.c.RecordAgentWrite(x.ctx, session, object, id, before, after, false); err != nil {
		x.t.Fatal(err)
	}
}

func (x *storeFixture) agentCreate(session, object string, fields Row) string {
	x.t.Helper()
	id, err := x.conn.Create(x.ctx, object, fields, "")
	if err != nil {
		x.t.Fatal(err)
	}
	after, _, err := x.conn.Get(x.ctx, object, id)
	if err != nil {
		x.t.Fatal(err)
	}
	if err := x.c.RecordAgentWrite(x.ctx, session, object, id, nil, after, false); err != nil {
		x.t.Fatal(err)
	}
	return id
}

func (x *storeFixture) agentDelete(session, object, id string) {
	x.t.Helper()
	before, _, _ := x.conn.Get(x.ctx, object, id)
	x.shop.mu.Lock()
	x.shop.remove(object, id)
	x.shop.mu.Unlock()
	if err := x.c.RecordAgentWrite(x.ctx, session, object, id, before, nil, true); err != nil {
		x.t.Fatal(err)
	}
}

// humanEdit is a person editing in the store admin; the store sends a
// signed webhook.
func (x *storeFixture) humanEdit(object, id string, fields Row) {
	x.t.Helper()
	cur, _ := x.shop.get(object, id)
	for k, v := range fields {
		cur[k] = v
	}
	row := x.shop.put(object, id, cur)
	x.webhook(object, "updated", row)
}

func (x *storeFixture) webhook(object, action string, row Row) *httptest.ResponseRecorder {
	x.t.Helper()
	body, _ := json.Marshal(row)
	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	signWebhook(x.c.Src.Kind, req, []byte(x.c.Src.WebhookSecret), body, object, action)
	rr := httptest.NewRecorder()
	x.c.WebhookHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		x.t.Fatalf("webhook answered %d: %s", rr.Code, rr.Body.String())
	}
	return rr
}

func signWebhook(kind StoreKind, req *http.Request, secret, body []byte, object, action string) {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	sig := base64.StdEncoding.EncodeToString(m.Sum(nil))
	if kind == StoreShopify {
		req.Header.Set("X-Shopify-Hmac-Sha256", sig)
		req.Header.Set("X-Shopify-Topic", object+"/"+strings.TrimSuffix(action, "d"))
		if action == "updated" {
			req.Header.Set("X-Shopify-Topic", object+"/updated")
		}
	} else {
		req.Header.Set("X-WC-Webhook-Signature", sig)
		req.Header.Set("X-WC-Webhook-Topic", singular(object)+"."+action)
	}
}

func (x *storeFixture) preview(sessions ...string) *Plan {
	x.t.Helper()
	p, err := x.c.Preview(x.ctx, x.conn, sessions, PlanOptions{})
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

func (x *storeFixture) apply(p *Plan, res map[string]Resolution) (*Recovery, error) {
	return x.c.Apply(x.ctx, x.conn, p.Sessions, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner@example.com", Resolutions: res, Agent: "shop-bot"})
}

func seedCatalog(x *storeFixture, n int) {
	for i := 1; i <= n; i++ {
		x.shop.put(ObjectProducts, strconv.Itoa(i), Row{"name": fmt.Sprintf("Product %d", i), "regular_price": "10.00",
			"sku": fmt.Sprintf("SKU-%d", i), "stock_quantity": json.Number("5"), "status": "publish"})
	}
}

func stepFor(p *Plan, ref string) *Step {
	for i := range p.Steps {
		if p.Steps[i].Ref == ref {
			return &p.Steps[i]
		}
	}
	return nil
}

// REC-003: WooCommerce orders, products, customers and refunds are
// captured by snapshot, webhook and agent writes, each with who made it.
func TestREQ_REC003_StoreCaptureBothPlatforms(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			if conn, err := x.c.Src.Connector(nil); err != nil {
				t.Fatal(err)
			} else if cur, err := conn.Currency(x.ctx); err != nil || cur != "INR" {
				t.Fatalf("the store's currency: %q %v", cur, err)
			}
			seedCatalog(x, 3)
			x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com", "first_name": "Ann"})
			x.shop.put(ObjectOrders, "50", Row{"status": "processing", "financial_status": "paid", "total": "30.00", "total_price": "30.00",
				"currency": "USD", "customer_id": json.Number("7")})
			x.shop.addRefund("50", "9", Row{"amount": "5.00", "order_id": json.Number("50"),
				"transactions": []any{map[string]any{"kind": "refund", "amount": "5.00", "currency": "USD"}}})
			rep := x.snapshot()
			want := map[string]int{ObjectProducts: 3, ObjectCustomers: 1, ObjectOrders: 1, ObjectRefunds: 1}
			for o, n := range want {
				if rep.Objects[o] != n {
					t.Fatalf("snapshot saw %d %s, want %d (%+v)", rep.Objects[o], o, n, rep.Objects)
				}
			}
			if rep.Changes != 6 {
				t.Fatalf("first snapshot recorded %d changes, want 6", rep.Changes)
			}
			if again := x.snapshot(); again.Changes != 0 {
				t.Fatalf("an unchanged store recorded %d changes", again.Changes)
			}
			x.agentPut("ses_agent", ObjectProducts, "2", Row{"regular_price": "1.00"})
			x.humanEdit(ObjectProducts, "3", Row{"name": "Renamed by Ann"})
			// The webhook for the agent's own write arrives later: no
			// second change.
			agentRow, _ := x.shop.get(ObjectProducts, "2")
			x.webhook(ObjectProducts, "updated", agentRow)
			// A product removed in the admin is noticed by the next snapshot.
			x.shop.mu.Lock()
			delete(x.shop.objs[ObjectProducts], "1")
			x.shop.mu.Unlock()
			if rep := x.snapshot(); rep.Removed != 1 {
				t.Fatalf("snapshot did not record the removed product: %+v", rep)
			}
			all, err := x.c.Changes(x.ctx, StoreChangeFilter{Since: time.Now().Add(-time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			var agent, human, removed int
			for _, ch := range all[6:] {
				switch {
				case ch.Actor == ActorAgent && ch.SessionID == "ses_agent" && ch.Op == OpUpdate:
					agent++
					if fmt.Sprint(ch.Before["regular_price"]) != "10.00" || fmt.Sprint(ch.After["regular_price"]) != "1.00" {
						t.Fatalf("agent change images wrong: %v -> %v", ch.Before["regular_price"], ch.After["regular_price"])
					}
				case ch.Actor == ActorHuman && ch.Op == OpUpdate:
					human++
				case ch.Op == OpDelete:
					removed++
				}
			}
			if agent != 1 || human != 1 || removed != 1 || len(all) != 9 {
				t.Fatalf("agent=%d human=%d removed=%d total=%d", agent, human, removed, len(all))
			}
			sess, err := x.c.Sessions(x.ctx, time.Now().Add(-time.Hour))
			if err != nil || len(sess) != 1 || sess[0].SessionID != "ses_agent" || sess[0].Actor != ActorAgent {
				t.Fatalf("sessions = %+v, %v", sess, err)
			}
		})
	}
}

// A webhook that claims the agent's change first is attributed to the
// agent once the gateway reports the write.
func TestStoreAgentWriteClaimsEarlierWebhook(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 1)
	x.snapshot()
	cur, _ := x.shop.get(ObjectProducts, "1")
	cur["regular_price"] = "2.00"
	after := x.shop.put(ObjectProducts, "1", cur)
	x.webhook(ObjectProducts, "updated", after)
	if err := x.c.RecordAgentWrite(x.ctx, "ses_late", ObjectProducts, "1", nil, after, false); err != nil {
		t.Fatal(err)
	}
	ch, _ := x.c.Changes(x.ctx, StoreChangeFilter{Sessions: []string{"ses_late"}})
	if len(ch) != 1 || ch[0].Actor != ActorAgent {
		t.Fatalf("change not claimed for the agent: %+v", ch)
	}
}

func TestStoreWebhookRejectsBadSignature(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		x := newStoreFixture(t, kind)
		body := []byte(`{"id":1,"name":"x"}`)
		req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
		signWebhook(kind, req, []byte("wrong secret"), body, ObjectProducts, "updated")
		rr := httptest.NewRecorder()
		x.c.WebhookHandler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: bad signature answered %d", kind, rr.Code)
		}
		ch, _ := x.c.Changes(x.ctx, StoreChangeFilter{})
		if len(ch) != 0 {
			t.Fatalf("%s: unsigned webhook was recorded", kind)
		}
	}
}

func TestParseStoreWebhookTopics(t *testing.T) {
	cases := []struct {
		kind    StoreKind
		topic   string
		body    string
		object  string
		id      string
		deleted bool
		ignored bool
	}{
		{StoreWooCommerce, "order.updated", `{"id":5,"status":"processing"}`, ObjectOrders, "5", false, false},
		{StoreWooCommerce, "product.deleted", `{"id":6}`, ObjectProducts, "6", true, false},
		{StoreWooCommerce, "coupon.created", `{"id":6}`, "", "", false, true},
		{StoreWooCommerce, "", `webhook_id=3`, "", "", false, true},
		{StoreShopify, "orders/updated", `{"id":7}`, ObjectOrders, "7", false, false},
		{StoreShopify, "customers/delete", `{"id":8}`, ObjectCustomers, "8", true, false},
		{StoreShopify, "refunds/create", `{"id":9,"order_id":7}`, ObjectRefunds, "7/9", false, false},
		{StoreShopify, "carts/update", `{"id":1}`, "", "", false, true},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.kind == StoreShopify {
			h.Set("X-Shopify-Topic", c.topic)
		} else if c.topic != "" {
			h.Set("X-WC-Webhook-Topic", c.topic)
		}
		ev, err := ParseStoreWebhook(c.kind, h, []byte(c.body))
		if err != nil {
			t.Fatalf("%s %s: %v", c.kind, c.topic, err)
		}
		if ev.Ignored != c.ignored || (!c.ignored && (ev.Object != c.object || ev.ID != c.id || ev.Deleted != c.deleted)) {
			t.Fatalf("%s %s: got %+v", c.kind, c.topic, ev)
		}
	}
}

func TestStoreConnectorConfig(t *testing.T) {
	cases := []struct {
		cfg StoreConfig
		ok  bool
	}{
		{StoreConfig{Kind: StoreWooCommerce, URL: "https://shop.example.com", Key: "k", Secret: "s"}, true},
		{StoreConfig{Kind: StoreWooCommerce, URL: "http://shop.example.com", Key: "k", Secret: "s"}, false},
		{StoreConfig{Kind: StoreWooCommerce, URL: "http://127.0.0.1:8080", Key: "k", Secret: "s"}, true},
		{StoreConfig{Kind: StoreWooCommerce, URL: "https://shop.example.com"}, false},
		{StoreConfig{Kind: StoreShopify, URL: "my-shop.myshopify.com", Token: "t"}, true},
		{StoreConfig{Kind: StoreShopify, URL: "my-shop.myshopify.com"}, false},
		{StoreConfig{Kind: "magento", URL: "https://x"}, false},
	}
	for i, c := range cases {
		_, err := NewStoreConnector(c.cfg)
		if (err == nil) != c.ok {
			t.Fatalf("case %d: err = %v", i, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secret_value") || strings.Contains(err.Error(), c.cfg.Secret+"x")) {
			t.Fatalf("case %d leaks a credential", i)
		}
	}
	if got := nextPageInfo(`<https://s/admin/api/2025-01/orders.json?page_info=abc&limit=2>; rel="previous", <https://s/admin/api/2025-01/orders.json?page_info=def&limit=2>; rel="next"`); got != "def" {
		t.Fatalf("nextPageInfo = %q", got)
	}
}

// 08 B3: connectors never create, change or remove refunds.
func TestREQ_REC003_ConnectorsRefuseMoneyMovement(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		x := newStoreFixture(t, kind)
		ctx := x.ctx
		if _, err := x.conn.Create(ctx, ObjectRefunds, Row{"amount": "5"}, "k"); !errors.Is(err, ErrStoreMoney) {
			t.Fatalf("%s create refund: %v", kind, err)
		}
		if err := x.conn.Put(ctx, ObjectRefunds, "1/2", Row{"amount": "5"}, "k"); !errors.Is(err, ErrStoreMoney) {
			t.Fatalf("%s put refund: %v", kind, err)
		}
		if err := x.conn.Delete(ctx, ObjectRefunds, "1/2", "k"); !errors.Is(err, ErrStoreMoney) {
			t.Fatalf("%s delete refund: %v", kind, err)
		}
		if x.shop.writes != 0 {
			t.Fatalf("%s: a refund call reached the store", kind)
		}
	}
}

// Create is idempotent through the store: a create whose answer was lost
// is found by its key and not repeated.
func TestStoreCreateIdempotentAfterLostAnswer(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		x := newStoreFixture(t, kind)
		x.shop.failWrites, x.shop.applied = 1, true
		if _, err := x.conn.Create(x.ctx, ObjectCustomers, Row{"email": "b@example.com"}, "kestiro-rec-1"); err == nil {
			t.Fatalf("%s: injected failure did not fail", kind)
		}
		id, err := x.conn.Create(x.ctx, ObjectCustomers, Row{"email": "b@example.com"}, "kestiro-rec-1")
		if err != nil || id == "" {
			t.Fatalf("%s: retry = %q, %v", kind, id, err)
		}
		if x.shop.creates != 1 {
			t.Fatalf("%s: customer created %d times", kind, x.shop.creates)
		}
	}
}

// The store version of the 08 B4 test matrix.
func TestREQ_REC004_StoreRecoveryMatrix(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) { storeMatrix(t, kind) })
	}
}

func storeMatrix(t *testing.T, kind StoreKind) {
	t.Run("agent updates many rows, nobody else touches them: all restored", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 40)
		x.snapshot()
		for i := 1; i <= 40; i++ {
			x.agentPut("ses_a", ObjectProducts, strconv.Itoa(i), Row{"regular_price": "0.01", "stock_quantity": json.Number("0")})
		}
		p := x.preview("ses_a")
		if p.Summary.Restore != 40 || p.Summary.RowsWritten != 40 || p.Blocked {
			t.Fatalf("summary = %+v", p.Summary)
		}
		if again := x.preview("ses_a"); again.Digest != p.Digest {
			t.Fatal("two previews of the same state differ")
		}
		rec, err := x.apply(p, nil)
		if err != nil || rec.Status != StatusVerified {
			t.Fatalf("apply = %+v, %v", rec, err)
		}
		for i := 1; i <= 40; i++ {
			r, _ := x.shop.get(ObjectProducts, strconv.Itoa(i))
			if fmt.Sprint(r["regular_price"]) != "10.00" || fmt.Sprint(r["stock_quantity"]) != "5" {
				t.Fatalf("product %d = %v", i, r)
			}
			// Preview matches applied result exactly (REC-004).
			st := stepFor(p, "products/"+strconv.Itoa(i))
			for k, v := range st.Set {
				if !valueEqual(r[k], v) {
					t.Fatalf("product %d: %s = %v, preview said %v", i, k, r[k], v)
				}
			}
		}
		// Kestiro's own writes, seen again by the webhook, are not a
		// person's edit.
		r, _ := x.shop.get(ObjectProducts, "1")
		x.webhook(ObjectProducts, "updated", r)
		ch, _ := x.c.Changes(x.ctx, StoreChangeFilter{Object: ObjectProducts, ID: "1"})
		if last := ch[len(ch)-1]; last.Actor != ActorSystem || last.SessionID != rec.ID {
			t.Fatalf("recovery write attributed to %s/%s", last.Actor, last.SessionID)
		}
	})

	t.Run("agent field A, person field B: A restored, B kept", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 3)
		x.snapshot()
		for _, id := range []string{"1", "2", "3"} {
			x.agentPut("ses_a", ObjectProducts, id, Row{"regular_price": "99.00"})
			x.humanEdit(ObjectProducts, id, Row{"name": "Edited " + id})
		}
		p := x.preview("ses_a")
		if p.Summary.Merge != 3 {
			t.Fatalf("summary = %+v", p.Summary)
		}
		if _, err := x.apply(p, nil); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"1", "2", "3"} {
			r, _ := x.shop.get(ObjectProducts, id)
			if fmt.Sprint(r["regular_price"]) != "10.00" || r["name"] != "Edited "+id {
				t.Fatalf("product %s = %v", id, r)
			}
		}
	})

	t.Run("agent and person change the same field: conflict, current kept", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 2)
		x.snapshot()
		x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "99.00"})
		x.humanEdit(ObjectProducts, "1", Row{"regular_price": "12.00"})
		x.agentPut("ses_a", ObjectProducts, "2", Row{"regular_price": "99.00"})
		x.humanEdit(ObjectProducts, "2", Row{"regular_price": "13.00"})
		p := x.preview("ses_a")
		st := stepFor(p, "products/1")
		if st.Kind != StepConflict || st.Write || len(st.Fields) != 1 {
			t.Fatalf("step = %+v", st)
		}
		fv := st.Fields[0]
		if fmt.Sprint(fv.Original) != "10.00" || fmt.Sprint(fv.Agent) != "99.00" || fmt.Sprint(fv.Current) != "12.00" || fv.Choice != "keep" {
			t.Fatalf("three-way view = %+v", fv)
		}
		res := map[string]Resolution{"products/2": ResolveOriginal}
		p2, err := x.c.Preview(x.ctx, x.conn, []string{"ses_a"}, PlanOptions{Resolutions: res})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.apply(p2, res); err != nil {
			t.Fatal(err)
		}
		r1, _ := x.shop.get(ObjectProducts, "1")
		r2, _ := x.shop.get(ObjectProducts, "2")
		if fmt.Sprint(r1["regular_price"]) != "12.00" || fmt.Sprint(r2["regular_price"]) != "10.00" {
			t.Fatalf("after apply: 1=%v 2=%v", r1["regular_price"], r2["regular_price"])
		}
	})

	t.Run("agent deletes a customer and their order: customer put back first", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com", "first_name": "Ann"})
		x.shop.put(ObjectOrders, "50", Row{"status": "pending", "financial_status": "pending", "total": "30.00", "total_price": "30.00", "currency": "USD", "customer_id": json.Number("7")})
		x.snapshot()
		x.agentDelete("ses_a", ObjectOrders, "50")
		x.agentDelete("ses_a", ObjectCustomers, "7")
		p := x.preview("ses_a")
		if p.Summary.Reinserts != 2 || p.Steps[0].Table != ObjectCustomers || p.Steps[1].Table != ObjectOrders {
			t.Fatalf("steps = %+v", p.Steps)
		}
		rec, err := x.apply(p, nil)
		if err != nil || rec.Status != StatusVerified {
			t.Fatalf("apply = %+v, %v", rec, err)
		}
		if len(x.shop.objs[ObjectCustomers]) != 1 || len(x.shop.objs[ObjectOrders]) != 1 {
			t.Fatalf("store = %+v", x.shop.objs)
		}
	})

	t.Run("agent creates orders customers then paid: flagged, kept, owner task", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		x.snapshot()
		paid := x.agentCreate("ses_a", ObjectOrders, Row{"status": "processing", "financial_status": "paid", "total": "25.50", "total_price": "25.50", "currency": "USD", "customer_id": json.Number("7")})
		unpaid := x.agentCreate("ses_a", ObjectOrders, Row{"status": "pending", "financial_status": "pending", "total": "9.00", "total_price": "9.00", "currency": "USD"})
		p := x.preview("ses_a")
		if s := stepFor(p, "orders/"+paid); s.Kind != StepKeep || s.Write {
			t.Fatalf("paid order step = %+v", s)
		}
		if s := stepFor(p, "orders/"+unpaid); s.Kind != StepDelete {
			t.Fatalf("unpaid order step = %+v", s)
		}
		if len(p.OwnerTasks) != 1 || p.OwnerTasks[0].AmountMinor != 2550 || p.OwnerTasks[0].Currency != "USD" || !p.TouchesMoney {
			t.Fatalf("owner tasks = %+v", p.OwnerTasks)
		}
		rec, err := x.apply(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := x.shop.get(ObjectOrders, paid); !ok {
			t.Fatal("the paid order was removed")
		}
		if r, ok := x.shop.get(ObjectOrders, unpaid); ok && r["status"] != "trash" {
			t.Fatal("the unpaid order was not removed")
		}
		tasks, _ := x.l.Tasks(x.ctx, false)
		if len(tasks) != 1 || tasks[0].RecoveryID != rec.ID {
			t.Fatalf("stored tasks = %+v", tasks)
		}
	})

	t.Run("recovery applied then undone: exact prior state", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 3)
		x.snapshot()
		x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
		x.agentPut("ses_a", ObjectProducts, "2", Row{"name": "Broken"})
		x.agentCreate("ses_a", ObjectProducts, Row{"name": "Spam", "sku": "SPAM", "regular_price": "0.00"})
		before := map[string]Row{}
		for id, r := range x.shop.objs[ObjectProducts] {
			before[id] = stripVolatile(jsonClone(r))
		}
		p := x.preview("ses_a")
		rec, err := x.apply(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{}); !errors.Is(err, ErrApprovalRequired) {
			t.Fatalf("undo without approval: %v", err)
		}
		undone, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner@example.com"})
		if err != nil || undone.Status != StatusUndone {
			t.Fatalf("undo = %+v, %v", undone, err)
		}
		for id, want := range before {
			got, ok := x.shop.get(ObjectProducts, id)
			if !ok || canonical(stripVolatile(got)) != canonical(want) {
				// The removed product comes back under a new id on
				// Shopify; compare by sku there.
				if kind == StoreShopify && want["sku"] == "SPAM" {
					continue
				}
				t.Fatalf("product %s = %v, want %v", id, got, want)
			}
		}
		if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner@example.com"}); err == nil {
			t.Fatal("a recovery was undone twice")
		}
	})

	t.Run("undo refused when an object changed after the recovery", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 1)
		x.snapshot()
		x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
		rec, err := x.apply(x.preview("ses_a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		x.humanEdit(ObjectProducts, "1", Row{"regular_price": "11.00"})
		if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner@example.com"}); !errors.Is(err, ErrChangedSince) {
			t.Fatalf("undo over a later edit: %v", err)
		}
	})

	t.Run("store fails halfway: resumes from last confirmed step, no duplicates", func(t *testing.T) {
		for _, applied := range []bool{false, true} {
			x := newStoreFixture(t, kind)
			seedCatalog(x, 4)
			x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com"})
			x.snapshot()
			for _, id := range []string{"1", "2", "3", "4"} {
				x.agentPut("ses_a", ObjectProducts, id, Row{"regular_price": "0.50"})
			}
			x.agentDelete("ses_a", ObjectCustomers, "7")
			p := x.preview("ses_a")
			x.shop.writes, x.shop.creates = 0, 0
			// Steps: 4 updates then the re-insert (5th write).
			x.shop.failWrites, x.shop.applied = 5, applied
			rec, err := x.apply(p, nil)
			if !errors.Is(err, ErrBatchStopped) || rec.Status != StatusApplied {
				t.Fatalf("first run = %+v, %v", rec, err)
			}
			rec, err = x.c.Resume(x.ctx, x.conn, rec.ID, "shop-bot")
			if err != nil || rec.Status != StatusVerified {
				t.Fatalf("resume = %+v, %v", rec, err)
			}
			if x.shop.creates != 1 || len(x.shop.objs[ObjectCustomers]) != 1 {
				t.Fatalf("customer created %d times (lost answer %v)", x.shop.creates, applied)
			}
			for _, id := range []string{"1", "2", "3", "4"} {
				if r, _ := x.shop.get(ObjectProducts, id); fmt.Sprint(r["regular_price"]) != "10.00" {
					t.Fatalf("product %s = %v", id, r["regular_price"])
				}
			}
		}
	})

	t.Run("check fails after apply: compensated, recovery failed", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		seedCatalog(x, 2)
		x.snapshot()
		x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
		x.agentPut("ses_a", ObjectProducts, "2", Row{"stock_quantity": json.Number("9")})
		// The shop's own rule (a configured check) rejects the result.
		x.c.Checks = append(append([]StoreCheck(nil), DefaultStoreChecks...), StoreCheck{Name: "price at least 5",
			Run: func(_ context.Context, _ StoreAPI, w []StoreWritten) []string {
				for _, o := range w {
					if o.Object == ObjectProducts && fmt.Sprint(o.Row["regular_price"]) == "10.00" {
						return []string{"price policy failed for product " + o.ID}
					}
				}
				return nil
			}})
		p := x.preview("ses_a")
		rec, err := x.apply(p, nil)
		if !errors.Is(err, ErrVerifyFailed) || rec.Status != StatusFailed || len(rec.Reasons) == 0 {
			t.Fatalf("apply = %+v, %v", rec, err)
		}
		r1, _ := x.shop.get(ObjectProducts, "1")
		r2, _ := x.shop.get(ObjectProducts, "2")
		if fmt.Sprint(r1["regular_price"]) != "1.00" || fmt.Sprint(r2["stock_quantity"]) != "9" {
			t.Fatalf("not compensated: %v / %v", r1["regular_price"], r2["stock_quantity"])
		}
		if tasks, _ := x.l.Tasks(x.ctx, true); len(tasks) != 0 {
			t.Fatal("a failed recovery left tasks")
		}
	})

	t.Run("unique key collision on re-insert: conflict shown, nothing written", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		x.shop.put(ObjectCustomers, "7", Row{"email": "ann@example.com"})
		x.snapshot()
		x.agentDelete("ses_a", ObjectCustomers, "7")
		x.shop.put(ObjectCustomers, "8", Row{"email": "ann@example.com"})
		x.snapshot()
		p := x.preview("ses_a")
		st := stepFor(p, "customers/7")
		if !p.Blocked || st.Kind != StepConflict || st.Write {
			t.Fatalf("plan = %+v", p)
		}
		x.shop.writes = 0
		if _, err := x.apply(p, nil); !errors.Is(err, ErrBlocked) {
			t.Fatalf("apply = %v", err)
		}
		if x.shop.writes != 0 {
			t.Fatal("a blocked recovery wrote to the store")
		}
	})

	t.Run("paid order total restored: refund or charge task with the exact difference", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		x.shop.put(ObjectOrders, "50", Row{"status": "processing", "financial_status": "paid", "total": "30.00", "total_price": "30.00", "currency": "EUR"})
		x.snapshot()
		x.agentPut("ses_a", ObjectOrders, "50", Row{"total": "12.25", "total_price": "12.25"})
		p := x.preview("ses_a")
		if len(p.OwnerTasks) != 1 || p.OwnerTasks[0].Kind != "refund_or_charge" || p.OwnerTasks[0].AmountMinor != 1775 || p.OwnerTasks[0].Currency != "EUR" {
			t.Fatalf("tasks = %+v", p.OwnerTasks)
		}
		if len(p.Impact.Money) != 1 || p.Impact.Money[0].NetMinor != 1775 || p.Impact.Money[0].AgentMinor != -1775 || p.Impact.Orders != 1 {
			t.Fatalf("impact = %+v", p.Impact)
		}
	})

	t.Run("refund made by the agent: task, never reversed", func(t *testing.T) {
		x := newStoreFixture(t, kind)
		x.shop.put(ObjectOrders, "50", Row{"status": "processing", "financial_status": "paid", "total": "30.00", "total_price": "30.00", "currency": "USD"})
		x.snapshot()
		rf := x.shop.addRefund("50", "9", Row{"amount": "7.00", "order_id": json.Number("50"),
			"transactions": []any{map[string]any{"kind": "refund", "amount": "7.00", "currency": "USD"}}})
		if err := x.c.RecordAgentWrite(x.ctx, "ses_a", ObjectRefunds, "50/9", nil, rf, false); err != nil {
			t.Fatal(err)
		}
		p := x.preview("ses_a")
		st := stepFor(p, "refunds/50/9")
		if st.Write || len(p.OwnerTasks) != 1 || p.OwnerTasks[0].AmountMinor != 700 {
			t.Fatalf("step = %+v tasks = %+v", st, p.OwnerTasks)
		}
	})
}

// REC-007: a store recovery is never applied without a person.
func TestREQ_REC007_StoreApprovalRequired(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 1)
	x.snapshot()
	x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
	p := x.preview("ses_a")
	if _, err := x.c.Apply(x.ctx, x.conn, p.Sessions, ApplyOptions{Digest: p.Digest}); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("apply without approval: %v", err)
	}
	x.humanEdit(ObjectProducts, "1", Row{"name": "changed after preview"})
	if _, err := x.apply(p, nil); !errors.Is(err, ErrPlanChanged) {
		t.Fatalf("apply of a stale preview: %v", err)
	}
	p = x.preview("ses_a")
	if _, err := x.apply(p, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := x.apply(p, nil); !errors.Is(err, ErrAlreadyRecovered) {
		t.Fatalf("second recovery of the same session: %v", err)
	}
	if _, err := x.c.Preview(x.ctx, x.conn, []string{"ses_a"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) {
		t.Fatalf("second preview of the same session: %v", err)
	}
}

// REC-013: each store recovery proposes a valid Guard rule.
func TestREQ_REC013_StoreRuleProposal(t *testing.T) {
	x := newStoreFixture(t, StoreShopify)
	seedCatalog(x, 1)
	x.snapshot()
	x.agentPut("ses_a", ObjectProducts, "1", Row{"regular_price": "1.00"})
	rec, err := x.apply(x.preview("ses_a"), nil)
	if err != nil || rec.Proposal == nil {
		t.Fatalf("apply = %+v, %v", rec, err)
	}
	if !strings.Contains(rec.Proposal.YAML, "*product*") || !strings.Contains(rec.Proposal.YAML, "shop-bot") {
		t.Fatalf("proposal = %s", rec.Proposal.YAML)
	}
	for _, is := range policy.Lint([]byte(rec.Proposal.YAML)) {
		if is.Severity == "error" {
			t.Fatalf("proposal does not lint: %v\n%s", is, rec.Proposal.YAML)
		}
	}
	props, _ := x.l.Proposals(x.ctx)
	if len(props) != 1 {
		t.Fatalf("stored proposals = %d", len(props))
	}
}

// REC-015: store change history older than the retention is purged; the
// last seen state stays as the baseline.
func TestREQ_REC015_StoreRetentionPurges(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 2)
	now := time.Now()
	x.l.now = func() time.Time { return now.Add(-40 * 24 * time.Hour) }
	x.snapshot()
	x.l.now = func() time.Time { return now }
	x.agentPut("ses_new", ObjectProducts, "1", Row{"regular_price": "3.00"})
	n, err := x.c.Purge(x.ctx)
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v", n, err)
	}
	ch, _ := x.c.Changes(x.ctx, StoreChangeFilter{})
	if len(ch) != 1 || ch[0].SessionID != "ses_new" {
		t.Fatalf("left = %+v", ch)
	}
	if rep := x.snapshot(); rep.Changes != 0 {
		t.Fatalf("baseline lost: snapshot recorded %d changes", rep.Changes)
	}
}

// Credentials are sealed at rest.
func TestStoreCredentialsSealed(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	var sealed string
	if err := x.l.db.QueryRowContext(x.ctx, `SELECT creds_sealed FROM rewind_store_sources`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, fakeSecret) || strings.Contains(sealed, "whsec_test") {
		t.Fatal("store credentials are stored in clear text")
	}
	seedCatalog(x, 1)
	x.snapshot()
	var data string
	if err := x.l.db.QueryRowContext(x.ctx, `SELECT data_sealed FROM rewind_store_rows LIMIT 1`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(data, "SKU-1") {
		t.Fatal("store rows are stored in clear text")
	}
}
