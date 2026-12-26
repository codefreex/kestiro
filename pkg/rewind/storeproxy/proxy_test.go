// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

const allowAll = "version: 1\nmode: enforce\ndefaults: { read: allow, write: allow }\nrules: []\n"

type world struct {
	t     *testing.T
	ctx   context.Context
	db    *store.DB
	rt    *guard.Runtime
	gw    *gateway.Gateway
	shop  *shop
	front *httptest.Server // the store
	local *rewind.Local
	c     *rewind.StoreCapture
	conn  rewind.StoreConnector
	proxy *Proxy
	addr  string
}

func newWorld(t *testing.T, kind rewind.StoreKind, pol string, tweak func(*Options)) *world {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("KESTIRO_HOME", dir)
	p := guard.Paths{Dir: filepath.Join(dir, "guard"), KeysDir: filepath.Join(dir, "keys")}
	p.Policy = filepath.Join(p.Dir, "policy.yaml")
	p.PolicySig = guard.SigPath(p.Policy)
	p.Central = filepath.Join(p.Dir, "central.yaml")
	p.CentralSig = guard.SigPath(p.Central)
	p.KillSignal = filepath.Join(p.Dir, "kill.state")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(p.Dir, 0o700))
	must(os.WriteFile(p.Policy, []byte(pol), 0o600))
	signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
	must(err)
	sig, err := policy.Sign([]byte(pol), signer.Priv, time.Now())
	must(err)
	must(os.WriteFile(p.PolicySig, sig, 0o600))
	ctx, cancel := context.WithCancel(context.Background())
	db, err := store.Open(ctx, filepath.Join(dir, "kestiro.db"))
	must(err)
	rt, err := guard.Open(ctx, db, guard.Options{Paths: &p, ApprovalWait: -1})
	must(err)
	gw := gateway.New(rt, gateway.Options{ApprovalWait: -1})
	go gw.Run(ctx)
	x := &world{t: t, ctx: ctx, db: db, rt: rt, gw: gw, shop: newShop(kind)}
	x.front = httptest.NewServer(x.shop)
	x.local, err = rewind.OpenLocal(ctx, db)
	must(err)
	src := rewind.StoreSource{Name: "shop", Kind: kind, URL: x.front.URL + "/shop", Key: shopKey, Secret: shopSecret, WebhookSecret: "whs"}
	if kind == rewind.StoreShopify {
		src.URL, src.Key, src.Secret, src.Token = x.front.URL, "", "", shopToken
	}
	must(x.local.SaveStore(ctx, src))
	x.c, err = x.local.StoreCapture(ctx, "shop")
	must(err)
	x.conn, err = x.c.Src.Connector(nil)
	must(err)
	o := Options{Capture: x.c, Store: x.conn, Backend: gw.Derive(Layer), Identity: gateway.Identity{Agent: "shop-bot", Source: "store"}, Logf: t.Logf}
	if tweak != nil {
		tweak(&o)
	}
	x.proxy, err = New(o)
	must(err)
	srv := httptest.NewServer(x.proxy)
	x.addr = srv.URL
	t.Cleanup(func() { srv.Close(); x.front.Close(); cancel(); gw.Close(); db.Close() })
	return x
}

// do sends a request as the agent does, straight to an address.
func (x *world) do(base, method, path string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	x.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		x.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if x.shop.kind == rewind.StoreShopify {
		req.Header.Set("X-Shopify-Access-Token", agentToken)
	} else {
		req.SetBasicAuth(agentKey, agentSecret)
	}
	for k, v := range hdr {
		if req.Header.Del(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&out)
	return resp.StatusCode, out, resp.Header
}

// agent sends a request through the proxy and expects it to work.
func (x *world) agent(session, method, path string, body any) (map[string]any, http.Header) {
	x.t.Helper()
	code, out, h := x.do(x.addr, method, path, body, map[string]string{gateway.HeaderSession: session})
	if code >= 300 {
		x.t.Fatalf("%s %s = %d %v", method, path, code, out)
	}
	return out, h
}

func (x *world) snapshot() {
	x.t.Helper()
	if _, err := x.c.Snapshot(x.ctx, x.conn, nil); err != nil {
		x.t.Fatal(err)
	}
}

func (x *world) changes(f rewind.StoreChangeFilter) []rewind.Change {
	x.t.Helper()
	cs, err := x.c.Changes(x.ctx, f)
	if err != nil {
		x.t.Fatal(err)
	}
	return cs
}

func refsOf(cs []rewind.Change) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cs {
		k := fmt.Sprintf("%s %s/%v", c.Op, c.Table, c.Key["id"])
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (x *world) equal(what string, got, want any) {
	x.t.Helper()
	if !reflect.DeepEqual(got, want) {
		x.t.Fatalf("%s:\n got %v\nwant %v", what, got, want)
	}
}

func (x *world) recover(sessions ...string) (*rewind.Plan, *rewind.Recovery) {
	x.t.Helper()
	p, err := x.c.Preview(x.ctx, x.conn, sessions, rewind.PlanOptions{})
	if err != nil {
		x.t.Fatal(err)
	}
	rec, err := x.c.Apply(x.ctx, x.conn, sessions, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"})
	if err != nil {
		x.t.Fatalf("%v\n%+v", err, rec)
	}
	return p, rec
}

const wc = "/wp-json/wc/v3/"

func (x *world) seedWoo() {
	for i, stock := range []int{10, 20, 30} {
		x.shop.put("products", fmt.Sprint(i+1), row{"name": fmt.Sprintf("Mug %d", i+1), "sku": fmt.Sprintf("MUG-%d", i+1), "regular_price": "10.00", "stock_quantity": stock, "status": "publish", "type": "simple"})
	}
	x.shop.put("products", "4", row{"name": "Shirt", "regular_price": "", "status": "publish", "type": "variable", "variations": []any{41, 42}})
	x.shop.put("variations", "4/41", row{"sku": "SHIRT-S", "regular_price": "20.00", "stock_quantity": 5})
	x.shop.put("variations", "4/42", row{"sku": "SHIRT-M", "regular_price": "20.00", "stock_quantity": 5})
	x.shop.put("customers", "7", row{"email": "ann@example.com", "first_name": "Ann"})
	x.shop.put("orders", "50", row{"status": "processing", "customer_id": 7, "currency": "USD", "line_items": []any{row{"id": 501, "product_id": 1, "quantity": 2, "total": "20.00"}, row{"id": 502, "product_id": 2, "quantity": 1, "total": "10.00"}}})
	x.snapshot()
}

// REC-003: every change an agent makes to a WooCommerce store is recorded
// with its session, a person's changes are not, and undo takes back only
// the agent's.
func TestREQ_REC003_WooCommerceAgentChangesAreLinked(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	first := x.changes(rewind.StoreChangeFilter{})
	_, h := x.agent("", "PUT", wc+"products/1", row{"regular_price": "1.00"})
	ses := h.Get(gateway.HeaderSession)
	if ses == "" || h.Get(HeaderRecorded) != "1" {
		t.Fatalf("headers %v", h)
	}
	blue := x.shop.get("products", "1")
	blue["name"] = "Mug, now blue"
	x.shop.put("products", "1", blue)                                   // a person
	x.agent(ses, "POST", wc+"products/2", row{"regular_price": "2.00"}) // POST changes too
	x.agent(ses, "POST", wc+"products/batch", row{"update": []any{row{"id": 3, "stock_quantity": 0}, row{"id": "1", "stock_quantity": 0}}})
	x.agent(ses, "PUT", wc+"products/4/variations/41", row{"regular_price": "0.50"})
	x.agent(ses, "DELETE", wc+"products/4/variations/42?force=true", nil)
	x.agent(ses, "PUT", wc+"Orders/0050", row{"status": "completed", "line_items": []any{row{"id": 501, "quantity": 0}, row{"product_id": 3, "quantity": 1}}})
	made, h := x.agent(ses, "POST", wc+"orders", row{"status": "processing", "customer_id": 7, "line_items": []any{row{"product_id": 2, "quantity": 4}}})
	if h.Get(HeaderRecorded) != "2" { // the order, and product 2's stock
		t.Fatalf("an order recorded %s changes", h.Get(HeaderRecorded))
	}
	order := numberID(made["id"])
	cust, _ := x.agent(ses, "POST", wc+"customers", row{"email": "spam@example.com"})
	x.agent(ses, "DELETE", wc+"products/3", nil)
	x.agent(ses, "PUT", wc+"products/1", row{"regular_price": "1.50"})
	got, _ := x.agent(ses, "GET", wc+"products/1", nil)
	x.equal("the agent reads", got["regular_price"], "1.50")
	x.equal("changes of the session", refsOf(x.changes(rewind.StoreChangeFilter{Sessions: []string{ses}})), []string{
		"delete products/3", "delete variations/4/42", "insert customers/" + numberID(cust["id"]), "insert orders/" + order,
		"update orders/50", "update products/1", "update products/2", "update products/3", "update products/4", "update variations/4/41"})
	var person []string
	for _, c := range x.changes(rewind.StoreChangeFilter{AfterID: first[len(first)-1].ID}) {
		if c.SessionID == "" {
			person = append(person, fmt.Sprintf("%s %v -> %v", c.Table, c.Before["name"], c.After["name"]))
		}
	}
	x.equal("the person's changes", person, []string{"products Mug 1 -> Mug, now blue"})

	// The order the agent made is paid, so it stays; everything else goes back.
	p, rec := x.recover(ses)
	if rec.Status != rewind.StatusVerified || len(p.OwnerTasks) != 1 {
		t.Fatalf("%+v %+v", rec, p.OwnerTasks)
	}
	is := func(object, id, field, want string) {
		t.Helper()
		if v := text(x.shop.get(object, id)[field]); v != want {
			t.Errorf("%s/%s %s is %s, want %s", object, id, field, v, want)
		}
	}
	is("products", "1", "regular_price", "10.00")
	is("products", "1", "stock_quantity", "10")
	is("products", "1", "name", "Mug, now blue")
	is("products", "2", "regular_price", "10.00")
	is("products", "3", "stock_quantity", "30")
	is("products", "3", "status", "publish")
	is("variations", "4/41", "regular_price", "20.00")
	is("orders", "50", "status", "processing")
	is("orders", "50", "total", "30.00")
	is("orders", order, "status", "processing")
	if x.shop.get("customers", numberID(cust["id"])) != nil {
		t.Error("the customer the agent added is still there")
	}
	back := 0
	for _, id := range x.shop.ids("variations") {
		if text(x.shop.get("variations", id)["sku"]) == "SHIRT-M" {
			back++
		}
	}
	x.equal("variations put back", back, 1)

	// And undoing the recovery brings the agent's state back.
	if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, rewind.UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	is("products", "1", "regular_price", "1.50")
	is("products", "1", "name", "Mug, now blue")
	is("orders", "50", "status", "completed")
	is("variations", "4/41", "regular_price", "0.50")
}

// REC-003: a product deleted for good comes back with its variations.
func TestREQ_REC003_WooCommerceDeletedProductComesBack(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	_, h := x.agent("", "DELETE", wc+"products/4?force=true", nil)
	ses := h.Get(gateway.HeaderSession)
	x.equal("changes", refsOf(x.changes(rewind.StoreChangeFilter{Sessions: []string{ses}})), []string{"delete products/4", "delete variations/4/41", "delete variations/4/42"})
	x.recover(ses)
	var skus []string
	for _, id := range x.shop.ids("variations") {
		parent, _, _ := strings.Cut(id, "/")
		if p := x.shop.get("products", parent); p == nil || p["name"] != "Shirt" {
			t.Errorf("variation %s has no product", id)
		}
		skus = append(skus, text(x.shop.get("variations", id)["sku"]))
	}
	sort.Strings(skus)
	x.equal("variations", skus, []string{"SHIRT-M", "SHIRT-S"})
}

const adm = "/admin/api/2025-01/"

func (x *world) seedShopify() {
	variant := func(id, item int) row {
		return row{"id": id, "price": "10.00", "inventory_item_id": item, "inventory_quantity": 10}
	}
	x.shop.put("products", "1", row{"title": "Mug", "tags": "", "variants": []any{variant(11, 111), variant(12, 112)}})
	x.shop.put("products", "2", row{"title": "Cap", "tags": "", "variants": []any{variant(21, 211)}})
	x.shop.put("customers", "7", row{"email": "ann@example.com", "orders_count": 1, "total_spent": "30.00"})
	x.shop.put("orders", "50", row{"note": "", "tags": "", "financial_status": "paid", "cancelled_at": nil, "total_price": "30.00", "currency": "USD", "customer": row{"id": 7}, "line_items": []any{row{"id": 501, "variant_id": 11, "quantity": 1}}})
	x.snapshot()
}

// REC-003: the same for Shopify, over REST and GraphQL.
func TestREQ_REC003_ShopifyAgentChangesAreLinked(t *testing.T) {
	x := newWorld(t, rewind.StoreShopify, allowAll, nil)
	x.seedShopify()
	first := x.changes(rewind.StoreChangeFilter{})
	_, h := x.agent("", "PUT", adm+"products/1.json", row{"product": row{"id": 1, "title": "Broken"}})
	ses := h.Get(gateway.HeaderSession)
	red := x.shop.get("products", "2")
	red["title"] = "Cap, now red"
	x.shop.put("products", "2", red) // a person
	x.agent(ses, "PUT", adm+"variants/21.json", row{"variant": row{"id": 21, "price": "0.01"}})
	x.agent(ses, "POST", adm+"inventory_levels/set.json", row{"location_id": 9, "inventory_item_id": 111, "available": 0})
	gql := func(q string, vars row) {
		t.Helper()
		if _, h := x.agent(ses, "POST", adm+"graphql.json", row{"query": q, "variables": vars}); h.Get(HeaderRecorded) != "1" {
			t.Fatalf("%s recorded %q", q, h.Get(HeaderRecorded))
		}
	}
	gql(`mutation Raise($p: ID!, $variants: [ProductVariantsBulkInput!]!) { productVariantsBulkUpdate(productId: $p, variants: $variants) { userErrors { message } } }`,
		row{"p": "gid://shopify/Product/1", "variants": []any{row{"id": "gid://shopify/ProductVariant/12", "price": "99.00"}}})
	gql(`mutation($input: InventoryAdjustQuantitiesInput!) { inventoryAdjustQuantities(input: $input) { userErrors { message } } }`,
		row{"input": row{"reason": "correction", "name": "available", "changes": []any{row{"delta": -3, "inventoryItemId": "gid://shopify/InventoryItem/112", "locationId": "gid://shopify/Location/9"}}}})
	gql(`mutation($input: CustomerInput!) { made: customerCreate(input: $input) { customer { ...c } userErrors { message } } } fragment c on Customer { id }`, row{"input": row{"email": "spam@example.com"}})
	x.agent(ses, "POST", adm+"orders/50/cancel.json", row{})
	x.agent(ses, "PUT", adm+"orders/50.json", row{"order": row{"id": 50, "note": "lost"}})
	x.equal("changes of the session", refsOf(x.changes(rewind.StoreChangeFilter{Sessions: []string{ses}})), []string{
		"insert customers/101", "update orders/50", "update products/1", "update products/2"})
	for _, c := range x.changes(rewind.StoreChangeFilter{AfterID: first[len(first)-1].ID}) {
		if c.SessionID == "" && fmt.Sprint(c.After["title"]) != "Cap, now red" {
			t.Errorf("a change without a session: %+v", c)
		}
	}
	if _, h := x.agent(ses, "POST", adm+"graphql.json", row{"query": "{ shop { name } }"}); h.Get(HeaderRecorded) != "" {
		t.Error("a query was taken for a change")
	}
	p, _ := x.recover(ses)
	one, two, order := x.shop.get("products", "1"), x.shop.get("products", "2"), x.shop.get("orders", "50")
	v := list(one["variants"])
	x.equal("product 1", fmt.Sprintf("%v %v %v %v", one["title"], v[0]["inventory_quantity"], v[1]["price"], v[1]["inventory_quantity"]), "Mug 10 10.00 10")
	x.equal("product 2", fmt.Sprintf("%v %v", two["title"], list(two["variants"])[0]["price"]), "Cap, now red 10.00")
	x.equal("the order's note", order["note"], "")
	x.equal("customers", x.shop.ids("customers"), []string{"7"})
	for _, s := range p.Steps {
		if s.Ref == "orders/50" && !strings.Contains(s.Note, "Shopify does not let anyone put back: cancelled_at") {
			t.Errorf("the plan does not say the order stays cancelled: %s", s.Note)
		}
	}
}
