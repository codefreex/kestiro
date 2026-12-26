// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// REC-003: refunds are recorded, checked against the money rules, and end up
// as a task, because nobody can take one back.
func TestREQ_REC003_RefundsAreCheckedAndRecorded(t *testing.T) {
	limits := "version: 1\nmode: enforce\ndefaults: { read: allow, write: allow }\nrules:\n  - id: big-refund\n    when: { money.amount_gt: 50 }\n    then: deny\n"
	for _, kind := range []rewind.StoreKind{rewind.StoreWooCommerce, rewind.StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newWorld(t, kind, limits, nil)
			path, small, big, unread := wc+"orders/50/refunds", any(row{"amount": "12.50"}), any(row{"amount": "60"}), any(row{"reason": "sorry"})
			if kind == rewind.StoreShopify {
				x.seedShopify()
				tx := func(a any) any {
					return row{"refund": row{"transactions": []any{row{"kind": "refund", "amount": a, "parent_id": 1}}}}
				}
				path, small, big, unread = adm+"orders/50/refunds.json", tx("12.50"), tx("60.00"), tx("lots")
			} else {
				x.seedWoo()
			}
			if code, out, _ := x.do(x.addr, "POST", path, big, nil); code != 403 {
				t.Fatalf("a refund over the limit = %d %v", code, out)
			}
			if code, out, _ := x.do(x.addr, "POST", path, unread, nil); code != 400 {
				t.Fatalf("a refund without an amount = %d %v", code, out)
			}
			x.equal("refunds", len(x.shop.ids("refunds")), 0)
			_, h := x.agent("", "POST", path, small)
			ses := h.Get(gateway.HeaderSession)
			if kind == rewind.StoreShopify {
				q := func(amount string) row {
					return row{"query": `mutation($input: RefundInput!) { refundCreate(input: $input) { refund { id } } }`,
						"variables": row{"input": row{"orderId": "gid://shopify/Order/50", "transactions": []any{row{"kind": "REFUND", "amount": amount, "orderId": "gid://shopify/Order/50"}}}}}
				}
				x.agent(ses, "POST", adm+"graphql.json", q("3.00"))
				if code, _, _ := x.do(x.addr, "POST", adm+"graphql.json", q("300.00"), nil); code != 403 {
					t.Fatalf("a refund over the limit through GraphQL = %d", code)
				}
			}
			ids := x.shop.ids("refunds")
			var inserted []string
			for _, c := range x.changes(rewind.StoreChangeFilter{Object: "refunds", Sessions: []string{ses}}) {
				inserted = append(inserted, fmt.Sprint(c.Key["id"]))
			}
			x.equal("refunds of the session", inserted, ids)
			p, err := x.c.Preview(x.ctx, x.conn, []string{ses}, rewind.PlanOptions{})
			if err != nil {
				t.Fatal(err)
			}
			tasks := 0
			for _, k := range p.OwnerTasks {
				if k.Table == "refunds" {
					tasks++
				}
			}
			x.equal("tasks", tasks, len(ids))
		})
	}
}

// REC-003: a change whose answer never arrived, or whose result could not
// be read back at once, is still recorded for the agent.
func TestREQ_REC003_InterruptedWritesAreRecorded(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	x.proxy.retry = time.Hour // as if Kestiro was stopped
	down := false
	x.shop.after = func(*http.Request) { down = true }
	x.shop.fail = func(*http.Request) int {
		if down {
			return 503
		}
		return 0
	}
	_, h := x.agent("", "PUT", wc+"products/1", row{"regular_price": "1.00"})
	ses := h.Get(gateway.HeaderSession)
	x.equal("recorded at once", h.Get(HeaderRecorded), "0")
	soon := time.Now().Add(time.Minute)
	if n, _, err := x.c.FinishWrites(x.ctx, x.conn, soon); n != 0 || err == nil {
		t.Fatalf("finished %d while the store is down: %v", n, err)
	}
	x.shop.mu.Lock()
	x.shop.after, x.shop.fail = nil, nil
	x.shop.mu.Unlock()
	// A snapshot may see the change first; it is still the agent's.
	x.snapshot()
	if n, notes, err := x.c.FinishWrites(x.ctx, x.conn, soon); n != 1 || len(notes) != 0 || err != nil {
		t.Fatalf("finished %d %v %v", n, notes, err)
	}
	x.equal("changes", refsOf(x.changes(rewind.StoreChangeFilter{Sessions: []string{ses}})), []string{"update products/1"})
	if n, _, err := x.c.FinishWrites(x.ctx, x.conn, soon); n != 0 || err != nil {
		t.Fatalf("finished twice: %d %v", n, err)
	}
	// While Kestiro runs it tries again by itself, and other agents wait.
	x.proxy.retry = time.Millisecond
	x.shop.mu.Lock()
	down = false
	reads := 0
	x.shop.after = func(*http.Request) { down = true }
	x.shop.fail = func(*http.Request) int {
		if down {
			reads++
			down = reads < 3
			return 503
		}
		return 0
	}
	x.shop.mu.Unlock()
	_, h = x.agent("", "POST", wc+"products", row{"name": "New"})
	ses = h.Get(gateway.HeaderSession)
	for until := time.Now().Add(20 * time.Second); len(x.changes(rewind.StoreChangeFilter{Sessions: []string{ses}})) < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the new product was not recorded for its agent")
		}
	}
	// The store cannot be read first: nothing is sent.
	x.shop.mu.Lock()
	x.shop.after = nil
	x.shop.fail = func(r *http.Request) int { return map[bool]int{true: 503}[r.Method == "GET"] }
	n := len(x.shop.log)
	x.shop.mu.Unlock()
	if code, _, _ := x.do(x.addr, "PUT", wc+"products/2", row{"regular_price": "3"}, nil); code != 502 || len(x.shop.log) != n {
		t.Fatalf("%d, %d requests sent", code, len(x.shop.log)-n)
	}
}

// REC-003: agents that change the same product at the same time each get
// their own changes.
func TestREQ_REC003_AgentsAtTheSameTime(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	sessions := make([]string, 4)
	for i := range sessions {
		px, err := New(Options{Capture: x.c, Store: x.conn, Backend: x.gw, Identity: gateway.Identity{Agent: fmt.Sprintf("bot-%d", i)}})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(px)
		defer srv.Close()
		_, _, h := x.do(srv.URL, "PUT", wc+"products/2", row{fmt.Sprintf("field_%d", i): "start"}, nil)
		sessions[i] = h.Get(gateway.HeaderSession)
	}
	x.equal("sessions", len(slices.Compact(slices.Sorted(slices.Values(sessions)))), 4)
	var wg sync.WaitGroup
	for i := range sessions {
		px, _ := New(Options{Capture: x.c, Store: x.conn, Backend: x.gw, Identity: gateway.Identity{Agent: fmt.Sprintf("bot-%d", i)}, SessionID: sessions[i]})
		srv := httptest.NewServer(px)
		defer srv.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 8 {
				if code, out, _ := x.do(srv.URL, "PUT", wc+"products/1", row{fmt.Sprintf("field_%d", i): n}, nil); code != 200 {
					t.Errorf("%d %v", code, out)
				}
			}
		}()
	}
	wg.Wait()
	for i, ses := range sessions {
		cs := x.changes(rewind.StoreChangeFilter{Object: "products", ID: "1", Sessions: []string{ses}})
		x.equal("changes of one agent", len(cs), 8)
		for _, c := range cs {
			for k, v := range c.After {
				if strings.HasPrefix(k, "field_") && k != fmt.Sprintf("field_%d", i) && fmt.Sprint(c.Before[k]) != fmt.Sprint(v) {
					t.Fatalf("session %d has a change of %s", i, k)
				}
			}
		}
	}
}

// What cannot be checked or recorded does not reach the store.
func TestREQ_REC003_StoreProxyRefuses(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	for _, c := range []struct {
		name, method, path string
		body               any
		hdr                map[string]string
		code               int
		says               string
	}{
		{"another address", "GET", "/wp-admin/options.php", nil, nil, 404, "only for the store's API"},
		{"another API of the site", "POST", "/wp-json/wp/v2/users", row{"username": "x"}, nil, 404, "only for the store's API"},
		{"an encoded path", "PUT", wc + "products/%2e%2e/orders/50", row{}, nil, 400, "encodes"},
		{"a method in a header", "POST", wc + "products/1", row{}, map[string]string{"X-HTTP-Method-Override": "DELETE"}, 400, "another method"},
		{"a method in the address", "POST", wc + "products/1?_method=DELETE", row{}, nil, 400, "Send the real method"},
		{"a method in the body", "POST", wc + "products/1", row{"_method": "DELETE"}, nil, 400, "another method"},
		{"a route in the address", "POST", wc + "products/1?rest_route=/wc/v3/orders", row{}, nil, 400, "something else"},
		{"a form", "PUT", wc + "products/1", row{}, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415, "application/json"},
		{"a mixed batch", "POST", wc + "products/batch", row{"update": []any{row{"id": 1}}, "delete": []any{2}}, nil, 400, "its own batch"},
		{"variations nobody names", "POST", wc + "products/4/variations/generate", nil, nil, 403, "could not record them"},
		{"the store's data sent elsewhere", "POST", wc + "webhooks", row{"topic": "order.created", "delivery_url": "https://elsewhere.example.test/"}, nil, 403, "past Kestiro"},
		{"Kestiro's own webhook", "DELETE", wc + "Webhooks/3", nil, nil, 403, "past Kestiro"},
		{"webhooks in a batch", "POST", wc + "webhooks/batch", row{"delete": []any{3}}, nil, 403, "past Kestiro"},
		{"no key", "PUT", wc + "products/1", row{}, map[string]string{"Authorization": ""}, 401, "Send the store's API key"},
	} {
		x.shop.mu.Lock()
		n := len(x.shop.log)
		x.shop.mu.Unlock()
		code, out, _ := x.do(x.addr, c.method, c.path, c.body, c.hdr)
		if code != c.code || !strings.Contains(fmt.Sprint(out["message"], out["title"]), c.says) {
			t.Errorf("%s: %d %v", c.name, code, out)
		}
		x.shop.mu.Lock()
		if len(x.shop.log) != n {
			t.Errorf("%s reached the store: %v", c.name, x.shop.log[n:])
		}
		x.shop.mu.Unlock()
	}
	y := newWorld(t, rewind.StoreShopify, allowAll, nil)
	y.seedShopify()
	gql := func(q string) any { return row{"query": q} }
	del := `productDelete(input: {id: "gid://shopify/Product/1"}) { deletedProductId }`
	for _, c := range []struct {
		name string
		path string
		body any
		code int
		says string
	}{
		{"two kinds of change", adm + "graphql.json", gql(`mutation { a: ` + del + ` orderDelete(orderId: "gid://shopify/Order/50") { deletedId } }`), 400, "Send them separately"},
		{"a change hidden in a fragment", adm + "graphql.json", gql(`mutation { tagsAdd(id: "gid://shopify/Product/1", tags: ["x"]) { node { id } } ...f } fragment f on Mutation { ` + del + ` }`), 400, "Send them separately"},
		{"a new product without a number", adm + "graphql.json", gql(`mutation { productCreate(product: {title: "id"}) { userErrors { id message } } }`), 400, "Add product { id }"},
		{"changes later", adm + "graphql.json", gql(`mutation { bulkOperationRunMutation(mutation: "x", stagedUploadPath: "y") { bulkOperation { id } } }`), 403, "one by one"},
		{"the store's data sent elsewhere", adm + "graphql.json", gql(`mutation { webhookSubscriptionCreate(topic: ORDERS_CREATE, webhookSubscription: {uri: "https://elsewhere.example.test/"}) { webhookSubscription { id } } }`), 403, "past Kestiro"},
		{"a key for others", adm + "graphql.json", gql(`mutation { storefrontAccessTokenCreate(input: {title: "x"}) { storefrontAccessToken { accessToken } } }`), 403, "past Kestiro"},
		{"a webhook by address", adm + "webhooks.json", row{"webhook": row{"topic": "orders/create"}}, 403, "past Kestiro"},
		{"two operations", adm + "graphql.json", gql(`query A { shop { name } } mutation B { ` + del + ` }`), 400, "name the operation"},
		{"half a document", adm + "graphql.json", gql(`mutation { productDelete(input: {id: "gid://shopify/Product/1"}`), 400, "cannot be read"},
		{"a variant nobody knows", adm + "variants/999.json", row{"variant": row{}}, 404, "not found in the store"},
		{"signing in for others", "/admin/oauth/access_token", row{}, 404, "only for the store's API"},
	} {
		method := "POST"
		if strings.Contains(c.path, "variants") {
			method = "PUT"
		}
		code, out, _ := y.do(y.addr, method, c.path, c.body, nil)
		if code != c.code || !strings.Contains(fmt.Sprint(out["message"], out["title"]), c.says) {
			t.Errorf("%s: %d %v", c.name, code, out)
		}
	}
	if y.shop.get("products", "1") == nil {
		t.Error("a refused change was made")
	}
}

// Changes wait for a person, and stopping an agent stops its changes.
func TestREQ_REC003_StoreChangesAreGuarded(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, "version: 1\nmode: enforce\ndefaults: { read: allow, write: allow }\nrules:\n  - id: ask\n    when: { tool: shop.products.delete }\n    then: { require_approval: { timeout: 15m, on_timeout: deny } }\n", nil)
	x.seedWoo()
	for _, c := range []struct {
		method, path string
		body         any
	}{{"DELETE", "products/1", nil}, {"POST", "products/batch", row{"delete": []any{1}}}} {
		code, out, h := x.do(x.addr, c.method, wc+c.path, c.body, nil)
		if code != 202 || h.Get("Retry-After") == "" || h.Get(gateway.HeaderStatus) != "pending_approval" {
			t.Fatalf("%s = %d %v", c.path, code, out)
		}
	}
	if x.shop.get("products", "1") == nil {
		t.Fatal("deleted without a person's approval")
	}
	if _, err := x.rt.Kill.Stop(x.ctx, killswitch.Request{Scope: killswitch.ScopeAgent, Target: "shop-bot", Reason: "drill", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := x.do(x.addr, "PUT", wc+"products/1", row{"name": "x"}, nil); code != 403 || x.shop.get("products", "1")["name"] != "Mug 1" {
		t.Fatalf("a stopped agent: %d %v", code, out)
	}
}

func basic(k, s string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(k+":"+s))}
}

// With Hold the agent never sees the store's key.
func TestREQ_REC003_StoreProxyKeepsTheKey(t *testing.T) {
	pass := Key{Key: "ck_run", Secret: "cs_only_this_run"}
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	ts := gateway.NewTokenStore(x.db)
	_, secret, err := ts.Create(x.ctx, "price-bot", "", "", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	x.seedWoo()
	px, err := New(Options{Capture: x.c, Store: x.conn, Backend: x.gw, Identity: gateway.Identity{Agent: "shop-bot"}, Auth: &gateway.StoreAuth{Tokens: ts}, Hold: true, Pass: pass})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(px)
	defer srv.Close()
	for name, h := range map[string]map[string]string{"the store's own key": basic(shopKey, shopSecret), "the agent's store key": basic(agentKey, agentSecret),
		"a made-up token": basic("x", gateway.TokenPrefix+"nope"), "nothing": {"Authorization": ""}} {
		if code, _, _ := x.do(srv.URL, "GET", wc+"products/1", nil, h); code != 401 {
			t.Errorf("%s: %d", name, code)
		}
	}
	x.shop.keys = nil
	for name, h := range map[string]map[string]string{"a token as the key": basic("x", secret), "a token on its own": {"Authorization": "", gateway.HeaderAgentToken: secret}, "this run's key": basic(pass.Key, pass.Secret)} {
		if code, out, _ := x.do(srv.URL, "PUT", wc+"products/1", row{"name": name}, h); code != 200 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	for _, k := range x.shop.keys {
		x.equal("signed in as", k, "kestiro")
	}
	// Libraries sign instead of sending the key when the address is http.
	signed := func(base string, k Key, tamper bool) int {
		q := url.Values{"oauth_consumer_key": {k.Key}, "oauth_nonce": {"n1"}, "oauth_signature_method": {"HMAC-SHA256"}, "oauth_timestamp": {fmt.Sprint(time.Now().Unix())}, "search": {"a b*"}}
		var pairs []string
		for n, v := range q {
			pairs = append(pairs, oauthEscape(n)+"="+oauthEscape(v[0]))
		}
		sort.Strings(pairs)
		m := hmac.New(sha256.New, []byte(k.Secret+"&"))
		m.Write([]byte("GET&" + oauthEscape(base+wc+"products") + "&" + oauthEscape(strings.Join(pairs, "&"))))
		q.Set("oauth_signature", base64.StdEncoding.EncodeToString(m.Sum(nil)))
		if tamper {
			q.Set("search", "all")
		}
		code, _, _ := x.do(base, "GET", wc+"products?"+q.Encode(), nil, map[string]string{"Authorization": ""})
		return code
	}
	x.equal("signed with this run's key", signed(srv.URL, pass, false), 200)
	x.equal("signed with another", signed(srv.URL, Key{pass.Key, "wrong"}, false), 401)
	x.equal("changed after signing", signed(srv.URL, pass, true), 401)
	x.equal("signed with the store's key", signed(x.addr, Key{shopKey, shopSecret}, false), 200)
	x.equal("signed with another store key", signed(x.addr, Key{agentKey, agentSecret}, false), 401)
}

// A variation arrives from WooCommerce as a product that names its parent.
func TestREQ_REC003_WebhookForVariation(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, allowAll, nil)
	x.seedWoo()
	hook := func(topic string, body row) int {
		b, _ := json.Marshal(body)
		m := hmac.New(sha256.New, []byte("whs"))
		m.Write(b)
		r := httptest.NewRequest("POST", "/webhook", bytes.NewReader(b))
		r.Header.Set("X-WC-Webhook-Topic", topic)
		r.Header.Set("X-WC-Webhook-Signature", base64.StdEncoding.EncodeToString(m.Sum(nil)))
		w := httptest.NewRecorder()
		x.c.WebhookHandler().ServeHTTP(w, r)
		return w.Code
	}
	n := len(x.changes(rewind.StoreChangeFilter{}))
	x.shop.put("variations", "4/41", row{"sku": "SHIRT-S", "regular_price": "21.00", "stock_quantity": 5})
	x.equal("webhook", hook("product.updated", row{"id": 41, "type": "variation", "parent_id": 4, "regular_price": "21.00"}), 204)
	x.shop.mu.Lock()
	delete(x.shop.objs["variations"], "4/42")
	x.shop.mu.Unlock()
	x.equal("webhook", hook("product.deleted", row{"id": 42}), 204)
	var got []string
	for _, c := range x.changes(rewind.StoreChangeFilter{})[n:] {
		got = append(got, fmt.Sprintf("%s %s/%v", c.Op, c.Table, c.Key["id"]))
	}
	x.equal("recorded", got, []string{"update variations/4/41", "delete variations/4/42"})
}
