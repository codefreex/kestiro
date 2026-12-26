// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/placetest"
)

type fakeKeys map[string]string

func (f fakeKeys) Set(n, s string) error { f[n] = s; return nil }
func (f fakeKeys) Delete(n string) error { delete(f, n); return nil }
func (f fakeKeys) Lookup(n string, _ ...string) (string, string, error) {
	return f[n], "test", nil
}

// wpSite is a WordPress site with weak settings next to its content.
type wpSite struct {
	*placetest.WordPress
	pages map[string]any
	text  map[string]string
}

func (w *wpSite) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if b, ok := w.text[r.URL.Path]; ok {
		if r.URL.Path == "/xmlrpc.php" {
			rw.WriteHeader(405)
		}
		fmt.Fprint(rw, b)
		return
	}
	key := r.URL.Path
	u, p, signed := r.BasicAuth()
	if !signed && key == "/wp-json/wp/v2/users" {
		key = "public users"
	}
	good := !signed || u == w.User && p == strings.ReplaceAll(w.Password, " ", "")
	if v, ok := w.pages[key]; ok && good {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(v)
		return
	}
	w.WordPress.ServeHTTP(rw, r)
}

func newWPSite(t *testing.T) (*wpSite, string) {
	w := &wpSite{WordPress: placetest.NewWordPress(t)}
	person := func(id int, name string, roles ...any) map[string]any {
		return map[string]any{"id": id, "username": name, "slug": name, "name": name, "roles": roles}
	}
	w.pages = map[string]any{
		"/wp-json/":               map[string]any{"name": "Bakery"},
		"/wp-json/wp/v2/users/me": person(1, "admin", "administrator"),
		"/wp-json/wp/v2/users":    []any{person(1, "admin", "administrator"), person(2, "eve", "editor")},
		"public users":            []any{person(1, "admin")},
		"/wp-json/wp/v2/users/1/application-passwords": []any{map[string]any{"name": "Old phone", "created": "2024-01-01T10:00:00", "last_used": "2024-02-01T10:00:00"}},
		"/wp-json/wp/v2/plugins": []any{map[string]any{"plugin": "akismet/akismet", "name": "Akismet", "version": "4.0", "status": "active"},
			map[string]any{"plugin": "hello", "name": "Hello Dolly", "version": "1.7", "status": "inactive"}},
		"/wp-json/wp/v2/themes":                               []any{map[string]any{"name": map[string]any{"rendered": "Twenty"}, "version": "1.0", "status": "active", "stylesheet": "twenty"}},
		"/wp-json/wp-site-health/v1/tests/https-status":       map[string]any{"status": "good"},
		"/wp-json/wp-site-health/v1/tests/background-updates": map[string]any{"status": "critical", "label": "Background updates are not working", "description": "<p>Turn them on.</p>"},
	}
	w.text = map[string]string{"/feed/": "<rss><generator>https://wordpress.org/?v=6.1</generator></rss>", "/xmlrpc.php": "XML-RPC server accepts POST requests only.", "/wp-content/debug.log": "[01-Jan] PHP Warning: x", "/wp-content/uploads/": "<title>Index of /wp-content/uploads</title>"}
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	return w, srv.URL
}

// undoOn records a place, lets a session change it, and puts it back.
func (k *kit) undoOn(name, object, id, field string, change func()) {
	k.t.Helper()
	c, err := k.l.StoreCapture(k.ctx, name)
	if err != nil {
		k.t.Fatal(err)
	}
	conn, err := c.Src.Connector(nil)
	if err != nil {
		k.t.Fatal(err)
	}
	read := func() (rewind.Row, string) {
		r, ok, err := conn.Get(k.ctx, object, id)
		if err != nil || !ok {
			k.t.Fatalf("%s: read %s %s: %v", name, object, id, err)
		}
		return r, cell(r[field])
	}
	_, before := read()
	change()
	after, now := read()
	if now == before {
		k.t.Fatalf("%s: the change is not there", name)
	}
	if ok, err := c.Observe(k.ctx, rewind.Observation{Object: object, ID: id, Row: after, SessionID: "agent-1", Actor: rewind.ActorAgent}); err != nil || !ok {
		k.t.Fatalf("%s: record: %v %v", name, ok, err)
	}
	p, err := c.Preview(k.ctx, conn, []string{"agent-1"}, rewind.PlanOptions{})
	if err != nil || p.Blocked {
		k.t.Fatalf("%s: plan: %v %+v", name, err, p)
	}
	if _, err := c.Apply(k.ctx, conn, []string{"agent-1"}, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "anna"}); err != nil {
		k.t.Fatalf("%s: %v", name, err)
	}
	if _, got := read(); got != before {
		k.t.Fatalf("%s: %s is %q, want %q", name, field, got, before)
	}
}

func rules(r *connectors.SiteReport) string {
	var out []string
	for _, i := range r.Issues {
		out = append(out, i.Rule)
	}
	return strings.Join(out, " ")
}

func TestREQ_CON007_SitesAreReadCheckedAndUndone(t *testing.T) {
	k := setup(t)
	wp, wpURL := newWPSite(t)
	woo, shopify, st := placetest.NewWooCommerce(t), placetest.NewShopify(t), placetest.NewStripe(t)
	woo.Pages["system_status"] = map[string]any{"environment": map[string]any{"version": "9.0", "wp_version": "6.1", "php_version": "7.4.3", "site_url": woo.URL}, "security": map[string]any{"secure_connection": true, "hide_errors": false},
		"active_plugins": []any{map[string]any{"plugin": "woocommerce/woocommerce.php", "name": "WooCommerce", "version": "9.0", "version_latest": "11.4"}}, "inactive_plugins": []any{}}
	woo.Pages["webhooks"] = []any{map[string]any{"name": "Stock", "delivery_url": "http://stock.example.com/in", "status": "disabled", "topic": "order.created"}}
	woo.Pages["payment_gateways"] = []any{map[string]any{"id": "stripe", "title": "Card", "enabled": true, "settings": map[string]any{"testmode": map[string]any{"value": "yes"}}}}
	shopify.Pages["access_scopes.json"] = map[string]any{"access_scopes": []any{map[string]any{"handle": "read_products"}, map[string]any{"handle": "write_themes"}}}
	shopify.Pages["webhooks.json"] = map[string]any{"webhooks": []any{map[string]any{"topic": "orders/create", "address": "http://erp.example.com/x", "api_version": "2022-01"}}}
	st.Add("webhook_endpoints", time.Now(), map[string]any{"url": "https://a.example.com", "status": "enabled", "enabled_events": []any{"*"}})
	st.Add("charges", time.Now(), map[string]any{"amount": 100, "currency": "eur", "status": "succeeded"})
	page := wp.Add("pages", map[string]any{"title": "Opening hours", "status": "publish"})
	product := woo.Add("products", time.Now(), map[string]any{"name": "Bread", "regular_price": "4.00", "status": "publish", "type": "simple"})
	sp := shopify.Add("products", time.Now(), map[string]any{"title": "Cake", "status": "active", "variants": []any{}})
	cust := st.Add("customers", time.Now(), map[string]any{"name": "Shop Ltd", "email": "a@example.com"})

	conns := &connectors.Store{DB: k.DB, Keys: fakeKeys{}}
	latest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/core/") {
			fmt.Fprint(w, `{"offers":[{"version":"7.0"}]}`)
		} else {
			fmt.Fprint(w, `{"version":"5.3"}`)
		}
	}))
	defer latest.Close()
	for _, x := range [][3]string{{"wordpress", wpURL, wp.User + ":" + wp.Password}, {"woocommerce", woo.URL, woo.Key + ":" + woo.Secret}, {"shopify", shopify.URL, shopify.Token}, {"stripe", st.URL, st.Key}} {
		v, err := conns.Connect(k.ctx, x[0], x[2], x[1], "anna")
		if err != nil || !v.Connected || v.Account == "" {
			t.Fatalf("connect %s: %v %+v", x[0], err, v)
		}
		if _, err := conns.Connect(k.ctx, x[0], "wrong:wrong", x[1], "anna"); err == nil {
			t.Errorf("%s accepted a wrong sign-in", x[0])
		}
	}
	list, err := conns.Sites(k.ctx)
	if err != nil || len(list) != 4 {
		t.Fatalf("sites: %v %d", err, len(list))
	}
	want := map[string][]string{
		"wordpress":   {"wordpress-old", "wordpress-admin-name", "wordpress-old-key", "wordpress-unused-plugin", "wordpress-old-plugin", "wordpress-health-background-updates", "wordpress-names", "wordpress-xmlrpc", "wordpress-debug-log", "wordpress-listing"},
		"woocommerce": {"shop-old-php", "shop-errors", "shop-old-plugin", "shop-message-http", "shop-message-off", "shop-test-payments"},
		"shopify":     {"shopify-rights", "shopify-message-http", "shopify-old-version"},
		"stripe":      {"stripe-full-key", "stripe-all-events"},
	}
	for _, s := range list {
		got, err := conns.LookAt(k.ctx, s, connectors.LookOptions{Versions: latest.URL})
		if err != nil || got.Report == nil || len(got.Report.Items) == 0 {
			t.Fatalf("%s: %v %+v", s.Service, err, got)
		}
		all := " " + rules(got.Report) + " "
		for _, r := range want[s.Service] {
			if !strings.Contains(all, " "+r+" ") {
				t.Errorf("%s: %s was not found in%s", s.Service, r, all)
			}
		}
		if err := SaveSite(k.ctx, k.Findings, k.Home, got); err != nil {
			t.Fatal(err)
		}
		if name, err := conns.Record(k.ctx, got); err != nil || name == "" {
			t.Fatalf("%s: record: %v", s.Service, err)
		}
	}
	if n := len(k.open()); n < 20 {
		t.Fatalf("%d findings", n)
	}
	if list, _ = conns.Sites(k.ctx); len(list) != 4 {
		t.Fatalf("a recorded site is listed twice: %d", len(list))
	}
	names := map[string]string{}
	for _, s := range list {
		if !s.Connected || s.Recorded == "" || s.Report == nil {
			t.Fatalf("%+v", s)
		}
		names[s.Service] = s.Recorded
	}
	k.undoOn(names["wordpress"], rewind.ObjectPages, page, "title", func() { wp.Edit("pages", page, map[string]any{"title": "Closed for ever"}) })
	k.undoOn(names["woocommerce"], rewind.ObjectProducts, product, "regular_price", func() { woo.Edit("products", product, map[string]any{"regular_price": "0.01"}) })
	k.undoOn(names["shopify"], rewind.ObjectProducts, sp, "title", func() { shopify.Edit("products", sp, map[string]any{"title": "Nothing"}) })
	k.undoOn(names["stripe"], rewind.ObjectCustomers, cust, "name", func() {
		src, _ := k.l.Store(k.ctx, names["stripe"])
		c, err := src.Connector(nil)
		if err == nil {
			err = c.Put(k.ctx, rewind.ObjectCustomers, cust, rewind.Row{"name": "Somebody else"}, "x")
		}
		if err != nil {
			t.Fatal(err)
		}
	})
	// The sign-ins are nowhere in the reports or findings.
	for _, f := range k.open() {
		b, _ := json.Marshal(f)
		for _, s := range []string{wp.Password, woo.Secret, shopify.Token, st.Key} {
			if strings.Contains(string(b), s) {
				t.Fatalf("a sign-in is in a finding: %s", f.RuleID)
			}
		}
	}
}

// TestCON007_RealWordPressAndWooCommerce reads a real site when one is given.
func TestCON007_RealWordPressAndWooCommerce(t *testing.T) {
	k := setup(t)
	any := false
	for _, x := range [][2]string{{"wordpress", "KESTIRO_TEST_WORDPRESS"}, {"woocommerce", "KESTIRO_TEST_WOO"}} {
		u, err := url.Parse(os.Getenv(x[1]))
		if err != nil || u.User == nil {
			continue
		}
		pass, _ := u.User.Password()
		sign, at := u.User.Username()+":"+pass, u.Scheme+"://"+u.Host
		any = true
		conns := &connectors.Store{DB: k.DB, Keys: fakeKeys{}}
		if _, err := conns.Connect(k.ctx, x[0], sign, at, "anna"); err != nil {
			t.Fatalf("%s: %v", x[0], err)
		}
		s, err := conns.SiteByID(k.ctx, x[0])
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(k.ctx, 2*time.Minute)
		got, err := conns.LookAt(ctx, s, connectors.LookOptions{})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s %s: %d items, %d questions, not read %v, found %s", x[0], got.Report.Version, len(got.Report.Items), got.Report.Checks, got.Report.NotRead, rules(got.Report))
		if len(got.Report.Items) < 3 || got.Report.Version == "" {
			t.Errorf("%s: %+v", x[0], got.Report.Items)
		}
	}
	if !any {
		t.Skip("needs a WordPress site in KESTIRO_TEST_WORDPRESS")
	}
}
