// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind/placetest"
	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// addPlace records a place and takes the first look at it.
func addPlace(t *testing.T, l *Local, src StoreSource) folderTest {
	t.Helper()
	if err := l.SaveStore(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	s, err := l.Store(context.Background(), src.Name)
	if err != nil {
		t.Fatal(err)
	}
	f := openPlace(t, l, s)
	f.look()
	return f
}

func (f folderTest) look() *SnapshotReport {
	f.t.Helper()
	rep, err := f.c.Snapshot(context.Background(), f.conn, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return rep
}

// bucketFor returns a bucket on a real service when one is given, and on the
// test server otherwise.
func bucketFor(t *testing.T, name string, versions bool) StoreSource {
	t.Helper()
	src := StoreSource{Name: "files", Kind: StoreBucket, Options: map[string]string{OptionBucket: name}}
	if at := os.Getenv("KESTIRO_TEST_S3"); at != "" {
		src.URL = at
		src.Key, src.Secret, _ = strings.Cut(os.Getenv("KESTIRO_TEST_S3_KEY"), ":")
		src.Options[OptionBucket] = fmt.Sprintf("kestiro-test-%s-%d", name, time.Now().UnixNano())
		c, err := src.bucketConfig(nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Send(context.Background(), http.MethodPut, "", nil, nil, nil, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if resp.Body.Close(); resp.StatusCode != 200 {
			t.Fatalf("make a bucket: %d", resp.StatusCode)
		}
	} else {
		srv := placetest.NewS3(t, name)
		src.URL, src.Key, src.Secret = srv.URL, srv.Key, srv.Secret
	}
	if versions {
		c, _ := src.bucketConfig(nil)
		if err := c.KeepVersions(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

func putObject(t *testing.T, c *s3.Client, key, text string) {
	t.Helper()
	if _, err := c.Put(context.Background(), key, strings.NewReader(text), int64(len(text)), http.Header{"Content-Type": {"text/plain"}, "X-Amz-Meta-Owner": {"anna"}}); err != nil {
		t.Fatal(err)
	}
}

func object(t *testing.T, c *s3.Client, key string) string {
	t.Helper()
	r, _, h, err := c.Get(context.Background(), key, "")
	if err != nil {
		return "(" + err.Error() + ")"
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return h.Get("Content-Type") + "|" + h.Get("X-Amz-Meta-Owner") + "|" + string(b)
}

func TestREQ_REC014_StoredObjectsComeBack(t *testing.T) {
	for _, versions := range []bool{true, false} {
		t.Run(fmt.Sprintf("versions=%t", versions), func(t *testing.T) {
			ctx, l := context.Background(), newLocal(t)
			src := bucketFor(t, "photos", versions)
			c, err := src.bucketConfig(nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"2026/a b+c.txt", "2026/ü%20x.txt", "keep.txt", "over.txt"} {
				putObject(t, c, k, "first "+k)
			}
			f := addPlace(t, l, src)
			if rep := f.look(); rep.Changes != 0 {
				t.Fatalf("nothing changed, but %d changes were recorded", rep.Changes)
			}
			time.Sleep(1100 * time.Millisecond)
			// Something removes and overwrites objects.
			for _, k := range []string{"2026/a b+c.txt", "2026/ü%20x.txt"} {
				if _, err := c.Delete(ctx, k, ""); err != nil {
					t.Fatal(err)
				}
			}
			putObject(t, c, "over.txt", "encrypted")
			putObject(t, c, "ransom.txt", "pay")
			rep := f.look()
			if rep.Changes != 4 || rep.Removed != 2 {
				t.Fatalf("report = %+v", rep)
			}
			ss, err := f.c.Sessions(ctx, time.Time{})
			if err != nil || len(ss) == 0 {
				t.Fatalf("sessions = %v, %v", ss, err)
			}
			id := ss[0].SessionID
			// A person puts something else in later.
			putObject(t, c, "keep.txt", "a person's work")
			rec := f.undo(nil, id)
			for _, k := range []string{"2026/a b+c.txt", "2026/ü%20x.txt", "over.txt"} {
				if got := object(t, c, k); got != "text/plain|anna|first "+k {
					t.Errorf("%s = %q", k, got)
				}
			}
			if got := object(t, c, "ransom.txt"); !strings.HasPrefix(got, "(") {
				t.Errorf("ransom.txt = %q", got)
			}
			if got := object(t, c, "keep.txt"); !strings.HasSuffix(got, "a person's work") {
				t.Errorf("keep.txt = %q", got)
			}
			if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
			if got := object(t, c, "over.txt"); !strings.HasSuffix(got, "|encrypted") {
				t.Errorf("after undoing the undo, over.txt = %q", got)
			}
		})
	}
}

func TestREC014_BucketSettingsAreRead(t *testing.T) {
	src := bucketFor(t, "locked", true)
	c, err := src.bucketConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Protection(context.Background())
	if err != nil || p.Versions != "on" || p.Lock != "" || len(p.Unknown) > 0 {
		t.Fatalf("protection = %+v, %v", p, err)
	}
}

func siteFor(t *testing.T) (StoreSource, *placetest.WordPress) {
	if at := os.Getenv("KESTIRO_TEST_WORDPRESS"); at != "" {
		u, _ := url.Parse(at)
		pw, _ := u.User.Password()
		return StoreSource{Name: "site", Kind: StoreWordPress, URL: u.Scheme + "://" + u.Host, Key: u.User.Username(), Secret: pw}, nil
	}
	w := placetest.NewWordPress(t)
	w.Plugins["classic-editor/classic-editor"] = map[string]any{"plugin": "classic-editor/classic-editor", "name": "Classic Editor", "status": "active", "version": "1.6.3"}
	return StoreSource{Name: "site", Kind: StoreWordPress, URL: w.URL, Key: w.User, Secret: w.Password}, w
}

func TestREQ_CON007_WordPressChangesAreUndone(t *testing.T) {
	ctx, l := context.Background(), newLocal(t)
	src, _ := siteFor(t)
	site, err := NewWordPress(StoreConfig{URL: src.URL, Key: src.Key, Secret: src.Secret})
	if err != nil {
		t.Fatal(err)
	}
	stamp := fmt.Sprint(time.Now().UnixNano())
	text := "<!-- wp:paragraph -->\n<p>Hello &amp; welcome \"you\" \\ back</p>\n<!-- /wp:paragraph -->"
	make := func(object, title string) string {
		id, err := site.Create(withCreateAttempt(ctx, createAttempt{first: true}), object, Row{"title": title + stamp, "content": text, "status": "publish"}, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = site.Delete(context.WithValue(ctx, removalKey{}, removeOwnCopy), object, id, "") })
		return id
	}
	page, post, other := make(ObjectPages, "About "), make(ObjectPosts, "News "), make(ObjectPosts, "Other ")
	f := addPlace(t, l, src)

	agent := func(object, id string, fields Row, deleted bool) {
		t.Helper()
		before, _, err := site.Get(ctx, object, id)
		if err != nil {
			t.Fatal(err)
		}
		if deleted {
			err = site.Delete(ctx, object, id, "")
		} else {
			err = site.Put(ctx, object, id, fields, "")
		}
		if err != nil {
			t.Fatal(err)
		}
		after, ok, err := site.Get(ctx, object, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.c.RecordAgentWrite(ctx, "ses_1", object, id, before, after, !ok); err != nil {
			t.Fatal(err)
		}
	}
	const plugin = "classic-editor/classic-editor"
	agent(ObjectPages, page, Row{"content": "hacked", "status": "draft"}, false)
	agent(ObjectPosts, post, nil, true)
	agent(ObjectPosts, other, Row{"title": "Agent title"}, false)
	agent(ObjectPlugins, plugin, Row{"status": "inactive"}, false)
	agent(ObjectSettings, SiteSettings, Row{"title": "Agent site"}, false)
	// A person fixes another field of the same post.
	if err := site.Put(ctx, ObjectPosts, other, Row{"content": "a person wrote this"}, ""); err != nil {
		t.Fatal(err)
	}
	f.look()
	rec := f.undo(nil, "ses_1")
	r, ok, err := site.Get(ctx, ObjectPages, page)
	if err != nil || !ok || r["content"] != text || r["status"] != "publish" {
		t.Fatalf("page = %v, %v", r, err)
	}
	if r, ok, err = site.Get(ctx, ObjectPosts, post); err != nil || !ok || r["content"] != text || r["status"] != "publish" {
		t.Fatalf("post = %v, %v, %v", r, ok, err)
	}
	if r, _, _ = site.Get(ctx, ObjectPosts, other); r["title"] != "Other "+stamp || r["content"] != "a person wrote this" {
		t.Fatalf("other = %v", r)
	}
	if r, _, _ = site.Get(ctx, ObjectPlugins, plugin); r["status"] != "active" {
		t.Fatalf("plugin = %v", r)
	}
	if r, _, _ = site.Get(ctx, ObjectSettings, SiteSettings); r["title"] == "Agent site" {
		t.Fatalf("settings = %v", r)
	}
	if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if r, _, _ = site.Get(ctx, ObjectPages, page); r["content"] != "hacked" {
		t.Fatalf("after undoing the undo: %v", r)
	}
	f.undo(nil, "ses_1")
}

func TestREQ_CON007_StripeChangesAreUndoneAndMoneyIsNot(t *testing.T) {
	ctx, l := context.Background(), newLocal(t)
	srv := placetest.NewStripe(t)
	now := time.Now()
	cus := srv.Add("customers", now, map[string]any{"name": "Anna", "email": "anna@example.com", "metadata": map[string]any{"plan": "gold"}})
	gone := srv.Add("customers", now, map[string]any{"name": "Ben", "email": "ben@example.com"})
	prod := srv.Add("products", now, map[string]any{"name": "Chair", "active": true})
	price := srv.Add("prices", now, map[string]any{"product": prod, "currency": "usd", "unit_amount": int64(2500), "active": true, "type": "one_time"})
	ch := srv.Add("charges", now, map[string]any{"amount": int64(2500), "currency": "usd", "status": "succeeded", "paid": true, "customer": cus})
	src := StoreSource{Name: "stripe", Kind: StoreStripe, URL: srv.URL, Key: srv.Key}
	f := addPlace(t, l, src)
	api := f.conn.(*Stripe)

	rec := func(object, id string, deleted bool, do func() error) {
		t.Helper()
		before, _, err := api.Get(ctx, object, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := do(); err != nil {
			t.Fatal(err)
		}
		after, _, err := api.Get(ctx, object, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.c.RecordAgentWrite(ctx, "ses_1", object, id, before, after, deleted); err != nil {
			t.Fatal(err)
		}
	}
	rec(ObjectCustomers, cus, false, func() error {
		return api.Put(ctx, ObjectCustomers, cus, Row{"name": "Agent", "metadata": map[string]any{"plan": "free", "note": "x"}}, "k1")
	})
	rec(ObjectCustomers, gone, true, func() error { return api.Delete(ctx, ObjectCustomers, gone, "k2") })
	rec(ObjectPrices, price, false, func() error { return api.Put(ctx, ObjectPrices, price, Row{"active": false}, "k3") })
	made := ""
	rec(ObjectProducts, "prod_agent", false, func() error {
		made = srv.Add("products", now, map[string]any{"id": "prod_agent", "name": "Agent's", "active": true})
		return nil
	})
	re := ""
	rec(ObjectRefunds, "re_agent", false, func() error {
		re = srv.Add("refunds", now, map[string]any{"id": "re_agent", "amount": int64(2500), "currency": "usd", "charge": ch, "status": "succeeded"})
		return nil
	})
	srv.Writes = nil
	p := f.preview(nil, "ses_1")
	if len(p.OwnerTasks) != 1 || !strings.Contains(p.OwnerTasks[0].Text, "USD 25.00") {
		t.Fatalf("tasks = %+v", p.OwnerTasks)
	}
	f.undo(nil, "ses_1")
	c := srv.Get("customers", cus)
	if m := c["metadata"].(map[string]any); c["name"] != "Anna" || m["plan"] != "gold" || m["note"] != nil {
		t.Fatalf("customer = %v", c)
	}
	if srv.Get("prices", price)["active"] != true || srv.Get("products", made)["active"] != false {
		t.Fatal("price or product did not come back")
	}
	if len(srv.Objects["customers"]) != 2 || srv.Objects["customers"][0]["email"] != "ben@example.com" && srv.Objects["customers"][1]["email"] != "ben@example.com" {
		t.Fatalf("customers = %v", srv.Objects["customers"])
	}
	if srv.Get("refunds", re) == nil {
		t.Fatal("the refund is gone")
	}
	for _, w := range srv.Writes {
		if strings.Contains(w, "charges") || strings.Contains(w, "refunds") || strings.Contains(w, "payment") {
			t.Errorf("Kestiro wrote to %s", w)
		}
	}
	for _, o := range []string{ObjectCharges, ObjectRefunds} {
		if err := api.Put(ctx, o, "x", Row{"amount": 1}, ""); err != ErrStoreMoney {
			t.Errorf("%s can be written: %v", o, err)
		}
	}
}

// Stripe's own test server checks every request against the published
// interface.
func TestREQ_CON007_StripeAcceptsWhatKestiroSends(t *testing.T) {
	at := os.Getenv("KESTIRO_TEST_STRIPE")
	if at == "" {
		t.Skip("set KESTIRO_TEST_STRIPE to the address of stripe-mock")
	}
	ctx := context.Background()
	s, err := NewStripe(StoreConfig{Kind: StoreStripe, URL: at, Key: "sk_test_123"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.Currency(ctx); err != nil || c == "" {
		t.Fatalf("currency = %q, %v", c, err)
	}
	for _, o := range StoreStripe.Objects() {
		var id string
		var row Row
		if err := s.List(ctx, o, func(i string, r Row) error { id, row = i, r; return nil }); err != nil || id == "" {
			t.Fatalf("%s: %q, %v", o, id, err)
		}
		if _, ok, err := s.Get(ctx, o, id); err != nil || !ok {
			t.Fatalf("%s: %v, %v", o, ok, err)
		}
		if isMoney(o) {
			continue
		}
		want := row.Clone()
		want["metadata"] = map[string]any{"a": "b"}
		if err := s.Put(ctx, o, id, want, "key-"+o); err != nil {
			t.Errorf("change %s: %v", o, err)
		}
		want["id"] = id
		if o == ObjectPrices {
			want["product"] = "prod_x"
		}
		if _, err := s.Create(ctx, o, want, "new-"+o); err != nil {
			t.Errorf("make %s again: %v", o, err)
		}
		if o != ObjectPrices {
			if err := s.Delete(ctx, o, id, "del-"+o); err != nil {
				t.Errorf("remove %s: %v", o, err)
			}
		}
	}
	if _, err := s.MayDelete(ctx, ObjectCustomers, "cus_x"); err != nil {
		t.Error(err)
	}
}
