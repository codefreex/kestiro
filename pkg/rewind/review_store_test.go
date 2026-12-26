// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Regression tests from the review of store recovery (REC-003, REC-006).

// staleListing returns a listing that was read before writes made while
// the snapshot was still running, the way a slow listing of a busy store
// does.
type staleListing struct {
	StoreConnector
	during func()
	done   bool
}

func (s *staleListing) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	type item struct {
		id string
		r  Row
	}
	var items []item
	if err := s.StoreConnector.List(ctx, object, func(id string, r Row) error {
		items = append(items, item{id, r})
		return nil
	}); err != nil {
		return err
	}
	if !s.done && s.during != nil {
		s.done = true
		time.Sleep(2 * time.Millisecond)
		s.during()
	}
	for _, it := range items {
		if err := fn(it.id, it.r); err != nil {
			return err
		}
	}
	return nil
}

// A snapshot whose listing is older than an agent's writes must not record
// the older state as a person's change: that turned an agent's insert into
// "changed by someone else" (kept), and its update into a conflict.
func TestStoreSnapshotKeepsWritesMadeDuringListing(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			seedCatalog(x, 3)
			x.snapshot()
			var created string
			conn := &staleListing{StoreConnector: x.conn, during: func() {
				x.agentPut("ses_a", ObjectProducts, "2", Row{"regular_price": "1.00"})
				x.agentDelete("ses_a", ObjectProducts, "3")
				created = x.agentCreate("ses_a", ObjectProducts, Row{"name": "Spam", "sku": "SPAM", "regular_price": "0.00"})
			}}
			rep, err := x.c.Snapshot(x.ctx, conn, []string{ObjectProducts})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Changes != 0 {
				t.Fatalf("a stale listing recorded %d changes over the agent's writes", rep.Changes)
			}
			for _, id := range []string{"2", "3", created} {
				chs, err := x.c.Changes(x.ctx, StoreChangeFilter{Object: ObjectProducts, ID: id})
				if err != nil || len(chs) == 0 {
					t.Fatalf("changes of product %s: %v, %v", id, chs, err)
				}
				if last := chs[len(chs)-1]; last.SessionID != "ses_a" || last.Actor != ActorAgent {
					t.Fatalf("product %s: last change is by %s (%q), want the agent", id, last.Actor, last.SessionID)
				}
			}
			p := x.preview("ses_a")
			want := map[string]StepKind{"products/2": StepRestore, "products/3": StepReinsert, "products/" + created: StepDelete}
			for ref, k := range want {
				if s := stepFor(p, ref); s == nil || s.Kind != k {
					t.Fatalf("%s: step = %+v, want %s", ref, s, k)
				}
			}
			if rep := x.snapshot(); rep.Changes != 0 {
				t.Fatalf("a fresh snapshot recorded %d changes", rep.Changes)
			}
		})
	}
}

// A WooCommerce product the agent moved to the bin comes back from the bin
// with its own number. If the store's answer to the restore is lost, the
// resume must not make a copy, and undo sends it back to the bin.
func TestStoreWooBinRestoreNoDuplicateOnResume(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	seedCatalog(x, 2)
	x.snapshot()
	before, _, err := x.conn.Get(x.ctx, ObjectProducts, "1")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.conn.Delete(x.ctx, ObjectProducts, "1", ""); err != nil {
		t.Fatal(err)
	}
	if err := x.c.RecordAgentWrite(x.ctx, "ses_a", ObjectProducts, "1", before, nil, true); err != nil {
		t.Fatal(err)
	}
	p := x.preview("ses_a")
	if s := stepFor(p, "products/1"); s == nil || s.Kind != StepReinsert {
		t.Fatalf("step = %+v", s)
	}
	x.shop.writes, x.shop.creates = 0, 0
	x.shop.failWrites, x.shop.applied = 1, true // the restore happens, its answer is lost
	rec, err := x.apply(p, nil)
	if !errors.Is(err, ErrBatchStopped) {
		t.Fatalf("first run = %+v, %v", rec, err)
	}
	rec, err = x.c.Resume(x.ctx, x.conn, rec.ID, "shop-bot")
	if err != nil || rec.Status != StatusVerified {
		t.Fatalf("resume = %+v, %v", rec, err)
	}
	if x.shop.creates != 0 || len(x.shop.objs[ObjectProducts]) != 2 {
		t.Fatalf("a copy was made instead of restoring from the bin: %d creates, %d products", x.shop.creates, len(x.shop.objs[ObjectProducts]))
	}
	if r, _ := x.shop.get(ObjectProducts, "1"); r["status"] != "publish" || r["sku"] != "SKU-1" {
		t.Fatalf("product 1 = %v", r)
	}
	if _, err := x.c.Undo(x.ctx, x.conn, rec.ID, UndoOptions{ApprovedBy: "owner@example.com"}); err != nil {
		t.Fatal(err)
	}
	if r, _ := x.shop.get(ObjectProducts, "1"); r["status"] != "trash" {
		t.Fatalf("after undo product 1 = %v, want it back in the bin", r["status"])
	}
}

// A create is looked up only when an earlier attempt may exist, and then
// the lookup reads past the first page: a busy store can take more than a
// page of new orders before the resume.
func TestStoreCreateLookupFindsCopyBehindNewerOrders(t *testing.T) {
	for _, kind := range []StoreKind{StoreWooCommerce, StoreShopify} {
		t.Run(string(kind), func(t *testing.T) {
			x := newStoreFixture(t, kind)
			x.shop.put(ObjectOrders, "50", Row{"status": "pending", "financial_status": "pending", "total": "30.00", "total_price": "30.00", "currency": "USD"})
			x.snapshot()
			x.agentDelete("ses_a", ObjectOrders, "50") // gone for good, not in a bin
			p := x.preview("ses_a")
			x.shop.writes, x.shop.creates = 0, 0
			x.shop.failWrites, x.shop.applied = 1, true // the new order is made, its answer is lost
			lists := x.shop.lists
			rec, err := x.apply(p, nil)
			if !errors.Is(err, ErrBatchStopped) {
				t.Fatalf("first run = %+v, %v", rec, err)
			}
			if x.shop.lists != lists {
				t.Fatalf("a first attempt listed the store %d times looking for a copy that cannot exist", x.shop.lists-lists)
			}
			for i := 0; i < 120; i++ {
				x.shop.put(ObjectOrders, strconv.Itoa(1000+i), Row{"status": "processing", "financial_status": "paid", "total": "1.00", "total_price": "1.00"})
			}
			rec, err = x.c.Resume(x.ctx, x.conn, rec.ID, "shop-bot")
			if err != nil || rec.Status != StatusVerified {
				t.Fatalf("resume = %+v, %v", rec, err)
			}
			if x.shop.creates != 1 || len(x.shop.objs[ObjectOrders]) != 121 {
				t.Fatalf("order created %d times; %d orders", x.shop.creates, len(x.shop.objs[ObjectOrders]))
			}
		})
	}
}

// probeAPI records what each Create call was told about earlier attempts.
type probeAPI struct {
	got       []createAttempt
	failFirst int
}

func (p *probeAPI) Get(context.Context, string, string) (Row, bool, error) { return nil, false, nil }
func (p *probeAPI) Put(context.Context, string, string, Row, string) error { return nil }
func (p *probeAPI) Delete(context.Context, string, string, string) error   { return nil }
func (p *probeAPI) Create(ctx context.Context, _ string, _ Row, _ string) (string, error) {
	a, _ := createAttemptFrom(ctx)
	p.got = append(p.got, a)
	if len(p.got) <= p.failFirst {
		return "", errors.New("store API timed out")
	}
	return "c1", nil
}

// Every resume is told when the first attempt started, not the last one,
// so a create sent by the first attempt is still found after two resumes.
func TestRunBatchKeepsFirstAttemptTime(t *testing.T) {
	ctx := context.Background()
	j := newJournal(t)
	api := &probeAPI{failFirst: 2}
	steps := []BatchStep{{Seq: 1, Object: ObjectCustomers, Op: BatchCreate, Fields: Row{"email": "a@example.com"}}}
	for i := 0; i < 3; i++ {
		_, err := RunBatch(ctx, api, j, "b1", steps)
		if (i < 2) != (err != nil) {
			t.Fatalf("run %d: %v", i+1, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if len(api.got) != 3 {
		t.Fatalf("calls = %d", len(api.got))
	}
	if !api.got[0].first {
		t.Fatalf("the first attempt was not marked first: %+v", api.got[0])
	}
	if api.got[1].first || api.got[1].since.IsZero() || !api.got[2].since.Equal(api.got[1].since) {
		t.Fatalf("resumes were told %v and %v, want the first start time both times", api.got[1], api.got[2])
	}
}

// Shopify privacy requests carry no object change. data_request is accepted
// without recording; customers/redact and shop/redact erase sealed history.
func TestStoreWebhookIgnoresPrivacyRequests(t *testing.T) {
	x := newStoreFixture(t, StoreShopify)
	x.shop.put(ObjectCustomers, "7", Row{"id": json.Number("7"), "email": "ann@example.com", "first_name": "Ann"})
	x.snapshot()
	body, _ := json.Marshal(map[string]any{"shop_id": 1, "customer": map[string]any{"id": 7, "email": "ann@example.com"}})
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	signWebhook(StoreShopify, req, []byte(x.c.Src.WebhookSecret), body, "customers", "updated")
	req.Header.Set("X-Shopify-Topic", "customers/data_request")
	rr := httptest.NewRecorder()
	x.c.WebhookHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("data_request answered %d: %s", rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	signWebhook(StoreShopify, req, []byte(x.c.Src.WebhookSecret), body, "customers", "updated")
	req.Header.Set("X-Shopify-Topic", "customers/redact")
	rr = httptest.NewRecorder()
	x.c.WebhookHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("customers/redact answered %d: %s", rr.Code, rr.Body.String())
	}
	row, _, ok, err := x.c.lastSeen(x.ctx, x.c.l.db, ObjectCustomers, "7")
	if err != nil || !ok {
		t.Fatalf("customer row after redact: ok=%v err=%v", ok, err)
	}
	if row["email"] != "[redacted]" || row["first_name"] != "[redacted]" {
		t.Fatalf("sealed customer still has personal data: %+v", row)
	}
	shop, _ := json.Marshal(map[string]any{"shop_id": 1, "shop_domain": "shop.myshopify.com"})
	req = httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(shop))
	signWebhook(StoreShopify, req, []byte(x.c.Src.WebhookSecret), shop, "shop", "updated")
	req.Header.Set("X-Shopify-Topic", "shop/redact")
	rr = httptest.NewRecorder()
	x.c.WebhookHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("shop/redact answered %d: %s", rr.Code, rr.Body.String())
	}
	if _, _, ok, _ := x.c.lastSeen(x.ctx, x.c.l.db, ObjectCustomers, "7"); ok {
		t.Fatal("shop/redact left sealed customer history")
	}
}

func TestStoreWebhookReplayAndOrder(t *testing.T) {
	x := newStoreFixture(t, StoreShopify)
	x.shop.put(ObjectOrders, "5", Row{"id": json.Number("5"), "email": "a@example.com", "financial_status": "pending"})
	x.snapshot()
	send := func(id, at, email string) int {
		row := x.shop.put(ObjectOrders, "5", Row{"id": json.Number("5"), "email": email, "financial_status": "paid"})
		body, _ := json.Marshal(row)
		req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
		signWebhook(StoreShopify, req, []byte(x.c.Src.WebhookSecret), body, "orders", "updated")
		req.Header.Set("X-Shopify-Webhook-Id", id)
		req.Header.Set("X-Shopify-Triggered-At", at)
		rr := httptest.NewRecorder()
		x.c.WebhookHandler().ServeHTTP(rr, req)
		return rr.Code
	}
	if code := send("wh_2", "2026-12-25T12:00:02Z", "new@example.com"); code != http.StatusNoContent {
		t.Fatalf("first delivery %d", code)
	}
	if code := send("wh_2", "2026-12-25T12:00:02Z", "replay@example.com"); code != http.StatusNoContent {
		t.Fatalf("replay %d", code)
	}
	row, _, _, _ := x.c.lastSeen(x.ctx, x.c.l.db, ObjectOrders, "5")
	if row["email"] != "new@example.com" {
		t.Fatalf("replay wrote again: %+v", row)
	}
	if code := send("wh_1", "2026-12-25T12:00:01Z", "old@example.com"); code != http.StatusNoContent {
		t.Fatalf("older delivery %d", code)
	}
	row, _, _, _ = x.c.lastSeen(x.ctx, x.c.l.db, ObjectOrders, "5")
	if row["email"] != "new@example.com" {
		t.Fatalf("older webhook overwrote a newer one: %+v", row)
	}
}

// A person renaming a customer (email change) is still one affected customer
// when an order still names the old email.
func TestStorePreviewRenamedCustomerCountedOnce(t *testing.T) {
	x := newStoreFixture(t, StoreWooCommerce)
	x.shop.put(ObjectCustomers, "7", Row{"email": "old@example.com", "first_name": "Ann"})
	x.shop.put(ObjectOrders, "5", Row{"email": "old@example.com", "status": "processing", "total": "10.00"})
	x.snapshot()
	x.agentPut("ses_a", ObjectCustomers, "7", Row{"email": "new@example.com"})
	x.agentPut("ses_a", ObjectOrders, "5", Row{"status": "cancelled"})
	p := x.preview("ses_a")
	if p.Impact.Customers != 1 {
		t.Fatalf("customers affected = %d, want 1", p.Impact.Customers)
	}
}
