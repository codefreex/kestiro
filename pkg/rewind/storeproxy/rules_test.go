// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// REC-003: what an agent changes about the store itself cannot be undone, so
// it waits for a person even when the policy allows every change.
func TestREQ_REC003_StoreSettingsWaitForAPerson(t *testing.T) {
	mutation := func(q string) any { return row{"query": "mutation { " + q + " { userErrors { message } } }"} }
	for _, tt := range []struct {
		kind         rewind.StoreKind
		method, path string
		body         any
		waits        bool
	}{
		{rewind.StoreWooCommerce, "PUT", wc + "payment_gateways/bacs", row{"settings": row{"account": "x"}}, true},
		{rewind.StoreWooCommerce, "POST", wc + "settings/general/batch", row{"update": []any{}}, true},
		{rewind.StoreWooCommerce, "POST", wc + "coupons", row{"code": "FREE", "amount": "100"}, true},
		{rewind.StoreWooCommerce, "DELETE", wc + "taxes/1", nil, true},
		{rewind.StoreWooCommerce, "PUT", wc + "system_status/tools/reset_roles", row{"confirm": true}, true},
		{rewind.StoreWooCommerce, "GET", wc + "payment_gateways", nil, false},
		{rewind.StoreWooCommerce, "POST", wc + "products/categories", row{"name": "Tea"}, false},
		{rewind.StoreWooCommerce, "POST", wc + "orders/50/notes", row{"note": "Called"}, false},
		{rewind.StoreShopify, "POST", adm + "price_rules.json", row{"price_rule": row{"value": "-100"}}, true},
		{rewind.StoreShopify, "POST", adm + "script_tags.json", row{"script_tag": row{"src": "https://example.com/x.js"}}, true},
		{rewind.StoreShopify, "POST", adm + "custom_collections.json", row{"custom_collection": row{"title": "Tea"}}, false},
		{rewind.StoreShopify, "POST", adm + "graphql.json", mutation(`discountCodeBasicCreate(basicCodeDiscount: {title: "x"})`), true},
		{rewind.StoreShopify, "POST", adm + "graphql.json", mutation(`themePublish(id: "gid://shopify/OnlineStoreTheme/1")`), true},
		{rewind.StoreShopify, "POST", adm + "graphql.json", mutation(`collectionCreate(input: {title: "x"})`), false},
	} {
		t.Run(fmt.Sprintf("%s %s %s", tt.kind, tt.method, strings.TrimPrefix(tt.path, wc)), func(t *testing.T) {
			x := newWorld(t, tt.kind, allowAll, nil)
			if tt.kind == rewind.StoreWooCommerce {
				x.seedWoo()
			}
			sent := 0
			x.shop.fail = func(*http.Request) int { sent++; return 0 }
			code, out, _ := x.do(x.addr, tt.method, tt.path, tt.body, nil)
			if (code == http.StatusAccepted) != tt.waits {
				t.Fatalf("%d %v", code, out)
			}
			if !tt.waits {
				return
			}
			if sent != 0 {
				t.Fatal("it was sent to the store before a person approved it")
			}
			list, err := x.rt.Approvals.List(x.ctx, approvals.Filter{Status: approvals.StatusPending})
			if err != nil || len(list) != 1 {
				t.Fatalf("%d approvals, %v", len(list), err)
			}
			if _, err := x.rt.Approvals.Decide(x.ctx, list[0].ID, approvals.Decision{Approve: true, By: "alice"}); err != nil {
				t.Fatal(err)
			}
			if code, out, _ = x.do(x.addr, tt.method, tt.path, tt.body, map[string]string{gateway.HeaderApproval: list[0].ID}); code == http.StatusAccepted || sent == 0 {
				t.Fatalf("after the approval: %d %v", code, out)
			}
		})
	}
}

// While the policy only watches, nothing waits; the record says what would.
func TestREQ_REC003_StoreSettingsWhileOnlyWatching(t *testing.T) {
	x := newWorld(t, rewind.StoreWooCommerce, strings.Replace(allowAll, "mode: enforce", "mode: monitor", 1), nil)
	x.seedWoo()
	if code, out, _ := x.do(x.addr, "POST", wc+"coupons", row{"code": "FREE"}, nil); code == http.StatusAccepted {
		t.Fatalf("%d %v", code, out)
	}
}
