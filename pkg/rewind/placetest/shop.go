// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package placetest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Shop is a WooCommerce or Shopify shop that keeps what is written to it.
type Shop struct {
	URL, Key, Secret, Token string

	shopify bool
	mu      sync.Mutex
	n       int
	Objects map[string][]map[string]any
	// Pages are answers for other addresses, by the end of the path.
	Pages map[string]any
	// Writes are the requests that changed something.
	Writes []string
}

// NewWooCommerce starts a WooCommerce shop.
func NewWooCommerce(t *testing.T) *Shop {
	s := &Shop{Key: "ck_placetest", Secret: "cs_placetest", Pages: map[string]any{"data/currencies/current": map[string]any{"code": "EUR"}}}
	return s.start(t)
}

// NewShopify starts a Shopify shop.
func NewShopify(t *testing.T) *Shop {
	s := &Shop{Token: "shpat_placetest", shopify: true, Pages: map[string]any{
		"shop.json":          map[string]any{"shop": map[string]any{"name": "Test shop", "currency": "EUR", "myshopify_domain": "test.myshopify.com", "plan_name": "partner_test"}},
		"access_scopes.json": map[string]any{"access_scopes": []any{map[string]any{"handle": "read_products"}, map[string]any{"handle": "write_products"}, map[string]any{"handle": "read_orders"}, map[string]any{"handle": "write_orders"}}},
	}}
	return s.start(t)
}

func (s *Shop) start(t *testing.T) *Shop {
	s.Objects, s.n = map[string][]map[string]any{}, 1000
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Add makes an object and returns its id.
func (s *Shop) Add(object string, at time.Time, fields map[string]any) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	m := map[string]any{"id": s.n}
	if s.shopify {
		m["created_at"] = at.UTC().Format(time.RFC3339)
	} else {
		m["date_created_gmt"], m["date_created"] = at.UTC().Format("2006-01-02T15:04:05"), at.UTC().Format("2006-01-02T15:04:05")
		if object == "orders" {
			m["number"], m["transaction_id"], m["refunds"], m["meta_data"] = strconv.Itoa(s.n), "", []any{}, []any{}
		}
	}
	for k, v := range fields {
		m[k] = v
	}
	s.Objects[object] = append(s.Objects[object], m)
	return fmt.Sprint(m["id"])
}

// Get returns one field of an object.
func (s *Shop) Get(object, id, field string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.find(object, id); m != nil {
		return m[field]
	}
	return nil
}

// Edit changes an object as a person in the shop would.
func (s *Shop) Edit(object, id string, fields map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range fields {
		s.find(object, id)[k] = v
	}
}

func (s *Shop) find(object, id string) map[string]any {
	for _, m := range s.Objects[object] {
		if fmt.Sprint(m["id"]) == id {
			return m
		}
	}
	return nil
}

func (s *Shop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := r.URL.Path
	w.Header().Set("Content-Type", "application/json")
	send := func(code int, v any) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(v) }
	if s.shopify {
		if r.Header.Get("X-Shopify-Access-Token") != s.Token {
			send(401, map[string]any{"errors": "[API] Invalid API key or access token"})
			return
		}
		p = p[strings.Index(p, "/admin/")+len("/admin/"):]
		p = strings.TrimPrefix(p, "oauth/")
		if v, rest, ok := strings.Cut(strings.TrimPrefix(p, "api/"), "/"); ok && len(v) == 7 {
			p = rest
		}
	} else {
		if k, sec, ok := r.BasicAuth(); !ok || k != s.Key || sec != s.Secret {
			send(401, map[string]any{"code": "woocommerce_rest_cannot_view", "message": "Sorry, you cannot list resources."})
			return
		}
		i := strings.Index(p, "/wc/v3/")
		if i < 0 {
			send(404, map[string]any{"code": "rest_no_route"})
			return
		}
		p = p[i+len("/wc/v3/"):]
	}
	if v, ok := s.Pages[p]; ok {
		send(200, v)
		return
	}
	parts := strings.Split(strings.TrimSuffix(p, ".json"), "/")
	object := parts[0]
	single := strings.TrimSuffix(object, "s")
	wrap := func(m map[string]any) any {
		if s.shopify {
			return map[string]any{single: m}
		}
		return m
	}
	if len(parts) == 1 && r.Method == http.MethodGet {
		list := s.Objects[object]
		if s.shopify {
			if list == nil {
				list = []map[string]any{}
			}
			send(200, map[string]any{object: list})
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		page, per = max(page, 1), max(per, 10)
		w.Header().Set("X-WP-TotalPages", strconv.Itoa((len(list)+per-1)/per))
		from := min((page-1)*per, len(list))
		send(200, append([]map[string]any{}, list[from:min(from+per, len(list))]...))
		return
	}
	if len(parts) != 2 {
		send(404, map[string]any{"code": "rest_no_route"})
		return
	}
	m := s.find(object, parts[1])
	if m == nil {
		send(404, map[string]any{"code": "not_found"})
		return
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		var body map[string]any
		d := json.NewDecoder(r.Body)
		if err := d.Decode(&body); err != nil {
			send(400, map[string]any{"code": "bad"})
			return
		}
		if s.shopify {
			body, _ = body[single].(map[string]any)
		}
		for k, v := range body {
			if k != "id" {
				m[k] = v
			}
		}
		s.Writes = append(s.Writes, object+"/"+parts[1])
	}
	send(200, wrap(m))
}
