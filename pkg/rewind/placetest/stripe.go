// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package placetest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Stripe is a payment account that keeps what is written to it.
type Stripe struct {
	URL, Key string

	mu      sync.Mutex
	n       int
	Objects map[string][]map[string]any // path, newest first
	// Writes are the requests that changed something.
	Writes []string
}

// NewStripe starts an account.
func NewStripe(t *testing.T) *Stripe {
	s := &Stripe{Key: "sk_test_placetest", Objects: map[string][]map[string]any{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

var stripePrefix = map[string]string{"customers": "cus_", "products": "prod_", "prices": "price_", "charges": "ch_", "refunds": "re_", "payment_intents": "pi_", "webhook_endpoints": "we_"}

// Add makes an object and returns its id.
func (s *Stripe) Add(path string, at time.Time, fields map[string]any) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(path, at, fields)["id"].(string)
}

func (s *Stripe) add(path string, at time.Time, fields map[string]any) map[string]any {
	s.n++
	m := map[string]any{"object": strings.TrimSuffix(path, "s"), "livemode": false, "metadata": map[string]any{}}
	for k, v := range fields {
		m[k] = v
	}
	if m["id"] == nil {
		m["id"] = fmt.Sprintf("%splacetest%06d", stripePrefix[path], s.n)
	}
	m["created"] = at.Unix()
	s.Objects[path] = append([]map[string]any{m}, s.Objects[path]...)
	sort.SliceStable(s.Objects[path], func(i, j int) bool {
		return s.Objects[path][i]["created"].(int64) > s.Objects[path][j]["created"].(int64)
	})
	return m
}

// Get finds an object.
func (s *Stripe) Get(path, id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(path, id)
}

func (s *Stripe) get(path, id string) map[string]any {
	for _, m := range s.Objects[path] {
		if m["id"] == id {
			return m
		}
	}
	return nil
}

func stripeFail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "invalid_request_error", "message": msg}})
}

func fromForm(q url.Values, into map[string]any) {
	for k, l := range q {
		v := any(l[0])
		if l[0] == "true" || l[0] == "false" {
			v = l[0] == "true"
		} else if n, err := strconv.ParseInt(l[0], 10, 64); err == nil && (strings.Contains(k, "amount") || strings.HasSuffix(k, "]") && strings.Contains(k, "count")) {
			v = n
		}
		name, rest, sub := strings.Cut(k, "[")
		if !sub {
			if v == "" {
				v = nil
			}
			into[name] = v
			continue
		}
		key := strings.TrimSuffix(rest, "]")
		m, _ := into[name].(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		if v == "" {
			delete(m, key)
		} else {
			m[key] = v
		}
		into[name] = m
	}
}

func (s *Stripe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.Key {
		stripeFail(w, 401, "Invalid API Key provided")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = r.ParseForm()
	path, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	if path == "account" {
		reply(map[string]any{"id": "acct_placetest", "object": "account", "default_currency": "usd", "charges_enabled": true, "payouts_enabled": true,
			"settings": map[string]any{"dashboard": map[string]any{"display_name": "Test shop"}}})
		return
	}
	if r.Method != http.MethodGet {
		s.Writes = append(s.Writes, r.Method+" "+r.URL.Path)
	}
	switch {
	case r.Method == http.MethodGet && id == "":
		q := r.Form
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit == 0 {
			limit = 10
		}
		out, more, skip := []map[string]any{}, false, q.Get("starting_after") != ""
		for _, m := range s.Objects[path] {
			if skip {
				skip = m["id"] != q.Get("starting_after")
				continue
			}
			at := m["created"].(int64)
			if n, err := strconv.ParseInt(q.Get("created[gte]"), 10, 64); err == nil && at < n {
				continue
			}
			if n, err := strconv.ParseInt(q.Get("created[lte]"), 10, 64); err == nil && at > n {
				continue
			}
			if c := q.Get("customer"); c != "" && m["customer"] != c {
				continue
			}
			if len(out) == limit {
				more = true
				break
			}
			out = append(out, m)
		}
		reply(map[string]any{"object": "list", "data": out, "has_more": more})
	case r.Method == http.MethodGet:
		m := s.get(path, id)
		if m == nil {
			stripeFail(w, 404, "No such "+strings.TrimSuffix(path, "s"))
			return
		}
		reply(m)
	case r.Method == http.MethodDelete:
		for i, m := range s.Objects[path] {
			if m["id"] == id {
				s.Objects[path] = append(s.Objects[path][:i:i], s.Objects[path][i+1:]...)
				reply(map[string]any{"id": id, "deleted": true})
				return
			}
		}
		stripeFail(w, 404, "No such object")
	case id == "":
		m := map[string]any{}
		fromForm(r.PostForm, m)
		if m["id"] == nil {
			delete(m, "id")
		}
		reply(s.add(path, time.Now(), m))
	default:
		m := s.get(path, id)
		if m == nil {
			stripeFail(w, 404, "No such object")
			return
		}
		fromForm(r.PostForm, m)
		reply(m)
	}
}
