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
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Store connectors (REC-003): WooCommerce through its REST API and Shopify
// through its Admin REST API. Both implement StoreAPI, so a store recovery
// runs as the resumable, idempotent batch of batch.go, and both can list
// objects so capture can take snapshots.
//
// Money safety (08 B3): connectors refuse to create, change or remove
// refunds. A recovery that would need a refund or a charge produces an
// owner task instead.

// StoreKind names a store platform.
type StoreKind string

const (
	StoreWooCommerce StoreKind = "woocommerce"
	StoreShopify     StoreKind = "shopify"
)

// Label is the customer-facing platform name.
func (k StoreKind) Label() string {
	if t, ok := kindRules[k]; ok {
		return t.label
	}
	return string(k)
}

// ParseStoreKind accepts woocommerce (woo), shopify, wordpress, stripe,
// files or storage.
func ParseStoreKind(s string) (StoreKind, error) {
	if k, ok := parseKind(s); ok {
		return k, nil
	}
	return "", fmt.Errorf("%q is not a supported store (use woocommerce, shopify, wordpress or stripe)", s)
}

// Store objects captured by default.
const (
	ObjectOrders    = "orders"
	ObjectProducts  = "products"
	ObjectCustomers = "customers"
	ObjectRefunds   = "refunds"
	// ObjectVariations are the sizes, colours and so on of a WooCommerce
	// product, each with its own price and stock; ids are
	// "<product id>/<variation id>". Shopify keeps them in the product.
	ObjectVariations = "variations"
)

// StoreObjects are the objects capture records (REC-003).
var StoreObjects = []string{ObjectCustomers, ObjectOrders, ObjectProducts, ObjectVariations, ObjectRefunds}

// HasObject reports whether a platform keeps this kind of object apart.
func (k StoreKind) HasObject(object string) bool { return k.check(object) == nil }

// ErrStoreMoney means a step would create, change or remove a refund.
var ErrStoreMoney = errors.New("Kestiro never creates, changes or removes refunds or payments in a store; a person does that from the task Kestiro creates")

// ErrStoreObject means the object type is not one the connector handles.
var ErrStoreObject = errors.New("unsupported store object (use orders, products, customers or refunds)")

// StoreConnector is a store API that capture can also list.
type StoreConnector interface {
	StoreAPI
	Kind() StoreKind
	// List calls fn for every object of one type. Refund ids are
	// "<order id>/<refund id>".
	List(ctx context.Context, object string, fn func(id string, r Row) error) error
	// Currency is the currency the store sells in; refunds do not name it.
	Currency(ctx context.Context) (string, error)
}

// StoreConfig configures a connector. Credentials are never logged and
// never appear in errors.
type StoreConfig struct {
	Kind StoreKind
	// URL is the shop address: https://shop.example.com for WooCommerce,
	// my-shop.myshopify.com (or a full https URL) for Shopify. Plain http
	// is accepted only for localhost.
	URL string
	// WooCommerce consumer key and secret.
	Key    string
	Secret string
	// Shopify Admin API access token.
	Token string
	// Shopify API version, e.g. 2025-01.
	APIVersion string
	HTTP       *http.Client
	// Now is used for the idempotency look-back window (tests).
	Now func() time.Time
}

// NewStoreConnector builds the connector for cfg.Kind.
func NewStoreConnector(cfg StoreConfig) (StoreConnector, error) {
	switch cfg.Kind {
	case StoreWooCommerce:
		return NewWooCommerce(cfg)
	case StoreShopify:
		return NewShopify(cfg)
	case StoreWordPress:
		return NewWordPress(cfg)
	case StoreStripe:
		return NewStripe(cfg)
	}
	return nil, fmt.Errorf("%q is not a supported store (use woocommerce, shopify, wordpress or stripe)", cfg.Kind)
}

// storeReadOnly fields are set by the store and never sent back.
var storeReadOnly = map[string]bool{
	"id": true, "_links": true, "date_created": true, "date_created_gmt": true,
	"date_modified": true, "date_modified_gmt": true, "created_at": true, "updated_at": true,
	"admin_graphql_api_id": true, "number": true, "order_number": true, "order_key": true,
	"refunds": true, "line_items_count": true, "cart_hash": true, "file_number": true,
}

// storeVolatile fields change on every save, or on every read as
// WooCommerce's related_ids do, which it draws at random; they never count
// as a person's edit.
var storeVolatile = map[string]bool{
	"_links": true, "date_modified": true, "date_modified_gmt": true, "updated_at": true,
	"admin_graphql_api_id": true, "cart_hash": true, "related_ids": true, "version_id": true, "file_number": true,
}

func writable(fields Row) Row {
	out := Row{}
	for k, v := range fields {
		if !storeReadOnly[k] {
			out[k] = v
		}
	}
	return out
}

// storeHTTP is the shared HTTP client of both connectors.
type storeHTTP struct {
	base   *url.URL
	client *http.Client
	auth   func(*http.Request)
	label  string
}

// errStoreNotFound is a 404 from the store.
var errStoreNotFound = errors.New("not found")

// storeError is a non-2xx answer. Body text is cut short and never holds
// request credentials (they travel in headers only).
type storeError struct {
	label  string
	status int
	msg    string
}

// refusal reports an answer that sending the same request again will not
// change. A key without access is not one: it can be replaced.
func refusal(err error) bool {
	var own *refusedErr
	if errors.As(err, &own) || errors.Is(err, errStoreNotFound) {
		return true
	}
	var e *storeError
	if !errors.As(err, &e) {
		return false
	}
	switch e.status {
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusGone,
		http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// refusedErr is a write Kestiro itself does not send, for a reason that
// stays the same.
type refusedErr struct{ msg string }

func (e *refusedErr) Error() string { return e.msg }

func (e *storeError) Error() string {
	switch {
	case e.status == http.StatusUnauthorized || e.status == http.StatusForbidden:
		return fmt.Sprintf("%s refused the request (HTTP %d): check that the API key has the needed access", e.label, e.status)
	case e.status == http.StatusTooManyRequests:
		return fmt.Sprintf("%s asked Kestiro to slow down (HTTP 429); run the command again in a minute", e.label)
	case e.status >= 500:
		return fmt.Sprintf("%s had a server error (HTTP %d); run the command again later", e.label, e.status)
	}
	if e.msg != "" {
		return fmt.Sprintf("%s rejected the request (HTTP %d): %s", e.label, e.status, e.msg)
	}
	return fmt.Sprintf("%s rejected the request (HTTP %d)", e.label, e.status)
}

func parseStoreURL(raw string, label string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("the %s address is missing", label)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%q is not a valid %s address", raw, label)
	}
	host := u.Hostname()
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		local = true
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("the %s address must use https so the API key is not sent in clear text", label)
	}
	u.RawQuery, u.Fragment = "", ""
	return u, nil
}

const maxStoreBody = 32 << 20

func (h *storeHTTP) do(ctx context.Context, method, path string, q url.Values, body any, out any) (http.Header, error) {
	u := *h.base
	u.Path = strings.TrimRight(h.base.Path, "/") + "/" + strings.TrimLeft(path, "/")
	u.RawQuery = q.Encode()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "kestiro-recovery")
	h.auth(req)
	resp, err := h.client.Do(req)
	for try := 1; err == nil && try <= 4 && method == http.MethodGet && resp.StatusCode == http.StatusTooManyRequests; try++ {
		// The store limits requests per second and says when to go on.
		wait := time.Duration(try) * time.Second
		if n, e := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64); e == nil && n > 0 && n <= 30 {
			wait = time.Duration(n * float64(time.Second))
		}
		resp.Body.Close()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		resp, err = h.client.Do(req)
	}
	if err != nil {
		// url.Error repeats the URL, which holds no credentials.
		return nil, fmt.Errorf("%s could not be reached: %w", h.label, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStoreBody))
	if err != nil {
		return nil, fmt.Errorf("read %s answer: %w", h.label, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.Header, errStoreNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.Header, &storeError{label: h.label, status: resp.StatusCode, msg: storeErrorText(raw)}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(out); err != nil {
			return resp.Header, fmt.Errorf("read %s answer: %w", h.label, err)
		}
	}
	return resp.Header, nil
}

// storeErrorText pulls the message out of a WooCommerce or Shopify error.
func storeErrorText(raw []byte) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var msg string
	switch v := m["message"].(type) {
	case string:
		msg = v
	}
	if msg == "" {
		if e, ok := m["errors"]; ok {
			msg = canonical(e)
		}
	}
	// WooCommerce says in the details what is wrong with a field.
	if d, ok := m["data"].(map[string]any); ok {
		if p, ok := d["params"].(map[string]any); ok {
			for _, k := range sortedKeys(p) {
				if s, ok := p[k].(string); ok {
					msg += " (" + s + ")"
				}
			}
		}
	}
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return msg
}

func idString(v any) string {
	switch t := v.(type) {
	case json.Number:
		return t.String()
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func splitRefundID(id string) (order, refund string, err error) {
	o, r, ok := strings.Cut(id, "/")
	if !ok || o == "" || r == "" {
		return "", "", fmt.Errorf("refund id %q must look like <order id>/<refund id>", id)
	}
	return o, r, nil
}

func splitVariationID(id string) (product, variation string, err error) {
	p, v, ok := strings.Cut(id, "/")
	if !ok || p == "" || v == "" {
		return "", "", fmt.Errorf("variation id %q must look like <product id>/<variation id>", id)
	}
	return p, v, nil
}

func checkObject(object string) error {
	switch object {
	case ObjectOrders, ObjectProducts, ObjectCustomers, ObjectRefunds, ObjectVariations:
		return nil
	}
	if knownObject(object) {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrStoreObject, object)
}

// idemLookback is how far back a create looks for a copy it already made
// when it does not know when an earlier attempt was sent.
const idemLookback = 30 * 24 * time.Hour

// maxLookupPages bounds a lookup for an earlier copy. Running out of pages
// is an error, never "not found", because "not found" creates a duplicate.
const maxLookupPages = 1000

// lookupWindow says whether Create must look for a copy made by an earlier
// attempt, and from when.
func lookupWindow(ctx context.Context, now time.Time) (since time.Time, look bool) {
	a, ok := createAttemptFrom(ctx)
	switch {
	case ok && a.first:
		return time.Time{}, false // the journal proves nothing was sent before
	case ok && !a.since.IsZero():
		return a.since.Add(-createLookupMargin), true
	}
	return now.Add(-idemLookback), true
}

// ---------------------------------------------------------------- WooCommerce

// WooCommerce talks to the WooCommerce REST API v3.
type WooCommerce struct {
	h   *storeHTTP
	now func() time.Time
}

// wooIdemMeta is a hidden order, product or customer meta key (leading
// underscore) holding the recovery step that created the object.
const wooIdemMeta = "_kestiro_recovery_step"

// NewWooCommerce builds a WooCommerce connector.
func NewWooCommerce(cfg StoreConfig) (*WooCommerce, error) {
	u, err := parseStoreURL(cfg.URL, "WooCommerce")
	if err != nil {
		return nil, err
	}
	if cfg.Key == "" || cfg.Secret == "" {
		return nil, errors.New("WooCommerce needs a consumer key and secret (WooCommerce > Settings > Advanced > REST API)")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/wp-json/wc/v3/"
	c := cfg.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	key, secret := cfg.Key, cfg.Secret
	return &WooCommerce{now: now, h: &storeHTTP{base: u, client: c, label: "WooCommerce",
		auth: func(r *http.Request) { r.SetBasicAuth(key, secret) }}}, nil
}

// Kind is woocommerce.
func (w *WooCommerce) Kind() StoreKind { return StoreWooCommerce }

func (w *WooCommerce) path(object, id string) (string, error) {
	if err := StoreWooCommerce.check(object); err != nil {
		return "", err
	}
	if object == ObjectRefunds {
		o, r, err := splitRefundID(id)
		if err != nil {
			return "", err
		}
		return "orders/" + url.PathEscape(o) + "/refunds/" + url.PathEscape(r), nil
	}
	if object == ObjectVariations {
		p, v, err := splitVariationID(id)
		if err != nil {
			return "", err
		}
		return "products/" + url.PathEscape(p) + "/variations/" + url.PathEscape(v), nil
	}
	if id == "" {
		return object, nil
	}
	return object + "/" + url.PathEscape(id), nil
}

// Get reads one object. Orders and products in the bin count as gone.
func (w *WooCommerce) Get(ctx context.Context, object, id string) (Row, bool, error) {
	p, err := w.path(object, id)
	if err != nil {
		return nil, false, err
	}
	var r Row
	if _, err := w.h.do(ctx, http.MethodGet, p, nil, nil, &r); err != nil {
		if errors.Is(err, errStoreNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if s, _ := r["status"].(string); s == "trash" {
		return nil, false, nil
	}
	return withoutNoise(r), true, nil
}

// storeNoise are extra fields WooCommerce and WordPress keep for
// themselves: when a customer was last seen, who has an object open, and
// what the bin remembers.
var storeNoise = map[string]bool{"wc_last_active": true, "_edit_lock": true, "_edit_last": true, "_wp_trash_meta_status": true,
	"_wp_trash_meta_time": true, "_wp_trash_meta_comments_status": true, "_wp_desired_post_slug": true}

// withoutNoise leaves out what changes without anybody changing the
// object: storeNoise, and the related products, which WooCommerce draws at
// random for every answer. With them, no two reads of an unchanged object
// would be the same, and a plan a person approved would never match again.
func withoutNoise(r Row) Row {
	_, drawn := r["related_ids"]
	meta, _ := r["meta_data"].([]any)
	noisy := func(e any) bool {
		m, _ := e.(map[string]any)
		k, _ := m["key"].(string)
		return storeNoise[k]
	}
	if !drawn && !slices.ContainsFunc(meta, noisy) {
		return r
	}
	out := r.Clone()
	delete(out, "related_ids")
	if meta != nil {
		out["meta_data"] = slices.DeleteFunc(slices.Clone(meta), noisy)
	}
	return out
}

// Put writes fields to an existing object.
func (w *WooCommerce) Put(ctx context.Context, object, id string, fields Row, idemKey string) error {
	if object == ObjectRefunds {
		return ErrStoreMoney
	}
	p, err := w.path(object, id)
	if err != nil {
		return err
	}
	body := writable(fields)
	if object == ObjectOrders {
		if body, err = w.orderLines(ctx, id, body); err != nil {
			return err
		}
	}
	body = wooAddresses(object, body)
	// A PUT with the same fields is idempotent by nature.
	_, err = w.h.do(ctx, http.MethodPut, p, nil, body, nil)
	return err
}

// Create makes a new object. The step's idempotency key is kept in a
// hidden meta field; a create that was sent before but never confirmed is
// found by that key instead of being made twice.
func (w *WooCommerce) Create(ctx context.Context, object string, fields Row, idemKey string) (string, error) {
	if object == ObjectRefunds {
		return "", ErrStoreMoney
	}
	if err := StoreWooCommerce.check(object); err != nil {
		return "", err
	}
	list, prefix := object, ""
	if object == ObjectVariations {
		product, _, err := splitVariationID(idString(fields["id"]))
		if err != nil {
			return "", err
		}
		list, prefix = "products/"+url.PathEscape(product)+"/variations", product+"/"
	}
	if idemKey != "" {
		if since, look := lookupWindow(ctx, w.now()); look {
			id, err := w.findByIdem(ctx, list, idemKey, since, fields)
			if id != "" {
				id = prefix + id
			}
			if err != nil || id != "" {
				return id, err
			}
		}
	}
	// An order or product removed to the bin is put back with its own
	// number instead of being copied.
	if old := idString(fields["id"]); old != "" && (object == ObjectOrders || object == ObjectProducts) {
		p, _ := w.path(object, old)
		var r Row
		_, err := w.h.do(ctx, http.MethodGet, p, nil, nil, &r)
		if err == nil {
			s, _ := r["status"].(string)
			if s != "trash" {
				// Already back: an earlier attempt restored it but its
				// answer was lost, or someone restored it meanwhile.
				// Making a copy would duplicate it.
				return old, nil
			}
			// Only what the bin changed is sent: an order's lines are still
			// there, and WooCommerce refuses them as it sent them.
			restore := Row{"status": "draft"}
			for f, v := range writable(fields) {
				if !storeSame(r[f], v) {
					restore[f] = v
				}
			}
			if object == ObjectOrders {
				restore = linesFrom(r, restore)
			}
			restore = wooAddresses(object, restore)
			if _, err := w.h.do(ctx, http.MethodPut, p, nil, restore, nil); err != nil {
				return "", err
			}
			return old, nil
		} else if !errors.Is(err, errStoreNotFound) {
			return "", err
		}
	}
	body := wooAddresses(object, writable(fields))
	if object == ObjectOrders {
		body = linesFrom(nil, body)
		if err := w.dropLost(ctx, body); err != nil {
			return "", err
		}
	}
	var meta []any
	if m, ok := body["meta_data"].([]any); ok {
		for _, e := range m {
			if em, ok := e.(map[string]any); ok {
				c := map[string]any{}
				for k, v := range em {
					if k != "id" {
						c[k] = v
					}
				}
				if c["key"] == wooIdemMeta {
					continue
				}
				meta = append(meta, c)
			}
		}
	}
	if idemKey != "" {
		meta = append(meta, map[string]any{"key": wooIdemMeta, "value": idemKey})
	}
	if meta != nil {
		body["meta_data"] = meta
	}
	var r Row
	if _, err := w.h.do(ctx, http.MethodPost, list, nil, body, &r); err != nil {
		return "", err
	}
	id := idString(r["id"])
	if id == "" {
		return "", errors.New("WooCommerce did not return the new object's id")
	}
	return prefix + id, nil
}

// findByIdem looks for an object an earlier attempt of the same create
// made, created since since. It reads every page: a busy store can have
// many newer objects in front of it, and missing it would duplicate it.
func (w *WooCommerce) findByIdem(ctx context.Context, object, key string, since time.Time, fields Row) (string, error) {
	base := url.Values{"per_page": {"100"}, "orderby": {"id"}, "order": {"desc"}}
	switch object {
	case ObjectCustomers:
		base.Set("role", "all")
		// Customers have no date filter, but an email is unique per shop.
		if e, _ := fields["email"].(string); strings.TrimSpace(e) != "" {
			base.Set("email", strings.TrimSpace(e))
		}
	default:
		base.Set("after", since.UTC().Format("2006-01-02T15:04:05"))
		base.Set("dates_are_gmt", "true")
		base.Set("status", "any")
	}
	for page := 1; page <= maxLookupPages; page++ {
		q := url.Values{}
		for k, v := range base {
			q[k] = v
		}
		q.Set("page", strconv.Itoa(page))
		var list []Row
		hdr, err := w.h.do(ctx, http.MethodGet, object, q, nil, &list)
		if err != nil {
			return "", err
		}
		for _, r := range list {
			if s, _ := r["status"].(string); s == "trash" {
				continue
			}
			if m, ok := r["meta_data"].([]any); ok {
				for _, e := range m {
					if em, ok := e.(map[string]any); ok && em["key"] == wooIdemMeta && idString(em["value"]) == key {
						return idString(r["id"]), nil
					}
				}
			}
		}
		total, _ := strconv.Atoi(hdr.Get("X-WP-TotalPages"))
		if len(list) == 0 || (total > 0 && page >= total) || (total == 0 && len(list) < 100) {
			return "", nil
		}
	}
	return "", fmt.Errorf("WooCommerce: could not finish checking whether %s were already created by an earlier attempt; nothing was created, run the command again", object)
}

// Delete removes an object. Orders and products go to the bin, where the
// shop owner can still restore them; customers have no bin.
func (w *WooCommerce) Delete(ctx context.Context, object, id string, idemKey string) error {
	if object == ObjectRefunds {
		return ErrStoreMoney
	}
	p, err := w.path(object, id)
	if err != nil {
		return err
	}
	q := url.Values{}
	how := removalFrom(ctx)
	if object == ObjectCustomers || object == ObjectVariations || how == removeOwnCopy {
		q.Set("force", "true")
	} else if object == ObjectProducts && how == removeAgents {
		// A product in the bin keeps its SKU and GTIN, and WooCommerce then
		// refuses to put back the product they belong to.
		var r Row
		if _, err := w.h.do(ctx, http.MethodGet, p, nil, nil, &r); err != nil && !errors.Is(err, errStoreNotFound) {
			return err
		}
		free := Row{}
		for _, f := range []string{"sku", "global_unique_id"} {
			if s, _ := r[f].(string); s != "" {
				free[f] = ""
			}
		}
		if len(free) > 0 {
			if _, err := w.h.do(ctx, http.MethodPut, p, nil, free, nil); err != nil {
				return err
			}
		}
	}
	if _, err := w.h.do(ctx, http.MethodDelete, p, q, nil, nil); err != nil && !errors.Is(err, errStoreNotFound) {
		return err
	}
	return nil
}

// Currency is the currency the store sells in.
func (w *WooCommerce) Currency(ctx context.Context) (string, error) {
	var out struct {
		Code string `json:"code"`
	}
	if _, err := w.h.do(ctx, http.MethodGet, "data/currencies/current", nil, nil, &out); err != nil {
		return "", err
	}
	return currencyCode(out.Code)
}

// ReadOnly reports whether the store says that the API key may not change
// anything. An empty batch asks that without changing the store.
func (w *WooCommerce) ReadOnly(ctx context.Context) bool {
	_, err := w.h.do(ctx, http.MethodPost, "products/batch", nil, Row{}, nil)
	var e *storeError
	return errors.As(err, &e) && (e.status == http.StatusUnauthorized || e.status == http.StatusForbidden)
}

// currencyCode accepts only an ISO 4217 style code from a store's answer.
func currencyCode(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 3 || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return "", errors.New("the store did not name its currency")
	}
	return s, nil
}

// List calls fn for every object of one type.
func (w *WooCommerce) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	if err := StoreWooCommerce.check(object); err != nil {
		return err
	}
	if object == ObjectRefunds {
		return w.List(ctx, ObjectOrders, func(oid string, o Row) error {
			refs, _ := o["refunds"].([]any)
			if len(refs) == 0 {
				return nil
			}
			var list []Row
			if _, err := w.h.do(ctx, http.MethodGet, "orders/"+url.PathEscape(oid)+"/refunds", url.Values{"per_page": {"100"}}, nil, &list); err != nil {
				return err
			}
			for _, r := range list {
				if err := fn(oid+"/"+idString(r["id"]), r); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if object == ObjectVariations {
		return w.List(ctx, ObjectProducts, func(pid string, p Row) error {
			if vs, _ := p["variations"].([]any); len(vs) == 0 {
				return nil
			}
			return w.list(ctx, "products/"+url.PathEscape(pid)+"/variations", object, func(id string, r Row) error { return fn(pid+"/"+id, r) })
		})
	}
	return w.list(ctx, object, object, fn)
}

func (w *WooCommerce) list(ctx context.Context, path, object string, fn func(id string, r Row) error) error {
	for page := 1; ; page++ {
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}, "orderby": {"id"}, "order": {"asc"}}
		if object != ObjectCustomers {
			q.Set("status", "any")
		}
		if object == ObjectCustomers {
			q.Set("role", "all")
		}
		var list []Row
		hdr, err := w.h.do(ctx, http.MethodGet, path, q, nil, &list)
		if err != nil {
			return err
		}
		for _, r := range list {
			if s, _ := r["status"].(string); s == "trash" {
				continue
			}
			if err := fn(idString(r["id"]), withoutNoise(r)); err != nil {
				return err
			}
		}
		total, _ := strconv.Atoi(hdr.Get("X-WP-TotalPages"))
		if len(list) == 0 || (total > 0 && page >= total) || (total == 0 && len(list) < 100) {
			return nil
		}
	}
}

// ---------------------------------------------------------------- Shopify

// Shopify talks to the Shopify Admin REST API.
type Shopify struct {
	h   *storeHTTP
	now func() time.Time
}

// shopifyIdemTag marks objects a recovery created; the tag holds a short
// hash of the step's idempotency key.
const shopifyIdemTag = "kestiro-recovery-"

// DefaultShopifyAPIVersion is used when StoreConfig.APIVersion is empty.
const DefaultShopifyAPIVersion = "2025-01"

// NewShopify builds a Shopify connector.
func NewShopify(cfg StoreConfig) (*Shopify, error) {
	u, err := parseStoreURL(cfg.URL, "Shopify")
	if err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		return nil, errors.New("Shopify needs an Admin API access token from a custom app with read access (and write access to apply recoveries)")
	}
	v := cfg.APIVersion
	if v == "" {
		v = DefaultShopifyAPIVersion
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/admin/api/" + url.PathEscape(v) + "/"
	c := cfg.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	tok := cfg.Token
	return &Shopify{now: now, h: &storeHTTP{base: u, client: c, label: "Shopify",
		auth: func(r *http.Request) { r.Header.Set("X-Shopify-Access-Token", tok) }}}, nil
}

// Kind is shopify.
func (s *Shopify) Kind() StoreKind { return StoreShopify }

// StoreAccess says what an access token may not do that Recovery needs. The
// names are Shopify's own access scopes.
type StoreAccess struct {
	MissingRead  []string `json:"missing_read,omitempty"`
	MissingWrite []string `json:"missing_write,omitempty"`
	// RecentOrdersOnly: Shopify shows the token the orders of the last 60
	// days, and hides older ones without an error.
	RecentOrdersOnly bool `json:"recent_orders_only,omitempty"`
}

// Access asks Shopify which access scopes the token has.
func (s *Shopify) Access(ctx context.Context) (StoreAccess, error) {
	h, base := *s.h, *s.h.base
	at := strings.LastIndex(strings.TrimRight(base.Path, "/"), "/api/")
	base.Path = base.Path[:at] + "/"
	h.base = &base
	var out struct {
		Scopes []struct {
			Handle string `json:"handle"`
		} `json:"access_scopes"`
	}
	if _, err := h.do(ctx, http.MethodGet, "oauth/access_scopes.json", nil, nil, &out); err != nil {
		return StoreAccess{}, err
	}
	if len(out.Scopes) == 0 {
		return StoreAccess{}, errors.New("Shopify did not say what the access token may do")
	}
	has := map[string]bool{}
	for _, x := range out.Scopes {
		has[x.Handle] = true
		if what, ok := strings.CutPrefix(x.Handle, "write_"); ok {
			has["read_"+what] = true // Shopify's rule
		}
	}
	var a StoreAccess
	for _, what := range []string{"orders", "products", "customers", "inventory"} {
		// Stock is only read to put it back.
		if !has["read_"+what] && what != "inventory" {
			a.MissingRead = append(a.MissingRead, "read_"+what)
		}
		if !has["write_"+what] {
			a.MissingWrite = append(a.MissingWrite, "write_"+what)
		}
	}
	a.RecentOrdersOnly = !has["read_all_orders"]
	return a, nil
}

func singular(object string) string {
	switch object {
	case ObjectOrders:
		return "order"
	case ObjectProducts:
		return "product"
	case ObjectCustomers:
		return "customer"
	case ObjectRefunds:
		return "refund"
	}
	return strings.TrimSuffix(object, "s")
}

func (s *Shopify) path(object, id string) (string, error) {
	if err := StoreShopify.check(object); err != nil {
		return "", err
	}
	if object == ObjectVariations {
		return "", fmt.Errorf("%w: Shopify keeps variants in the product", ErrStoreObject)
	}
	if object == ObjectRefunds {
		o, r, err := splitRefundID(id)
		if err != nil {
			return "", err
		}
		return "orders/" + url.PathEscape(o) + "/refunds/" + url.PathEscape(r) + ".json", nil
	}
	if id == "" {
		return object + ".json", nil
	}
	return object + "/" + url.PathEscape(id) + ".json", nil
}

// Get reads one object.
func (s *Shopify) Get(ctx context.Context, object, id string) (Row, bool, error) {
	p, err := s.path(object, id)
	if err != nil {
		return nil, false, err
	}
	var env map[string]Row
	if _, err := s.h.do(ctx, http.MethodGet, p, nil, nil, &env); err != nil {
		if errors.Is(err, errStoreNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	r := env[singular(object)]
	if r == nil {
		return nil, false, nil
	}
	return r, true, nil
}

// Currency is the currency the store sells in.
func (s *Shopify) Currency(ctx context.Context) (string, error) {
	var out struct {
		Shop struct {
			Currency string `json:"currency"`
		} `json:"shop"`
	}
	if _, err := s.h.do(ctx, http.MethodGet, "shop.json", nil, nil, &out); err != nil {
		return "", err
	}
	return currencyCode(out.Shop.Currency)
}

// Put writes fields to an existing object.
func (s *Shopify) Put(ctx context.Context, object, id string, fields Row, idemKey string) error {
	if object == ObjectRefunds {
		return ErrStoreMoney
	}
	p, err := s.path(object, id)
	if err != nil {
		return err
	}
	body := writable(fields)
	body["id"] = jsonID(id)
	variants := rowsOf(body["variants"])
	if len(variants) > 0 {
		body["variants"] = shopifyVariants(variants)
	}
	if _, err = s.h.do(ctx, http.MethodPut, p, nil, map[string]any{singular(object): body}, nil); err != nil || object != ObjectProducts || len(variants) == 0 {
		return err
	}
	return s.setStock(ctx, id, variants)
}

func jsonID(id string) any {
	if _, err := strconv.ParseInt(id, 10, 64); err == nil {
		return json.Number(id)
	}
	return id
}

func shopifyTag(idemKey string) string {
	h := sha256.Sum256([]byte(idemKey))
	return shopifyIdemTag + fmt.Sprintf("%x", h[:6])
}

func hasTag(tags any, tag string) bool {
	s, _ := tags.(string)
	for _, t := range strings.Split(s, ",") {
		if strings.TrimSpace(t) == tag {
			return true
		}
	}
	return false
}

// Create makes a new object, tagged with the step's idempotency key so a
// create that was sent but never confirmed is found instead of repeated.
func (s *Shopify) Create(ctx context.Context, object string, fields Row, idemKey string) (string, error) {
	if object == ObjectRefunds {
		return "", ErrStoreMoney
	}
	if err := StoreShopify.check(object); err != nil {
		return "", err
	}
	tag := ""
	if idemKey != "" {
		tag = shopifyTag(idemKey)
		if since, look := lookupWindow(ctx, s.now()); look {
			id, err := s.findByTag(ctx, object, tag, since)
			if err != nil || id != "" {
				return id, err
			}
		}
	}
	body := writable(fields)
	if tag != "" {
		var tags []string
		if t, _ := body["tags"].(string); strings.TrimSpace(t) != "" {
			for _, p := range strings.Split(t, ",") {
				if p = strings.TrimSpace(p); p != "" && !strings.HasPrefix(p, shopifyIdemTag) {
					tags = append(tags, p)
				}
			}
		}
		body["tags"] = strings.Join(append(tags, tag), ", ")
	}
	p, _ := s.path(object, "")
	var env map[string]Row
	if _, err := s.h.do(ctx, http.MethodPost, p, nil, map[string]any{singular(object): body}, &env); err != nil {
		return "", err
	}
	id := idString(env[singular(object)]["id"])
	if id == "" {
		return "", errors.New("Shopify did not return the new object's id")
	}
	return id, nil
}

func (s *Shopify) findByTag(ctx context.Context, object, tag string, since time.Time) (string, error) {
	q := url.Values{"limit": {"250"}, "fields": {"id,tags"},
		"created_at_min": {since.UTC().Format(time.RFC3339)}}
	if object == ObjectOrders {
		q.Set("status", "any")
	}
	found := ""
	err := s.pages(ctx, object, q, func(r Row) error {
		if hasTag(r["tags"], tag) {
			found = idString(r["id"])
			return errStopList
		}
		return nil
	})
	if errors.Is(err, errStopList) {
		err = nil
	}
	return found, err
}

var errStopList = errors.New("stop")

// Delete removes an object.
func (s *Shopify) Delete(ctx context.Context, object, id string, idemKey string) error {
	if object == ObjectRefunds {
		return ErrStoreMoney
	}
	p, err := s.path(object, id)
	if err != nil {
		return err
	}
	if _, err := s.h.do(ctx, http.MethodDelete, p, nil, nil, nil); err != nil && !errors.Is(err, errStoreNotFound) {
		return err
	}
	return nil
}

// pages walks a list with Shopify's cursor (Link header) pagination.
func (s *Shopify) pages(ctx context.Context, object string, q url.Values, fn func(Row) error) error {
	p, _ := s.path(object, "")
	plural := object
	for {
		var env map[string][]Row
		hdr, err := s.h.do(ctx, http.MethodGet, p, q, nil, &env)
		if err != nil {
			return err
		}
		for _, r := range env[plural] {
			if err := fn(r); err != nil {
				return err
			}
		}
		next := nextPageInfo(hdr.Get("Link"))
		if next == "" {
			return nil
		}
		// With page_info only limit (and fields) may be sent.
		nq := url.Values{"page_info": {next}}
		if l := q.Get("limit"); l != "" {
			nq.Set("limit", l)
		}
		if f := q.Get("fields"); f != "" {
			nq.Set("fields", f)
		}
		q = nq
	}
}

// nextPageInfo reads page_info from a Link header's rel="next" part.
func nextPageInfo(link string) string {
	for _, part := range strings.Split(link, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		a, b := strings.Index(part, "<"), strings.Index(part, ">")
		if a < 0 || b <= a {
			continue
		}
		u, err := url.Parse(part[a+1 : b])
		if err != nil {
			continue
		}
		return u.Query().Get("page_info")
	}
	return ""
}

// List calls fn for every object of one type.
func (s *Shopify) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	if object == ObjectVariations {
		return nil // part of the product
	}
	if err := StoreShopify.check(object); err != nil {
		return err
	}
	if object == ObjectRefunds {
		return s.List(ctx, ObjectOrders, func(oid string, o Row) error {
			refs, _ := o["refunds"].([]any)
			for _, e := range refs {
				r, ok := e.(map[string]any)
				if !ok {
					continue
				}
				if err := fn(oid+"/"+idString(r["id"]), Row(r)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	q := url.Values{"limit": {"250"}}
	if object == ObjectOrders {
		q.Set("status", "any")
	}
	return s.pages(ctx, object, q, func(r Row) error { return fn(idString(r["id"]), r) })
}

// ---------------------------------------------------------------- webhooks

// ErrWebhookSignature means a webhook's signature did not match.
var ErrWebhookSignature = errors.New("the webhook signature does not match the shared secret")

// VerifyStoreWebhook checks a webhook's HMAC-SHA256 signature: the
// X-WC-Webhook-Signature header (WooCommerce) or X-Shopify-Hmac-Sha256
// (Shopify), both base64 of HMAC-SHA256(body, secret).
func VerifyStoreWebhook(kind StoreKind, secret, body []byte, h http.Header) error {
	if len(secret) == 0 {
		return errors.New("no webhook secret is set for this store")
	}
	var sig string
	switch kind {
	case StoreWooCommerce:
		sig = h.Get("X-WC-Webhook-Signature")
	case StoreShopify:
		sig = h.Get("X-Shopify-Hmac-Sha256")
	case StoreStripe:
		return verifyStripeWebhook(secret, body, h.Get("Stripe-Signature"), time.Now())
	default:
		return fmt.Errorf("%q is not a supported store", kind)
	}
	got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(got) == 0 {
		return ErrWebhookSignature
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	if !hmac.Equal(got, m.Sum(nil)) {
		return ErrWebhookSignature
	}
	return nil
}

// WebhookEvent is a parsed store webhook.
type WebhookEvent struct {
	Object  string
	ID      string
	Row     Row
	Deleted bool
	// Ignored is true for topics capture does not record (pings, carts).
	Ignored bool
	// Privacy is a Shopify privacy topic: customers/redact, shop/redact or
	// customers/data_request. customers/redact and shop/redact erase sealed
	// history; data_request is accepted and not recorded.
	Privacy    string
	CustomerID string
	OrderIDs   []string

	partial bool // the payload has another form than the object itself
}

// ParseStoreWebhook reads the topic header and payload of a webhook whose
// signature was already verified.
func ParseStoreWebhook(kind StoreKind, h http.Header, body []byte) (WebhookEvent, error) {
	var topic string
	switch kind {
	case StoreStripe:
		return parseStripeWebhook(body)
	case StoreWooCommerce:
		topic = h.Get("X-WC-Webhook-Topic") // e.g. order.updated
	case StoreShopify:
		topic = h.Get("X-Shopify-Topic") // e.g. orders/updated
	default:
		return WebhookEvent{}, fmt.Errorf("%q is not a supported store", kind)
	}
	if topic == "" {
		// WooCommerce sends a ping with only a webhook_id when a hook is saved.
		return WebhookEvent{Ignored: true}, nil
	}
	sep := "."
	if kind == StoreShopify {
		sep = "/"
	}
	res, action, ok := strings.Cut(strings.ToLower(topic), sep)
	if !ok {
		return WebhookEvent{Ignored: true}, nil
	}
	switch action {
	case "redact", "data_request":
		return parsePrivacyWebhook(kind, res, action, body)
	}
	object := ""
	switch strings.TrimSuffix(res, "s") {
	case "order":
		object = ObjectOrders
	case "product":
		object = ObjectProducts
	case "customer":
		object = ObjectCustomers
	case "refund":
		object = ObjectRefunds
	default:
		return WebhookEvent{Ignored: true}, nil
	}
	row, err := decodeRow(body)
	if err != nil {
		return WebhookEvent{}, err
	}
	if row == nil {
		return WebhookEvent{}, errors.New("the webhook has no body")
	}
	ev := WebhookEvent{Object: object, Row: row, ID: idString(row["id"])}
	if object == ObjectProducts && kind == StoreWooCommerce && row["type"] == "variation" {
		// WooCommerce sends variations as products that name their parent.
		parent := idString(row["parent_id"])
		if parent == "" || ev.ID == "" {
			return WebhookEvent{Ignored: true}, nil // the next snapshot reads it
		}
		ev.Object, ev.ID, ev.partial = ObjectVariations, parent+"/"+ev.ID, true
	}
	if object == ObjectRefunds {
		oid := idString(row["order_id"])
		if oid == "" || ev.ID == "" {
			return WebhookEvent{}, errors.New("the refund webhook has no order id")
		}
		ev.ID = oid + "/" + ev.ID
	}
	if ev.ID == "" {
		return WebhookEvent{}, errors.New("the webhook payload has no id")
	}
	switch action {
	case "deleted", "delete":
		ev.Deleted, ev.Row = true, nil
	case "restored":
	}
	return ev, nil
}

func parsePrivacyWebhook(kind StoreKind, res, action string, body []byte) (WebhookEvent, error) {
	topic := res + "/" + action
	if kind != StoreShopify {
		return WebhookEvent{Ignored: true}, nil
	}
	ev := WebhookEvent{Privacy: topic}
	if action == "data_request" {
		ev.Ignored = true
		return ev, nil
	}
	row, err := decodeRow(body)
	if err != nil {
		return WebhookEvent{}, err
	}
	if row == nil {
		return WebhookEvent{}, errors.New("the webhook has no body")
	}
	if res == "shop" {
		return ev, nil
	}
	if cust, ok := row["customer"].(map[string]any); ok {
		ev.CustomerID = idString(cust["id"])
	}
	if ev.CustomerID == "" {
		ev.CustomerID = idString(row["customer_id"])
	}
	if ids, ok := row["orders_to_redact"].([]any); ok {
		for _, id := range ids {
			if s := idString(id); s != "" {
				ev.OrderIDs = append(ev.OrderIDs, s)
			}
		}
	}
	if ev.CustomerID == "" && res == "customers" {
		return WebhookEvent{}, errors.New("the customer redact has no customer id")
	}
	return ev, nil
}

// sortedKeys returns m's keys in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
