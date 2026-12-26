// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Stripe talks to a Stripe account. Customers, products and prices can be
// put back. Payments and refunds are only read: Kestiro never moves money.
type Stripe struct {
	h *storeHTTP
}

// StripeAddress is where Stripe answers.
const StripeAddress = "https://api.stripe.com"

// stripeVersion pins the form of the answers.
const stripeVersion = "2024-06-20"

// NewStripe builds the connector. Key is a secret or restricted key; a
// restricted key that can only read is enough for everything but undoing.
func NewStripe(cfg StoreConfig) (*Stripe, error) {
	if cfg.URL == "" {
		cfg.URL = StripeAddress
	}
	u, err := parseStoreURL(cfg.URL, StoreStripe.Label())
	if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(cfg.Key)
	if key == "" {
		key = strings.TrimSpace(cfg.Token)
	}
	switch {
	case key == "":
		return nil, errors.New("Stripe needs a secret or restricted key")
	case strings.HasPrefix(key, "pk_"):
		return nil, errors.New("this is Stripe's publishable key; Kestiro needs a restricted or secret key")
	}
	v := cfg.APIVersion
	if v == "" {
		v = stripeVersion
	}
	c := cfg.HTTP
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	return &Stripe{h: &storeHTTP{base: u, client: c, label: StoreStripe.Label(), auth: func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Stripe-Version", v)
	}}}, nil
}

// StripeTestKey reports whether a key belongs to Stripe's test mode.
func StripeTestKey(key string) bool {
	return strings.HasPrefix(key, "sk_test_") || strings.HasPrefix(key, "rk_test_")
}

// Kind is stripe.
func (s *Stripe) Kind() StoreKind { return StoreStripe }

// Currency is the account's own currency.
func (s *Stripe) Currency(ctx context.Context) (string, error) {
	var a struct {
		Currency string `json:"default_currency"`
	}
	if err := s.Read(ctx, "account", nil, &a); err != nil {
		return "", err
	}
	return strings.ToUpper(a.Currency), nil
}

// Read reads any path of Stripe's API, for the inventory and the comparison
// of payments.
func (s *Stripe) Read(ctx context.Context, path string, q url.Values, out any) error {
	_, err := s.h.do(ctx, http.MethodGet, "/v1/"+strings.TrimPrefix(path, "/"), q, nil, out)
	return err
}

// Each calls fn for every object of a list, newest first.
func (s *Stripe) Each(ctx context.Context, path string, q url.Values, fn func(map[string]any) error) error {
	p := url.Values{}
	for k, v := range q {
		p[k] = v
	}
	p.Set("limit", "100")
	last := ""
	for {
		var out struct {
			Data []map[string]any `json:"data"`
			More bool             `json:"has_more"`
		}
		if err := s.Read(ctx, path, p, &out); err != nil {
			return err
		}
		for _, m := range out.Data {
			if err := fn(m); err != nil {
				return err
			}
		}
		if !out.More || len(out.Data) == 0 {
			return nil
		}
		next := idString(out.Data[len(out.Data)-1]["id"])
		if next == "" || next == last {
			return errors.New("Stripe gave the same page of a list twice")
		}
		last = next
		p.Set("starting_after", next)
	}
}

// stripeFields are what is recorded of each object. Those that Stripe lets
// nobody write are in stripeFixed.
var stripeFields = map[string][]string{
	ObjectCustomers: {"name", "email", "phone", "description", "address", "shipping", "metadata", "tax_exempt", "preferred_locales"},
	ObjectProducts:  {"name", "active", "description", "metadata", "images", "tax_code", "shippable", "statement_descriptor", "unit_label", "url", "default_price"},
	ObjectPrices:    {"active", "nickname", "metadata", "lookup_key", "product", "currency", "unit_amount", "type", "recurring", "billing_scheme", "tax_behavior"},
	ObjectCharges: {"amount", "amount_refunded", "currency", "status", "paid", "refunded", "captured", "disputed", "customer", "payment_intent", "invoice", "description",
		"metadata", "receipt_email", "failure_code"},
	ObjectRefunds: {"amount", "currency", "charge", "payment_intent", "status", "reason", "metadata"},
}

var stripeFixed = map[string]map[string]bool{
	ObjectPrices: {"product": true, "currency": true, "unit_amount": true, "type": true, "recurring": true, "billing_scheme": true, "tax_behavior": true},
}

// stripeStays are fields that Stripe does not let anyone make empty again.
var stripeStays = map[string]bool{"preferred_locales": true, "shippable": true, "statement_descriptor": true, "lookup_key": true, "default_price": true, "tax_exempt": true, "active": true}

func stripeRow(object string, m map[string]any) Row {
	r := Row{}
	for _, k := range stripeFields[object] {
		if v, ok := m[k]; ok {
			if x, is := v.(map[string]any); is && k != "metadata" && k != "address" && k != "shipping" && k != "recurring" {
				v = x["id"] // sent whole instead of by its number
			}
			r[k] = v
		}
	}
	if n, err := strconv.ParseInt(idString(m["created"]), 10, 64); err == nil {
		r["created_at"] = time.Unix(n, 0).UTC().Format(time.RFC3339)
	}
	return r
}

func (s *Stripe) path(object, id string) (string, error) {
	if err := StoreStripe.check(object); err != nil {
		return "", err
	}
	if strings.ContainsAny(id, "/?#% ") {
		return "", fmt.Errorf("%q is not a Stripe %s", id, singular(object))
	}
	return strings.TrimSuffix(object+"/"+id, "/"), nil
}

// Get reads one object.
func (s *Stripe) Get(ctx context.Context, object, id string) (Row, bool, error) {
	p, err := s.path(object, id)
	if err != nil {
		return nil, false, err
	}
	var m map[string]any
	if err := s.Read(ctx, p, nil, &m); err != nil {
		if errors.Is(err, errStoreNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if m["deleted"] == true {
		return nil, false, nil
	}
	return stripeRow(object, m), true, nil
}

// List calls fn for every object.
func (s *Stripe) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	p, err := s.path(object, "")
	if err != nil {
		return err
	}
	return s.Each(ctx, p, nil, func(m map[string]any) error { return fn(idString(m["id"]), stripeRow(object, m)) })
}

// form writes fields as Stripe takes them: metadata[order]=12.
func form(q url.Values, key string, v any) {
	switch t := v.(type) {
	case nil:
		q.Set(key, "") // clears the field
	case map[string]any:
		for k, x := range t {
			form(q, key+"["+k+"]", x)
		}
	case Row:
		form(q, key, map[string]any(t))
	case []any:
		if len(t) == 0 {
			q.Set(key, "")
		}
		for i, x := range t {
			form(q, fmt.Sprintf("%s[%d]", key, i), x)
		}
	case bool:
		q.Set(key, strconv.FormatBool(t))
	default:
		q.Set(key, idString(t))
	}
}

func (s *Stripe) write(ctx context.Context, path string, fields Row, idem string, out any) error {
	q := url.Values{}
	for k, v := range fields {
		form(q, k, v)
	}
	u := *s.h.base
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(q.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "kestiro-recovery")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	s.h.auth(req)
	resp, err := s.h.client.Do(req)
	if err != nil {
		return fmt.Errorf("Stripe could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStoreBody))
	if err != nil {
		return fmt.Errorf("read Stripe answer: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errStoreNotFound
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return &storeError{label: s.h.label, status: resp.StatusCode, msg: stripeErrorText(raw)}
	case out == nil:
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("read Stripe answer: %w", err)
	}
	return nil
}

func stripeErrorText(raw []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
			Param   string `json:"param"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	m := e.Error.Message
	if e.Error.Param != "" {
		m += " (" + e.Error.Param + ")"
	}
	return m[:min(len(m), 300)]
}

// changeable keeps the fields Stripe lets anyone write.
func (s *Stripe) changeable(ctx context.Context, object, id string, fields Row) (Row, error) {
	out := Row{}
	for k, v := range fields {
		if !storeReadOnly[k] && !stripeFixed[object][k] && !cannotEmpty(StoreStripe, k, v) {
			out[k] = v
		}
	}
	// Notes of the agent that were not there before have to be emptied by
	// name.
	if want, ok := out["metadata"].(map[string]any); ok && id != "" {
		cur, ok, err := s.Get(ctx, object, id)
		if err != nil {
			return nil, err
		}
		if have, is := cur["metadata"].(map[string]any); ok && is {
			all := map[string]any{}
			for k, v := range want {
				all[k] = v
			}
			for k := range have {
				if _, stays := want[k]; !stays {
					all[k] = nil
				}
			}
			out["metadata"] = all
		}
	}
	return out, nil
}

// Put writes fields of a customer, product or price.
func (s *Stripe) Put(ctx context.Context, object, id string, fields Row, idem string) error {
	if isMoney(object) {
		return ErrStoreMoney
	}
	p, err := s.path(object, id)
	if err != nil {
		return err
	}
	body, err := s.changeable(ctx, object, id, fields)
	if err != nil || len(body) == 0 {
		return err
	}
	return s.write(ctx, p, body, idem, nil)
}

// Create makes an object again. A product keeps its number.
func (s *Stripe) Create(ctx context.Context, object string, fields Row, idem string) (string, error) {
	if isMoney(object) {
		return "", ErrStoreMoney
	}
	p, err := s.path(object, "")
	if err != nil {
		return "", err
	}
	body := Row{}
	for k, v := range fields {
		if !storeReadOnly[k] && v != nil && k != "default_price" {
			body[k] = v
		}
	}
	switch object {
	case ObjectProducts:
		body["id"] = fields["id"]
	case ObjectPrices:
		delete(body, "type")
	}
	for k, v := range body {
		if l, ok := v.([]any); ok && len(l) == 0 {
			delete(body, k)
		}
		if m, ok := v.(map[string]any); ok && len(m) == 0 {
			delete(body, k)
		}
	}
	var out map[string]any
	if err := s.write(ctx, p, body, idem, &out); err != nil {
		return "", err
	}
	return idString(out["id"]), nil
}

// Delete removes a customer or product. Stripe keeps prices.
func (s *Stripe) Delete(ctx context.Context, object, id, idem string) error {
	if isMoney(object) {
		return ErrStoreMoney
	}
	if object == ObjectPrices {
		return &refusedErr{"Stripe does not remove prices"}
	}
	p, err := s.path(object, id)
	if err != nil {
		return err
	}
	_, err = s.h.do(ctx, http.MethodDelete, "/v1/"+p, nil, nil, nil)
	if errors.Is(err, errStoreNotFound) {
		return nil
	}
	return err
}

// MayDelete says why an object the agent made must stay.
func (s *Stripe) MayDelete(ctx context.Context, object, id string) (string, error) {
	if object != ObjectCustomers {
		return "", nil
	}
	for path, what := range map[string]string{"charges": "payments", "subscriptions": "a subscription"} {
		var out struct {
			Data []map[string]any `json:"data"`
		}
		if err := s.Read(ctx, path, url.Values{"customer": {id}, "limit": {"1"}}, &out); err != nil {
			return "", err
		}
		if len(out.Data) > 0 {
			return "This customer has " + what + " by now, and removing a customer ends them.", nil
		}
	}
	return "", nil
}

// ---------------------------------------------------------------- webhooks

// stripeWebhookAge is how old a signed message may be.
const stripeWebhookAge = 5 * time.Minute

func verifyStripeWebhook(secret, body []byte, header string, now time.Time) error {
	var at string
	var sigs []string
	for _, p := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch k {
		case "t":
			at = v
		case "v1":
			sigs = append(sigs, v)
		}
	}
	n, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return ErrWebhookSignature
	}
	if d := now.Sub(time.Unix(n, 0)); d > stripeWebhookAge || d < -stripeWebhookAge {
		return ErrWebhookSignature
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(at + "."))
	m.Write(body)
	want := m.Sum(nil)
	for _, s := range sigs {
		if got, err := hex.DecodeString(s); err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return ErrWebhookSignature
}

func parseStripeWebhook(body []byte) (WebhookEvent, error) {
	var e struct {
		Type string `json:"type"`
		Data struct {
			Object json.RawMessage `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		return WebhookEvent{}, errors.New("the webhook could not be read")
	}
	m, err := decodeRow(e.Data.Object)
	if err != nil {
		return WebhookEvent{}, err
	}
	object := ""
	switch m["object"] {
	case "customer":
		object = ObjectCustomers
	case "product":
		object = ObjectProducts
	case "price":
		object = ObjectPrices
	case "charge":
		object = ObjectCharges
	case "refund":
		object = ObjectRefunds
	default:
		return WebhookEvent{Ignored: true}, nil
	}
	ev := WebhookEvent{Object: object, ID: idString(m["id"])}
	if ev.ID == "" {
		return WebhookEvent{}, errors.New("the webhook payload has no id")
	}
	if strings.HasSuffix(e.Type, ".deleted") {
		ev.Deleted = true
		return ev, nil
	}
	ev.Row = stripeRow(object, m)
	return ev, nil
}

// StripeLink is where a person sees an object in Stripe's dashboard.
func StripeLink(object, id string, test bool) string {
	page := map[string]string{ObjectCustomers: "customers", ObjectProducts: "products", ObjectPrices: "prices", ObjectCharges: "payments", ObjectRefunds: "refunds"}[object]
	base := "https://dashboard.stripe.com/"
	if test {
		base += "test/"
	}
	return base + page + "/" + url.PathEscape(id)
}
