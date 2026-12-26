// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package storeproxy is the address an agent uses instead of a WooCommerce
// or Shopify store's API (REC-003). Every request is checked by Guard, and
// what it changes is recorded with the agent's session, so exactly the
// agent's changes can be undone later.
//
// By default the agent signs in with its own store key and the key passes
// through. With Hold the agent signs in with a Kestiro access token and
// never sees the store's key.
package storeproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

const maxBody = 16 << 20

// HeaderRecorded says how many of the store's objects a request changed
// and Kestiro recorded for the agent's session.
const HeaderRecorded = "Kestiro-Recorded"

// Options configure a proxy.
type Options struct {
	Capture *rewind.StoreCapture
	Store   rewind.StoreConnector // reads the store with Kestiro's own key
	Backend gateway.Backend
	// Identity is the agent when the connection does not name one.
	Identity gateway.Identity
	// Auth accepts access tokens. A token names the agent.
	Auth gateway.Authenticator
	// Hold keeps the store's key from the agent: it signs in with an access
	// token, or with Pass, and Kestiro adds the store's key.
	Hold bool
	// Pass is a key made for one run of an agent, used with Hold.
	Pass Key
	// AllowUnrecorded lets requests through that change orders, products,
	// customers or refunds in a way Kestiro cannot record.
	AllowUnrecorded bool
	SessionID       string
	Wait            *time.Duration
	Client          *http.Client
	Logf            func(format string, args ...any)
}

// Key is a sign-in for the store's API.
type Key struct{ Key, Secret string }

// Proxy implements http.Handler.
type Proxy struct {
	o    Options
	base *url.URL
	src  rewind.StoreSource
	now  func() time.Time
	// retry is how long to wait before reading a result again.
	retry time.Duration
}

// New checks the options.
func New(o Options) (*Proxy, error) {
	if o.Capture == nil || o.Store == nil || o.Backend == nil {
		return nil, errors.New("a store proxy needs a captured store and Guard")
	}
	raw := o.Capture.Src.URL
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("the address of store %s cannot be read", o.Capture.Src.Name)
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 2 * time.Minute}
	}
	c := *o.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	o.Client = &c
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return &Proxy{o: o, base: &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}, src: o.Capture.Src, now: time.Now, retry: time.Second}, nil
}

// action is what a request does, as far as recording needs to know.
type action struct {
	Name    string // "orders.update": how policies name it
	What    string // "update order 12": for people
	Read    bool
	Refs    []rewind.StoreRef // what it may change, as far as the request says
	Creates bool
	// Lookup names objects that only the store can place: variants and
	// stock items belong to a product, deliveries to an order.
	Lookup []string
	// Orders are orders whose products' stock may move along.
	Orders     []string
	Money      *engine.Money
	MoneyOrder string // the amount is this order's total
	Undo       string // empty when recording covers it
	Gap        string // it changes recorded objects in a way that cannot be recorded
	Fields     map[string]any
	// Setup: it changes the store itself, not its orders, products or
	// customers.
	Setup bool
	// Family: a product takes its variations along.
	Family bool
	// Made finds what the request created or changed in the answer.
	Made func(body []byte) []rewind.StoreRef
}

// refused is a request the proxy does not pass on, whatever the policy.
type refused struct {
	status      int
	title, text string
	code        string
}

func (e *refused) Error() string { return e.text }

func refuse(status int, code, title, format string, args ...any) *refused {
	return &refused{status: status, code: code, title: title, text: fmt.Sprintf(format, args...)}
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, auth, err := p.signIn(r)
	if err != nil {
		p.problem(w, err)
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if rerr != nil {
		p.problem(w, refuse(http.StatusBadRequest, "bad_request", "Could not read the request", "%v", rerr))
		return
	}
	if len(body) > maxBody {
		p.problem(w, refuse(http.StatusRequestEntityTooLarge, "too_large", "Request too large", "Kestiro checks requests up to 16 MB."))
		return
	}
	act, path, err := p.classify(r, body)
	if err != nil {
		p.problem(w, err)
		return
	}
	if act.Gap != "" && !p.o.AllowUnrecorded {
		p.problem(w, refuse(http.StatusForbidden, "not_recorded", "Kestiro could not undo this request", "%s", act.Gap))
		return
	}
	p.run(w, r, id, auth, act, path, body)
}

// classify reads the request in the store's terms.
func (p *Proxy) classify(r *http.Request, body []byte) (*action, string, error) {
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if r.Header.Get(h) != "" {
			return nil, "", refuse(http.StatusBadRequest, "method_override", "Method overrides are not passed on", "%s would make the store run another method than the one Kestiro checks. Send the real method.", h)
		}
	}
	q := r.URL.Query()
	for _, k := range []string{"_method", "rest_route"} {
		if q.Has(k) {
			return nil, "", refuse(http.StatusBadRequest, "method_override", "Method overrides are not passed on", "%s would make the store do something else than what Kestiro checks. Send the real method and path.", k)
		}
	}
	segs, err := pathSegments(r.URL)
	if err != nil {
		return nil, "", refuse(http.StatusBadRequest, "bad_path", "Kestiro cannot check this path", "%v", err)
	}
	if len(p.base.Path) > 1 {
		// A client set up with the store's whole address repeats its folder.
		folder := strings.Split(strings.Trim(p.base.Path, "/"), "/")
		if len(segs) > len(folder) && strings.EqualFold(strings.Join(segs[:len(folder)], "/"), strings.Join(folder, "/")) {
			segs = segs[len(folder):]
		}
	}
	doc, err := bodyDoc(r, body)
	if err != nil {
		return nil, "", err
	}
	if m, ok := doc.(map[string]any); ok {
		if _, ok := m["_method"]; ok {
			return nil, "", refuse(http.StatusBadRequest, "method_override", "Method overrides are not passed on", "_method would make the store run another method than the one Kestiro checks. Send the real method.")
		}
	}
	req := &call{method: r.Method, segs: segs, query: q, doc: doc, currency: p.src.Currency}
	var act *action
	if p.src.Kind == rewind.StoreShopify {
		act, err = shopify(req)
	} else {
		act, err = woo(req)
	}
	if err != nil {
		return nil, "", err
	}
	esc := make([]string, len(segs))
	for i, s := range segs {
		esc[i] = url.PathEscape(s)
	}
	return act, "/" + strings.Join(esc, "/"), nil
}

// call is a request, taken apart.
type call struct {
	method   string
	segs     []string
	query    url.Values
	doc      any
	currency string
}

func (c *call) read() bool {
	return c.method == http.MethodGet || c.method == http.MethodHead || c.method == http.MethodOptions
}

func (c *call) object() map[string]any {
	m, _ := c.doc.(map[string]any)
	return m
}

// pathSegments splits a path the way the store will read it, and refuses
// paths that a store or a proxy in front of it could read in another way.
func pathSegments(u *url.URL) ([]string, error) {
	low := strings.ToLower(u.EscapedPath())
	for _, enc := range []string{"%2f", "%5c", "%2e", "%3b", "%25", "%00"} {
		if strings.Contains(low, enc) {
			return nil, fmt.Errorf("the path encodes %q; send the plain path", enc)
		}
	}
	var out []string
	for _, s := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		switch {
		case s == "" || s == "." || s == "..":
			return nil, fmt.Errorf("the path has a %q part", s)
		case strings.ContainsAny(s, ";\\%") || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }):
			return nil, fmt.Errorf("the path part %q has characters a store API does not use", s)
		}
		out = append(out, s)
	}
	return out, nil
}

// bodyDoc reads a JSON or form body.
func bodyDoc(r *http.Request, body []byte) (any, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	mt, _, _ := strings.Cut(strings.ToLower(r.Header.Get("Content-Type")), ";")
	mt = strings.TrimSpace(mt)
	if r.Header.Get("Content-Encoding") != "" {
		return nil, refuse(http.StatusUnsupportedMediaType, "body_encoding", "Send the request without compression", "Kestiro reads the request before the store does.")
	}
	switch {
	case mt == "application/graphql":
		return map[string]any{"query": string(body)}, nil
	case mt == "" || strings.HasSuffix(mt, "json"):
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "The body is not valid JSON.")
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, refuse(http.StatusBadRequest, "bad_body", "Kestiro cannot read the request", "The body holds more than one JSON value.")
		}
		return v, nil
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil, nil
	}
	return nil, refuse(http.StatusUnsupportedMediaType, "body_type", "Send the request as JSON", "Kestiro reads what a request changes, and it reads application/json.")
}

// run asks Guard, sends the request and records what it changed.
func (p *Proxy) run(w http.ResponseWriter, r *http.Request, id gateway.Identity, auth func(*http.Request), act *action, path string, body []byte) {
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	stops, release := p.o.Backend.HardStops(id)
	defer release()
	go func() {
		select {
		case <-stops:
			cancel(errors.New("the agent was stopped"))
		case <-ctx.Done():
		}
	}()
	if err := p.place(ctx, act); err != nil {
		p.problem(w, err)
		return
	}
	args := map[string]any{"store": p.src.Name, "platform": p.src.Kind.Label(), "method": r.Method, "path": path, "what": act.What}
	for k, v := range act.Fields {
		args[k] = v
	}
	kind := policy.KindRead
	if !act.Read {
		kind = policy.KindWrite
		args["undo"] = "Kestiro records this and can undo it."
		if act.Undo != "" {
			args["undo"] = act.Undo
		}
		if act.Gap != "" {
			args["undo"] = act.Gap
		}
		if act.Setup {
			args[setupArg] = true
		}
	}
	raw, _ := json.Marshal(args)
	sid := r.Header.Get(gateway.HeaderSession)
	if sid == "" {
		sid = p.o.SessionID
	}
	var status, recorded int
	var header http.Header
	req := gateway.CallRequest{Identity: id, SessionID: sid, Server: p.src.Name, Tool: p.src.Name + "." + act.Name, Kind: kind, Args: args, RawArgs: raw,
		Money: act.Money, ApprovalID: r.Header.Get(gateway.HeaderApproval), Wait: p.o.Wait}
	res, err := p.o.Backend.Call(ctx, req, func(ctx context.Context, c *engine.Call) ([]byte, error) {
		session := req.SessionID
		if c != nil && c.SessionID != "" {
			session = c.SessionID
		}
		send := func() ([]byte, error) {
			var b []byte
			var err error
			b, status, header, err = p.send(ctx, r, auth, path, body)
			return b, err
		}
		if act.Read {
			return send()
		}
		var b []byte
		var err error
		b, recorded, err = p.write(ctx, session, act, send, func() int { return status })
		return b, err
	})
	h := w.Header()
	h.Set(gateway.HeaderStatus, res.Status)
	if res.SessionID != "" {
		h.Set(gateway.HeaderSession, res.SessionID)
	}
	if err != nil && res.Status == "" {
		p.o.Logf("store %s: check a request: %v", p.src.Name, redact.String(err.Error()))
		p.problem(w, refuse(http.StatusBadGateway, "guard_error", "Kestiro could not check this request", "Nothing was sent to the store. Try again, or run: kestiro guard status"))
		return
	}
	switch res.Status {
	case engine.StatusOK:
		p.copyHeaders(h, header, r)
		if !act.Read {
			h.Set(HeaderRecorded, strconv.Itoa(recorded))
		}
		w.WriteHeader(status)
		_, _ = w.Write(res.Output)
	case engine.StatusPending:
		answer := gateway.ResponseOf(res)
		h.Set("Retry-After", strconv.Itoa(answer.RetryAfter))
		writeJSON(w, http.StatusAccepted, answer)
	case engine.StatusWithheld:
		writeJSON(w, http.StatusOK, gateway.ResponseOf(res))
	case engine.StatusDenied:
		writeJSON(w, http.StatusForbidden, gateway.ResponseOf(res))
	default:
		writeJSON(w, http.StatusBadGateway, gateway.ResponseOf(res))
	}
}

// write sends a request that changes the store and records what changed.
func (p *Proxy) write(ctx context.Context, session string, act *action, send func() ([]byte, error), status func() int) ([]byte, int, error) {
	refs, err := p.stock(ctx, act)
	if err != nil {
		return nil, 0, fmt.Errorf("Kestiro could not read the store first, so nothing was sent: %w", err)
	}
	sw, err := p.o.Capture.BeginWrite(ctx, p.o.Store, rewind.StoreWrite{SessionID: session, What: act.What, Refs: refs, Creates: act.Creates})
	if err != nil {
		return nil, 0, fmt.Errorf("Kestiro could not read the store first, so nothing was sent: %w", err)
	}
	out, serr := send()
	// The request may have been carried out even when the answer was lost or
	// the agent was stopped meanwhile, so the store is read in any case.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var made []rewind.StoreRef
	if serr == nil && status() < 300 && act.Made != nil {
		made = act.Made(out)
		if act.Family {
			more, err := p.variations(rctx, made)
			if err != nil {
				p.o.Logf("store %s: read what %s made: %v", p.src.Name, act.What, redact.String(err.Error()))
			}
			made = append(made, more...)
		}
	}
	n, err := sw.Finish(rctx, made...)
	if err != nil {
		p.o.Logf("store %s: %s was sent, but the result could not be read yet and is recorded later: %v", p.src.Name, act.What, redact.String(err.Error()))
		go p.later(sw, act.What, made)
	}
	return out, n, serr
}

// later reads the result of a write again until the store answers. Until
// then other agents' changes of the same objects wait.
func (p *Proxy) later(sw *rewind.StoreWrite, what string, made []rewind.StoreRef) {
	for wait := p.retry; wait < 5*time.Minute; wait *= 2 {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		_, err := sw.Finish(ctx, made...)
		cancel()
		if err == nil {
			p.o.Logf("store %s: %s is recorded now", p.src.Name, what)
			return
		}
	}
}

// place finds the products and orders behind other numbers.
func (p *Proxy) place(ctx context.Context, act *action) error {
	if act.Read {
		return nil
	}
	if act.Money == nil && act.MoneyOrder != "" {
		row, ok, err := p.o.Store.Get(ctx, rewind.ObjectOrders, act.MoneyOrder)
		if err != nil {
			return refuse(http.StatusBadGateway, "store_error", "Kestiro could not check this request", "The store did not say what order %s is worth, so nothing was sent. Try again.", act.MoneyOrder)
		}
		if n, cur, has := p.o.Capture.Money(rewind.ObjectOrders, row); ok && has {
			act.Money = &engine.Money{AmountMinor: n, Currency: cur, Customer: numberID(row["customer_id"])}
		}
	}
	sh, ok := p.o.Store.(*rewind.Shopify)
	if !ok || len(act.Lookup) == 0 {
		return nil
	}
	refs, missing, err := sh.Owners(ctx, act.Lookup)
	if err != nil {
		p.o.Logf("store %s: look up what a request changes: %v", p.src.Name, redact.String(err.Error()))
		return refuse(http.StatusBadGateway, "store_error", "Kestiro could not check this request", "The store did not say which product or order the request changes, so nothing was sent. Try again.")
	}
	if len(missing) > 0 {
		return refuse(http.StatusNotFound, "not_found", "The store does not know this number", "%s was not found in the store, so nothing was sent.", missing[0])
	}
	act.Refs = append(act.Refs, refs...)
	return nil
}

// stock adds the products and refunds an order change may move along, and
// the amount when it is an order's total.
func (p *Proxy) stock(ctx context.Context, act *action) ([]rewind.StoreRef, error) {
	refs := append([]rewind.StoreRef(nil), act.Refs...)
	for _, o := range act.Orders {
		row, ok, err := p.o.Store.Get(ctx, rewind.ObjectOrders, o)
		if err != nil {
			return nil, err
		}
		if ok {
			refs = append(refs, lineItems(row)...)
		}
	}
	if act.Family {
		more, err := p.variations(ctx, act.Refs)
		if err != nil {
			return nil, err
		}
		refs = append(refs, more...)
	}
	return uniqueRefs(refs), nil
}

// variations names the variations of products.
func (p *Proxy) variations(ctx context.Context, refs []rewind.StoreRef) ([]rewind.StoreRef, error) {
	var out []rewind.StoreRef
	for _, r := range refs {
		if r.Object != rewind.ObjectProducts || p.src.Kind != rewind.StoreWooCommerce {
			continue
		}
		row, ok, err := p.o.Store.Get(ctx, r.Object, r.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		ids, _ := row["variations"].([]any)
		for _, v := range ids {
			if n := numberID(v); n != "" {
				out = append(out, rewind.StoreRef{Object: rewind.ObjectVariations, ID: r.ID + "/" + n})
			}
		}
	}
	return out, nil
}

// lineItems names the products, variations and customer of an order.
func lineItems(order map[string]any) []rewind.StoreRef {
	var out []rewind.StoreRef
	items, _ := order["line_items"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		product := numberID(m["product_id"])
		if product == "" {
			continue
		}
		out = append(out, rewind.StoreRef{Object: rewind.ObjectProducts, ID: product})
		if v := numberID(m["variation_id"]); v != "" {
			out = append(out, rewind.StoreRef{Object: rewind.ObjectVariations, ID: product + "/" + v})
		}
	}
	if c := numberID(order["customer_id"]); c != "" {
		out = append(out, rewind.StoreRef{Object: rewind.ObjectCustomers, ID: c})
	}
	return out
}

// numberID reads an id the way the store does: digits only, no zero.
func numberID(v any) string {
	var s string
	switch t := v.(type) {
	case json.Number:
		s = t.String()
	case string:
		s = strings.TrimSpace(t)
	case float64:
		s = strconv.FormatFloat(t, 'f', -1, 64)
	}
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func uniqueRefs(refs []rewind.StoreRef) []rewind.StoreRef {
	seen := map[rewind.StoreRef]bool{}
	var out []rewind.StoreRef
	for _, r := range refs {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// passOn are the request headers a store API reads.
var passOn = []string{"Accept", "Accept-Language", "Content-Type", "User-Agent", "Idempotency-Key", "If-Match", "If-None-Match", "If-Modified-Since",
	"X-Request-Id", "X-Shopify-Api-Features", "Shopify-Search-Query-Debug", "X-Graphql-Cost-Include-Fields"}

// send carries a request to the store.
func (p *Proxy) send(ctx context.Context, r *http.Request, auth func(*http.Request), path string, body []byte) ([]byte, int, http.Header, error) {
	u := *p.base
	u.Path, u.RawPath = "", ""
	target := u.String() + p.base.EscapedPath() + path
	q := r.URL.Query()
	for k := range q {
		if k == "consumer_key" || k == "consumer_secret" || strings.HasPrefix(k, "oauth_") {
			q.Del(k)
		}
	}
	if s := q.Encode(); s != "" {
		target += "?" + s
	}
	up, err := http.NewRequestWithContext(ctx, r.Method, target, bytes.NewReader(body))
	if err != nil {
		return nil, 0, nil, err
	}
	for _, h := range passOn {
		if v := r.Header.Values(h); len(v) > 0 {
			up.Header[http.CanonicalHeaderKey(h)] = v
		}
	}
	up.ContentLength = int64(len(body))
	auth(up)
	resp, err := p.o.Client.Do(up)
	if err != nil {
		if c := context.Cause(ctx); c != nil && ctx.Err() != nil {
			return nil, 0, nil, c
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address can hold what the agent searched for
		}
		return nil, 0, nil, fmt.Errorf("the store could not be reached: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("the store's answer broke off: %w", err)
	}
	if len(b) > maxBody {
		return nil, 0, nil, errors.New("the store's answer is larger than Kestiro can check (16 MB)")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		return nil, 0, nil, fmt.Errorf("the store sent the request on to another address; set the right one with: kestiro recover store add %s --url <address>", p.src.Name)
	}
	return b, resp.StatusCode, resp.Header, nil
}

var hopHeaders = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Content-Length": true, "Content-Encoding": true, "Set-Cookie": true, "Strict-Transport-Security": true, "Alt-Svc": true}

// copyHeaders passes the store's headers on. Links to further pages lead
// back here, so the agent stays behind Guard.
func (p *Proxy) copyHeaders(dst, src http.Header, r *http.Request) {
	here := "http://" + r.Host
	if r.TLS != nil {
		here = "https://" + r.Host
	}
	origin := p.base.Scheme + "://" + p.base.Host
	for k, vs := range src {
		if hopHeaders[k] || strings.HasPrefix(k, "Kestiro-") {
			continue
		}
		for _, v := range vs {
			if k == "Link" || k == "Location" {
				v = strings.ReplaceAll(v, origin, here)
			}
			dst.Add(k, v)
		}
	}
}

func (p *Proxy) problem(w http.ResponseWriter, err error) {
	var x *refused
	if !errors.As(err, &x) {
		x = refuse(http.StatusInternalServerError, "error", "Kestiro could not handle this request", "%s", redact.String(err.Error()))
	}
	if x.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="store"`)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(x.status)
	// "message" is where WooCommerce libraries look for the reason.
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://kestiro.io/problems/" + x.code, "title": x.title, "status": x.status, "detail": x.text, "code": "kestiro_" + x.code, "message": x.text})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Serve answers requests until ctx ends, and finishes the record of writes
// that an earlier run left open.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	started := p.now()
	go p.finish(ctx, started)
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

// finish completes the record of interrupted writes, again and again while
// the store does not answer.
func (p *Proxy) finish(ctx context.Context, first time.Time) {
	before := first
	for {
		n, notes, err := p.o.Capture.FinishWrites(ctx, p.o.Store, before)
		if n > 0 {
			p.o.Logf("store %s: recorded %d earlier changes by agents that were interrupted", p.src.Name, n)
		}
		for _, s := range notes {
			p.o.Logf("store %s: %s", p.src.Name, s)
		}
		if err != nil && ctx.Err() == nil {
			p.o.Logf("store %s: some changes by agents are not recorded yet: %v", p.src.Name, redact.String(err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		// A write takes two minutes at most, so older ones were cut off.
		before = p.now().Add(-5 * time.Minute)
	}
}
