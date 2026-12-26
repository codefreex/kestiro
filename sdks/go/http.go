// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const defaultMaxBody = 1 << 20

// Credential says which credential a request used, never the credential.
type Credential struct {
	Kind        string `json:"kind"`                  // bearer, basic, api_key, session
	Fingerprint string `json:"fingerprint,omitempty"` // first 12 characters of its SHA-256
	Subject     string `json:"subject,omitempty"`     // user name or token subject, as the client sent it
}

// Request is what the library remembers while a request is handled.
type Request struct {
	ID, Method, Host, Path, ClientIP, UserAgent string
	AgentID, SessionID                          string
	Credential                                  *Credential

	mu      sync.Mutex
	in      []Input
	seen    map[string]*Event
	account string
}

// remember keeps the first event for a rule and value. It returns that
// event when the same thing was seen before in this request.
func (r *Request) remember(h Hit, e Event) *Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := h.Rule + "\n" + h.Where + "\n" + h.Name + "\n" + h.Sample
	if old := r.seen[k]; old != nil {
		return old
	}
	if r.seen == nil {
		r.seen = map[string]*Event{}
	}
	r.seen[k] = &e
	return nil
}

func (r *Request) inputs() []Input {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.in
}

func (r *Request) user() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.account
}

func (r *Request) add(in Input) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.in = append(r.in[:len(r.in):len(r.in)], in)
}

type requestKey struct{}

// RequestFrom returns the request being handled, or nil.
func RequestFrom(ctx context.Context) *Request {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(requestKey{}).(*Request)
	return r
}

// SetUser names the signed-in user in the events of this request.
func SetUser(ctx context.Context, user string) {
	if r := RequestFrom(ctx); r != nil {
		r.mu.Lock()
		r.account = user
		r.mu.Unlock()
	}
}

// Middleware checks every request and gives next the context that Check and
// the wrappers read.
func (p *Protector) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := p.st.Load()
		if p.off || st.config.Off {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rq := newRequest(r)
		if rq.AgentID != "" && (st.config.Stopped || slices.Contains(st.config.StoppedAgents, rq.AgentID)) {
			http.Error(w, "Stop agents is on. This agent's request was not run.", http.StatusForbidden)
			return
		}
		body, err := peekBody(r, st.config.MaxBody)
		if err != nil {
			http.Error(w, "The request could not be read.", http.StatusBadRequest)
			return
		}
		rq.in = extract(r, body)
		hits := append(st.config.matchTemp(st.rules, r.Method, r.URL.Path, rq.in, time.Now()), st.rules.ScanRequest(rq.in)...)
		stop := p.decide(st, rq, "", hits)
		p.counts.requests.Add(1)
		p.counts.micros.Add(time.Since(start).Microseconds())
		if stop != nil {
			WriteBlocked(w, r, stop)
			return
		}
		tw := &trackWriter{ResponseWriter: w}
		defer func() {
			// A handler that stops with panic(*Blocked) still gets a clean answer.
			if v := recover(); v != nil {
				if e, ok := v.(error); ok {
					var b *Blocked
					if errors.As(e, &b) && !tw.wrote {
						WriteBlocked(w, r, b)
						return
					}
				}
				panic(v)
			}
		}()
		next.ServeHTTP(tw, r.WithContext(context.WithValue(r.Context(), requestKey{}, rq)))
	})
}

type trackWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackWriter) WriteHeader(c int)           { t.wrote = true; t.ResponseWriter.WriteHeader(c) }
func (t *trackWriter) Write(b []byte) (int, error) { t.wrote = true; return t.ResponseWriter.Write(b) }
func (t *trackWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }
func (t *trackWriter) Flush() {
	t.wrote = true
	_ = http.NewResponseController(t.ResponseWriter).Flush()
}

// WriteBlocked answers a blocked request with 403 and the event id.
func WriteBlocked(w http.ResponseWriter, r *http.Request, b *Blocked) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, so it was stopped. Reference: "+b.Event.ID+"</p>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "This request was blocked.", "reference": b.Event.ID})
}

func newRequest(r *http.Request) *Request {
	rq := &Request{ID: r.Header.Get("X-Request-Id"), Method: r.Method, Host: r.Host, Path: r.URL.Path, UserAgent: r.UserAgent(),
		AgentID: r.Header.Get("X-Kestiro-Agent-Id"), SessionID: r.Header.Get("X-Kestiro-Session-Id"), Credential: credentialOf(r)}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		rq.ClientIP = h
	}
	return rq
}

func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func credentialOf(r *http.Request) *Credential {
	if a := r.Header.Get("Authorization"); a != "" {
		kind, v, _ := strings.Cut(a, " ")
		v = strings.TrimSpace(v)
		switch asciiLower(kind) {
		case "bearer":
			c := &Credential{Kind: "bearer", Fingerprint: fingerprint(v)}
			if p := strings.Split(v, "."); len(p) == 3 {
				var claims struct {
					Sub string `json:"sub"`
				}
				if b, err := base64.RawURLEncoding.DecodeString(p[1]); err == nil && json.Unmarshal(b, &claims) == nil {
					c.Subject = clip(claims.Sub, 100)
				}
			}
			return c
		case "basic":
			if u, _, ok := r.BasicAuth(); ok {
				return &Credential{Kind: "basic", Subject: clip(u, 100)}
			}
		}
		return &Credential{Kind: clip(asciiLower(kind), 20), Fingerprint: fingerprint(a)}
	}
	for _, h := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token"} {
		if v := r.Header.Get(h); v != "" {
			return &Credential{Kind: "api_key", Fingerprint: fingerprint(v)}
		}
	}
	for _, c := range r.Cookies() {
		n := asciiLower(c.Name)
		if strings.Contains(n, "sess") || strings.Contains(n, "auth") || strings.Contains(n, "token") || n == "sid" || strings.HasSuffix(n, ".sid") {
			return &Credential{Kind: "session", Fingerprint: fingerprint(c.Value)}
		}
	}
	return nil
}

type joined struct {
	io.Reader
	io.Closer
}

// peekBody reads the first part of a body and puts it back.
func peekBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultMaxBody
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, err
	}
	r.Body = joined{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	return b, nil
}

func extract(r *http.Request, body []byte) []Input {
	var out []Input
	add := func(where, name, value string) {
		if value != "" && len(out) < 2000 {
			out = append(out, Input{Where: where, Name: name, Value: value})
		}
	}
	add("path", "", r.URL.EscapedPath())
	form := func(where, s string) {
		q, err := url.ParseQuery(s)
		for k, vs := range q {
			add("query_name", k, k)
			for _, v := range vs {
				add(where, k, v)
			}
		}
		if err != nil {
			add(where, "", s)
		}
	}
	if r.URL.RawQuery != "" {
		form("query", r.URL.RawQuery)
	}
	for _, c := range r.Cookies() {
		add("cookie", c.Name, c.Value)
	}
	for name, vs := range r.Header {
		n := asciiLower(name)
		if n == "cookie" || n == "authorization" || n == "proxy-authorization" {
			continue
		}
		for _, v := range vs {
			add("header", n, v)
		}
	}
	if len(body) == 0 {
		return out
	}
	ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	tryJSON := func() bool {
		d := json.NewDecoder(bytes.NewReader(body))
		d.UseNumber()
		var v any
		if d.Decode(&v) != nil {
			return false
		}
		walkJSON(v, "", 0, add)
		return true
	}
	switch {
	case ct == "application/x-www-form-urlencoded":
		form("form", string(body))
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		if !tryJSON() {
			add("body", "", string(body))
		}
	case strings.HasPrefix(ct, "multipart/") && params["boundary"] != "":
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for i := 0; i < 200; i++ {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			if fn := rawFileName(p.Header.Get("Content-Disposition")); fn != "" {
				add("multipart_filename", p.FormName(), fn)
				continue
			}
			v, _ := io.ReadAll(io.LimitReader(p, 64<<10))
			add("multipart", p.FormName(), string(v))
		}
	case utf8.Valid(body) && !bytes.ContainsRune(body, 0):
		if t := bytes.TrimSpace(body); len(t) > 0 && (t[0] == '{' || t[0] == '[') && tryJSON() {
			break
		}
		add("body", "", string(body))
	}
	return out
}

// rawFileName keeps the folders in an uploaded file's name, which
// mime/multipart removes.
func rawFileName(cd string) string {
	_, p, err := mime.ParseMediaType(cd)
	if err != nil {
		return ""
	}
	return p["filename"]
}

func walkJSON(v any, name string, depth int, add func(where, name, value string)) {
	if depth > 32 {
		return
	}
	switch t := v.(type) {
	case string:
		add("json", name, t)
	case []any:
		for _, x := range t {
			walkJSON(x, name, depth+1, add)
		}
	case map[string]any:
		for k, x := range t {
			add("query_name", k, k)
			n := k
			if name != "" {
				n = name + "." + k
			}
			walkJSON(x, n, depth+1, add)
		}
	}
}
