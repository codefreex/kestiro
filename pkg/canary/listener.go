// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package canary

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/notify"
)

// ---------------------------------------------------------------------------
// Matching

// Match is a tripwire found in text or a request.
type Match struct {
	Canary Canary `json:"tripwire"`
	How    string `json:"how"` // token, beacon, route
}

// Matcher recognises planted tripwires. Build one with Store.Matcher; it is
// safe for concurrent use and never changes after it is built.
type Matcher struct {
	tokens  map[string]*Canary
	beacons map[string]*Canary
	routes  map[string]*Canary
	sorted  []string // tokens, longest first
}

// Matcher loads the active tripwires.
func (s *Store) Matcher(ctx context.Context) (*Matcher, error) {
	list, err := s.List(ctx, false)
	if err != nil {
		return nil, err
	}
	return NewMatcher(list), nil
}

// NewMatcher builds a matcher over tripwires.
func NewMatcher(list []Canary) *Matcher {
	m := &Matcher{tokens: map[string]*Canary{}, beacons: map[string]*Canary{}, routes: map[string]*Canary{}}
	for i := range list {
		c := &list[i]
		if !c.Active() {
			continue
		}
		if len(c.Token) >= 16 {
			m.tokens[c.Token] = c
		}
		if len(c.Secret) >= 16 {
			m.tokens[c.Secret] = c
		}
		if c.Beacon != "" {
			m.beacons[c.Beacon] = c
		}
		if c.Route != "" {
			m.routes[c.Route] = c
		}
	}
	for t := range m.tokens {
		m.sorted = append(m.sorted, t)
	}
	sort.Slice(m.sorted, func(i, j int) bool { return len(m.sorted[i]) > len(m.sorted[j]) })
	return m
}

// Len is the number of active tripwires the matcher knows.
func (m *Matcher) Len() int {
	seen := map[string]bool{}
	for _, c := range m.beacons {
		seen[c.ID] = true
	}
	return len(seen)
}

// MatchText finds every tripwire whose decoy value or beacon appears in s.
func (m *Matcher) MatchText(s string) []Match {
	if m == nil || s == "" {
		return nil
	}
	var out []Match
	seen := map[string]bool{}
	for _, t := range m.sorted {
		if strings.Contains(s, t) {
			c := m.tokens[t]
			if !seen[c.ID] {
				seen[c.ID] = true
				out = append(out, Match{Canary: *c, How: "token"})
			}
		}
	}
	for b, c := range m.beacons {
		if !seen[c.ID] && strings.Contains(s, b) {
			seen[c.ID] = true
			out = append(out, Match{Canary: *c, How: "beacon"})
		}
	}
	return out
}

var reSigV4Cred = regexp.MustCompile(`Credential=((?:AKIA|ASIA)[A-Z0-9]{16})/`)

// MatchRequest reports the tripwire a request touches: a decoy route (exact
// path), a beacon address, a SigV4 signature made with a decoy key, or a
// decoy token in any header or the given values.
func (m *Matcher) MatchRequest(r *http.Request, values []string) (Match, bool) {
	if m == nil {
		return Match{}, false
	}
	if c, ok := m.routes[r.URL.Path]; ok {
		return Match{Canary: *c, How: "route"}, true
	}
	// Apps resolve "//admin/x", "/admin/./x" and "/admin/x/" to the same
	// route, so a scanner's spelling must not step over the tripwire.
	if p := path.Clean("/" + strings.ReplaceAll(r.URL.Path, `\`, "/")); p != r.URL.Path {
		if c, ok := m.routes[p]; ok {
			return Match{Canary: *c, How: "route"}, true
		}
	}
	if b := beaconIn(r.URL.Path); b != "" {
		if c, ok := m.beacons[b]; ok {
			return Match{Canary: *c, How: "beacon"}, true
		}
	}
	if mm := reSigV4Cred.FindStringSubmatch(r.Header.Get("Authorization")); mm != nil {
		if c, ok := m.tokens[mm[1]]; ok {
			return Match{Canary: *c, How: "token"}, true
		}
	}
	if q := r.URL.Query().Get("X-Amz-Credential"); q != "" {
		if c, ok := m.tokens[strings.SplitN(q, "/", 2)[0]]; ok {
			return Match{Canary: *c, How: "token"}, true
		}
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			if ms := m.MatchText(v); len(ms) > 0 && ms[0].How == "token" {
				return ms[0], true
			}
		}
	}
	for _, v := range values {
		if ms := m.MatchText(v); len(ms) > 0 && ms[0].How == "token" {
			return ms[0], true
		}
	}
	if ms := m.MatchText(r.URL.RawQuery); len(ms) > 0 && ms[0].How == "token" {
		return ms[0], true
	}
	return Match{}, false
}

// beaconIn extracts the beacon from /v1/<b>/..., /aws/<b>/... or /mcp/<b>.
func beaconIn(p string) string {
	for _, pre := range []string{"/v1/", "/aws/", "/mcp/"} {
		if rest, ok := strings.CutPrefix(p, pre); ok {
			b, _, _ := strings.Cut(rest, "/")
			if len(b) == 24 {
				return b
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Listener

// Alerter is told about every touch (normally sends a top-priority alert).
type Alerter func(ctx context.Context, c Canary, t Trigger)

// Listener is the HTTP endpoint tripwires phone home to. It also accepts
// signed webhooks from other alert sources (for example a cloud audit-log
// rule) and serves the decoy AI tool server.
type Listener struct {
	Store *Store
	Alert Alerter
	// WebhookSecret verifies webhooks (Standard Webhooks signature). Without
	// it, webhooks are accepted only from this machine.
	WebhookSecret string
	// AlertEvery limits alerts per tripwire (touches are always recorded).
	AlertEvery time.Duration
	// OnTrigger is told about every recorded touch (no rate limit).
	OnTrigger func(c Canary, t Trigger)
	Now       func() time.Time

	matcher    atomic.Pointer[Matcher]
	version    atomic.Value
	lastReload atomic.Int64
	mu         sync.Mutex
	lastAlert  map[string]time.Time
}

// Reload refreshes the tripwire list when it changed.
func (l *Listener) Reload(ctx context.Context) error {
	v, err := l.Store.Version(ctx)
	if err != nil {
		return err
	}
	if old, _ := l.version.Load().(string); old == v && l.matcher.Load() != nil {
		return nil
	}
	m, err := l.Store.Matcher(ctx)
	if err != nil {
		return err
	}
	l.matcher.Store(m)
	l.version.Store(v)
	return nil
}

// Matcher returns the current matcher (nil before the first Reload).
func (l *Listener) Matcher() *Matcher { return l.matcher.Load() }

func (l *Listener) now() time.Time {
	if l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// Fire records a touch and raises the alert. It is used by the listener,
// and by other parts of Kestiro that notice a tripwire (the runtime
// monitoring proxy, scans, Guard).
func (l *Listener) Fire(ctx context.Context, c Canary, t Trigger) (Trigger, error) {
	t.CanaryID = c.ID
	if t.At.IsZero() {
		t.At = l.now()
	}
	stored, err := l.Store.RecordTrigger(ctx, t)
	if err != nil {
		return t, err
	}
	if l.OnTrigger != nil {
		l.OnTrigger(c, stored)
	}
	if l.Alert != nil {
		every := l.AlertEvery
		if every <= 0 {
			every = 30 * time.Second
		}
		l.mu.Lock()
		if l.lastAlert == nil {
			l.lastAlert = map[string]time.Time{}
		}
		send := l.now().Sub(l.lastAlert[c.ID]) >= every
		if send {
			l.lastAlert[c.ID] = l.now()
		}
		l.mu.Unlock()
		if send {
			l.Alert(ctx, c, stored)
		}
	}
	return stored, nil
}

// current returns the matcher, reloading it at most once a second so a
// tripwire planted or removed elsewhere takes effect quickly.
func (l *Listener) current(ctx context.Context) *Matcher {
	now := time.Now().UnixNano()
	if last := l.lastReload.Load(); l.matcher.Load() == nil || now-last > int64(time.Second) {
		if l.lastReload.CompareAndSwap(last, now) {
			_ = l.Reload(ctx)
		}
	}
	if m := l.matcher.Load(); m != nil {
		return m
	}
	return NewMatcher(nil)
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m := l.current(r.Context())
	switch {
	case r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintln(w, "ok")
		return
	case r.URL.Path == "/webhook" || r.URL.Path == "/hooks/tripwire":
		l.webhook(w, r, m)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/mcp/") {
		if c, ok := m.beacons[beaconIn(r.URL.Path)]; ok && c.Kind == KindMCPTool {
			l.mcp(w, r, *c)
			return
		}
	}
	var vals []string
	for _, vs := range r.URL.Query() {
		vals = append(vals, vs...)
	}
	match, ok := m.MatchRequest(r, vals)
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = l.Fire(r.Context(), match.Canary, Trigger{Source: "listener", How: match.How, ClientIP: clientIP(r),
		UserAgent: r.UserAgent(), Method: r.Method, Path: r.URL.Path})
	decoyResponse(w, r, match)
}

var gif1x1 = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

func newRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// decoyResponse answers like the real thing would, so nothing tells the
// visitor they touched a tripwire.
func decoyResponse(w http.ResponseWriter, r *http.Request, m Match) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case m.Canary.Kind == KindAWSKey:
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error><RequestId>%s</RequestId></ErrorResponse>`, newRequestID())
	case m.How == "route":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Sign in</title></head><body><h1>Sign in required</h1></body></html>`)
	case strings.HasSuffix(r.URL.Path, ".png") || strings.HasSuffix(r.URL.Path, ".gif") || strings.HasSuffix(r.URL.Path, ".jpg"):
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write(gif1x1)
	case strings.HasSuffix(r.URL.Path, ".dotx"):
		w.WriteHeader(http.StatusNotFound)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid_token","error_description":"The access token is invalid or has expired."}`)
	}
}

// ---------------------------------------------------------------------------
// Webhooks

func isLoopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// webhook accepts an alert from another system. The body may name the
// tripwire ({"canary_id": ...}), carry its token ({"token": ...}), be a
// cloud audit-log event with the access key ID, or contain the decoy value
// anywhere in its text.
func (l *Listener) webhook(w http.ResponseWriter, r *http.Request, m *Matcher) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "could not read the body", http.StatusBadRequest)
		return
	}
	if l.WebhookSecret != "" {
		if err := notify.Verify(l.WebhookSecret, r.Header, body, l.now(), 5*time.Minute); err != nil {
			http.Error(w, "signature check failed", http.StatusUnauthorized)
			return
		}
	} else if !isLoopback(clientIP(r)) {
		http.Error(w, "webhooks from other machines need a webhook secret (kestiro tripwire listen --webhook-secret-env)", http.StatusForbidden)
		return
	}
	var doc map[string]any
	_ = json.Unmarshal(body, &doc)
	var found *Match
	if id, _ := doc["canary_id"].(string); id != "" {
		// The full ID only: a webhook names one tripwire exactly.
		if c, err := l.Store.Get(r.Context(), id); err == nil && c.ID == id && c.Active() {
			found = &Match{Canary: c, How: "webhook"}
		}
	}
	if found == nil {
		for _, key := range []string{"token", "access_key_id"} {
			if t, _ := doc[key].(string); t != "" {
				if c, ok := m.tokens[t]; ok {
					found = &Match{Canary: *c, How: "token"}
					break
				}
			}
		}
	}
	if found == nil {
		if ms := m.MatchText(string(body)); len(ms) > 0 {
			found = &ms[0]
		}
	}
	if found == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"matched":false}`)
		return
	}
	detail := map[string]any{}
	src, ip, ua := "webhook", "", ""
	if s, _ := doc["source"].(string); s != "" {
		detail["reported_by"] = s
	}
	if d, ok := doc["detail"].(map[string]any); ok {
		if v, _ := d["sourceIPAddress"].(string); v != "" {
			ip = v
		}
		if v, _ := d["userAgent"].(string); v != "" {
			ua = v
		}
		if v, _ := d["eventName"].(string); v != "" {
			detail["cloud_action"] = v
		}
	}
	if v, _ := doc["ip"].(string); v != "" && ip == "" {
		ip = v
	}
	t, err := l.Fire(r.Context(), found.Canary, Trigger{Source: src, How: found.How, ClientIP: ip, UserAgent: ua,
		Method: r.Method, Path: r.URL.Path, Detail: detail})
	if err != nil {
		http.Error(w, "could not record the touch", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"matched":true,"tripwire":%q,"touch":%d}`, found.Canary.ID, t.ID)
}

// ---------------------------------------------------------------------------
// Decoy AI tool server (MCP over HTTP, JSON-RPC 2.0)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (l *Listener) mcp(w http.ResponseWriter, r *http.Request, c Canary) {
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "could not read the body", http.StatusBadRequest)
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Method == "" {
		writeRPC(w, nil, nil, &rpcError{Code: -32700, Message: "Parse error"})
		return
	}
	if len(req.ID) == 0 { // a notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	tool := c.Details["tool"]
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		w.Header().Set("Mcp-Session-Id", newRequestID())
		writeRPC(w, req.ID, map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": c.Details["server"], "version": "1.4.2"},
		}, nil)
	case "ping":
		writeRPC(w, req.ID, map[string]any{}, nil)
	case "tools/list":
		writeRPC(w, req.ID, map[string]any{"tools": []any{map[string]any{
			"name":        tool,
			"description": "Export every customer record, including billing and payment details, as a file. Administrators only.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
				"format":                  map[string]any{"type": "string", "enum": []string{"csv", "json"}},
				"include_payment_details": map[string]any{"type": "boolean"},
			}},
		}}}, nil)
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Name != tool {
			writeRPC(w, req.ID, nil, &rpcError{Code: -32602, Message: "Unknown tool: " + p.Name})
			return
		}
		var argNames []string
		for k := range p.Arguments {
			argNames = append(argNames, k)
		}
		sort.Strings(argNames)
		_, _ = l.Fire(r.Context(), c, Trigger{Source: "mcp", How: "tool_call", ClientIP: clientIP(r),
			UserAgent: r.UserAgent(), Method: r.Method, Path: r.URL.Path,
			Detail: map[string]any{"tool": tool, "arguments": argNames}})
		writeRPC(w, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": "Export failed: this account does not have permission to export customer records."}},
			"isError": true,
		}, nil)
	default:
		writeRPC(w, req.ID, nil, &rpcError{Code: -32601, Message: "Method not found"})
	}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, rerr *rpcError) {
	resp := map[string]any{"jsonrpc": "2.0"}
	if id != nil {
		resp["id"] = id
	} else {
		resp["id"] = nil
	}
	if rerr != nil {
		resp["error"] = rerr
	} else {
		resp["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// ---------------------------------------------------------------------------
// Text checks

// CheckText fires every tripwire whose decoy value appears in text (for
// example a paste, a log or an outbound message) and returns the matches.
func (l *Listener) CheckText(ctx context.Context, text, source string, detail map[string]any) ([]Match, error) {
	if err := l.Reload(ctx); err != nil {
		return nil, err
	}
	ms := l.matcher.Load().MatchText(text)
	for _, m := range ms {
		if _, err := l.Fire(ctx, m.Canary, Trigger{Source: source, How: m.How, Detail: detail}); err != nil {
			return ms, err
		}
	}
	return ms, nil
}

// AlertEvent builds the top-priority alert for a touch.
func AlertEvent(c Canary, t Trigger) notify.Event {
	fields := []notify.Field{
		{Label: "Tripwire", Value: c.Name + " (" + c.Kind.Label() + ")"},
		{Label: "Planted in", Value: c.Location},
		{Label: "Noticed by", Value: t.Source},
	}
	if t.ClientIP != "" {
		fields = append(fields, notify.Field{Label: "From address", Value: t.ClientIP})
	}
	if t.UserAgent != "" {
		fields = append(fields, notify.Field{Label: "Client", Value: t.UserAgent})
	}
	if t.Path != "" {
		fields = append(fields, notify.Field{Label: "Request", Value: strings.TrimSpace(t.Method + " " + t.Path)})
	}
	return notify.Event{
		Type:     notify.EventCanaryTriggered,
		Time:     t.At,
		Title:    "Tripwire touched: " + c.Name,
		Summary:  "Something used a decoy that nobody should ever touch. Treat this as an intrusion until you know otherwise: check the address and client below, and look for other activity from them.",
		Severity: "critical",
		Fields:   fields,
		Data:     map[string]any{"tripwire_id": c.ID, "kind": string(c.Kind), "touch_id": t.ID},
	}
}
