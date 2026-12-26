// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// fakeHTTPMCP is a Streamable HTTP MCP server. tools/call answers with an
// SSE stream (a progress notification, then the result); everything else
// with JSON.
func fakeHTTPMCP(t *testing.T, f *fakeServer, sawAuth *atomic.Value) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sawAuth != nil {
			sawAuth.Store(r.Header.Get("Authorization") + "|" + r.Header.Get(HeaderAgentToken))
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
			return
		case http.MethodDelete:
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		m, err := parseMessage(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !m.isRequest() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		out := f.answer(body)
		w.Header().Set("Mcp-Session-Id", "sess-123")
		if m.Method == "tools/call" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "id: 1\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"p1\",\"progress\":50}}\n\n")
			w.(http.Flusher).Flush()
			fmt.Fprintf(w, "id: 2\nevent: message\ndata: %s\n\n", out)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
}

func postJSON(t *testing.T, client *http.Client, u string, hdr map[string]string, body any) (*http.Response, []byte) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, u, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

// lastRPC returns the last JSON-RPC response in a JSON or SSE body.
func lastRPC(t *testing.T, resp *http.Response, body []byte) (*rpcMessage, []*rpcMessage) {
	t.Helper()
	if mediaType(resp.Header) == "text/event-stream" {
		var all []*rpcMessage
		sr := newSSEReader(bytes.NewReader(body))
		for {
			ev, err := sr.Next()
			if err != nil {
				break
			}
			if m, err := parseMessage(ev.Data); err == nil {
				all = append(all, m)
			}
		}
		if len(all) == 0 {
			t.Fatalf("no events in %s", body)
		}
		return all[len(all)-1], all
	}
	m, err := parseMessage(body)
	if err != nil {
		t.Fatalf("not JSON-RPC: %s", body)
	}
	return m, []*rpcMessage{m}
}

func newServer(t *testing.T, env *testEnv, auth Authenticator, mcp map[string]*MCPUpstream, apis map[string]*HTTPUpstream) *httptest.Server {
	s := &Server{GW: env.gw, Auth: auth, MCP: mcp, HTTP: apis, Logf: t.Logf}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// TestREQ_GRD001_StreamableHTTPProxy: a Streamable HTTP MCP server works
// unchanged behind the gateway, with SSE answers, progress events, the
// upstream credential passed on, and every call checked and recorded.
func TestREQ_GRD001_StreamableHTTPProxy(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	f := &fakeServer{}
	f.setTools(defaultTools()...)
	var sawAuth atomic.Value
	up := fakeHTTPMCP(t, f, &sawAuth)
	defer up.Close()
	ctx := context.Background()
	tok, secret, err := NewTokenStore(env.db).Create(ctx, "support-bot", "support", "", "test", "alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = tok
	ts := newServer(t, env, &StoreAuth{Tokens: NewTokenStore(env.db)}, map[string]*MCPUpstream{"docs": {Name: "docs", URL: mustURL(up.URL + "/mcp")}}, nil)
	u := ts.URL + "/mcp/docs"
	hdr := map[string]string{HeaderAgentToken: secret, "Authorization": "Bearer upstream-oauth-token"}

	// No credential: refused.
	resp, _ := postJSON(t, http.DefaultClient, u, nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	resp, body := postJSON(t, http.DefaultClient, u, hdr, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}})
	if resp.StatusCode != 200 || resp.Header.Get("Mcp-Session-Id") != "sess-123" {
		t.Fatalf("initialize: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if got := sawAuth.Load().(string); got != "Bearer upstream-oauth-token|" {
		t.Fatalf("upstream saw %q (Kestiro token must not leak, upstream auth must pass)", got)
	}
	resp, body = postJSON(t, http.DefaultClient, u, hdr, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	m, _ := lastRPC(t, resp, body)
	if !strings.Contains(string(m.Result), "search_docs") {
		t.Fatalf("tools/list: %s", body)
	}
	resp, body = postJSON(t, http.DefaultClient, u, hdr, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "search_docs", "arguments": map[string]any{"q": "vat"}, "_meta": map[string]any{"progressToken": "p1"}}})
	m, all := lastRPC(t, resp, body)
	if len(all) != 2 || all[0].Method != "notifications/progress" {
		t.Fatalf("progress not relayed: %s", body)
	}
	if string(m.ID) != "3" || !strings.Contains(string(m.Result), "found: vat") {
		t.Fatalf("call result: %s", body)
	}
	// A refused call answers with JSON and never reaches the server.
	resp, body = postJSON(t, http.DefaultClient, u, hdr, map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "send_email", "arguments": map[string]any{"body": "key AKIAIOSFODNN7EXAMPLE"}}})
	m, _ = lastRPC(t, resp, body)
	var cr callResult
	_ = json.Unmarshal(m.Result, &cr)
	if !cr.IsError || cr.status() != engine.StatusDenied {
		t.Fatalf("secret not blocked over HTTP: %s", body)
	}
	// GET streams pass through.
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set(HeaderAgentToken, secret)
	gr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gb, _ := io.ReadAll(gr.Body)
	gr.Body.Close()
	if !strings.Contains(string(gb), "list_changed") {
		t.Fatalf("GET stream: %s", gb)
	}
	sess, _ := env.rt.Recorder.Sessions(ctx, recorder.Filter{Agent: "support-bot"})
	if len(sess) != 1 {
		t.Fatalf("sessions %+v", sess)
	}
	recs, _ := env.rt.Recorder.Records(ctx, sess[0].ID)
	calls := 0
	for _, r := range recs {
		if r.Kind == recorder.KindCall {
			calls++
		}
	}
	if calls != 2 || strings.Join(f.called(), ",") != "search_docs" {
		t.Fatalf("records %d, server saw %v", calls, f.called())
	}
}

// TestREQ_GRD001_HTTPToolProxyBearerIdentity: plain HTTP tool calls go
// through the gateway with the agent named by its bearer credential, are
// checked by policy (a refund is held), and are recorded.
func TestREQ_GRD001_HTTPToolProxyBearerIdentity(t *testing.T) {
	pol := basePolicy + `tools:
  "stripe.post_v1_refunds":
    kind: write
    money: { amount: amount, unit: minor, currency: currency, default_currency: USD }
rules:
  - id: small-refunds
    when: { tool: stripe.post_v1_refunds, money.amount_lte: 50 }
    then: allow
  - id: large-refunds
    when: { tool: stripe.post_v1_refunds }
    then: require_approval
`
	env := newEnv(t, pol, true, Options{ApprovalWait: -1})
	var gotAuth atomic.Value
	var hits atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"re_1","amount":%s,"status":"succeeded"}`, r.Form.Get("amount"))
	}))
	defer api.Close()
	ctx := context.Background()
	_, secret, _ := NewTokenStore(env.db).Create(ctx, "billing-bot", "finance", "prod", "", "alice")
	ts := newServer(t, env, &StoreAuth{Tokens: NewTokenStore(env.db)}, nil, map[string]*HTTPUpstream{
		"stripe": {Name: "stripe", URL: mustURL(api.URL), Header: http.Header{"Authorization": {"Bearer sk_test_gatewayheld"}}}})
	post := func(amount string, extra map[string]string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/http/stripe/v1/refunds", strings.NewReader("payment_intent=pi_1&amount="+amount))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+secret)
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, body := post("2500", nil) // $25.00
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"succeeded"`) || resp.Header.Get(HeaderStatus) != engine.StatusOK {
		t.Fatalf("small refund: %d %s", resp.StatusCode, body)
	}
	if gotAuth.Load() != "Bearer sk_test_gatewayheld" {
		t.Fatalf("upstream auth %v", gotAuth.Load())
	}
	resp, body = post("90000", nil) // $900.00
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("large refund not held: %d %s", resp.StatusCode, body)
	}
	var pending DecideResponse
	_ = json.Unmarshal(body, &pending)
	if pending.Status != engine.StatusPending || pending.TicketID == "" || hits.Load() != 1 {
		t.Fatalf("pending: %+v hits=%d", pending, hits.Load())
	}
	// Money moves only after a person confirmed it on their device.
	if _, err := env.rt.Approvals.Decide(ctx, pending.TicketID, approvals.Decision{Approve: true, By: "carol"}); err == nil {
		t.Fatal("a refund was approved without a device")
	}
	approvalstest.Approve(t, env.rt.Approvals, pending.TicketID, "carol")
	resp, body = post("90000", map[string]string{HeaderApproval: pending.TicketID})
	if resp.StatusCode != 200 || hits.Load() != 2 {
		t.Fatalf("approved refund: %d %s", resp.StatusCode, body)
	}
	sess, _ := env.rt.Recorder.Sessions(ctx, recorder.Filter{Agent: "billing-bot"})
	if len(sess) != 1 || sess[0].Team != "finance" {
		t.Fatalf("identity not from the credential: %+v", sess)
	}
	// Revoked credentials stop working.
	toks, _ := NewTokenStore(env.db).List(ctx)
	if _, err := NewTokenStore(env.db).Revoke(ctx, toks[0].ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	ts2 := newServer(t, env, &StoreAuth{Tokens: NewTokenStore(env.db)}, nil, map[string]*HTTPUpstream{"stripe": {Name: "stripe", URL: mustURL(api.URL)}})
	req, _ := http.NewRequest(http.MethodGet, ts2.URL+"/http/stripe/v1/balance", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	r2, _ := http.DefaultClient.Do(req)
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", r2.StatusCode)
	}
}

// TestREQ_GRD001_DecideAPI covers the SDK protocol: decide, forward,
// result; a refusal; and a held call with its ticket.
func TestREQ_GRD001_DecideAPI(t *testing.T) {
	env := newEnv(t, holdPolicy, true, Options{ApprovalWait: -1})
	run := StaticAuth{Secret: NewSecret(), Identity: Identity{Agent: "sdk-bot", Source: "sdk"}}
	ts := newServer(t, env, run, nil, nil)
	hdr := map[string]string{HeaderAgentToken: run.Secret}
	resp, body := postJSON(t, http.DefaultClient, ts.URL+"/v1/decide", hdr, DecideRequest{Tool: "search_docs", Args: json.RawMessage(`{"q":"x"}`)})
	var d DecideResponse
	_ = json.Unmarshal(body, &d)
	if resp.StatusCode != 200 || d.Status != StatusForward || d.CallID == "" {
		t.Fatalf("decide: %d %s", resp.StatusCode, body)
	}
	_, body = postJSON(t, http.DefaultClient, ts.URL+"/v1/calls/"+d.CallID+"/result", hdr, ResultRequest{Result: json.RawMessage(`{"hits":["Contact: jane@example.com"]}`)})
	var fin DecideResponse
	_ = json.Unmarshal(body, &fin)
	if fin.Status != engine.StatusOK || !strings.Contains(string(fin.Output), "hits") || fin.Seq == 0 {
		t.Fatalf("result: %s", body)
	}
	// Completing twice is refused.
	resp, _ = postJSON(t, http.DefaultClient, ts.URL+"/v1/calls/"+d.CallID+"/result", hdr, ResultRequest{Result: json.RawMessage(`1`)})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second result: %d", resp.StatusCode)
	}
	_, body = postJSON(t, http.DefaultClient, ts.URL+"/v1/decide", hdr, DecideRequest{Tool: "refund", Args: json.RawMessage(`{"p":"1"}`)})
	_ = json.Unmarshal(body, &d)
	if d.Status != engine.StatusPending || d.TicketID == "" || d.RetryAfter <= 0 {
		t.Fatalf("held: %s", body)
	}
	// Sessions belong to the agent that started them.
	_, body = postJSON(t, http.DefaultClient, ts.URL+"/v1/sessions", hdr, SessionRequest{})
	var sr SessionResponse
	_ = json.Unmarshal(body, &sr)
	if sr.SessionID == "" || sr.Agent != "sdk-bot" {
		t.Fatalf("session: %s", body)
	}
	resp, _ = postJSON(t, http.DefaultClient, ts.URL+"/v1/decide", hdr, DecideRequest{Tool: "search_docs", SessionID: "gs_unknown"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign session: %d", resp.StatusCode)
	}
}

// TestREQ_GRD007_RemoteProxyHardStop: a stdio proxy reporting to a shared
// gateway over HTTP (guard run) works and is cut by a hard stop.
func TestREQ_GRD007_RemoteProxyHardStop(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.gw.Run(ctx)
	id := Identity{Agent: "run-bot", Team: "dev", Source: "run"}
	run := StaticAuth{Secret: NewSecret(), Identity: id}
	ts := newServer(t, env, run, nil, nil)
	client := &Client{BaseURL: ts.URL, Token: run.Secret}
	defer client.Close()
	f := &fakeServer{}
	f.setTools(append(defaultTools(), fakeTool{Name: "slow_export", Delay: 20 * time.Second})...)
	a, _, _ := startProxy(t, client, Identity{}, "docs", f)
	a.initialize()
	if r := decodeCall(t, a.call("search_docs", map[string]any{"q": "remote"})); r.IsError || r.text() != "found: remote" {
		t.Fatalf("remote call: %+v", r)
	}
	list := a.request("tools/list", nil)
	if !strings.Contains(string(list.Result), "send_email") {
		t.Fatalf("list: %s", list.Result)
	}
	time.Sleep(300 * time.Millisecond) // let the event stream connect
	pending := a.send("tools/call", map[string]any{"name": "slow_export", "arguments": map[string]any{}})
	time.Sleep(200 * time.Millisecond)
	if _, err := env.rt.Kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "incident", Actor: "alice", Hard: true}); err != nil {
		var se *killswitch.SignalError
		if !errorsAs(err, &se) {
			t.Fatal(err)
		}
	}
	select {
	case m := <-pending:
		if r := decodeCall(t, m); !r.IsError || !strings.Contains(r.text(), "incident") {
			t.Fatalf("in-flight: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote in-flight call not cut")
	}
	if !f.killed.Load() {
		t.Fatal("server not closed")
	}
	sess, _ := env.rt.Recorder.Sessions(ctx, recorder.Filter{Agent: "run-bot"})
	if len(sess) != 1 {
		t.Fatalf("sessions: %+v", sess)
	}
	// The connections are cut first and the stop is written down right after.
	var kinds []string
	for end := time.Now().Add(5 * time.Second); !strings.Contains(strings.Join(kinds, ","), "event:kill-switch"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("stop not recorded in session: %v", kinds)
		}
		kinds = nil
		recs, _ := env.rt.Recorder.Records(ctx, sess[0].ID)
		for _, r := range recs {
			kinds = append(kinds, r.Kind+":"+r.Tool)
		}
	}
}

// TestREQ_GRD007_HTTPHardStopAbortsConnection: a hard stop drops HTTP
// requests in flight.
func TestREQ_GRD007_HTTPHardStopAbortsConnection(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.gw.Run(ctx)
	release := make(chan struct{})
	var once sync.Once
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() { once.Do(func() { close(release) }); api.Close() }()
	run := StaticAuth{Secret: NewSecret(), Identity: Identity{Agent: "exporter"}}
	ts := newServer(t, env, run, nil, map[string]*HTTPUpstream{"crm": {Name: "crm", URL: mustURL(api.URL)}})
	errc := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/http/crm/v1/contacts/export", nil)
		req.Header.Set(HeaderAgentToken, run.Secret)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			err = fmt.Errorf("got status %d", resp.StatusCode)
		}
		errc <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if _, err := env.rt.Kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeAgent, Target: "exporter", Reason: "data leak", Actor: "alice", Hard: true}); err != nil {
		var se *killswitch.SignalError
		if !errorsAs(err, &se) {
			t.Fatal(err)
		}
	}
	select {
	case err := <-errc:
		if err == nil || strings.Contains(err.Error(), "got status") {
			t.Fatalf("connection not dropped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request still open after hard stop")
	}
}

func TestHTTPToolName(t *testing.T) {
	tests := []struct{ method, path, want string }{
		{"POST", "/v1/refunds", "stripe.post_v1_refunds"},
		{"GET", "/v1/customers/cus_9s6XKzkNRiz8i3", "stripe.get_v1_customers_id"},
		{"DELETE", "/v1/subscriptions/sub_123/items", "stripe.delete_v1_subscriptions_id_items"},
		{"GET", "/", "stripe.get"},
		{"PATCH", "/v2/users/me", "stripe.patch_v2_users_me"},
	}
	for _, tc := range tests {
		if got := HTTPToolName("stripe", tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestCredentialHeaders(t *testing.T) {
	tests := []struct {
		name    string
		hdr     map[string]string
		secret  string
		viaAuth bool
	}{
		{"agent header", map[string]string{HeaderAgentToken: "kgt_a", "Authorization": "Bearer other"}, "kgt_a", false},
		{"bearer kestiro", map[string]string{"Authorization": "Bearer kgt_b"}, "kgt_b", true},
		{"bearer upstream only", map[string]string{"Authorization": "Bearer sk_live"}, "", false},
		{"none", nil, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tc.hdr {
				r.Header.Set(k, v)
			}
			s, via := credential(r)
			if s != tc.secret || via != tc.viaAuth {
				t.Fatalf("%q %v", s, via)
			}
		})
	}
}

// Regression: the policy name came from the decoded path while the upstream
// got the same path verbatim, so dot segments, an encoded "/" or ";" gave a
// call a name no rule matched (falling to a broad allow) while the upstream
// (or a proxy in front of it) ran POST /v1/refunds. Method override headers
// and a _method field could do the same with the method. All are refused
// before anything is forwarded.
func TestREQ_GRD001_HTTPToolPathMatchesWhatTheUpstreamRuns(t *testing.T) {
	pol := basePolicy + `rules:
  - id: no-refunds
    when: { tool: stripe.post_v1_refunds }
    then: deny
  - id: everything-else
    when: { tool: "stripe.*" }
    then: allow
`
	env := newEnv(t, pol, true, Options{ApprovalWait: -1})
	var hits atomic.Int32
	var gotPath atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath.Store(r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer api.Close()
	ctx := context.Background()
	_, secret, _ := NewTokenStore(env.db).Create(ctx, "billing-bot", "finance", "prod", "", "alice")
	ts := newServer(t, env, &StoreAuth{Tokens: NewTokenStore(env.db)}, nil, map[string]*HTTPUpstream{"stripe": {Name: "stripe", URL: mustURL(api.URL)}})
	send := func(method, path, body string, hdr map[string]string) (int, string) {
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+secret)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, p := range []string{
		"/http/stripe/v1/charges%2F..%2Frefunds",
		"/http/stripe/v1/x/%2E%2E/refunds",
		"/http/stripe/v1/x/%2e/refunds",
		"/http/stripe/v1/refunds;a",
		"/http/stripe/v1/refunds%3Ba",
		"/http/stripe/v1/refunds%5C",
		"/http/stripe/v1/%252e%252e/refunds",
	} {
		st, body := send(http.MethodPost, p, "amount=100", nil)
		if st != http.StatusBadRequest || !strings.Contains(body, "bad_path") {
			t.Errorf("%s: %d %s", p, st, body)
		}
	}
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		st, body := send(http.MethodGet, "/http/stripe/v1/balance", "", map[string]string{h: "POST"})
		if st != http.StatusBadRequest || !strings.Contains(body, "method_override") {
			t.Errorf("%s: %d %s", h, st, body)
		}
	}
	if st, body := send(http.MethodPost, "/http/stripe/v1/charges", "_method=DELETE&amount=1", nil); st != http.StatusBadRequest || !strings.Contains(body, "method_override") {
		t.Errorf("_method field: %d %s", st, body)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the upstream was reached %d times by refused requests (last path %v)", n, gotPath.Load())
	}
	// The router itself cleans "//" (and plain ".."), so the name and the
	// upstream path stay the same and the deny rule applies.
	if st, body := send(http.MethodPost, "/http/stripe/v1//refunds", "amount=100", nil); st != http.StatusForbidden && st != http.StatusBadRequest {
		t.Errorf("double slash: %d %s", st, body)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a double-slash refund reached the upstream")
	}
	// The plain path is named as written and the deny rule applies.
	if st, body := send(http.MethodPost, "/http/stripe/v1/refunds", "amount=100", nil); st != http.StatusForbidden {
		t.Fatalf("plain refund: %d %s", st, body)
	}
	// Ordinary calls still go through, with the path unchanged.
	if st, body := send(http.MethodPost, "/http/stripe/v1/charges", "amount=100", nil); st != 200 || gotPath.Load() != "/v1/charges" {
		t.Fatalf("charge: %d %s %v", st, body, gotPath.Load())
	}
	if st, _ := send(http.MethodGet, "/http/stripe/v1/customers/cus_42/", "", nil); st != 200 || gotPath.Load() != "/v1/customers/cus_42/" {
		t.Fatalf("trailing slash: %d %v", st, gotPath.Load())
	}
}
