// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

func problemOf(t *testing.T, r resp) Problem {
	t.Helper()
	var p Problem
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatalf("not a problem document: %s", r.body)
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("content type %q", r.Header.Get("Content-Type"))
	}
	if p.RequestID == "" || p.Title == "" || p.Status != r.StatusCode {
		t.Fatalf("incomplete problem: %+v", p)
	}
	return p
}

// TestSecurity_HostHeaderMustBeLoopbackWithPort refuses DNS-rebinding
// requests: any Host other than 127.0.0.1:<port>, localhost:<port> or
// [::1]:<port>, for the API and for the console alike.
func TestSecurity_HostHeaderMustBeLoopbackWithPort(t *testing.T) {
	e := newTestEnv(t)
	port := e.addr[strings.LastIndex(e.addr, ":")+1:]
	for _, host := range []string{"evil.example:" + port, "127.0.0.1", "localhost:1", "127.0.0.1.nip.io:" + port, "attacker.localhost:" + port} {
		for _, path := range []string{"/api/v1/status", "/", "/findings"} {
			r := e.do(e.client, "GET", path, nil, map[string]string{"Host": host})
			if r.StatusCode != http.StatusForbidden {
				t.Errorf("Host %s %s: %d, want 403", host, path, r.StatusCode)
			} else {
				problemOf(t, r)
			}
		}
	}
	// Allowed spellings of this server. (A browser scopes the cookie to the
	// host it was set on, so the cookie is passed by hand here.)
	u, _ := url.Parse(e.ts.URL)
	var cookie string
	for _, c := range e.client.Jar.Cookies(u) {
		cookie = c.Name + "=" + c.Value
	}
	plain := &http.Client{Timeout: 10 * time.Second}
	for _, host := range []string{"127.0.0.1:" + port, "localhost:" + port, "LOCALHOST:" + port, "[::1]:" + port} {
		hdr := map[string]string{"Host": host, "Cookie": cookie, SessionHeader: e.client.Transport.(*bindTransport).bind}
		if r := e.do(plain, "GET", "/api/v1/status", nil, hdr); r.StatusCode != 200 {
			t.Errorf("Host %s: %d, want 200", host, r.StatusCode)
		}
	}
}

// TestSecurity_WritesNeedSameOriginAndHeader checks Origin and the
// X-Kestiro-Request header on every state-changing request.
func TestSecurity_WritesNeedSameOriginAndHeader(t *testing.T) {
	e := newTestEnv(t)
	body := map[string]any{"sound_enabled": true, "theme": "light", "quality_3d": "off"}
	cases := []struct {
		name string
		hdr  map[string]string
		want int
		code string
	}{
		{"other origin", map[string]string{"Origin": "https://evil.example"}, 403, "forbidden"},
		{"same host other port", map[string]string{"Origin": "http://127.0.0.1:1"}, 403, "forbidden"},
		{"null origin", map[string]string{"Origin": "null"}, 403, "forbidden"},
		{"cross-site fetch", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403, "forbidden"},
		{"no write header", map[string]string{"X-Kestiro-Request": ""}, 403, "missing_request_header"},
		{"wrong write header", map[string]string{"X-Kestiro-Request": "yes"}, 403, "missing_request_header"},
	}
	for _, c := range cases {
		r := e.do(e.client, "PUT", "/api/v1/settings/preferences", body, c.hdr)
		if r.StatusCode != c.want || problemOf(t, r).Code != c.code {
			t.Errorf("%s: %d %s", c.name, r.StatusCode, r.body)
		}
	}
	// Nothing changed.
	var p Preferences
	e.get("/api/v1/settings/preferences").json(t, &p)
	if p.Theme != "dark" {
		t.Fatalf("a refused write changed the preferences: %+v", p)
	}
	// A preflight is never approved.
	r := e.do(e.client, "OPTIONS", "/api/v1/guard/kill", nil, map[string]string{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
	if r.StatusCode != 403 || r.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight: %d %v", r.StatusCode, r.Header)
	}
	// The same request from the console's own origin works, with every
	// loopback spelling of it.
	for _, o := range []string{e.origin, strings.Replace(e.origin, "127.0.0.1", "localhost", 1)} {
		r := e.do(e.client, "PUT", "/api/v1/settings/preferences", body, map[string]string{"Origin": o})
		if r.StatusCode != 200 {
			t.Fatalf("origin %s: %d %s", o, r.StatusCode, r.body)
		}
	}
	// Writes are audited with the actor and the request id.
	if n := e.srv.auditCount(t.Context(), "settings.preferences"); n != 2 {
		t.Fatalf("audit entries: %d, want 2", n)
	}
}

// TestSecurity_OneTimeTokenAndCookie checks the sign-in: the token works
// once, expires, and becomes an HttpOnly SameSite=Strict session cookie.
func TestSecurity_OneTimeTokenAndCookie(t *testing.T) {
	e := newTestEnv(t)
	anon := &http.Client{Timeout: 10 * time.Second}
	// Without a session every API route is 401.
	for _, p := range []string{"/api/v1/status", "/api/v1/findings", "/api/v1/events/stream"} {
		r := e.do(anon, "GET", p, nil, nil)
		if r.StatusCode != 401 || problemOf(t, r).Code != "unauthorized" {
			t.Errorf("%s without a session: %d", p, r.StatusCode)
		}
	}
	tok := e.srv.IssueLoginToken()
	if len(tok) != 43 { // 32 random bytes, base64url without padding
		t.Fatalf("token length %d", len(tok))
	}
	r := e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil)
	if r.StatusCode != 204 {
		t.Fatalf("exchange: %d %s", r.StatusCode, r.body)
	}
	var ck *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == e.srv.auth.cookieName() {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.MaxAge != 43200 || len(ck.Value) < 40 {
		t.Fatalf("cookie: %+v", ck)
	}
	if strings.Contains(ck.Value, tok) {
		t.Fatal("the session id must not be the login token")
	}
	// The token is burnt: a second exchange is refused.
	r = e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil)
	if r.StatusCode != 401 || problemOf(t, r).Code != "unauthorized" {
		t.Fatalf("reuse: %d %s", r.StatusCode, r.body)
	}
	// A new token makes the old one useless; a wrong guess does not burn it.
	old := e.srv.IssueLoginToken()
	cur := e.srv.IssueLoginToken()
	if r := e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": old}, nil); r.StatusCode != 401 {
		t.Fatalf("replaced token accepted: %d", r.StatusCode)
	}
	if r := e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": strings.Repeat("A", 43)}, nil); r.StatusCode != 401 {
		t.Fatal("wrong token accepted")
	}
	if r := e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": cur}, nil); r.StatusCode != 204 {
		t.Fatalf("current token after a wrong guess: %d", r.StatusCode)
	}
	// The session (cookie plus header) opens the API; signing out ends it.
	jar, _ := cookiejar.New(nil)
	bt := &bindTransport{}
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: bt}
	tok = e.srv.IssueLoginToken()
	bt.bind = e.do(c, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil).Header.Get(SessionHeader)
	if r := e.do(c, "GET", "/api/v1/status", nil, nil); r.StatusCode != 200 {
		t.Fatalf("with session: %d", r.StatusCode)
	}
	if r := e.do(c, "DELETE", "/api/v1/auth/session", nil, nil); r.StatusCode != 204 {
		t.Fatalf("sign out: %d", r.StatusCode)
	}
	if r := e.do(c, "GET", "/api/v1/status", nil, nil); r.StatusCode != 401 {
		t.Fatalf("after sign out: %d", r.StatusCode)
	}
}

func TestSecurity_TokenExpiresAfterTenMinutes(t *testing.T) {
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	a := newAuthState(clock, 10*time.Minute)
	tok := a.issue()
	now = now.Add(10*time.Minute + time.Second)
	if _, _, ok := a.exchange(tok); ok {
		t.Fatal("an expired token was accepted")
	}
	tok = a.issue()
	now = now.Add(9 * time.Minute)
	sid, bind, ok := a.exchange(tok)
	if !ok || sid == "" || bind == "" || bind == sid {
		t.Fatal("a fresh token was refused")
	}
	// Sessions last 12 hours.
	req, _ := http.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: sid})
	req.Header.Set(SessionHeader, bind)
	if !a.valid(req, false) {
		t.Fatal("new session not valid")
	}
	now = now.Add(12*time.Hour + time.Second)
	if a.valid(req, false) {
		t.Fatal("session outlived 12 hours")
	}
}

// TestSecurity_NoTokenInLogs runs a sign-in, a failed sign-in and a few
// errors and checks the log never holds a token or session id.
func TestSecurity_NoTokenInLogs(t *testing.T) {
	var logs bytes.Buffer
	e := newTestEnv(t, func(o *Options) { o.Logf = func(f string, a ...any) { logs.WriteString(f + "\n") } })
	tok := e.srv.IssueLoginToken()
	anon := &http.Client{Timeout: 10 * time.Second}
	r := e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil)
	e.do(anon, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil)
	e.get("/api/v1/findings/fnd_missing")
	for _, c := range r.Cookies() {
		if strings.Contains(logs.String(), c.Value) {
			t.Fatal("a session id was logged")
		}
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatal("a login token was logged")
	}
}

// TestSecurity_ProblemsAreRFC9457 checks the error shape and that unknown
// addresses and methods get problems, not HTML.
func TestSecurity_ProblemsAreRFC9457(t *testing.T) {
	e := newTestEnv(t)
	r := e.get("/api/v1/nope")
	if p := problemOf(t, r); r.StatusCode != 404 || p.Code != "not_found" || p.Type != "https://kestiro.io/problems/not_found" {
		t.Fatalf("unknown address: %d %+v", r.StatusCode, p)
	}
	r = e.send("DELETE", "/api/v1/status", nil)
	if p := problemOf(t, r); r.StatusCode != 405 || r.Header.Get("Allow") != "GET" {
		t.Fatalf("wrong method: %d %+v %v", r.StatusCode, p, r.Header)
	}
	r = e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "accepted"})
	if p := problemOf(t, r); r.StatusCode != 422 || len(p.Errors) != 3 {
		t.Fatalf("accept without details: %d %+v", r.StatusCode, p)
	}
	r = e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "team"})
	if p := problemOf(t, r); r.StatusCode != 422 || p.Errors[0].Field != "target" {
		t.Fatalf("kill without target: %d %+v", r.StatusCode, p)
	}
}

// personRoutes are the actions only a person may take (see personOnly).
var personRoutes = []struct{ method, path string }{
	{"PATCH", "/api/v1/guard/agents/agt_x"},
	{"PUT", "/api/v1/guard/policies/local"},
	{"POST", "/api/v1/guard/policies/local/sign"},
	{"POST", "/api/v1/guard/resume"},
	{"POST", "/api/v1/runtime/block-rules/r_x/remove"},
	{"POST", "/api/v1/approvals/apr_x/decide"},
	{"POST", "/api/v1/recoveries/rcv_x/apply"},
	{"POST", "/api/v1/recoveries/rcv_x/undo"},
	{"POST", "/api/v1/recoveries/rcv_x/continue"},
	{"PUT", "/api/v1/settings/automation/production"},
	{"PUT", "/api/v1/settings/automation/production/maximum"},
	{"PUT", "/api/v1/settings/notifications"},
	{"POST", "/api/v1/fixes/fix_x/pull-request"},
	{"POST", "/api/v1/fixes/fix_x/undo"},
	{"PUT", "/api/v1/projects/prj_x/fix-rules"},
	{"POST", "/api/v1/deploy-checks"},
}

// Regression: an agent could start its own `kestiro ui`, sign in with the
// printed link from a plain HTTP client (no Origin, no Sec-Fetch headers)
// and approve its own held call or lift a stop, recorded as the person.
// A console started without a terminal now refuses those actions, the way
// the CLI does, while reading and stopping agents keep working.
func TestSecurity_ConsoleWithoutTerminalCannotAnswerForAPerson(t *testing.T) {
	e := newTestEnv(t, func(o *Options) { o.Interactive = false })
	for _, rt := range personRoutes {
		r := e.do(e.client, rt.method, rt.path, map[string]any{"decision": "approve", "reason": "agent says so"}, nil)
		if r.StatusCode != 403 || problemOf(t, r).Code != "forbidden" || !strings.Contains(problemOf(t, r).Detail, "without a terminal") {
			t.Errorf("%s %s: %d %s", rt.method, rt.path, r.StatusCode, r.body)
		}
	}
	// The seeded held call is still waiting.
	var a Approval
	e.get("/api/v1/approvals/"+e.approvalID).json(t, &a)
	if a.State != "pending" {
		t.Fatalf("a console without a terminal answered an approval: %+v", a)
	}
	// Stopping agents is always allowed.
	if r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global", "reason": "test stop"}); r.StatusCode != 200 {
		t.Fatalf("stop: %d %s", r.StatusCode, r.body)
	}
	// And reading still works.
	if r := e.get("/api/v1/approvals"); r.StatusCode != 200 {
		t.Fatalf("read: %d", r.StatusCode)
	}
}

// Regression: with a session cookie, a script that sends no Origin and no
// Sec-Fetch-Site (what curl sends) could approve, resume and sign policies.
// Those actions now need the request to come from the console page.
func TestSecurity_PersonActionsNeedTheConsolePage(t *testing.T) {
	e := newTestEnv(t)
	script := map[string]string{"Origin": "", "Sec-Fetch-Site": "", "Sec-Fetch-Mode": ""}
	for _, rt := range personRoutes {
		r := e.do(e.client, rt.method, rt.path, map[string]any{"decision": "approve"}, script)
		if r.StatusCode != 403 || problemOf(t, r).Code != "forbidden" {
			t.Errorf("%s %s without browser headers: %d %s", rt.method, rt.path, r.StatusCode, r.body)
		}
	}
	// Sec-Fetch-Site "none" (typed in the address bar) or a missing Origin
	// is refused too.
	for _, h := range []map[string]string{{"Sec-Fetch-Site": "none"}, {"Origin": ""}} {
		r := e.do(e.client, "POST", "/api/v1/approvals/"+e.approvalID+"/decide", map[string]any{"decision": "approve"}, h)
		if r.StatusCode != 403 {
			t.Errorf("%v: %d %s", h, r.StatusCode, r.body)
		}
	}
	var a Approval
	e.get("/api/v1/approvals/"+e.approvalID).json(t, &a)
	if a.State != "pending" {
		t.Fatalf("a script answered an approval: %+v", a)
	}
	// From the console page it works.
	e.send("POST", "/api/v1/approvals/"+e.approvalID+"/decide", map[string]any{"decision": "approve", "reason": "checked the refund"}).json(t, &a)
	if a.State != "approved" {
		t.Fatalf("console approve: %+v", a)
	}
}

// Regression: browsers send cookies for 127.0.0.1 to every port, so any
// other program listening on 127.0.0.1 (a container, a tunnel, a dev server)
// received the console's session cookie and could replay it to approve
// agent calls or lift a stop. The cookie alone no longer opens the API: the
// page must also send the secret it got at sign-in, which stays in that
// page's own (per port) storage. The cookie name carries the port.
func TestSecurity_CookieAloneDoesNotOpenTheAPI(t *testing.T) {
	e := newTestEnv(t)
	_, port, _ := net.SplitHostPort(e.addr)
	if got := e.srv.auth.cookieName(); got != "kestiro_session_"+port {
		t.Fatalf("cookie name %q, want one per port", got)
	}
	// What the other program has: the cookie, and it can forge every other
	// header (Host, Origin, Sec-Fetch-Site, X-Kestiro-Request).
	replay := &http.Client{Jar: e.client.Jar, Timeout: 10 * time.Second}
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/v1/findings"},
		{"GET", "/api/v1/approvals"},
		{"POST", "/api/v1/approvals/" + e.approvalID + "/decide"},
		{"POST", "/api/v1/guard/resume"},
		{"PUT", "/api/v1/settings/preferences"},
	} {
		r := e.do(replay, rt.method, rt.path, map[string]any{"decision": "approve", "reason": "replayed"}, nil)
		if r.StatusCode != 401 || problemOf(t, r).Code != "unauthorized" {
			t.Errorf("%s %s with the cookie only: %d %s", rt.method, rt.path, r.StatusCode, r.body)
		}
		r = e.do(replay, rt.method, rt.path, nil, map[string]string{SessionHeader: "guessed-" + strings.Repeat("x", 40)})
		if r.StatusCode != 401 {
			t.Errorf("%s %s with a wrong session header: %d", rt.method, rt.path, r.StatusCode)
		}
	}
	var a Approval
	e.get("/api/v1/approvals/"+e.approvalID).json(t, &a)
	if a.State != "pending" {
		t.Fatalf("a replayed cookie answered an approval: %+v", a)
	}
	// The console page itself (cookie plus header) works.
	if r := e.get("/api/v1/findings"); r.StatusCode != 200 {
		t.Fatalf("console read: %d %s", r.StatusCode, r.body)
	}
}
