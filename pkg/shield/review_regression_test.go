// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// A finding with two temporary rules (rules add --finding run twice, or
// once per route) must lose both when it is fixed. The sync used to keep
// one rule per finding in a map, so the other kept blocking forever.
func TestSyncRetiresEveryRuleOfAFixedFinding(t *testing.T) {
	ctx := context.Background()
	fx := newFindingFixture(t)
	ref := fx.add(t, sqliFinding())
	fx.verify(t, ref)
	f, err := fx.st.Get(ctx, fx.project.ID, ref)
	if err != nil {
		t.Fatal(err)
	}
	rs := &RuleStore{DB: fx.db.DB}
	for _, route := range []string{"/api/items", "/api/v2/items"} {
		r, err := RuleFromFinding(f, FromFinding{Path: route, Mode: ModeBlock}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Add(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fx.st.UpdateStatus(ctx, fx.project.ID, ref, findings.StatusChange{To: core.StatusFixed, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	res, err := rs.SyncFindings(ctx, fx.st, fx.project.ID, ModeBlock, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 2 {
		t.Fatalf("want both rules retired, got %d: %+v", len(res.Removed), res.Removed)
	}
	if act, _ := rs.Active(ctx); len(act) != 0 {
		t.Fatalf("rules still active after the fix: %+v", act)
	}
}

// Titles made from long finding titles are cut on a character boundary.
func TestRuleTitleCutKeepsValidText(t *testing.T) {
	f := &findings.Finding{Finding: core.Finding{ID: "KST-9", Label: core.LabelVerified, Status: core.StatusOpen,
		CWE: "CWE-89", Title: strings.Repeat("€", 200)}}
	r, err := RuleFromFinding(f, FromFinding{Path: "/x"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(r.Title) || len(r.Title) > 160 || !strings.HasSuffix(r.Title, "...") {
		t.Fatalf("bad title (%d bytes, valid=%v): %q", len(r.Title), utf8.ValidString(r.Title), r.Title)
	}
}

// The Go server ignores Transfer-Encoding on HTTP/1.0 requests and frames
// them by Content-Length. The parser used to treat such a body as chunked,
// lose step with the connection and stop reporting later requests on it.
func TestFramerHTTP10TransferEncodingKeepsStep(t *testing.T) {
	var f framer
	f.feed([]byte("POST /a HTTP/1.0\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\nzzzz\r\nyyyy\r\n"))
	f.feed([]byte("POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"))
	if f.state == stBroken || len(f.queue) != 2 {
		t.Fatalf("parser lost step: state %d, %d heads", f.state, len(f.queue))
	}
	if !strings.Contains(strings.Join(f.queue[0].problems, ";"), "HTTP/1.0") {
		t.Fatalf("first request problems: %v", f.queue[0].problems)
	}
	if !strings.Contains(strings.Join(f.queue[1].problems, ";"), "both Content-Length and Transfer-Encoding") {
		t.Fatalf("smuggling on the second request not reported: %v", f.queue[1].problems)
	}
	// An HTTP/1.0 request with an unknown coding is not refused either:
	// the server accepts it, so the parser must not stop on it.
	var g framer
	g.feed([]byte("GET / HTTP/1.0\r\nTransfer-Encoding: gzip\r\n\r\nGET /next HTTP/1.1\r\nHost: x\r\n\r\n"))
	if g.state == stBroken || len(g.malformed) != 0 || len(g.queue) != 2 {
		t.Fatalf("HTTP/1.0 coding handled wrongly: state %d, malformed %v, heads %d", g.state, g.malformed, len(g.queue))
	}
}

// Many small pipelined requests in one read must not push a later
// smuggling attempt out of the report queue (the cap was 64).
func TestFramerReportsAfterManyPipelinedRequests(t *testing.T) {
	var b strings.Builder
	const n = 200
	for i := 0; i < n; i++ {
		b.WriteString("GET / HTTP/1.1\r\n\r\n")
	}
	b.WriteString("POST /x HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	var f framer
	f.feed([]byte(b.String()))
	if len(f.queue) != n+1 {
		t.Fatalf("want %d heads queued, got %d", n+1, len(f.queue))
	}
	if len(f.queue[n].problems) == 0 {
		t.Fatal("the smuggling attempt after the pipelined requests was not reported")
	}
}

// One failing collector stops the sensor with its error instead of leaving
// it waiting forever on the others.
func TestRunCollectorsStopsOnFirstError(t *testing.T) {
	boom := errors.New("process events unavailable")
	waiter := func(ctx context.Context, _ func(HostEvent)) error { <-ctx.Done(); return nil }
	failer := func(ctx context.Context, _ func(HostEvent)) error { return boom }
	done := make(chan error, 1)
	go func() { done <- runCollectors(context.Background(), func(HostEvent) {}, waiter, failer, waiter) }()
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sensor hung after a collector failed")
	}
	// A normal stop returns nil.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- runCollectors(ctx, func(HostEvent) {}, waiter, waiter) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean stop returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sensor did not stop")
	}
}

// When every forwarding hop is a trusted proxy, the first hop is the
// client; the balancer's own address would put everyone in one bucket.
func TestClientIPAllHopsTrusted(t *testing.T) {
	p := policy(ModeMonitor)
	p.TrustedProxies = []string{"10.0.0.0/8"}
	eng := NewEngine(p, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:4000"
	r.Header.Set("X-Forwarded-For", "10.20.30.40, 10.9.9.9")
	if ip := eng.ClientIP(r); ip != "10.20.30.40" {
		t.Fatalf("got %s", ip)
	}
	r.Header.Del("X-Forwarded-For")
	if ip := eng.ClientIP(r); ip != "10.0.0.5" {
		t.Fatalf("no header: got %s", ip)
	}
}

// The in-process middleware notices tripwires like the proxy does: decoy
// routes answer with the sign-in wall and every touch is recorded.
func TestMiddlewareTripwires(t *testing.T) {
	sink := &memSink{}
	eng := NewEngine(policy(ModeMonitor), nil)
	eng.SetTripwires(fakeTrip{})
	appHits := 0
	h := Middleware(eng, sink)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appHits++
		fmt.Fprint(w, "ok")
	}))
	if w := do(t, h, "GET", "/backup-2024.zip", "", ""); w.Code != http.StatusUnauthorized || appHits != 0 {
		t.Fatalf("decoy route: %d, app hits %d", w.Code, appHits)
	}
	if w := do(t, h, "GET", "/api?key=AKIAFAKEFAKEFAKE1234", "", ""); w.Code != 200 || appHits != 1 {
		t.Fatalf("token tripwire changed the answer: %d", w.Code)
	}
	evs := sink.all()
	if len(evs) != 2 {
		t.Fatalf("want 2 tripwire events, got %+v", evs)
	}
	for _, e := range evs {
		if e.Category != CatTripwire || e.Severity != core.SevCritical || e.Source != SourceApp {
			t.Fatalf("bad tripwire event: %+v", e)
		}
	}
}

// Stopping a follow while it is catching up on a burst is a clean stop,
// not an error printed to the person.
func TestFollowStopsCleanly(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	es := &EventStore{DB: db.DB}
	for i := 0; i < 600; i++ {
		if _, err := es.Insert(ctx, Event{Source: SourceLog, Category: CatAbuse, RuleID: "r", Title: "t",
			Severity: core.SevLow, Action: ActionAlert}); err != nil {
			t.Fatal(err)
		}
	}
	fctx, cancel := context.WithCancel(ctx)
	seen := 0
	err := es.Follow(fctx, 0, time.Hour, EventFilter{}, func(Event) error {
		seen++
		if seen == 10 {
			cancel()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("follow returned %v after a stop", err)
	}
}

// After the app switches a connection to another protocol (WebSocket), the
// framing parser stops; it used to read the frames as request heads and
// keep up to 1 MiB per connection. A parser that gives up frees its buffer.
func TestFramingStopsAfterProtocolSwitch(t *testing.T) {
	px, _ := newTestProxy(t, NewEngine(policy(ModeMonitor), nil), &memSink{})
	sc := &sniffConn{}
	sc.f.feed([]byte("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\npartial"))
	if sc.f.state == stBroken {
		t.Fatal("parser stopped too early")
	}
	ctx := connContext(context.Background(), sc)
	req := httptest.NewRequest("GET", "/ws", nil).WithContext(ctx)
	if err := px.rp.ModifyResponse(&http.Response{StatusCode: http.StatusSwitchingProtocols, Request: req}); err != nil {
		t.Fatal(err)
	}
	if sc.f.state != stBroken || sc.f.head != nil {
		t.Fatalf("parser still running after the switch: state %d, %d bytes held", sc.f.state, len(sc.f.head))
	}
	sc.f.feed([]byte(strings.Repeat("\x81\x05hello\n", 1000)))
	if sc.f.head != nil || len(sc.f.queue) != 1 {
		t.Fatalf("frames parsed as requests: %d bytes held, %d heads", len(sc.f.head), len(sc.f.queue))
	}
	// A normal answer leaves the parser running.
	sc2 := &sniffConn{}
	req2 := httptest.NewRequest("GET", "/", nil).WithContext(connContext(context.Background(), sc2))
	_ = px.rp.ModifyResponse(&http.Response{StatusCode: 200, Request: req2})
	if sc2.f.state == stBroken {
		t.Fatal("parser stopped on a normal answer")
	}

	var f framer
	f.feed([]byte("GET / HTTP/1.1\r\nX: " + strings.Repeat("a", maxHeadBytes+10)))
	if f.state != stBroken || f.head != nil {
		t.Fatalf("oversized head kept in memory: state %d, %d bytes", f.state, len(f.head))
	}
}
