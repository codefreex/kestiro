// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// TestKillSwitch_UnderOneSecondThroughTheAPI stops every agent through
// POST /guard/kill and checks, within one second of sending it, that the
// kill switch an agent's gateway consults refuses the agent: in this
// process (the shared switch) and in another process (a second switch
// reading the same database and signal file, as a gateway does).
func TestKillSwitch_UnderOneSecondThroughTheAPI(t *testing.T) {
	e := newTestEnv(t)
	gateway, err := killswitch.Open(context.Background(), e.db, killswitch.Options{SignalPath: e.srv.gpaths.KillSignal})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gateway.Watch(ctx, 0) // 20 ms poll of the signal file, like a running gateway
	if _, stopped := gateway.Stopped("billing-bot", "finance"); stopped {
		t.Fatal("stopped before the test")
	}

	start := time.Now()
	r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global", "reason": "refunds look wrong"})
	answered := time.Since(start)
	if r.StatusCode != 200 {
		t.Fatalf("kill: %d %s", r.StatusCode, r.body)
	}
	var kr KillResult
	r.json(t, &kr)
	if answered > time.Second || kr.MS > 1000 {
		t.Fatalf("the kill switch answered in %s (reported %d ms); must be under 1 s", answered, kr.MS)
	}
	if !kr.State.GlobalEngaged || kr.Scope != "global" || kr.Stopped != 1 || len(kr.State.Switches) != 1 {
		t.Fatalf("kill result: %+v", kr)
	}
	if _, stopped := e.srv.kill.Stopped("billing-bot", "finance"); !stopped {
		t.Fatal("the in-process switch does not refuse the agent")
	}
	if l := kr.State.Switches[0].TargetLabel; l != "" {
		t.Fatalf("a stop of every agent names %q", l)
	}
	for !func() bool { _, s := gateway.Stopped("billing-bot", "finance"); return s }() {
		if time.Since(start) > time.Second {
			t.Fatalf("a gateway in another process still accepts the agent %s after the request", time.Since(start))
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("API answered in %s; a separate gateway refused the agent %s after the request", answered, time.Since(start))

	// Idempotent: stopping again answers 200 with the same state.
	if r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global"}); r.StatusCode != 200 {
		t.Fatalf("second stop: %d", r.StatusCode)
	}
	// Status shows it.
	var st Status
	e.get("/api/v1/status").json(t, &st)
	if !st.Kill.GlobalEngaged {
		t.Fatal("status does not show the stop")
	}
	// Resuming needs a reason of at least 4 characters.
	if r := e.send("POST", "/api/v1/guard/resume", map[string]any{"scope": "global", "reason": "ok"}); r.StatusCode != 422 || problemOf(t, r).Code != "reason_required" {
		t.Fatalf("resume without a real reason: %d", r.StatusCode)
	}
	if r := e.sendConfirmed("POST", "/api/v1/guard/resume", map[string]any{"scope": "global", "reason": "fixed the refund loop"}); r.StatusCode != 200 {
		t.Fatalf("resume: %d %s", r.StatusCode, r.body)
	}
	if _, stopped := e.srv.kill.Stopped("billing-bot", "finance"); stopped {
		t.Fatal("still stopped after resume")
	}
	// The history pairs the stop with its resume.
	var hist Page[KillEvent]
	e.get("/api/v1/guard/kill/history").json(t, &hist)
	if len(hist.Items) != 1 || hist.Items[0].ResumeReason != "fixed the refund loop" || hist.Items[0].EngagedBy.Name != "pat" ||
		hist.Items[0].Trigger != "console" || hist.Items[0].MS == nil {
		t.Fatalf("history: %+v", hist.Items)
	}
}

// readSSE reads server-sent events until it sees want (or times out).
func readSSE(t *testing.T, e *testEnv, path string, hdr map[string]string, want func(RuntimeEvent) bool, after func()) (RuntimeEvent, []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("stream: %d %v", res.StatusCode, res.Header)
	}
	sc := bufio.NewScanner(res.Body)
	var lines []string
	started := false
	for sc.Scan() {
		line := sc.Text()
		lines = append(lines, line)
		if !started && line == "" {
			started = true
			if after != nil {
				go after()
			}
		}
		if strings.HasPrefix(line, "data: ") {
			var ev RuntimeEvent
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
				t.Fatalf("bad event: %s", line)
			}
			if want(ev) {
				return ev, lines
			}
		}
	}
	t.Fatalf("no matching event; got:\n%s", strings.Join(lines, "\n"))
	return RuntimeEvent{}, nil
}

// TestEvents_StreamDeliversKillSwitchEvent opens the event stream and checks
// that a stop made through the API arrives as a guard.kill_switch event,
// with an id line and no event line, after "retry: 3000".
func TestEvents_StreamDeliversKillSwitchEvent(t *testing.T) {
	e := newTestEnv(t)
	ev, lines := readSSE(t, e, "/api/v1/events/stream", nil, func(ev RuntimeEvent) bool { return ev.Kind == "guard.kill_switch" }, func() {
		e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "agent", "target": "billing-bot", "reason": "loop"})
	})
	if lines[0] != "retry: 3000" {
		t.Fatalf("first line %q", lines[0])
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "event:") {
			t.Fatal("events must not carry an event: line")
		}
	}
	if ev.Source != "guard" || ev.AgentID != "billing-bot" || len(ev.ID) != 26 || ev.Title != "Stopped agent billing-bot" {
		t.Fatalf("event: %+v", ev)
	}
	// The same event is in the history.
	var page Page[RuntimeEvent]
	e.get("/api/v1/events?kind=guard.&source=guard").json(t, &page)
	if len(page.Items) == 0 || page.Items[0].ID != ev.ID {
		t.Fatalf("history: %+v", page.Items)
	}
}

// TestEvents_ReplayAfterReconnect checks Last-Event-ID (header and query)
// replays what was missed, and that a very old id gets one stream.gap.
func TestEvents_ReplayAfterReconnect(t *testing.T) {
	e := newTestEnv(t)
	first := e.srv.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", Title: "one"})
	second := e.srv.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", Title: "two"})
	if second.ID <= first.ID {
		t.Fatalf("ids are not increasing: %s %s", first.ID, second.ID)
	}
	ev, _ := readSSE(t, e, "/api/v1/events/stream", map[string]string{"Last-Event-ID": first.ID}, func(RuntimeEvent) bool { return true }, nil)
	if ev.ID != second.ID {
		t.Fatalf("replay with the header: %+v", ev)
	}
	ev, _ = readSSE(t, e, "/api/v1/events/stream?last_event_id="+first.ID, nil, func(RuntimeEvent) bool { return true }, nil)
	if ev.ID != second.ID {
		t.Fatalf("replay with the query: %+v", ev)
	}
	ev, _ = readSSE(t, e, "/api/v1/events/stream?last_event_id=01AAAAAAAAAAAAAAAAAAAAAAAA", nil, func(RuntimeEvent) bool { return true }, nil)
	if ev.Kind != "stream.gap" {
		t.Fatalf("old id: %+v", ev)
	}
	// Pings keep the connection open.
	_, lines := readSSE(t, e, "/api/v1/events/stream", nil, func(ev RuntimeEvent) bool { return ev.Title == "after ping" }, func() {
		time.Sleep(250 * time.Millisecond)
		Publish(RuntimeEvent{Source: "system", Kind: "status.changed", Title: "after ping"})
	})
	ping := false
	for _, l := range lines {
		if l == ": ping" {
			ping = true
		}
	}
	if !ping {
		t.Fatalf("no ping: %v", lines)
	}
}

// TestStatic_ConsoleServing checks the embedded console: files with their
// content types, the single-page fallback, cache headers, and real 404s for
// missing files.
func TestStatic_ConsoleServing(t *testing.T) {
	e := newTestEnv(t)
	cases := []struct {
		path, ctype, cache string
		status             int
		body               string
	}{
		{"/", "text/html; charset=utf-8", "no-cache", 200, "<title>Kestiro</title>"},
		{"/findings/fnd_1", "text/html; charset=utf-8", "no-cache", 200, "<title>Kestiro</title>"},
		{"/auth", "text/html; charset=utf-8", "no-cache", 200, "<title>Kestiro</title>"},
		{"/assets/index-AbC123.js", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200, "console.log"},
		{"/assets/index-AbC123.css", "text/css; charset=utf-8", "public, max-age=31536000, immutable", 200, "body"},
		{"/manifest.webmanifest", "application/manifest+json", "no-cache", 200, "{}"},
		{"/illustrations/empty.webp", "image/webp", "public, max-age=3600", 200, "RIFF"},
		{"/assets/missing-123.js", "", "", 404, ""},
		{"/missing.png", "", "", 404, ""},
	}
	anon := &http.Client{Timeout: 10 * time.Second}
	for _, c := range cases {
		r := e.do(anon, "GET", c.path, nil, nil) // the console itself needs no session
		if r.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", c.path, r.StatusCode, c.status)
			continue
		}
		if c.status != 200 {
			continue
		}
		if r.Header.Get("Content-Type") != c.ctype || r.Header.Get("Cache-Control") != c.cache || !strings.Contains(string(r.body), c.body) {
			t.Errorf("%s: %q %q %q", c.path, r.Header.Get("Content-Type"), r.Header.Get("Cache-Control"), r.body)
		}
		if r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing", c.path)
		}
	}
	if r := e.do(anon, "POST", "/", nil, nil); r.StatusCode != 405 {
		t.Errorf("POST to the console: %d", r.StatusCode)
	}
}

// TestEvents_GuardBlockFromAnotherProcess: a gateway (another process)
// records a refused call in the shared database; the open console's stream
// announces it as guard.blocked.
func TestEvents_GuardBlockFromAnotherProcess(t *testing.T) {
	e := newTestEnv(t, func(o *Options) { o.WatchInterval = 50 * time.Millisecond })
	time.Sleep(150 * time.Millisecond) // the watcher has read what was there at start
	ev, _ := readSSE(t, e, "/api/v1/events/stream", nil, func(ev RuntimeEvent) bool { return ev.Kind == "guard.blocked" }, func() {
		rec := recorder.New(e.db)
		_, err := rec.Append(context.Background(), recorder.Record{SessionID: e.sessionID, Kind: recorder.KindCall, Time: time.Now().UTC(), Tool: "shell.exec",
			Args: json.RawMessage(`{"cmd":"rm -rf /"}`), Decision: "deny", WouldBe: "deny", RuleID: "no-destructive-shell",
			Data: json.RawMessage(`{"step":"policy","status":"denied"}`)})
		if err != nil {
			t.Error(err)
		}
	})
	if ev.AgentID != "billing-bot" || ev.Title != "Guard blocked billing-bot from calling shell.exec" || ev.Subject == nil || ev.Subject.ID != e.sessionID {
		t.Fatalf("event: %+v", ev)
	}
}
