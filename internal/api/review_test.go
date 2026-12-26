// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// TestEvents_ConcurrentPublishersLoseNothing publishes from many goroutines
// at once (as the watchers and request handlers do) and checks that an open
// stream receives every event, in id order. Publishing used to hand out ids
// under a lock but store and deliver them outside it, so a later id could
// reach the stream first and the earlier one was then dropped as "already
// sent".
func TestEvents_ConcurrentPublishersLoseNothing(t *testing.T) {
	e := newTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/v1/events/stream?source=scan", nil)
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	// Wait for the opening "retry:" block so the subscription exists.
	for sc.Scan() {
		if sc.Text() == "" {
			break
		}
	}
	const writers, each = 16, 12
	go func() {
		var wg sync.WaitGroup
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < each; i++ {
					e.srv.bus.Publish(RuntimeEvent{Source: "scan", Kind: "scan.progress", Title: fmt.Sprintf("w%d-%d", w, i)})
				}
			}(w)
		}
		wg.Wait()
	}()
	got := map[string]bool{}
	last := ""
	for len(got) < writers*each && sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev RuntimeEvent
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.ID <= last {
			t.Fatalf("event %s arrived after %s", ev.ID, last)
		}
		last = ev.ID
		got[ev.Title] = true
	}
	if len(got) != writers*each {
		t.Fatalf("the stream delivered %d of %d events", len(got), writers*each)
	}
}

// TestEvents_GuardBlockInALongRunningSession: a gateway that has been
// running for days keeps one open session. A call it refuses now must still
// reach the console's stream; the watcher used to look only at sessions
// that started in the last 24 hours.
func TestEvents_GuardBlockInALongRunningSession(t *testing.T) {
	e := newTestEnv(t, func(o *Options) { o.WatchInterval = 50 * time.Millisecond })
	ctx := context.Background()
	rec := recorder.New(e.db)
	ss, err := rec.StartSession(ctx, recorder.SessionStart{Agent: "support-bot", Team: "help", Source: "gateway", Mode: "enforce"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-72 * time.Hour).Format("2006-01-02T15:04:05.000000000Z")
	if _, err := e.db.ExecContext(ctx, `UPDATE guard_sessions SET started_at=? WHERE id=?`, old, ss.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the watcher has read what was there at start
	ev, _ := readSSE(t, e, "/api/v1/events/stream", nil, func(ev RuntimeEvent) bool { return ev.Kind == "guard.blocked" }, func() {
		_, err := rec.Append(context.Background(), recorder.Record{SessionID: ss.ID, Kind: recorder.KindCall, Time: time.Now().UTC(), Tool: "mail.send",
			Args: json.RawMessage(`{"to":"everyone"}`), Decision: "deny", WouldBe: "deny", RuleID: "no-bulk-mail",
			Data: json.RawMessage(`{"step":"policy","status":"denied"}`)})
		if err != nil {
			t.Error(err)
		}
	})
	if ev.AgentID != "support-bot" || ev.Subject == nil || ev.Subject.ID != ss.ID {
		t.Fatalf("event: %+v", ev)
	}
}
