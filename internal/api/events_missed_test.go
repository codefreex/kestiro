// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

func allEvents(t *testing.T, e *testEnv) []RuntimeEvent {
	t.Helper()
	var page Page[RuntimeEvent]
	e.get("/api/v1/events?limit=200").json(t, &page)
	return page.Items
}

func eventsAbout(evs []RuntimeEvent, kind, subject string) []RuntimeEvent {
	var out []RuntimeEvent
	for _, ev := range evs {
		if ev.Kind == kind && ev.Subject != nil && ev.Subject.ID == subject {
			out = append(out, ev)
		}
	}
	return out
}

// TestEvents_RecordsWhatFinishedBeforeTheConsole: a scan and Guard decisions
// made before `kestiro ui` started are in /events (Recent activity read
// nothing), and a second start does not record them again.
func TestEvents_RecordsWhatFinishedBeforeTheConsole(t *testing.T) {
	e := newTestEnv(t)
	check := func(when string) {
		t.Helper()
		evs := allEvents(t, e)
		scans := eventsAbout(evs, "scan.finished", e.scanID)
		if len(scans) != 1 || scans[0].Title != "Finished scanning shop" || !strings.Contains(scans[0].Summary, "1 finding") ||
			scans[0].Payload["findings"] != float64(1) || scans[0].Payload["new_findings"] != float64(1) {
			t.Fatalf("%s: scan events %+v", when, scans)
		}
		blocks := eventsAbout(evs, "guard.blocked", e.sessionID)
		if len(blocks) != 1 || !strings.Contains(blocks[0].Title, "db.delete_rows") {
			t.Fatalf("%s: blocked events %+v", when, blocks)
		}
		checked := eventsAbout(evs, "guard.checked", e.sessionID)
		if len(checked) != 1 || checked[0].Title != "Guard checked and allowed 1 action from billing-bot" ||
			checked[0].Payload["allowed"] != float64(1) || checked[0].AgentID != "billing-bot" || checked[0].Source != "guard" {
			t.Fatalf("%s: checked events %+v", when, checked)
		}
	}
	check("first start")

	// A second console on the same database records nothing twice.
	srv, err := New(context.Background(), Options{DB: e.db, Home: e.home, ConfigPath: filepath.Join(e.home, "config.yaml"), Actor: "pat",
		Runners: Runners{Scan: e.fakeScan}, Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	setCurrentBus(e.srv.bus)
	check("second start")
}

// TestEvents_GuardChecksFromAnotherProcessAreBatched: calls Guard lets
// through in another process show up as one guard.checked event per burst,
// not one event per call and not none at all.
func TestEvents_GuardChecksFromAnotherProcessAreBatched(t *testing.T) {
	e := newTestEnv(t, func(o *Options) { o.WatchInterval = 20 * time.Millisecond })
	// The environment recorded a call that was let through. On a fast computer
	// the calls below would still belong to its burst, so let that one end.
	for end := time.Now().Add(8 * time.Second); len(eventsAbout(allEvents(t, e), "guard.checked", e.sessionID)) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no event for the call that the environment recorded")
		}
	}
	rec := recorder.New(e.db)
	var last int64
	for i := 0; i < 3; i++ {
		r, err := rec.Append(context.Background(), recorder.Record{SessionID: e.sessionID, Kind: recorder.KindCall, Time: time.Now().UTC(),
			Tool: "db.query", Args: json.RawMessage(`{"sql":"select 1"}`), Decision: "allow", WouldBe: "deny", RuleID: "no-bulk-delete",
			Data: json.RawMessage(`{"step":"policy","status":"ok"}`)})
		if err != nil {
			t.Fatal(err)
		}
		last = r.Seq
	}
	deadline := time.Now().Add(8 * time.Second)
	var got []RuntimeEvent
	for time.Now().Before(deadline) {
		got = nil
		for _, ev := range eventsAbout(allEvents(t, e), "guard.checked", e.sessionID) {
			if ev.Payload["through_seq"] == float64(last) {
				got = append(got, ev)
			}
		}
		if len(got) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(got) != 1 {
		t.Fatalf("checked events for the new calls: %+v", got)
	}
	ev := got[0]
	if ev.Payload["allowed"] != float64(3) || ev.Payload["would_block"] != float64(3) ||
		ev.Title != "Guard checked and allowed 3 actions from billing-bot" || !strings.Contains(ev.Summary, "would have been blocked") {
		t.Fatalf("event: %+v", ev)
	}
	// Exactly one event covers the burst.
	time.Sleep(800 * time.Millisecond)
	n := 0
	for _, x := range eventsAbout(allEvents(t, e), "guard.checked", e.sessionID) {
		if x.Payload["through_seq"].(float64) > 2 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one batched event for the burst, got %d", n)
	}
}
