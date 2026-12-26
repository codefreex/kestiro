// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

func findingEvents(t *testing.T, e *testEnv) []RuntimeEvent {
	t.Helper()
	var page Page[RuntimeEvent]
	e.get("/api/v1/events?limit=200").json(t, &page)
	var out []RuntimeEvent
	for _, ev := range page.Items {
		// The seed scan finished before the console started; it is recorded once at
		// start (TestEvents_RecordsWhatFinishedBeforeTheConsole) and is not a change
		// made while the console runs, which is what these tests count.
		if ev.Subject != nil && ev.Subject.ID == e.scanID {
			continue
		}
		if strings.HasPrefix(ev.Kind, "finding.") || strings.HasPrefix(ev.Kind, "scan.") {
			out = append(out, ev)
		}
	}
	return out
}

func waitForEvents(t *testing.T, e *testEnv, want int, within time.Duration) []RuntimeEvent {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		evs := findingEvents(t, e)
		if len(evs) >= want || time.Now().After(deadline) {
			return evs
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestWatchFindings_TerminalChangesReachTheConsole: a change made with
// `kestiro findings update` or a `kestiro scan` in another process must reach
// an open console over the event stream (the console found nothing changed
// until a reload). A change made in the console is announced once, not twice.
func TestWatchFindings_TerminalChangesReachTheConsole(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t)
	other := findings.New(e.db, findings.Options{}) // what the CLI process uses

	// 1. The terminal marks the finding as being fixed.
	if _, err := other.UpdateStatus(ctx, "", e.findingUID, findings.StatusChange{To: core.StatusFixing, Actor: "dana"}); err != nil {
		t.Fatal(err)
	}
	evs := waitForEvents(t, e, 1, 8*time.Second)
	if len(evs) != 1 || evs[0].Kind != "finding.status_changed" || evs[0].Subject == nil || evs[0].Subject.ID != e.findingUID ||
		!strings.Contains(evs[0].Title, "KST-1 is now") || evs[0].ActorName != "dana" {
		t.Fatalf("terminal change: %+v", evs)
	}

	// 2. The console changes it back: its own event only, no copy from the watcher.
	if r := e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "open"}); r.StatusCode != 200 {
		t.Fatalf("patch: %d %s", r.StatusCode, r.body)
	}
	time.Sleep(settleDelay + 2*time.Second)
	if evs := findingEvents(t, e); len(evs) != 2 {
		t.Fatalf("a console change must be announced once, got %d events: %+v", len(evs), evs)
	}

	// 3. A scan finishes in another process.
	sc, err := other.StartScan(ctx, e.projectID, findings.ScanStart{Kinds: []string{"code"}, Source: findings.SystemActor})
	if err != nil {
		t.Fatal(err)
	}
	in := findings.Input{Finding: core.Finding{Kind: "secrets", RuleID: "aws-key", CWE: "CWE-798", Title: "AWS access key in code",
		Description: "A key is committed.", Severity: core.SevHigh, Label: core.LabelLikely, Confidence: 0.9, Location: core.Location{File: "config.py", StartLine: 3}}}
	if _, err := other.Ingest(ctx, e.projectID, sc.ID, []findings.Input{in}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := other.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100}); err != nil {
		t.Fatal(err)
	}
	evs = waitForEvents(t, e, 3, 8*time.Second)
	if len(evs) != 3 {
		t.Fatalf("terminal scan: %+v", evs)
	}
	scanEv := evs[0] // newest first
	if scanEv.Kind != "scan.finished" || scanEv.Subject == nil || scanEv.Subject.ID != sc.ID || !strings.Contains(scanEv.Summary, "1 new finding") {
		t.Fatalf("terminal scan event: %+v", scanEv)
	}
	// The finding the scan created is covered by the scan's event, not listed on its own.
	time.Sleep(settleDelay + time.Second)
	if evs := findingEvents(t, e); len(evs) != 3 {
		t.Fatalf("scan findings must not be announced one by one: %+v", evs)
	}

	// 4. The console changes the new finding in bulk while, at the same moment, the terminal
	// changes the first one: the bulk change is announced once and the terminal change is not lost.
	list, err := other.List(ctx, findings.Filter{ProjectID: e.projectID})
	if err != nil {
		t.Fatal(err)
	}
	var second string
	for _, f := range list {
		if f.UID != e.findingUID {
			second = f.UID
		}
	}
	if r := e.send("POST", "/api/v1/findings/bulk", map[string]any{"ids": []string{second}, "status": "fixed"}); r.StatusCode != 200 {
		t.Fatalf("bulk: %d %s", r.StatusCode, r.body)
	}
	if _, err := other.UpdateStatus(ctx, "", e.findingUID, findings.StatusChange{To: core.StatusFixing, Actor: "dana"}); err != nil {
		t.Fatal(err)
	}
	waitForEvents(t, e, 5, 8*time.Second)
	time.Sleep(settleDelay + time.Second)
	evs = findingEvents(t, e)
	if len(evs) != 5 {
		t.Fatalf("want the bulk event and the terminal change, once each: %+v", evs)
	}
	var sawTerminal bool
	for _, ev := range evs[:2] {
		if ev.Subject != nil && ev.Subject.ID == e.findingUID && ev.ActorName == "dana" {
			sawTerminal = true
		}
	}
	if !sawTerminal {
		t.Fatalf("the terminal change next to a console change was not announced: %+v", evs[:2])
	}

	// 5. The console reopens a finding and the terminal changes the same finding a moment later:
	// the terminal's change is a different change and must still be announced.
	if r := e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "open"}); r.StatusCode != 200 {
		t.Fatalf("patch: %d %s", r.StatusCode, r.body)
	}
	if _, err := other.UpdateStatus(ctx, "", e.findingUID, findings.StatusChange{To: core.StatusFixing, Actor: "dana"}); err != nil {
		t.Fatal(err)
	}
	evs = waitForEvents(t, e, 7, 8*time.Second)
	if len(evs) != 7 || evs[0].ActorName != "dana" || !strings.HasSuffix(evs[0].Title, "is now Being fixed") {
		t.Fatalf("same finding, console then terminal: %+v", evs[:2])
	}
}
