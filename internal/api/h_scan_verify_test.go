// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/verify"
)

func (e *testEnv) waitScan(id string, ok func(Scan) bool) Scan {
	e.t.Helper()
	var sc Scan
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		sc = Scan{}
		if r := e.get("/api/v1/scans/" + id); r.StatusCode != 200 {
			e.t.Fatalf("scan: %d %s", r.StatusCode, r.body)
		} else {
			r.json(e.t, &sc)
		}
		if ok(sc) {
			return sc
		}
	}
	e.t.Fatalf("the scan never got there: %+v %+v", sc, sc.Verification)
	return sc
}

func (e *testEnv) saveVerify(scanID, state string) {
	e.t.Helper()
	if _, err := e.db.Exec(`INSERT OR REPLACE INTO verify_auto_state(project_id, scan_id, state, updated_at) VALUES(?,?,?,?)`, e.projectID, scanID, state, time.Now().Unix()); err != nil {
		e.t.Fatal(err)
	}
}

// TestREQ_DET020_ConsoleShowsReproducing: a scan from the console reproduces
// its serious findings unless that is switched off, the page can follow it,
// and Continue picks up what was left.
func TestREQ_DET020_ConsoleShowsReproducing(t *testing.T) {
	step, reached := make(chan struct{}), make(chan struct{}, 4)
	var asked []bool
	var e *testEnv
	run := func(ctx context.Context, scanID string, on func(string, verify.AutoProgress), p verify.AutoProgress, end string) error {
		on(scanID, p)
		reached <- struct{}{}
		select {
		case <-step:
		case <-ctx.Done():
			e.saveVerify(scanID, `{"status":"stopped","total":2,"done":1,"confirmed":1,"left":["KST-1"],"stopped":"interrupted","why":"it was interrupted"}`)
			return ctx.Err()
		}
		e.saveVerify(scanID, end)
		return nil
	}
	continued := 0
	e = newTestEnv(t, func(o *Options) {
		o.Runners.Scan = func(ctx context.Context, job ScanJob) (*ScanOutcome, error) {
			out, err := e.fakeScan(ctx, job)
			asked = append(asked, job.Verify)
			if err != nil || !job.Verify {
				return out, err
			}
			return out, run(ctx, out.ScanID, job.OnVerify, verify.AutoProgress{Total: 2, Done: 1, Confirmed: 1, Current: "KST-1"},
				`{"status":"stopped","total":2,"done":1,"confirmed":1,"left":["KST-1"],"stopped":"no_isolation","why":"Docker is not running"}`)
		}
		o.Runners.VerifyScan = func(ctx context.Context, job ScanVerifyJob) (*verify.AutoResult, error) {
			continued++
			return &verify.AutoResult{Confirmed: 2}, run(ctx, job.ScanID, job.OnVerify, verify.AutoProgress{Total: 2, Done: 1, Confirmed: 1, Current: "KST-1"},
				`{"status":"done","total":2,"done":2,"confirmed":2}`)
		}
	})
	start := func(body map[string]any) Scan {
		t.Helper()
		var sc Scan
		r := e.send("POST", "/api/v1/projects/"+e.projectID+"/scans", body)
		if r.StatusCode != 202 {
			t.Fatalf("start: %d %s", r.StatusCode, r.body)
		}
		r.json(t, &sc)
		return sc
	}

	sc := start(map[string]any{"kinds": []string{"secrets"}})
	if sc.Verification == nil || sc.Verification.Status != "waiting" {
		t.Fatalf("a new scan does not announce the step: %+v", sc.Verification)
	}
	<-reached
	live := e.waitScan(sc.ID, func(s Scan) bool { return s.Verification != nil && s.Verification.Status == "running" })
	if live.Status != "running" || live.Verification.Current == nil || live.Verification.Current.ID != "KST-1" || live.Verification.Current.UID == "" || live.Verification.Done != 1 || live.Verification.Total != 2 ||
		live.Steps[0].Status != "done" || live.Counts == nil || live.Counts.High != 1 {
		t.Fatalf("while reproducing: %+v %+v", live, live.Verification)
	}
	step <- struct{}{}
	end := e.waitScan(sc.ID, func(s Scan) bool { return s.Status == "done" })
	if v := end.Verification; v == nil || v.Status != "stopped" || v.StopReason != "no_isolation" || len(v.Left) != 1 || v.Detail == "" {
		t.Fatalf("after the scan: %+v", v)
	}

	// Continue, and the scan's own result does not change by it.
	r := e.send("POST", "/api/v1/scans/"+sc.ID+"/verify", map[string]any{})
	if r.StatusCode != 202 {
		t.Fatalf("continue: %d %s", r.StatusCode, r.body)
	}
	<-reached
	if r := e.send("POST", "/api/v1/scans/"+sc.ID+"/verify", map[string]any{}); r.StatusCode != 409 {
		t.Fatalf("twice at once: %d", r.StatusCode)
	}
	step <- struct{}{}
	end = e.waitScan(sc.ID, func(s Scan) bool { return s.Status == "done" })
	if v := end.Verification; v.Status != "done" || v.Confirmed != 2 || end.FinishedAt == nil {
		t.Fatalf("after continue: %+v %+v", end, v)
	}

	// Cancel while it reproduces: what is left can be continued.
	sc = start(map[string]any{"kinds": []string{"secrets"}, "verify": true})
	<-reached
	e.waitScan(sc.ID, func(s Scan) bool { return s.Verification != nil && s.Verification.Status == "running" })
	if r := e.send("POST", "/api/v1/scans/"+sc.ID+"/cancel", map[string]any{}); r.StatusCode != 202 {
		t.Fatalf("cancel: %d %s", r.StatusCode, r.body)
	}
	end = e.waitScan(sc.ID, func(s Scan) bool { return s.Status == "cancelled" })
	if v := end.Verification; v == nil || v.Status != "stopped" || v.StopReason != "interrupted" {
		t.Fatalf("after cancel: %+v", v)
	}
	if end.Steps[0].Status != "done" {
		t.Fatalf("a check that had finished is shown as %s", end.Steps[0].Status)
	}

	// Switched off.
	sc = start(map[string]any{"kinds": []string{"secrets"}, "verify": false})
	end = e.waitScan(sc.ID, func(s Scan) bool { return s.Status == "done" })
	if end.Verification != nil || len(asked) != 3 || asked[2] {
		t.Fatalf("switched off: %+v %v", end.Verification, asked)
	}

	// A scan from a terminal shows it too, and can be continued.
	e.saveVerify(e.scanID, `{"status":"stopped","total":1,"done":0,"confirmed":0,"left":["KST-1"],"stopped":"no_model","why":"no AI model is connected to write the tests"}`)
	old := e.waitScan(e.scanID, func(Scan) bool { return true })
	if v := old.Verification; v == nil || v.StopReason != "no_model" {
		t.Fatalf("a terminal scan: %+v", v)
	}
	if r := e.send("POST", "/api/v1/scans/"+e.scanID+"/verify", map[string]any{}); r.StatusCode != 202 {
		t.Fatalf("continue a terminal scan: %d %s", r.StatusCode, r.body)
	}
	<-reached
	step <- struct{}{}
	old = e.waitScan(e.scanID, func(s Scan) bool { return s.Status == "done" })
	if old.Verification.Status != "done" || continued != 2 {
		t.Fatalf("%+v, continued %d times", old.Verification, continued)
	}
	var page Page[Scan]
	e.get("/api/v1/scans?project="+e.projectID).json(t, &page)
	seen := map[string]int{}
	for _, s := range page.Items {
		seen[s.ID]++
	}
	if seen[e.scanID] != 1 || len(page.Items) != 4 {
		t.Fatalf("scan list: %v", seen)
	}
	if r := e.send("POST", "/api/v1/scans/scn_none/verify", map[string]any{}); r.StatusCode != 404 {
		t.Fatalf("unknown scan: %d", r.StatusCode)
	}
}
