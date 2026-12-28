// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/missions/missionstest"
	"github.com/codefreex/kestiro/pkg/notify"
)

// scriptedJobs is a test server with the real thread engine and a scripted
// model, so a job does what it would do for a customer.
func scriptedJobs(t *testing.T, script func(int, missionstest.Request) string, opts ...func(*Options)) *testEnv {
	t.Helper()
	prev := automationTick
	automationTick = 50 * time.Millisecond
	t.Cleanup(func() { automationTick = prev })
	SetScheduledJobRunner(nil)
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	model := &missionstest.Model{Script: script}
	SetMissionModel(func(context.Context, string) (missions.Model, error) { return model, nil })
	t.Cleanup(func() { SetMissionModel(nil) })
	return newTestEnv(t, append(opts, func(o *Options) { o.Logf = t.Logf })...)
}

func (e *testEnv) startJob(body map[string]any) ScheduledJobView {
	e.t.Helper()
	var j ScheduledJobView
	r := e.send("POST", "/api/v1/scheduled-jobs", body)
	if r.StatusCode != 201 {
		e.t.Fatalf("create: %d %s", r.StatusCode, r.body)
	}
	r.json(e.t, &j)
	e.send("POST", "/api/v1/scheduled-jobs/"+j.ID+"/review", map[string]any{"fingerprint": j.Fingerprint}).json(e.t, &j)
	if r := e.send("POST", "/api/v1/scheduled-jobs/"+j.ID+"/resume", nil); r.StatusCode != 200 {
		e.t.Fatalf("resume: %d %s", r.StatusCode, r.body)
	}
	return j
}

func (e *testEnv) jobRuns(id string, n int) []ScheduledJobRunView {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var runs Page[ScheduledJobRunView]
		e.get("/api/v1/scheduled-jobs/"+id+"/runs").json(e.t, &runs)
		if len(runs.Items) == n && runs.Items[0].Status != "running" {
			return runs.Items
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("want %d finished runs, have %+v", n, runs.Items)
		}
	}
}

// AUT-008: a job that adds block rules for confirmed findings stops at its
// limit, pauses for a person and says why. Nothing in the run is made up:
// the rules are the ones the running proxy reads.
func TestREQ_AUT008_AJobStopsAtItsLimitOfBlockRules(t *testing.T) {
	var refs []string
	e := scriptedJobs(t, func(n int, _ missionstest.Request) string {
		if n < len(refs) {
			return missionstest.JSON(nil, 0, "Blocking "+refs[n]+".", false, missionstest.Call("add_block_rule", map[string]any{"id": refs[n]}))
		}
		return missionstest.JSON(nil, 0, "Done.", true)
	})
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	mid, err := assets.MachineID()
	if err != nil {
		t.Skip(err)
	}
	exec(`UPDATE assets SET proof_method='https_file', verified_at=?, machine_id=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), mid, e.assetID)

	st := findings.New(e.db, findings.Options{})
	sc, err := st.StartScan(ctx, e.projectID, findings.ScanStart{Kinds: []string{"web"}, Source: findings.SystemActor})
	if err != nil {
		t.Fatal(err)
	}
	var in []findings.Input
	for i, p := range []string{"/orders", "/login", "/invoices"} {
		in = append(in, findings.Input{Finding: core.Finding{Kind: "code", RuleID: "sql-concat", CWE: "CWE-89", Title: "SQL injection in GET " + p,
			Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: fmt.Sprintf("r%d.py", i), StartLine: 1, Snippet: "GET " + p + "?q=1"}}})
	}
	if _, err := st.Ingest(ctx, e.projectID, sc.ID, in, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE findings SET label='verified', evidence_ref='ev_test', evidence_verified_at=first_seen WHERE title LIKE 'SQL injection in GET%'`)
	// The proof of this one does not say where the flaw is reached.
	if _, err := st.Ingest(ctx, e.projectID, sc.ID, []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "sql-concat", CWE: "CWE-89", Title: "Query built from input",
		Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "jobs/report.py", StartLine: 1, Snippet: "run(q)"}}}}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE findings SET label='verified', evidence_ref='ev_test', evidence_verified_at=first_seen WHERE title='Query built from input'`)
	list, err := st.List(ctx, findings.Filter{ProjectID: e.projectID})
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed, nowhere := "", ""
	for _, f := range list {
		if f.Title == "Query built from input" {
			nowhere = f.ID
		} else if f.Label == core.LabelVerified {
			refs = append(refs, f.ID)
		} else {
			unconfirmed = f.ID
		}
	}
	// A finding that is not confirmed gets no rule and does not count.
	refs = append([]string{unconfirmed, nowhere}, refs...)

	if r := e.send("PUT", "/api/v1/settings/automation/lab", map[string]any{"level": 3}); r.StatusCode != 200 {
		t.Fatalf("level: %d %s", r.StatusCode, r.body)
	}
	j := e.startJob(map[string]any{"name": "Block confirmed attacks", "prompt": "Add a block rule for every confirmed finding.", "project_id": e.projectID,
		"asset_ids": []string{e.assetID}, "environment": "lab", "max_level": 3, "schedule": map[string]any{"cron": "0 3 * * 1"},
		"budget": map[string]any{"per_run_usd": 0.5, "per_day_usd": 1, "per_month_usd": 5}, "caps": map[string]any{"rules": 2}})
	if r := e.send("POST", "/api/v1/scheduled-jobs/"+j.ID+"/run", nil); r.StatusCode != 202 {
		t.Fatalf("run: %d %s", r.StatusCode, r.body)
	}
	run := e.jobRuns(j.ID, 1)[0]
	calls := string(e.get("/api/v1/threads/" + run.TaskID + "/tool-calls").body)
	rules, err := e.srv.rules.Active(ctx)
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	for _, r := range rules {
		if r.CreatedBy == "Kestiro scheduled job" {
			made++
			if r.ExpiresAt == nil || time.Until(*r.ExpiresAt) > 15*24*time.Hour {
				t.Errorf("rule %s does not end by itself", r.ID)
			}
		}
	}
	if made != 2 || run.Status != "failed" || !strings.Contains(run.Detail, "2 new protection rules") {
		t.Fatalf("%d rules, run %+v\ncalls %s", made, run, calls)
	}
	if !strings.Contains(calls, "a person has to add this rule: kestiro runtime rules add --finding "+nowhere) {
		t.Fatalf("a flaw without a known place: %s", calls)
	}
	if !strings.Contains(calls, "is not confirmed yet") {
		t.Fatalf("the unconfirmed finding was not refused: %s", calls)
	}
	if j = e.job(j.ID); j.State != "paused" || !strings.Contains(j.StateReason, "most it may change") {
		t.Fatalf("the job is %s: %q", j.State, j.StateReason)
	}

	// The same job on a system whose proof ran out changes nothing.
	exec(`UPDATE assets SET verified_at=? WHERE id=?`, time.Now().Add(-400*24*time.Hour).UTC().Format(time.RFC3339Nano), e.assetID)
	if r := e.send("POST", "/api/v1/scheduled-jobs/"+j.ID+"/run", nil); r.StatusCode/100 == 2 {
		t.Fatalf("a job ran on a system that is not verified: %s", r.body)
	}
}

// UIP-061: a finding of a scan that ran while the console was closed still
// starts its job when the console opens again, once.
func TestREQ_UIP061_AFindingWhileTheConsoleWasClosedIsNotMissed(t *testing.T) {
	e := scriptedJobs(t, func(int, missionstest.Request) string { return missionstest.JSON(nil, 0, "Looked at it.", true) })
	j := e.startJob(map[string]any{"name": "New findings", "prompt": "Look at the new finding.", "project_id": e.projectID, "max_level": 1,
		"triggers": []map[string]any{{"kind": "finding_created"}}, "budget": map[string]any{"per_run_usd": 0.5, "per_day_usd": 1, "per_month_usd": 5}})
	ctx := context.Background()
	st := findings.New(e.db, findings.Options{})
	add := func(title string, line int) {
		t.Helper()
		sc, err := st.StartScan(ctx, e.projectID, findings.ScanStart{Kinds: []string{"code"}, Source: findings.SystemActor})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Ingest(ctx, e.projectID, sc.ID, []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: title, Title: title,
			Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: title + ".py", StartLine: line}}}}, findings.IngestOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	add("while-open", 1)
	run := e.jobRuns(j.ID, 1)[0]
	if run.Cause != "trigger" || run.Status != "finished" {
		t.Fatalf("run %+v", run)
	}
	a := &automationAPI{s: e.srv}
	e.srv.Close()

	add("while-closed", 2)
	var newest int64
	if err := e.db.QueryRowContext(ctx, `SELECT MAX(id) FROM finding_events`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if got := a.firstFindingEvent(ctx); got >= newest {
		t.Fatalf("goes on at %d and misses event %d", got, newest)
	}
	// Findings of last week are history.
	if _, err := e.db.ExecContext(ctx, `UPDATE finding_events SET at=?`, time.Now().Add(-7*24*time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if got := a.firstFindingEvent(ctx); got != newest {
		t.Fatalf("goes on at %d, want %d", got, newest)
	}
}

// UIP-061: from the moment the console runs, no new finding is skipped, also
// when the watcher gets its first turn late.
func TestREQ_UIP061_TheWatchStartsWithTheConsole(t *testing.T) {
	for range 5 {
		e := newTestEnv(t)
		if _, ok, err := (&notify.ChannelStore{DB: e.db}).Mark(context.Background(), jobFindingsMark); err != nil || !ok {
			t.Fatalf("the console runs before the place to read findings from is known (%v)", err)
		}
	}
}

// UIP-061: a recovery that fails gives the jobs that wait for a failed
// restore their signal, once, and tells people.
func TestREQ_UIP061_AFailedRecoveryGivesItsSignal(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	e := newTestEnv(t)
	if r := e.send("POST", "/api/v1/alerts/channels", map[string]any{"kind": "webhook", "settings": map[string]any{"url": "http://127.0.0.1:9/hook"}}); r.StatusCode != 201 {
		t.Fatalf("channel: %d %s", r.StatusCode, r.body)
	}
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	rc, pv := e.draft(sess)
	shop.setDown(true)
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	rc = waitRecovery(t, e, rc.ID, "failed")
	time.Sleep(1500 * time.Millisecond) // the alerts read the store's own record too
	var n int
	var detail string
	if err := e.db.QueryRow(`SELECT COUNT(*), COALESCE(MAX(detail),'') FROM scheduled_job_signals WHERE kind='restore_failed'`).Scan(&n, &detail); err != nil || n != 1 || !strings.Contains(detail, "webshop") {
		t.Fatalf("%d signals, %q, %v", n, detail, err)
	}
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM notify_queue WHERE event LIKE '%"recovery.check_failed"%'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d alerts, %v", n, err)
	}
}
