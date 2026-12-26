// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

func TestStatus_ReportsRealState(t *testing.T) {
	e := newTestEnv(t)
	var st Status
	e.get("/api/v1/status").json(t, &st)
	if st.APIVersion != "1" || st.Version == "" || st.Now.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	ids := map[string]EngineStatus{}
	for _, en := range st.Engines {
		ids[en.ID] = en
	}
	for _, id := range []string{"scan", "verify", "fix", "guard", "recovery", "runtime", "assets", "evidence", "reports", "coverage", "incidents"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("engine %s missing", id)
		}
	}
	// The test machine has only the plain process runner: verification is
	// not available and says why.
	if st.Sandbox.Available || st.Sandbox.Kind != "process" || st.Sandbox.Reason == "" {
		t.Errorf("sandbox: %+v", st.Sandbox)
	}
	if v := ids["verify"]; v.Available || v.Reason == "" {
		t.Errorf("verify engine: %+v", v)
	}
	if ids["scan"].Available != true {
		t.Error("scan should be available (a runner is wired)")
	}
	if st.Model.Connected || st.Model.Reason == "" || st.Setup.ModelConnected {
		t.Errorf("model: %+v", st.Model)
	}
	if st.Findings.OpenTotal != 1 || st.Findings.OpenConfirmed != 0 {
		t.Errorf("findings: %+v", st.Findings)
	}
	if st.Approvals.Pending != 1 || st.Approvals.NextExpiresAt == nil {
		t.Errorf("approvals: %+v", st.Approvals)
	}
	if st.Guard.AgentsGuarded != 1 || !st.Setup.FirstScanDone || st.Project == nil || st.Project.Name != "shop" {
		t.Errorf("guard/setup/project: %+v %+v %+v", st.Guard, st.Setup, st.Project)
	}
	if len(st.Automation) != 3 || st.Automation[2].Environment != "production" || st.Automation[2].MaxLevel != 2 {
		t.Errorf("automation: %+v", st.Automation)
	}
}

func TestScans_StartRunAndFinish(t *testing.T) {
	e := newTestEnv(t)
	r := e.send("POST", "/api/v1/projects/"+e.projectID+"/scans", map[string]any{"kinds": []string{"secrets", "code"}})
	if r.StatusCode != 202 {
		t.Fatalf("start: %d %s", r.StatusCode, r.body)
	}
	var sc Scan
	r.json(t, &sc)
	if sc.Status != "queued" || len(sc.Steps) != 2 || sc.ProjectID != e.projectID {
		t.Fatalf("queued scan: %+v", sc)
	}
	deadline := time.Now().Add(10 * time.Second)
	for sc.Status != "done" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		e.get("/api/v1/scans/"+sc.ID).json(t, &sc)
	}
	if sc.Status != "done" || sc.Counts == nil || sc.Counts.High != 1 || sc.FinishedAt == nil {
		t.Fatalf("finished scan: %+v", sc)
	}
	var page Page[Scan]
	e.get("/api/v1/scans?project="+e.projectID).json(t, &page)
	if len(page.Items) != 2 || page.Items[0].ID != sc.ID {
		t.Fatalf("scan list (newest first, the stored copy merged): %+v", page.Items)
	}
	var fp FindingPage
	e.get("/api/v1/findings?severity=high").json(t, &fp)
	if len(fp.Items) != 1 || fp.Items[0].ID != "KST-2" || fp.Items[0].Kind != "secrets" {
		t.Fatalf("new finding: %+v", fp.Items)
	}
	var plan ScanPlan
	e.send("POST", "/api/v1/projects/"+e.projectID+"/scans/plan", map[string]any{}).json(t, &plan)
	if plan.FilesTotal != 2 || !plan.WithinBudget || len(plan.Kinds) != 7 {
		t.Fatalf("plan: %+v", plan)
	}
	for _, k := range plan.Kinds {
		if k.UsesModel || k.EstimatedUSD != nil {
			t.Fatalf("no model is set up, yet the plan prices %s", k.Kind)
		}
	}
}

func TestFindings_FiltersStatusAndBulkUndo(t *testing.T) {
	e := newTestEnv(t)
	var fp FindingPage
	e.get("/api/v1/findings?q=sql&status=open&label=lead&kind=code").json(t, &fp)
	if len(fp.Items) != 1 || *fp.Total != 1 || fp.Counts.BySeverity.Medium != 1 || fp.Counts.ByLabel.Lead != 1 || fp.Items[0].ID != "KST-1" {
		t.Fatalf("filtered: %+v", fp)
	}
	e.get("/api/v1/findings?severity=critical").json(t, &fp)
	if len(fp.Items) != 0 || fp.Items == nil {
		t.Fatalf("an empty list must be [] : %+v", fp)
	}
	if r := e.get("/api/v1/findings?limit=500"); r.StatusCode != 422 {
		t.Fatalf("limit 500: %d", r.StatusCode)
	}
	// KST-1 works as an id while one project is open.
	var d FindingDetail
	e.get("/api/v1/findings/KST-1").json(t, &d)
	if d.UID != e.findingUID || len(d.History) != 1 || d.DataFlow == nil || d.Fixes == nil {
		t.Fatalf("detail: %+v", d)
	}
	// Confirmed only through a reproduced proof.
	if r := e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "verified"}); r.StatusCode != 422 {
		t.Fatalf("verified by PATCH: %d", r.StatusCode)
	}
	// Acceptance: at most 90 days.
	if r := e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "accepted", "reason": "internal only",
		"approver": "Sam", "expires_at": time.Now().Add(91 * 24 * time.Hour).UTC().Format(time.RFC3339)}); r.StatusCode != 422 {
		t.Fatalf("91 days: %d", r.StatusCode)
	}
	exp := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	r := e.send("PATCH", "/api/v1/findings/"+e.findingUID, map[string]any{"status": "accepted", "reason": "internal only", "approver": "Sam", "expires_at": exp.Format(time.RFC3339)})
	if r.StatusCode != 200 {
		t.Fatalf("accept: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &d)
	if d.Status != "accepted" || d.Acceptance == nil || d.Acceptance.Approver != "Sam" || len(d.History) != 2 {
		t.Fatalf("accepted: %+v", d)
	}
	// Bulk change and undo puts the acceptance back exactly.
	var br BulkStatusResult
	e.send("POST", "/api/v1/findings/bulk", map[string]any{"ids": []string{e.findingUID, "fnd_missing"}, "status": "not_reproduced", "reason": "checked by hand"}).json(t, &br)
	if br.Updated != 1 || br.Failed != 1 || br.UndoToken == nil || br.Results[1].Error == nil || br.Results[1].Error.Status != 404 {
		t.Fatalf("bulk: %+v", br)
	}
	var undo BulkStatusResult
	e.send("POST", "/api/v1/findings/bulk/undo", map[string]any{"undo_token": *br.UndoToken}).json(t, &undo)
	if undo.Updated != 1 || undo.Results[0].Status != "accepted" || undo.UndoToken != nil {
		t.Fatalf("undo: %+v", undo)
	}
	e.get("/api/v1/findings/"+e.findingUID).json(t, &d)
	if d.Status != "accepted" || d.Acceptance == nil || d.Acceptance.Reason != "internal only" || !d.Acceptance.ExpiresAt.Equal(exp) {
		t.Fatalf("after undo: %+v", d.Acceptance)
	}
	if r := e.send("POST", "/api/v1/findings/bulk/undo", map[string]any{"undo_token": *br.UndoToken}); r.StatusCode != 410 {
		t.Fatalf("second undo: %d", r.StatusCode)
	}
	// Saved views.
	var v SavedView
	e.send("POST", "/api/v1/findings/views", map[string]any{"name": "Accepted in shop", "query": "status:accepted"}).json(t, &v)
	if r := e.send("POST", "/api/v1/findings/views", map[string]any{"name": "accepted in shop", "query": "x"}); r.StatusCode != 409 {
		t.Fatalf("duplicate view: %d", r.StatusCode)
	}
	var views ItemList[SavedView]
	e.get("/api/v1/findings/views").json(t, &views)
	if len(views.Items) != len(builtinViews)+1 || !views.Items[0].Builtin || views.Items[len(builtinViews)].ID != v.ID {
		t.Fatalf("views: %+v", views.Items)
	}
	if r := e.send("DELETE", "/api/v1/findings/views/"+v.ID, nil); r.StatusCode != 204 {
		t.Fatalf("delete view: %d", r.StatusCode)
	}
}

func TestGuard_AgentsSessionsPoliciesReplay(t *testing.T) {
	e := newTestEnv(t)
	var agents Page[Agent]
	e.get("/api/v1/guard/agents").json(t, &agents)
	if len(agents.Items) != 1 {
		t.Fatalf("agents: %+v", agents)
	}
	a := agents.Items[0]
	if a.Name != "billing-bot" || a.Team != "finance" || a.Kind != "mcp_client" || a.Status != "live" || *a.Calls24h != 2 || *a.Blocked24h != 1 || a.PolicyID != "local" {
		t.Fatalf("agent: %+v", a)
	}
	var calls Page[GuardCall]
	e.get("/api/v1/guard/sessions/"+e.sessionID+"/calls").json(t, &calls)
	if len(calls.Items) != 2 || calls.Items[0].Decision != "allowed" || calls.Items[1].Decision != "denied" || calls.Items[1].PrevHash != calls.Items[0].Hash {
		t.Fatalf("calls: %+v", calls.Items)
	}
	var sd GuardSessionDetail
	e.get("/api/v1/guard/sessions/"+e.sessionID).json(t, &sd)
	if sd.Chain.Result != "valid" || sd.Calls != 2 || sd.Decisions.Denied != 1 || sd.Decisions.Allowed != 1 {
		t.Fatalf("session: %+v", sd)
	}
	// A broken chain is reported.
	if _, err := e.db.Exec(`UPDATE guard_records SET tool='db.drop' WHERE session_id=? AND seq=1`, e.sessionID); err == nil {
		e.get("/api/v1/guard/sessions/"+e.sessionID).json(t, &sd)
		if sd.Chain.Result != "broken" || sd.Chain.BrokenAtSeq == nil {
			t.Fatalf("tampered session: %+v", sd.Chain)
		}
		if r := e.send("POST", "/api/v1/guard/sessions/"+e.sessionID+"/replay", map[string]any{}); r.StatusCode != 409 {
			t.Fatalf("replay of a broken record: %d", r.StatusCode)
		}
	} else {
		t.Logf("could not tamper with the record table: %v", err)
	}

	// Policy: edit with the right base version, refuse a stale one, sign.
	var p Policy
	e.get("/api/v1/guard/policies/local").json(t, &p)
	if p.Version != 1 || p.Signed || p.EffectiveMode != "monitor" {
		t.Fatalf("policy: %+v", p.PolicySummary)
	}
	enforcing := strings.Replace(p.YAML, "mode: monitor", "mode: enforce", 1)
	if r := e.send("PUT", "/api/v1/guard/policies/local", map[string]any{"yaml": enforcing, "base_version": 0}); r.StatusCode != 409 || problemOf(t, r).Code != "version_mismatch" {
		t.Fatalf("stale save: %d", r.StatusCode)
	}
	if r := e.send("PUT", "/api/v1/guard/policies/local", map[string]any{"yaml": "version: 1\nrules: [", "base_version": 1}); r.StatusCode != 422 {
		t.Fatalf("broken YAML saved: %d", r.StatusCode)
	}
	r := e.send("PUT", "/api/v1/guard/policies/local", map[string]any{"yaml": enforcing, "base_version": 1, "reason": "go live"})
	if r.StatusCode != 200 {
		t.Fatalf("save: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &p)
	if p.Version != 2 || p.Mode != "enforce" || p.EffectiveMode != "monitor" || p.Signed {
		t.Fatalf("saved unsigned: %+v", p.PolicySummary)
	}
	if r := e.send("POST", "/api/v1/guard/policies/local/sign", map[string]any{"version": 1}); r.StatusCode != 409 {
		t.Fatalf("sign stale version: %d", r.StatusCode)
	}
	e.send("POST", "/api/v1/guard/policies/local/sign", map[string]any{"version": 2}).json(t, &p)
	if !p.Signed || p.EffectiveMode != "enforce" || p.SignedBy == "" {
		t.Fatalf("signed: %+v", p.PolicySummary)
	}
	// Replay the session under a policy that denies every write.
	deny := "version: 1\nmode: enforce\ndefaults:\n  read: allow\n  write: deny\n"
	var rr ReplayResult
	sess2 := newSession(t, e)
	r = e.send("POST", "/api/v1/guard/sessions/"+sess2+"/replay", map[string]any{"policy_yaml": deny})
	if r.StatusCode != 200 {
		t.Fatalf("replay: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &rr)
	if rr.Calls != 1 || rr.Summary.WouldDeny != 1 || len(rr.Changed) != 1 || rr.Changed[0].Recorded != "allowed" || rr.Changed[0].Replayed != "denied" {
		t.Fatalf("replay result: %+v", rr)
	}
	// A person can put one agent in monitor or enforce.
	if r := e.send("PATCH", "/api/v1/guard/agents/billing-bot", map[string]any{"mode": "enforce", "reason": "ok"}); r.StatusCode != 422 {
		t.Fatalf("short reason: %d", r.StatusCode)
	}
	if r := e.send("PATCH", "/api/v1/guard/agents/billing-bot", map[string]any{"mode": "enforce", "reason": "ready to block"}); r.StatusCode != 200 {
		t.Fatalf("mode: %d %s", r.StatusCode, r.body)
	} else {
		var a Agent
		r.json(t, &a)
		if a.Mode != "enforce" {
			t.Fatalf("agent mode: %+v", a)
		}
	}
}

// newSession records a session with one write call that was allowed.
func newSession(t *testing.T, e *testEnv) string {
	rec := recorder.New(e.db)
	ss, err := rec.StartSession(t.Context(), recorder.SessionStart{Agent: "ops-bot", Source: "gateway"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Append(t.Context(), recorder.Record{SessionID: ss.ID, Kind: recorder.KindCall, Time: time.Now().UTC(), Tool: "files.write",
		Args: []byte(`{"path":"a.txt"}`), Decision: "allow", WouldBe: "allow", Data: []byte(`{"step":"policy","status":"ok","kind":"write"}`)}); err != nil {
		t.Fatal(err)
	}
	return ss.ID
}

func TestApprovals_DecideOnce(t *testing.T) {
	e := newTestEnv(t)
	var page Page[Approval]
	e.get("/api/v1/approvals").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].Kind != "guard_call" || page.Items[0].RequestedBy.Kind != "agent" || page.Items[0].OnTimeout != "deny" ||
		page.Items[0].ToolCall == nil || page.Items[0].ToolCall.Tool != "stripe.refund" {
		t.Fatalf("approvals: %+v", page.Items)
	}
	var a Approval
	e.send("POST", "/api/v1/approvals/"+e.approvalID+"/decide", map[string]any{"decision": "approve", "reason": "customer asked"}).json(t, &a)
	if a.State != "approved" || a.DecidedBy == nil || a.DecidedBy.Name != "pat" {
		t.Fatalf("decided: %+v", a)
	}
	if r := e.send("POST", "/api/v1/approvals/"+e.approvalID+"/decide", map[string]any{"decision": "deny"}); r.StatusCode != 409 || problemOf(t, r).Code != "already_decided" {
		t.Fatalf("second answer: %d %s", r.StatusCode, r.body)
	}
	e.get("/api/v1/approvals?state=decided").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].State != "approved" {
		t.Fatalf("decided list: %+v", page.Items)
	}
}

// TestRecovery_EndToEnd runs the real recovery engine through the API: an
// agent's session changed a captured SQLite database; the console previews,
// asks for approval, a person approves, the rows come back and are checked,
// then the recovery is undone.
func TestRecovery_EndToEnd(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	var sources ItemList[CaptureSource]
	e.get("/api/v1/recovery/sources").json(t, &sources)
	if len(sources.Items) != 1 || sources.Items[0].Status != "capturing" || sources.Items[0].RetentionDays != 14 || sources.Items[0].Kind != "sqlite" {
		t.Fatalf("sources: %+v", sources.Items)
	}
	var sessions Page[RecoverySession]
	e.get("/api/v1/recovery/sessions").json(t, &sessions)
	if len(sessions.Items) != 1 || sessions.Items[0].SessionID != sess || sessions.Items[0].Changes != 4 {
		t.Fatalf("sessions: %+v", sessions.Items)
	}
	var rc Recovery
	if r := e.send("POST", "/api/v1/recoveries", map[string]any{"session_ids": []string{sess}}); r.StatusCode != 202 {
		t.Fatalf("create: %d %s", r.StatusCode, r.body)
	} else {
		r.json(t, &rc)
	}
	rc = waitRecovery(t, e, rc.ID, "draft")
	if rc.PlanHash == "" || rc.Totals == nil || rc.Totals.Reinsert != 1 || rc.Totals.Restore != 2 {
		t.Fatalf("draft: %+v %+v", rc, rc.Totals)
	}
	var pv RecoveryPreview
	e.get("/api/v1/recoveries/"+rc.ID+"/preview?action=reinsert").json(t, &pv)
	if pv.PlanHash != rc.PlanHash || len(pv.Operations) != 1 || pv.Operations[0].Table != "orders" || pv.Operations[0].Target == nil {
		t.Fatalf("preview: %+v", pv)
	}
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/apply", map[string]any{"plan_hash": "stale"}); r.StatusCode != 409 || problemOf(t, r).Code != "plan_changed" {
		t.Fatalf("stale plan: %d", r.StatusCode)
	}
	r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/apply", map[string]any{"plan_hash": rc.PlanHash})
	if r.StatusCode != 202 {
		t.Fatalf("apply: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &rc)
	if rc.Status != "waiting_for_approval" || rc.ApprovalID == "" {
		t.Fatalf("waiting: %+v", rc)
	}
	var a Approval
	e.get("/api/v1/approvals/"+rc.ApprovalID).json(t, &a)
	if a.Kind != "recovery" || a.Subject == nil || a.Subject.ID != rc.ID {
		t.Fatalf("approval: %+v", a)
	}
	if r := e.send("POST", "/api/v1/approvals/"+rc.ApprovalID+"/decide", map[string]any{"decision": "approve"}); r.StatusCode != 403 {
		t.Fatalf("a recovery was approved without the person's device: %d", r.StatusCode)
	}
	if r := e.approveWithDevice(rc.ApprovalID); r.StatusCode != 200 {
		t.Fatalf("approve: %d %s", r.StatusCode, r.body)
	}
	deadline := time.Now().Add(15 * time.Second)
	for rc.Status != "applied" && rc.Status != "verified" && time.Now().Before(deadline) {
		if rc.Status == "failed" {
			t.Fatalf("apply failed: %v", rc.FailureReasons)
		}
		time.Sleep(25 * time.Millisecond)
		e.get("/api/v1/recoveries/"+rc.ID).json(t, &rc)
	}
	if rc.AppliedAt == nil || rc.ApprovedBy == nil || rc.ApprovedBy.Name != "pat" {
		t.Fatalf("applied: %+v", rc)
	}
	var chk RecoveryCheckResult
	vr := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/verify", nil)
	vr.json(t, &chk)
	if vr.StatusCode != 200 || chk.Result != "passed" || len(chk.Checks) < 2 {
		t.Fatalf("check: %d %s", vr.StatusCode, vr.body)
	}
	if r := e.sendConfirmed("POST", "/api/v1/recoveries/"+rc.ID+"/undo", map[string]any{"reason": "the agent was right"}); r.StatusCode != 202 {
		t.Fatalf("undo: %d %s", r.StatusCode, r.body)
	}
	rc = waitRecovery(t, e, rc.ID, "undone")
	if rc.UndoneAt == nil {
		t.Fatalf("undone: %+v", rc)
	}
}

func TestAssetsReportsEvidenceIncidentsCoverage(t *testing.T) {
	e := newTestEnv(t)
	// Assets.
	var as Asset
	r := e.send("POST", "/api/v1/assets", map[string]any{"kind": "domain", "value": "shop.example.com", "env": "production"})
	if r.StatusCode != 201 {
		t.Fatalf("add asset: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &as)
	if as.Status != "unverified" || !strings.HasPrefix(as.ProofRecord, "kestiro-verify=") || len(as.DNSNames) != 2 || as.VerifyFileURL == "" {
		t.Fatalf("asset: %+v", as)
	}
	if r := e.send("POST", "/api/v1/assets", map[string]any{"kind": "domain", "value": "", "env": "moon"}); r.StatusCode != 422 || len(problemOf(t, r).Errors) != 2 {
		t.Fatalf("bad asset: %d", r.StatusCode)
	}
	if r := e.send("DELETE", "/api/v1/assets/"+as.ID, nil); r.StatusCode != 204 {
		t.Fatalf("remove: %d", r.StatusCode)
	}
	if r := e.get("/api/v1/assets/" + as.ID); r.StatusCode != 404 {
		t.Fatalf("removed asset: %d", r.StatusCode)
	}
	// Reports.
	var rep Report
	e.send("POST", "/api/v1/reports", map[string]any{"kind": "findings", "format": "csv", "project_id": e.projectID}).json(t, &rep)
	deadline := time.Now().Add(10 * time.Second)
	for rep.Status != "ready" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		e.get("/api/v1/reports/"+rep.ID).json(t, &rep)
	}
	dl := e.get("/api/v1/reports/" + rep.ID + "/download")
	if rep.Status != "ready" || dl.StatusCode != 200 || !strings.HasPrefix(dl.Header.Get("Content-Type"), "text/csv") ||
		!strings.Contains(dl.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(string(dl.body), "KST-1") {
		t.Fatalf("report: %+v %d %v", rep, dl.StatusCode, dl.Header)
	}
	e.send("POST", "/api/v1/reports", map[string]any{"kind": "findings", "format": "pdf", "project_id": e.projectID}).json(t, &rep)
	deadline = time.Now().Add(10 * time.Second)
	for rep.Status != "ready" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		e.get("/api/v1/reports/"+rep.ID).json(t, &rep)
	}
	dl = e.get("/api/v1/reports/" + rep.ID + "/download")
	if rep.Status != "ready" || dl.StatusCode != 200 || !strings.HasPrefix(dl.Header.Get("Content-Type"), "application/pdf") ||
		!strings.HasPrefix(string(dl.body), "%PDF-") {
		t.Fatalf("pdf report: %+v %d %v", rep, dl.StatusCode, dl.Header)
	}
	if r := e.send("POST", "/api/v1/reports", map[string]any{"kind": "findings", "format": "zip"}); r.StatusCode != 422 {
		t.Fatalf("zip: %d", r.StatusCode)
	}
	// Evidence: a real signed bundle, then a changed file.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "proof.txt"), []byte("reproduced"), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadOrCreateSigner(filepath.Join(e.home, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: "test", Kind: "finding-proof"}, signer); err != nil {
		t.Fatal(err)
	}
	var ev EvidenceVerification
	e.send("POST", "/api/v1/evidence/verify", map[string]any{"path": dir}).json(t, &ev)
	if ev.Result != "valid" || ev.KeyID == "" || len(ev.Subjects) == 0 || !ev.Subjects[0].OK {
		t.Fatalf("valid bundle: %+v", ev)
	}
	if err := os.WriteFile(filepath.Join(dir, "proof.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.send("POST", "/api/v1/evidence/verify", map[string]any{"path": dir}).json(t, &ev)
	if ev.Result != "invalid" || ev.Subjects[0].OK {
		t.Fatalf("changed bundle: %+v", ev)
	}
	for _, reason := range ev.Reasons {
		if strings.Contains(strings.ToLower(reason), "dsse") {
			t.Fatalf("internal word in a reason: %q", reason)
		}
	}
	// Incidents: the GDPR clock, its draft and filing.
	var dls ItemList[Deadline]
	e.get("/api/v1/incidents/"+e.incidentID+"/deadlines").json(t, &dls)
	if len(dls.Items) == 0 || dls.Items[0].Regime != "gdpr" || dls.Items[0].Status != "running" || dls.Items[0].LegalReference == "" {
		t.Fatalf("deadlines: %+v", dls.Items)
	}
	draft := e.get("/api/v1/incidents/" + e.incidentID + "/deadlines/" + dls.Items[0].ID + "/draft")
	if draft.StatusCode != 200 || !strings.HasPrefix(draft.Header.Get("Content-Type"), "text/markdown") || !strings.Contains(string(draft.body), "Refunds sent twice") {
		t.Fatalf("draft: %d %s", draft.StatusCode, draft.body)
	}
	var d Deadline
	e.send("POST", "/api/v1/incidents/"+e.incidentID+"/deadlines/"+dls.Items[0].ID+"/filed", map[string]any{"reference": "DPA-2026-1", "by": "Sam"}).json(t, &d)
	if d.Status != "filed" || d.Reference != "DPA-2026-1" || d.FiledBy == nil || d.FiledBy.Name != "Sam" {
		t.Fatalf("filed: %+v", d)
	}
	// Coverage: two declared controls, twelve areas, a safety replay. The file
	// declares Kestiro Guard as owned (protected), but Guard only watches
	// billing-bot (its policy is not signed), so AI agents read "Monitored
	// only"; the finished scan makes code "Monitored only" too.
	var cov Coverage
	e.get("/api/v1/coverage").json(t, &cov)
	if len(cov.Domains) != 12 || cov.Summary["protected"] != 0 || cov.Summary["can_act"] != 1 || cov.Summary["monitored"] != 2 {
		t.Fatalf("coverage: %+v", cov.Summary)
	}
	var ctrls Page[Control]
	e.get("/api/v1/coverage/controls?domain=apps_apis").json(t, &ctrls)
	if len(ctrls.Items) != 1 || ctrls.Items[0].State != "can_act" || ctrls.Items[0].Health != "healthy" {
		t.Fatalf("controls: %+v", ctrls.Items)
	}
	var job Job
	e.send("POST", "/api/v1/coverage/playbooks/"+e.playbookID+"/simulate", nil).json(t, &job)
	if j := e.waitJob(job.ID); j.Status != "done" {
		t.Fatalf("replay job: %+v", j)
	}
	var pbs ItemList[Playbook]
	e.get("/api/v1/coverage/playbooks").json(t, &pbs)
	if len(pbs.Items) != 1 || pbs.Items[0].Simulation == nil || pbs.Items[0].Simulation.Status != "done" || pbs.Items[0].Level != 3 || pbs.Items[0].MaxLevel != 2 {
		t.Fatalf("playbooks: %+v", pbs.Items)
	}
	// Temporary block rule: ending it needs a reason, once.
	if r := e.send("POST", "/api/v1/runtime/block-rules/"+e.ruleID+"/remove", map[string]any{"reason": "no"}); r.StatusCode != 422 {
		t.Fatalf("short reason: %d", r.StatusCode)
	}
	var br BlockRule
	e.send("POST", "/api/v1/runtime/block-rules/"+e.ruleID+"/remove", map[string]any{"reason": "fix shipped"}).json(t, &br)
	if br.State != "removed" || br.EndReason != "fix shipped" {
		t.Fatalf("removed rule: %+v", br)
	}
	if r := e.send("POST", "/api/v1/runtime/block-rules/"+e.ruleID+"/remove", map[string]any{"reason": "fix shipped"}); r.StatusCode != 409 {
		t.Fatalf("second removal: %d", r.StatusCode)
	}
}

func TestSettings_AutomationBudgetModels(t *testing.T) {
	e := newTestEnv(t)
	// Above the maximum: refused with above_maximum.
	r := e.send("PUT", "/api/v1/settings/automation/production", map[string]any{"level": 3})
	if r.StatusCode != 422 || problemOf(t, r).Code != "above_maximum" {
		t.Fatalf("above max: %d %s", r.StatusCode, r.body)
	}
	// Raising needs a reason of 10 characters; production stops at Act and tell me.
	if r := e.send("PUT", "/api/v1/settings/automation/production/maximum", map[string]any{"max_level": 3, "reason": "short"}); r.StatusCode != 422 || problemOf(t, r).Code != "reason_required" {
		t.Fatalf("raise without reason: %d", r.StatusCode)
	}
	if r := e.send("PUT", "/api/v1/settings/automation/production/maximum", map[string]any{"max_level": 4, "reason": "we trust the playbooks"}); r.StatusCode != 422 {
		t.Fatalf("production to fully automatic: %d", r.StatusCode)
	}
	var a AutomationSettings
	e.sendConfirmed("PUT", "/api/v1/settings/automation/production/maximum", map[string]any{"max_level": 3, "reason": "replay showed no false actions"}).json(t, &a)
	prod := a.Environments[2]
	if prod.MaxLevel != 3 || prod.Raised == nil || prod.Raised.By.Name != "pat" || prod.DefaultMaxLevel != 2 {
		t.Fatalf("raised: %+v", prod)
	}
	e.send("PUT", "/api/v1/settings/automation/production", map[string]any{"level": 3}).json(t, &a)
	// Lowering the maximum lowers the level too, without a reason.
	a = AutomationSettings{}
	e.send("PUT", "/api/v1/settings/automation/production/maximum", map[string]any{"max_level": 1}).json(t, &a)
	if a.Environments[2].Level != 1 || a.Environments[2].Raised != nil {
		t.Fatalf("lowered: %+v", a.Environments[2])
	}
	if r := e.send("PUT", "/api/v1/settings/automation/moon", map[string]any{"level": 1}); r.StatusCode != 404 {
		t.Fatalf("unknown environment: %d", r.StatusCode)
	}
	// Budget.
	if r := e.send("PUT", "/api/v1/settings/budget", map[string]any{"per_command_usd": -1, "per_day_usd": 1, "per_month_usd": 1, "alert_at": 2}); r.StatusCode != 422 || len(problemOf(t, r).Errors) != 2 {
		t.Fatalf("bad budget: %d", r.StatusCode)
	}
	var b BudgetSettings
	e.send("PUT", "/api/v1/settings/budget", map[string]any{"per_command_usd": 2, "per_day_usd": 10, "per_month_usd": 100, "alert_at": 0.5}).json(t, &b)
	if b.PerDayUSD != 10 || b.PerMonthUSD != 100 || b.Windows == nil || b.Usage == nil {
		t.Fatalf("budget: %+v", b)
	}
	// Models: keys are never accepted or returned.
	if r := e.send("PUT", "/api/v1/settings/models", map[string]any{"default": "not a model"}); r.StatusCode != 422 {
		t.Fatalf("bad model: %d", r.StatusCode)
	}
	var ms ModelSettings
	e.send("PUT", "/api/v1/settings/models", map[string]any{"default": "anthropic:claude-opus-5-5"}).json(t, &ms)
	if ms.Default != "anthropic:claude-opus-5-5" || len(ms.Providers) < 7 || len(ms.Models) != 1 || ms.Models[0].PriceKnown {
		t.Fatalf("models: %+v", ms)
	}
	for _, p := range ms.Providers {
		if p.ID == "anthropic" && p.KeyConfigured {
			t.Fatal("a key is reported that the test home does not hold")
		}
	}
	cfg, _ := os.ReadFile(filepath.Join(e.home, "config.yaml"))
	if !strings.Contains(string(cfg), "claude-opus-5-5") {
		t.Fatalf("not saved to the config file: %s", cfg)
	}
}
