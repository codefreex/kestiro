// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestOpenAPI_EveryPathHasAHandler walks every path and method of
// docs/api/local-api.openapi.yaml against a running server with real
// engines and real data. For each one it checks that a handler answers (not
// the unknown-address fallback), that the status is one the contract
// documents (or covered by its default), and that a JSON body matches the
// documented schema (problem documents included).
func TestOpenAPI_EveryPathHasAHandler(t *testing.T) {
	e := newTestEnv(t)
	o := loadOpenAPI(t)
	ops := o.ops()
	if len(ops) < 90 {
		t.Fatalf("the contract lists %d operations; expected the full local API", len(ops))
	}
	paths := map[string]bool{}
	for _, op := range ops {
		paths[op.Path] = true
	}
	if len(paths) != 84 {
		t.Errorf("the contract has %d paths, want 84", len(paths))
	}

	// More real objects for the walk: a report, a job, a fix record, and a
	// captured database with a recovery preview.
	var rep Report
	e.send("POST", "/api/v1/reports", map[string]any{"kind": "findings", "format": "md"}).json(t, &rep)
	var job Job
	e.send("POST", "/api/v1/coverage/playbooks/"+e.playbookID+"/simulate", nil).json(t, &job)
	e.waitJob(job.ID)
	now := time.Now().UTC()
	fx := Fix{FixSummary: FixSummary{ID: "fix_seeded", FindingUID: e.findingUID, FindingID: "KST-1", Status: "ready", CreatedAt: now},
		Candidates:      []FixCandidate{{No: 1, Rank: 1, Summary: "Use a bound parameter", FilesChanged: 1, LinesAdded: 1, LinesRemoved: 1, Tests: TestSummary{Status: "passed"}}},
		ChosenCandidate: 1}
	if err := e.srv.recPut(context.Background(), "fix", fx.ID, now, fx); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.recPut(context.Background(), "fix_extra", fx.ID, now, fixExtra{Diffs: map[int]string{1: "--- a/app.py\n+++ b/app.py\n"},
		Logs: map[int]string{1: "ok"}, Passed: map[int]string{1: "passed"}}); err != nil {
		t.Fatal(err)
	}
	sess := e.seedCapture()
	var rc Recovery
	e.send("POST", "/api/v1/recoveries", map[string]any{"session_ids": []string{sess}}).json(t, &rc)
	waitRecovery(t, e, rc.ID, "draft")

	// Reads first, then writes, deletes last, sign-out at the very end.
	rank := map[string]int{"GET": 0, "POST": 1, "PUT": 1, "PATCH": 1, "DELETE": 2}
	sort.SliceStable(ops, func(i, j int) bool { return rank[ops[i].Method] < rank[ops[j].Method] })

	params := map[string]string{
		"project_id": e.projectID, "scan_id": e.scanID, "finding_id": e.findingUID, "view_id": "builtin-open",
		"fix_id": "fix_seeded", "candidate_no": "1", "agent_id": "billing-bot", "policy_id": "local",
		"session_id": e.sessionID, "rule_id": e.ruleID, "approval_id": e.approvalID, "source_id": "shop",
		"recovery_id": rc.ID, "asset_id": e.assetID, "report_id": rep.ID, "incident_id": e.incidentID,
		"deadline_id": e.deadlineID, "playbook_id": e.playbookID, "environment": "staging", "job_id": job.ID,
		"provider": "openai", "alert_id": "alr_absent",
	}
	policyVersion := func() int {
		var p Policy
		e.get("/api/v1/guard/policies/local").json(t, &p)
		return p.Version
	}
	starter := func() string {
		var p Policy
		e.get("/api/v1/guard/policies/local").json(t, &p)
		return p.YAML
	}
	bodies := map[string]func() any{
		"createProject":           func() any { return map[string]any{"path": t.TempDir(), "name": "second"} },
		"startScan":               func() any { return map[string]any{"kinds": []string{"secrets"}} },
		"planScan":                func() any { return map[string]any{} },
		"bulkUpdateFindingStatus": func() any { return map[string]any{"ids": []string{e.findingUID}, "status": "open"} },
		"undoBulkFindingStatus":   func() any { return map[string]any{"undo_token": "not-a-token"} },
		"saveFindingView":         func() any { return map[string]any{"name": "Mine", "query": "status:open", "sort": "newest"} },
		"updateFindingStatus":     func() any { return map[string]any{"status": "open"} },
		"startFix":                func() any { return map[string]any{} },
		"openFixPullRequest":      func() any { return map[string]any{"candidate_no": 1} },
		"setAgentMode":            func() any { return map[string]any{"mode": "monitor", "reason": "testing"} },
		"lintPolicy":              func() any { return map[string]any{"yaml": starter()} },
		"putPolicy": func() any {
			return map[string]any{"yaml": starter(), "base_version": policyVersion(), "reason": "test"}
		},
		"signPolicy":         func() any { return map[string]any{"version": policyVersion()} },
		"replayGuardSession": func() any { return map[string]any{} },
		"kill":               func() any { return map[string]any{"scope": "agent", "target": "billing-bot", "reason": "walk"} },
		"resume":             func() any { return map[string]any{"scope": "agent", "target": "billing-bot", "reason": "done walking"} },
		"removeBlockRule":    func() any { return map[string]any{"reason": "fixed in code"} },
		"decideApproval":     func() any { return map[string]any{"decision": "deny", "reason": "not now"} },
		"createRecovery":     func() any { return map[string]any{"session_ids": []string{e.sessionID}} },
		"applyRecovery":      func() any { return map[string]any{"plan_hash": "x"} },
		"undoRecovery":       func() any { return map[string]any{"reason": "test reason"} },
		"addAsset":           func() any { return map[string]any{"kind": "host", "value": "127.0.0.1:9", "env": "lab"} },
		"verifyAsset":        func() any { return map[string]any{"method": "file"} },
		"generateReport":     func() any { return map[string]any{"kind": "findings", "format": "md"} },
		"verifyEvidence":     func() any { return map[string]any{"path": t.TempDir()} },
		"putModelSettings":   func() any { return map[string]any{"default": "ollama:llama3"} },
		"testModel":          func() any { return map[string]any{"model": "ollama:kestiro-test-model"} },
		"putBudget": func() any {
			return map[string]any{"per_command_usd": 5, "per_day_usd": 25, "per_month_usd": 0, "alert_at": 0.8}
		},
		"putAutomationLevel":   func() any { return map[string]any{"level": 1} },
		"putAutomationMaximum": func() any { return map[string]any{"max_level": 2} },
		"putNotifications":     func() any { return defaultNotificationEvents() },
		"testNotification":     func() any { return map[string]any{"channel": "email"} },
		"putPreferences":       func() any { return map[string]any{"sound_enabled": false, "theme": "dark", "quality_3d": "low"} },
		"markDeadlineFiled":    func() any { return map[string]any{"reference": "CASE-1", "by": "Pat"} },
		"createSession":        func() any { return map[string]any{"token": e.srv.IssueLoginToken()} },
	}

	successes := 0
	for _, op := range ops {
		p := op.Path
		for k, v := range params {
			p = strings.ReplaceAll(p, "{"+k+"}", url.PathEscape(v))
		}
		if strings.Contains(p, "{") {
			t.Errorf("%s %s: no test value for a path parameter", op.Method, op.Path)
			continue
		}
		name := op.Method + " " + op.Path
		if op.ID == "streamEvents" {
			checkStream(t, e, p)
			successes++
			continue
		}
		var body any
		if f, ok := bodies[op.ID]; ok {
			body = f()
		} else if op.Method != "GET" && op.Method != "DELETE" {
			body = nil
		}
		client := e.client
		if op.ID == "deleteSession" {
			client = e.login() // sign out a second browser, not the walking one
		}
		if op.ID == "createSession" {
			// Sign in a second browser: a new session replaces the walking
			// one's cookie, and its session header would no longer match.
			client = &http.Client{Timeout: 20 * time.Second}
		}
		res := e.do(client, op.Method, "/api/v1"+p, body, nil)
		if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed {
			var pr Problem
			_ = json.Unmarshal(res.body, &pr)
			if pr.Code == "method_not_allowed" || pr.Detail == "There is no such API address." {
				t.Errorf("%s: no handler (%d %s)", name, res.StatusCode, pr.Detail)
				continue
			}
		}
		doc, ok := o.response(op, res.StatusCode)
		if !ok {
			t.Errorf("%s: status %d is not documented (%s)", name, res.StatusCode, res.body)
			continue
		}
		if res.StatusCode >= 300 {
			t.Logf("%s answered %d: %s", name, res.StatusCode, firstLine(res.body))
		}
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			successes++
			documented := false
			for _, s := range documented2xx(op) {
				if s == res.StatusCode {
					documented = true
				}
			}
			if !documented {
				t.Errorf("%s: success status %d is not one the contract lists (%v)", name, res.StatusCode, documented2xx(op))
			}
		}
		ct := res.Header.Get("Content-Type")
		if res.StatusCode >= 400 {
			if !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("%s: error %d is not a problem document (%s)", name, res.StatusCode, ct)
			}
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: /api answers must not be cached", name)
			}
		}
		if schema := o.schemaFor(doc, ct); schema != nil && len(res.body) > 0 && strings.Contains(ct, "json") {
			var v any
			if err := json.Unmarshal(res.body, &v); err != nil {
				t.Errorf("%s: body is not JSON: %v", name, err)
				continue
			}
			for _, msg := range o.validate(schema, v, "body") {
				t.Errorf("%s (%d): %s", name, res.StatusCode, msg)
			}
		}
		if res.Header.Get("X-Request-Id") == "" {
			t.Errorf("%s: no X-Request-Id", name)
		}
	}
	// Most operations must succeed with the seeded data, not just answer.
	if successes < 75 {
		t.Errorf("only %d of %d operations answered with success; the walk is not exercising the engines", successes, len(ops))
	}
}

func firstLine(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func checkStream(t *testing.T, e *testEnv, p string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/v1"+p, nil)
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("event stream: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Errorf("event stream: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}

func waitRecovery(t *testing.T, e *testEnv, id, want string) Recovery {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var rc Recovery
	for time.Now().Before(deadline) {
		e.get("/api/v1/recoveries/"+id).json(t, &rc)
		if rc.Status == want {
			return rc
		}
		if rc.Status == "failed" && want != "failed" {
			t.Fatalf("recovery %s failed: %v", id, rc.FailureReasons)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("recovery %s is %s, want %s: %v", id, rc.Status, want, rc.FailureReasons)
	return rc
}
