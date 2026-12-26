// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/scan/profile"
)

func leakedKey(t *testing.T, e *testEnv) string {
	t.Helper()
	ing, err := e.srv.fnd.Ingest(context.Background(), e.projectID, "", []findings.Input{{Kind: "secrets", RuleID: "secret.github-pat", CWE: "CWE-798", Title: "GitHub token in the code",
		Severity: core.SevHigh, Label: core.LabelLikely, Source: "kestiro", Location: core.Location{File: "deploy.env", StartLine: 1, Snippet: "GITHUB_TOKEN=ghp_..."}}}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return ing.IDs[0]
}

// TestScanDepth_ContractWalk calls every operation of the fragment and checks
// the answers against it.
func TestScanDepth_ContractWalk(t *testing.T) {
	asked := 0
	e := newTestEnv(t, func(o *Options) {
		o.Runners.KeyReach = func(ctx context.Context, root string, f *findings.Finding) (*rotate.Reach, error) {
			asked++
			r := &rotate.Reach{Provider: "github", Kind: "token", Credential: "ghp_...", Live: true, Account: "acme", Summary: "It can change 1 repository.", Level: "write",
				Access: []rotate.Access{{Kind: "repository", Name: "acme/shop", Level: "write", Private: true}}, Total: 1, Calls: []string{"GET https://api.github.com/user"}, CheckedAt: time.Now().UTC()}
			return r, nil
		}
	})
	key := leakedKey(t, e)
	if err := os.WriteFile(filepath.Join(e.projectDir, "run.js"), []byte("exports.a = (x) => danger.evalText(x)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	flaw, err := e.srv.fnd.Ingest(context.Background(), e.projectID, "", []findings.Input{{Kind: "code", RuleID: "report.1", CWE: "CWE-95", Title: "Text run as code", Severity: core.SevHigh,
		Label: core.LabelLikely, Source: "report", Location: core.Location{File: "gone.js", StartLine: 9, Snippet: "danger.evalText(req.body)"}}}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o := loadMergedOpenAPI(t)
	steps := []struct {
		id, method, path string
		body             any
		want             int
	}{
		{"getKeyReach", "GET", "/findings/" + key + "/key-reach", nil, 200},
		{"askKeyReach", "POST", "/findings/" + key + "/key-reach", map[string]any{"send_key": true}, 200},
		{"huntFlaw", "POST", "/findings/" + flaw.IDs[0] + "/hunt", map[string]any{"real": true}, 200},
		{"listHunts", "GET", "/hunts", nil, 200},
		{"getProjectImpact", "GET", "/projects/" + e.projectID + "/impact", nil, 200},
		{"setProjectImpact", "PUT", "/projects/" + e.projectID + "/impact", map[string]any{"numbers": map[string]any{"currency": "EUR", "records": 1000, "cost_per_record": 150}}, 200},
		{"saveScanProfile", "PUT", "/projects/" + e.projectID + "/scan-profiles/payments", map[string]any{"checks": []string{"secrets", "code"}, "depth": "deep", "budget_usd": 2}, 200},
		{"listScanProfiles", "GET", "/projects/" + e.projectID + "/scan-profiles", nil, 200},
		{"deleteScanProfile", "DELETE", "/projects/" + e.projectID + "/scan-profiles/payments", nil, 204},
		{"removeHunt", "DELETE", "/hunts/{hunt}", nil, 204},
		{"planScan", "POST", "/projects/" + e.projectID + "/scans/plan", map[string]any{"profile": "quick"}, 200},
		{"getFinding", "GET", "/findings/" + key, nil, 200},
	}
	ops := map[string]apiOp{}
	for _, op := range o.ops() {
		ops[op.ID] = op
	}
	huntID := ""
	for _, st := range steps {
		op, ok := ops[st.id]
		if !ok {
			t.Errorf("%s is not in the contract", st.id)
			continue
		}
		res := e.do(e.client, st.method, "/api/v1"+strings.Replace(st.path, "{hunt}", huntID, 1), st.body, nil)
		if res.StatusCode != st.want {
			t.Errorf("%s: %d %s", st.id, res.StatusCode, res.body)
			continue
		}
		doc, ok := o.response(op, res.StatusCode)
		if !ok {
			t.Errorf("%s: status %d is not documented", st.id, res.StatusCode)
			continue
		}
		if len(res.body) == 0 {
			continue
		}
		var v any
		if err := json.Unmarshal(res.body, &v); err != nil {
			t.Fatal(err)
		}
		for _, msg := range o.validate(o.schemaFor(doc, res.Header.Get("Content-Type")), v, st.id) {
			t.Error(msg)
		}
		switch st.id {
		case "huntFlaw":
			var h struct {
				Rule  struct{ ID string }
				Found []struct{ File string }
			}
			_ = json.Unmarshal(res.body, &h)
			if huntID = h.Rule.ID; len(h.Found) != 1 || h.Found[0].File != "run.js" {
				t.Errorf("hunt = %s", res.body)
			}
		case "listScanProfiles":
			if !strings.Contains(string(res.body), `"file":".kestiro/profiles/payments.yaml"`) {
				t.Errorf("profiles = %s", res.body)
			}
		}
	}
	if asked != 1 {
		t.Errorf("the service was asked %d times", asked)
	}

	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"POST", "/findings/" + key + "/key-reach", map[string]any{"send_key": false}, 422},
		{"POST", "/findings/" + flaw.IDs[0] + "/key-reach", map[string]any{"send_key": true}, 409},
		{"POST", "/findings/" + flaw.IDs[0] + "/hunt", nil, 409},
		{"GET", "/findings/KST-9999/key-reach", nil, 404},
		{"PUT", "/projects/" + e.projectID + "/impact", map[string]any{"numbers": map[string]any{"currency": "euros"}}, 422},
		{"PUT", "/projects/" + e.projectID + "/scan-profiles/bad", map[string]any{"checks": []string{"magic"}}, 422},
		{"DELETE", "/projects/" + e.projectID + "/scan-profiles/quick", nil, 404},
		{"DELETE", "/hunts/nope", nil, 404},
		{"POST", "/projects/" + e.projectID + "/scans", map[string]any{"profile": "nope"}, 422},
	} {
		res := e.do(e.client, c.method, "/api/v1"+c.path, c.body, nil)
		if res.StatusCode != c.want {
			t.Errorf("%s %s: %d %s", c.method, c.path, res.StatusCode, res.body)
		}
	}
	if asked != 1 {
		t.Error("a refused request reached the service")
	}
	ni := newTestEnv(t, func(o *Options) {
		o.Interactive = false
		o.Runners.KeyReach = func(context.Context, string, *findings.Finding) (*rotate.Reach, error) {
			t.Error("asked without a person")
			return nil, nil
		}
	})
	if r := ni.send("POST", "/api/v1/findings/"+leakedKey(t, ni)+"/key-reach", map[string]any{"send_key": true}); r.StatusCode != 403 {
		t.Errorf("without a person: %d", r.StatusCode)
	}
}

// TestREQ_CMP003_ProfileStartsScan: the console's plan is the profile's plan,
// and the scan runs with it.
func TestREQ_CMP003_ProfileStartsScan(t *testing.T) {
	jobs := make(chan ScanJob, 1)
	e := newTestEnv(t, func(o *Options) {
		o.Runners.Scan = func(ctx context.Context, job ScanJob) (*ScanOutcome, error) {
			jobs <- job
			return &ScanOutcome{}, nil
		}
	})
	b := 1.5
	p, err := profile.Save(e.projectDir, profile.Profile{Name: "payments", Checks: []string{"frontend", "secrets"}, Depth: profile.Quick, BudgetUSD: &b, Exclude: []string{"docs/**"}})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(p.Plan())
	r := e.send("POST", "/api/v1/projects/"+e.projectID+"/scans/plan", map[string]any{"profile": "payments"})
	var pl struct {
		Kinds   []struct{ Kind string }
		Profile json.RawMessage
	}
	if err := json.Unmarshal(r.body, &pl); err != nil || string(pl.Profile) != string(want) {
		t.Fatalf("plan %s, want %s", pl.Profile, want)
	}
	if len(pl.Kinds) != 2 || pl.Kinds[0].Kind != "code" {
		t.Errorf("kinds = %+v", pl.Kinds)
	}
	if r = e.send("POST", "/api/v1/projects/"+e.projectID+"/scans", map[string]any{"profile": "payments", "kinds": []string{"mcp"}}); r.StatusCode >= 300 {
		t.Fatalf("start: %d %s", r.StatusCode, r.body)
	}
	select {
	case job := <-jobs:
		got, _ := json.Marshal(job.Profile)
		if string(got) != string(want) || job.Verify || job.BudgetUSD == nil || *job.BudgetUSD != 1.5 {
			t.Errorf("job = %+v, profile %s", job, got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan did not start")
	}
}
