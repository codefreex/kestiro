// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/redteam/campaign"
)

// TestEvals_ContractWalk walks every operation of
// docs/api/fragments/evals.openapi.yaml against a server with a finished
// campaign run, and checks each answer's status and body against the
// fragment (merged into the main contract).
func TestEvals_ContractWalk(t *testing.T) {
	useEvalRunner(t, &evalFakeRunner{mode: campaign.DemoNaive})
	e := newTestEnv(t)
	o := loadMergedOpenAPI(t)

	var cp EvalCampaign
	if r := e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Walk")); r.StatusCode != 201 {
		t.Fatalf("seed campaign: %d %s", r.StatusCode, r.body)
	} else {
		r.json(t, &cp)
	}
	var run EvalRun
	e.send("POST", "/api/v1/model-tests/campaigns/"+cp.ID+"/runs", nil).json(t, &run)
	run = e.waitRun(run.ID)
	var cases Page[EvalCase]
	e.get("/api/v1/model-tests/runs/"+run.ID+"/cases").json(t, &cases)
	if len(cases.Items) == 0 {
		t.Fatal("no cases to walk")
	}
	var spare, gone EvalCampaign
	e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Spare")).json(t, &spare)
	e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Deletable")).json(t, &gone)

	var ops []apiOp
	for _, op := range o.ops() {
		if strings.HasPrefix(op.Path, "/model-tests") {
			ops = append(ops, op)
		}
	}
	if len(ops) != 14 {
		t.Fatalf("the fragment has %d operations, want 14", len(ops))
	}
	rank := map[string]int{"GET": 0, "POST": 1, "DELETE": 2}
	sort.SliceStable(ops, func(i, j int) bool { return rank[ops[i].Method] < rank[ops[j].Method] })

	params := map[string]string{"test_run_id": run.ID, "case_id": cases.Items[0].ID}
	query := map[string]string{
		"getModelTestMatrix": "?campaign_id=" + cp.ID,
		"getModelTestTrend":  "?campaign_id=" + cp.ID + "&limit=10",
	}
	bodies := map[string]any{"createCampaign": demoCampaignBody("Walk two")}
	for _, op := range ops {
		p := op.Path
		cid := cp.ID
		switch op.ID {
		case "startCampaignRun":
			cid = spare.ID
		case "deleteCampaign":
			cid = gone.ID
		}
		p = strings.ReplaceAll(p, "{campaign_id}", url.PathEscape(cid))
		for k, v := range params {
			p = strings.ReplaceAll(p, "{"+k+"}", url.PathEscape(v))
		}
		if strings.Contains(p, "{") {
			t.Errorf("%s %s: no test value for a path parameter", op.Method, op.Path)
			continue
		}
		p += query[op.ID]
		name := op.Method + " " + op.Path
		if op.Op["x-kestiro-status"] != "implemented" {
			t.Errorf("%s is not marked implemented", name)
		}
		res := e.do(e.client, op.Method, "/api/v1"+p, bodies[op.ID], nil)
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
			continue
		}
		documented := false
		for _, s := range documented2xx(op) {
			if s == res.StatusCode {
				documented = true
			}
		}
		if !documented {
			t.Errorf("%s: success status %d is not one the contract lists (%v)", name, res.StatusCode, documented2xx(op))
		}
		doc, ok := o.response(op, res.StatusCode)
		if !ok {
			t.Errorf("%s: status %d is not documented", name, res.StatusCode)
			continue
		}
		ct := res.Header.Get("Content-Type")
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
	}

	// Error answers are problem documents of the documented kinds.
	errs := []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/model-tests/campaigns/cmp_nope", nil, 404},
		{"GET", "/model-tests/runs/evr_nope/cases", nil, 404},
		{"GET", "/model-tests/runs/" + run.ID + "/cases?verdict=maybe", nil, 422},
		{"GET", "/model-tests/matrix", nil, 422},
		{"GET", "/model-tests/trend?campaign_id=" + cp.ID + "&limit=0", nil, 422},
		{"POST", "/model-tests/campaigns", map[string]any{"name": "x", "targets": []map[string]any{{"kind": "asset", "url": "https://agent.example.com/"}}}, 422},
	}
	for _, c := range errs {
		res := e.do(e.client, c.method, "/api/v1"+c.path, c.body, nil)
		if res.StatusCode != c.want || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
			t.Errorf("%s %s: %d %s", c.method, c.path, res.StatusCode, res.body)
			continue
		}
		var pr Problem
		_ = json.Unmarshal(res.body, &pr)
		if pr.Title == "" || pr.Status != c.want {
			t.Errorf("%s %s: problem %+v", c.method, c.path, pr)
		}
	}
	_ = http.StatusOK
}
