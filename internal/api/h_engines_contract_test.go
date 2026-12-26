// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/fuzz"
)

// TestEngines_ContractWalk walks every operation of
// docs/api/fragments/engines.openapi.yaml against a server with a finished
// binary analysis and a finished fuzz run whose crash was confirmed, and
// checks each answer's status and body against the fragment (merged into
// the main contract).
func TestEngines_ContractWalk(t *testing.T) {
	useEngineFakes(t, true)
	e := newTestEnv(t)
	o := loadMergedOpenAPI(t)
	writeFixtureBinary(t, e.projectDir, "app.bin")
	pid := goFuzzProject(t, e)

	var a BinaryAnalysis
	e.send("POST", "/api/v1/binary/analyses", map[string]any{"project_id": e.projectID, "path": "bin/app.bin", "depth": "analyze"}).json(t, &a)
	a = e.waitBinary(a.ID)
	var run FuzzRun
	e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30}).json(t, &run)
	run = e.waitFuzz(run.ID)
	if len(run.Crashes) == 0 || run.Crashes[0].Finding == nil {
		t.Fatalf("no confirmed crash to walk with: %+v", run)
	}
	confirmed := run.Crashes[0].Finding.ID

	var ops []apiOp
	for _, op := range o.ops() {
		for _, pre := range []string{"/tools", "/binary", "/fuzz"} {
			if strings.HasPrefix(op.Path, pre) {
				ops = append(ops, op)
			}
		}
		if strings.HasSuffix(op.Path, "/proof-timeline") || strings.Contains(op.Path, "/variants") {
			ops = append(ops, op)
		}
	}
	if len(ops) != 13 {
		t.Fatalf("the fragment has %d operations, want 13", len(ops))
	}
	// A run whose process ended half way, to continue.
	cut := &fuzz.Record{ID: "fzr_cut", ProjectID: pid, Target: run.Target, Engine: fuzz.EngineGo, Status: fuzz.StatusRunning,
		CreatedAt: time.Now().UTC(), Settings: &fuzz.Settings{DurationS: 30}}
	if err := fuzz.NewStore(e.srv.o.DB).Put(context.Background(), cut); err != nil {
		t.Fatal(err)
	}
	rank := map[string]int{"GET": 0, "POST": 1}
	sort.SliceStable(ops, func(i, j int) bool { return rank[ops[i].Method] < rank[ops[j].Method] })

	params := map[string]string{"analysis_id": a.ID, "fuzz_run_id": run.ID, "finding_id": confirmed}
	query := map[string]string{"listBinaryAnalyses": "?project_id=" + e.projectID, "listFuzzRuns": "?project_id=" + pid + "&limit=5"}
	bodies := map[string]any{
		"startBinaryAnalysis": map[string]any{"project_id": e.projectID, "path": "bin/app.bin", "depth": "triage"},
		"startFuzzRun":        map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30},
		"huntFindingVariants": map[string]any{"max_results": 20},
	}
	for _, op := range ops {
		p := op.Path
		if op.ID == "resumeFuzzRun" {
			p = strings.ReplaceAll(p, "{fuzz_run_id}", cut.ID)
		}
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
		{"GET", "/binary/analyses/bin_nope", nil, 404},
		{"GET", "/fuzz/runs/fzr_nope", nil, 404},
		{"POST", "/fuzz/runs/fzr_nope/stop", nil, 404},
		{"POST", "/fuzz/runs/fzr_nope/resume", nil, 404},
		{"POST", "/fuzz/runs/" + run.ID + "/resume", nil, 409},
		{"GET", "/findings/fnd_nope/proof-timeline", nil, 404},
		{"POST", "/binary/analyses", map[string]any{"project_id": e.projectID, "path": "/etc/passwd", "depth": "triage"}, 422},
		{"POST", "/findings/" + e.findingUID + "/variants/hunt", nil, 409},
		{"POST", "/findings/" + confirmed + "/variants/hunt", map[string]any{"max_results": 500}, 422},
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
}
