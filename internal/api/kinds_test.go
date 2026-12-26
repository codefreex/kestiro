// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
)

// TestScanKinds_StayInsideTheContract: `kestiro scan` stores every engine
// kind, including frontend and cms, which the contract (ScanKind,
// FindingKind) does not have. The console's Scans page crashed on them
// ("Cannot read properties of undefined (reading 'label')"). The API must
// send only the contract's values, count frontend and cms as code, and run
// those families when a person asks for code.
func TestScanKinds_StayInsideTheContract(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t)
	st := findings.New(e.db, findings.Options{})

	all := make([]string, 0, len(scan.AllKinds))
	for _, k := range scan.AllKinds {
		all = append(all, string(k))
	}
	sc, err := st.StartScan(ctx, e.projectID, findings.ScanStart{Kinds: all, Source: findings.SystemActor})
	if err != nil {
		t.Fatal(err)
	}
	in := findings.Input{Finding: core.Finding{Kind: "frontend", RuleID: "dom-xss", CWE: "CWE-79", Title: "Page writes request data into the DOM",
		Description: "Untrusted data reaches innerHTML.", Severity: core.SevHigh, Label: core.LabelLikely, Confidence: 0.8,
		Location: core.Location{File: "web/app.js", StartLine: 7}}}
	if _, err := st.Ingest(ctx, e.projectID, sc.ID, []findings.Input{in}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100}); err != nil {
		t.Fatal(err)
	}

	want := []string{"code", "secrets", "deps", "config", "ci", "ai", "mcp"}
	var one Scan
	if r := e.get("/api/v1/scans/" + sc.ID); r.StatusCode != 200 {
		t.Fatalf("get scan: %d %s", r.StatusCode, r.body)
	} else {
		r.json(t, &one)
	}
	if !slices.Equal(one.Kinds, want) {
		t.Fatalf("scan kinds = %v, want exactly the contract's %v", one.Kinds, want)
	}
	var page Page[Scan]
	e.get("/api/v1/scans").json(t, &page)
	for _, s := range page.Items {
		for _, k := range s.Kinds {
			if !validKind[k] {
				t.Errorf("scan %s lists kind %q, which is not in the contract", s.ID, k)
			}
		}
	}

	// The frontend finding is a code finding, and filtering by code finds it.
	var fp FindingPage
	e.get("/api/v1/findings?kind=code&severity=high").json(t, &fp)
	if len(fp.Items) != 1 || fp.Items[0].Kind != "code" || fp.Items[0].Title != in.Title {
		t.Fatalf("kind=code must include frontend findings, sent as code: %+v", fp.Items)
	}

	// Asking for code runs the frontend and cms families too.
	got := make(chan []string, 1)
	e.srv.o.Runners.Scan = func(ctx context.Context, job ScanJob) (*ScanOutcome, error) {
		got <- job.Kinds
		return e.fakeScan(ctx, job)
	}
	if r := e.send("POST", "/api/v1/projects/"+e.projectID+"/scans", map[string]any{"kinds": []string{"code"}}); r.StatusCode != 202 {
		t.Fatalf("start: %d %s", r.StatusCode, r.body)
	}
	select {
	case kinds := <-got:
		if !slices.Equal(kinds, []string{"code", "frontend", "cms"}) {
			t.Fatalf("runner kinds = %v, want code, frontend and cms", kinds)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan runner was not called")
	}
}
