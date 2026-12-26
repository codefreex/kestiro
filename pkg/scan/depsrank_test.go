// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// TestREQ_DET005_EveryAdvisoryReportedReachableFirst: every advisory for a
// lockfile package is reported, and among equal severities the package the
// code imports is ranked first.
func TestREQ_DET005_EveryAdvisoryReportedReachableFirst(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package-lock.json", `{"lockfileVersion":3,"packages":{
  "": {"dependencies": {"used-lib": "1.0.0", "unused-lib": "1.0.0"}},
  "node_modules/unused-lib": {"version": "1.0.0"},
  "node_modules/used-lib": {"version": "1.0.0"}
}}`)
	write(t, dir, "src/app.js", "const u = require('used-lib');\nu.run();\n")
	adv := deps.Static{
		"npm|used-lib|1.0.0":   {{ID: "GHSA-aaaa-bbbb-0001", Summary: "Flaw A", Severity: core.SevHigh}, {ID: "GHSA-aaaa-bbbb-0002", Summary: "Flaw B", Severity: core.SevLow}},
		"npm|unused-lib|1.0.0": {{ID: "GHSA-cccc-dddd-0003", Summary: "Flaw C", Severity: core.SevHigh}},
	}
	res, err := Run(context.Background(), Options{Root: dir, Kinds: []Kind{KindDeps}, Advisories: adv})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 3 {
		t.Fatalf("hits = %v", ruleIDs(res.Hits))
	}
	_, st := memStore(t)
	p, _ := st.EnsureProject(context.Background(), dir, "x")
	ingest(t, st, p.ID, res.Hits)
	list, err := st.List(context.Background(), findings.Filter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].RuleID != "GHSA-aaaa-bbbb-0001" || list[1].RuleID != "GHSA-cccc-dddd-0003" {
		var got []string
		for _, f := range list {
			got = append(got, f.RuleID)
		}
		t.Fatalf("order = %v", got)
	}
	if !list[0].Context.Reachable || list[1].Context.Reachable || list[0].Label != core.LabelLikely {
		t.Fatalf("context: %+v / %+v", list[0].Context, list[1].Context)
	}
}
