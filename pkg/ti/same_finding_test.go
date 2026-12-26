// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestREQ_TI006_AnAdvisoryMeetsTheFindingOfAScan: a flawed package that a scan
// found already does not become a second finding, and a second upgrade, when
// the advisory watch reads the same advisory.
func TestREQ_TI006_AnAdvisoryMeetsTheFindingOfAScan(t *testing.T) {
	ctx := context.Background()
	d, sdb := openTestDB(t)
	dir := seedProject(t)
	ingest(t, d, SourceGHSA, ghsaFeed)
	ingest(t, d, SourceOSV, osvFeed)
	comps, _, err := FindComponents(dir)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := d.Match(ctx, comps, MatchOptions{Reach: BuildImportIndex(dir).Reach})
	if err != nil {
		t.Fatal(err)
	}
	fs := findings.New(sdb, findings.Options{})
	proj, err := fs.EnsureProject(ctx, dir, "shop")
	if err != nil {
		t.Fatal(err)
	}
	var seen []findings.Input
	for _, m := range ms {
		seen = append(seen, findings.Input{Source: findings.SystemActor, Finding: core.Finding{Kind: "deps", RuleID: m.Advisory.ID, Title: "seen by a scan", Severity: core.SevHigh, Label: core.LabelLikely,
			Location: core.Location{File: m.Component.File, StartLine: m.Component.Line + 1, Snippet: m.Component.Name + "@" + m.Component.Version}}})
	}
	for i, in := range [][]findings.Input{seen, FindingInputs(ms)} {
		sc, err := fs.StartScan(ctx, proj.ID, findings.ScanStart{Kinds: []string{"deps"}})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fs.Ingest(ctx, proj.ID, sc.ID, in, findings.IngestOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if want := []int{len(ms), 0}[i]; len(ms) != 2 || res.Created != want {
			t.Fatalf("round %d: %d matches, created %d findings, want %d", i+1, len(ms), res.Created, want)
		}
	}
}
