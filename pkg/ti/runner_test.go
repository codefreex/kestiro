// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
)

// A continuous round reads the project's lockfiles, matches stored advisories,
// opens one dependency finding per match and raises an early-warning alert.
// A flaw being exploited in the wild (CISA KEV) is raised to "Act now" (P0),
// and a repeat round over the same advisories raises nothing new.
func TestRunnerOpensFindingsAndRaisesAlerts(t *testing.T) {
	ctx := context.Background()
	d, sdb := openTestDB(t)
	// lodash 4.17.20 is affected by GHSA-35jh-r3h4-6jhm, which is on the
	// known-exploited list in kevLodash, so the match is P0.
	ingest(t, d, SourceGHSA, ghsaFeed)
	ingest(t, d, SourceKEV, kevLodash)

	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{"lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.20"}}}`)

	fnd := findings.New(sdb, findings.Options{Now: d.Now})
	proj, err := fnd.EnsureProject(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}

	r := &Runner{DB: d, Findings: fnd, ProjectID: proj.ID, Root: dir, Offline: true, Now: d.Now}
	rep, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatalf("first round: %v", err)
	}
	if rep.Dependencies == 0 || len(rep.Matches) != 1 {
		t.Fatalf("dependencies=%d matches=%d, want 1 match", rep.Dependencies, len(rep.Matches))
	}
	if rep.Sync != nil {
		t.Errorf("offline round contacted sources: %v", rep.Sync)
	}
	if len(rep.NewAlerts) != 1 || rep.NewAlerts[0].Priority != "P0" {
		t.Fatalf("alerts %+v, want one P0", rep.NewAlerts)
	}
	if !strings.Contains(rep.NewAlerts[0].Reason, "exploited") {
		t.Errorf("P0 reason %q does not mention exploitation", rep.NewAlerts[0].Reason)
	}
	if len(rep.FindingIDs) != 1 {
		t.Fatalf("finding ids %v, want one recorded deps finding", rep.FindingIDs)
	}

	// The recorded finding is a dependency finding (what the automation layer
	// turns into a dependency_advisory trigger) and is a lead/likely, never
	// verified (reproduced-proof rule).
	fs, err := fnd.List(ctx, findings.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Kind != "deps" {
		t.Fatalf("recorded findings %+v, want one deps finding", fs)
	}
	if fs[0].Label == "verified" {
		t.Errorf("auto-opened finding is %q, must be a lead/likely", fs[0].Label)
	}

	// A second round over the same advisories raises no new alert.
	rep2, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatalf("second round: %v", err)
	}
	if len(rep2.NewAlerts) != 0 {
		t.Fatalf("second round raised %d alerts, want 0", len(rep2.NewAlerts))
	}

	// The open alert is listed, and acknowledging it clears it from the
	// default (unacknowledged) list.
	open, err := d.Alerts(ctx, dir, false, 50)
	if err != nil || len(open) != 1 {
		t.Fatalf("open alerts %v %v", open, err)
	}
	if err := d.AckAlert(ctx, open[0].ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := d.Alerts(ctx, dir, false, 50); len(left) != 0 {
		t.Fatalf("after ack %d open alerts, want 0", len(left))
	}
}
