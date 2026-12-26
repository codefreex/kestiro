// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package health

import (
	"context"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

func TestREQ_UI002_HealthScoreFollowsThePublishedFormula(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fs := []findings.Finding{
		{Finding: core.Finding{Severity: core.SevCritical, Status: core.StatusOpen}},
		{Finding: core.Finding{Severity: core.SevHigh, Status: core.StatusFixing}},
		{Finding: core.Finding{Severity: core.SevLow, Status: core.StatusFixed}},
	}
	scan := &findings.Scan{StartedAt: now.Add(-2 * 24 * time.Hour)}
	s := Compute("p1", fs, scan, now)
	// 100 - 20 - 10 = 70. The fixed low finding does not count.
	if s.Score != 70 {
		t.Fatalf("score %d parts %+v", s.Score, s.Parts)
	}
	if s.Formula != Formula {
		t.Fatal("formula")
	}
	never := Compute("p1", nil, nil, now)
	if never.Score != 90 {
		t.Fatalf("never scanned: %d", never.Score)
	}
}

func TestTrendKeepsOnlyStoredDays(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	if err := Record(ctx, db, Score{ProjectID: "p1", Score: 80, At: now.Add(-48 * time.Hour), Parts: []Part{}}); err != nil {
		t.Fatal(err)
	}
	if err := Record(ctx, db, Score{ProjectID: "p1", Score: 70, At: now, Parts: []Part{}}); err != nil {
		t.Fatal(err)
	}
	days, err := Trend(ctx, db, "p1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 || days[0].Score != 80 || days[1].Score != 70 {
		t.Fatalf("%+v", days)
	}
}
