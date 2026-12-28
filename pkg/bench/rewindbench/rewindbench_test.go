// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewindbench

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/rewind"
)

func sqliteOpen(t *testing.T) OpenFunc {
	n, dir := 0, t.TempDir()
	return func(ctx context.Context) (*rewind.Target, func(), error) {
		n++
		file := filepath.Join(dir, fmt.Sprintf("b%d.db", n))
		if err := rewind.CreateSQLite(ctx, file); err != nil {
			return nil, nil, err
		}
		tg, err := rewind.Open(ctx, rewind.SQLite, file, "bench")
		if err != nil {
			return nil, nil, err
		}
		return tg, func() { tg.Close() }, nil
	}
}

// The benchmark must be able to tell good from bad: a backup restore loses
// people's work, manual SQL loses it only where both wrote the same value,
// and doing nothing scores nothing.
func TestBaselinesBehaveAsExpected(t *testing.T) {
	outs, err := Run(context.Background(), Options{Seeds: []int64{1}, Engine: rewind.SQLite, Open: sqliteOpen(t)})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string][]Outcome{}
	for _, o := range outs {
		by[o.System] = append(by[o.System], o)
		if o.Damaged == 0 || o.HumanCells == 0 {
			t.Errorf("%s: no damage or no human work (%+v)", o.Scenario, o)
		}
	}
	b, m := Compute(by["backup-restore"]), Compute(by["manual-sql"])
	if b.HumanWorkKept > 0.2 || b.Exact != 0 {
		t.Errorf("a full restore should lose people's work: %+v", b)
	}
	if m.HumanWorkKept <= b.HumanWorkKept || m.HumanOverwrote == 0 {
		t.Errorf("manual SQL should keep more, but not all: %+v", m)
	}
	for _, s := range Systems {
		t.Logf("%-15s %+v", s, Compute(by[s]))
	}
	for _, o := range by["kestiro"] {
		if !o.Exact {
			t.Logf("kestiro not exact: %s seed %d refused=%v %s %v", o.Scenario, o.Seed, o.Refused, o.Problem, o.Differing)
		}
		if o.PreviewOK != nil && !*o.PreviewOK {
			t.Errorf("%s: the preview did not match what was written", o.Scenario)
		}
	}
}

func TestScoreCountsBrokenValues(t *testing.T) {
	want := cells{"t/1/a": "1", "t/1/b": "2"}
	before := cells{"t/1/a": "9", "t/1/b": "2"}
	after := cells{"t/1/a": "1", "t/1/b": "7"}
	var o Outcome
	score(&o, want, before, after, []change{{kind: "update", table: "t", ids: []int{1}, cols: []string{"b"}}})
	if o.Damaged != 1 || o.Restored != 1 || o.Broken != 1 || o.HumanKept != 0 || o.HumanCells != 1 || o.Exact {
		t.Fatalf("%+v", o)
	}
}
