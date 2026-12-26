// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// REC-013: a rule with a limit on rows matches only operations the planner
// counts rows for, so the suggested policy must hold every operation the
// agent did damage with, also the ones without a count.
func TestREQ_REC013_RuleHoldsEveryOperation(t *testing.T) {
	p := &Plan{Activity: []TableActivity{{Table: "orders", Inserts: 500, Updates: 500, Deletes: 20, MaxRowsOneWrite: 500}},
		SchemaChanges: []string{"DROP TABLE at 1 Jan 2026 10:00 UTC", "TRUNCATE at 1 Jan 2026 10:01 UTC"}}
	rp := Propose(p, "billing-bot", "rec_0123456789abcdef")
	pol, err := policy.Parse([]byte(rp.YAML))
	if err != nil {
		t.Fatal(err)
	}
	limited := map[string]bool{}
	for _, r := range pol.Rules {
		_, rows := r.When["sql.rows_estimate_gt"]
		ops, _ := r.When["sql.op"].([]any)
		for _, o := range ops {
			limited[o.(string)] = rows
		}
	}
	for op, want := range map[string]bool{"insert": false, "drop": false, "truncate": false, "update": true, "delete": true} {
		if got, ok := limited[op]; !ok || got != want {
			t.Errorf("%s: in the rules %v, with a limit on rows %v, want %v\n%s", op, ok, got, want, rp.YAML)
		}
	}
	if len(pol.Rules) != 2 || pol.Rules[0].ID == pol.Rules[1].ID {
		t.Errorf("rules:\n%s", rp.YAML)
	}
	if !strings.Contains(rp.Reason, "more than 10 rows, and for every drop, insert, truncate.") {
		t.Errorf("reason %q", rp.Reason)
	}
}
