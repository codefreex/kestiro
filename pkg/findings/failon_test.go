// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_DET020_TracedFollowsTheScan: whether input was followed to the line
// is what the last scan saw. Another result of the same scan and a scan of
// only some files do not take it back, and an import cannot set it.
func TestREQ_DET020_TracedFollowsTheScan(t *testing.T) {
	f := newFixture(t)
	with, without := sqli(), sqli()
	with.Traced, with.Label, without.Label = true, core.LabelLead, core.LabelLead
	with.DataFlow = []string{"src/web.go:4 r.URL", "src/db.go:4"}
	ingest := func(o IngestOptions, in ...Input) *Finding {
		t.Helper()
		_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, in, o)
		mustNoErr(t, err)
		list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
		mustNoErr(t, err)
		if len(list) != 1 {
			t.Fatalf("%d findings", len(list))
		}
		return &list[0]
	}
	if ingest(IngestOptions{Import: true}, with).Traced {
		t.Error("an import set it")
	}
	for _, step := range []struct {
		name string
		o    IngestOptions
		in   []Input
		want bool
	}{
		{"a pattern only", IngestOptions{}, []Input{without}, false},
		{"traced", IngestOptions{}, []Input{with}, true},
		{"the same scan again", IngestOptions{}, []Input{with}, true},
		{"traced and a pattern", IngestOptions{}, []Input{with, without}, true},
		{"some files only", IngestOptions{Part: true}, []Input{without}, true},
		{"the way is closed", IngestOptions{}, []Input{without}, false},
	} {
		got := ingest(step.o, step.in...)
		if got.Traced != step.want || got.Label != core.LabelLead {
			t.Errorf("%s: traced %v, label %s", step.name, got.Traced, got.Label)
		}
	}

	// An export that says traced does not carry it into another project.
	fd := ingest(IngestOptions{}, with)
	b, err := json.Marshal(map[string]any{"schema": "https://kestiro.io/report/v1", "findings": []*Finding{fd}})
	mustNoErr(t, err)
	if !strings.Contains(string(b), `"traced":true`) {
		t.Fatalf("the export does not say it: %s", b)
	}
	other := newFixture(t)
	if _, err := other.st.Import(other.ctx, other.proj.ID, strings.NewReader(string(b)), "", ""); err != nil {
		t.Fatal(err)
	}
	list, err := other.st.List(other.ctx, Filter{ProjectID: other.proj.ID})
	if err != nil || len(list) != 1 || list[0].Traced {
		t.Errorf("after the import: %v %+v", err, list)
	}
}

func TestREQ_DET020_CheckFailOn(t *testing.T) {
	mk := func(sev core.Severity, l core.ProofLabel, s core.FindingStatus, traced bool) Finding {
		f := Finding{Traced: traced}
		f.Severity, f.Label, f.Status = sev, l, s
		return f
	}
	fs := []Finding{
		mk(core.SevHigh, core.LabelLikely, core.StatusOpen, false),
		mk(core.SevCritical, core.LabelVerified, core.StatusFixing, false),
		mk(core.SevHigh, core.LabelLead, core.StatusOpen, true),
		mk(core.SevHigh, core.LabelLead, core.StatusOpen, false),
		mk(core.SevCritical, core.LabelLead, core.StatusOpen, false),
		mk(core.SevMedium, core.LabelLead, core.StatusOpen, true),
		mk(core.SevHigh, core.LabelLikely, core.StatusAccepted, true),
		mk(core.SevHigh, core.LabelLead, core.StatusNotReproduced, true),
		mk(core.SevHigh, core.LabelVerified, core.StatusFixed, true),
	}
	if r := CheckFailOn(fs, core.SevHigh, false); r.Counted != 3 || r.NotCounted != 2 || !strings.HasPrefix(r.Why, "2 open findings at or above high did not count") {
		t.Errorf("%+v", r)
	}
	if r := CheckFailOn(fs, core.SevHigh, true); r.Counted != 5 || r.NotCounted != 0 || r.Why != "" {
		t.Errorf("%+v", r)
	}
}

// TestREQ_DET020_TheHigherSeverityStands: when another scanner reported the
// flaw first, a scan raises its severity, and the next import does not lower
// it. An import that no scan has seen follows its own scanner.
func TestREQ_DET020_TheHigherSeverityStands(t *testing.T) {
	f := newFixture(t)
	writeFile(t, f.root, "src/orders.js", orderCode)
	own := orderFinding(4)
	own.Traced, own.Label = true, core.LabelLead
	other := own
	other.Source, other.DataFlow, other.Traced, other.RuleID = "other", nil, false, "idor"
	ingest := func(in Input, sev core.Severity, o IngestOptions) *Finding {
		t.Helper()
		in.Severity = sev
		src := SystemActor
		if o.Import {
			src = in.Source
		}
		sc, err := f.st.StartScan(f.ctx, f.proj.ID, ScanStart{Source: src})
		mustNoErr(t, err)
		_, err = f.st.Ingest(f.ctx, f.proj.ID, sc.ID, []Input{in}, o)
		mustNoErr(t, err)
		list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
		mustNoErr(t, err)
		if len(list) != 1 {
			t.Fatalf("one flaw is stored %d times", len(list))
		}
		return &list[0]
	}
	imp := IngestOptions{Import: true}
	for _, step := range []struct {
		name string
		in   Input
		sev  core.Severity
		o    IngestOptions
		want core.Severity
	}{
		{"import", other, core.SevMedium, imp, core.SevMedium},
		{"the other scanner lowers it", other, core.SevLow, imp, core.SevLow},
		{"a scan", own, core.SevCritical, IngestOptions{}, core.SevCritical},
		{"the same scan again", own, core.SevCritical, IngestOptions{}, core.SevCritical},
		{"import again", other, core.SevLow, imp, core.SevCritical},
		{"a scan that finds it less serious", own, core.SevMedium, IngestOptions{}, core.SevCritical},
	} {
		if got := ingest(step.in, step.sev, step.o); got.Severity != step.want {
			t.Errorf("%s: severity %s, want %s", step.name, got.Severity, step.want)
		}
	}
}
