// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestAssignee_SetFilterClearAndHistory(t *testing.T) {
	f := newFixture(t)
	sc := f.scan(t)
	other := sqli()
	other.Location = core.Location{File: "src/web.go", StartLine: 4}
	other.RuleID, other.CWE, other.Title = "kestiro.xss", "CWE-79", "Reflected input"
	res, err := f.st.Ingest(f.ctx, f.proj.ID, sc.ID, []Input{sqli(), other}, IngestOptions{})
	mustNoErr(t, err)
	if res.Created != 2 {
		t.Fatalf("created %d", res.Created)
	}

	got, err := f.st.SetAssignee(f.ctx, f.proj.ID, "KST-1", "  Ana Ruiz ", "dana")
	mustNoErr(t, err)
	if got.Assignee != "Ana Ruiz" {
		t.Fatalf("assignee %q", got.Assignee)
	}
	// Setting the same person again changes nothing and adds no history.
	_, err = f.st.SetAssignee(f.ctx, f.proj.ID, "KST-1", "Ana Ruiz", "dana")
	mustNoErr(t, err)

	// The list filters by person (any case) and by nobody.
	mine, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID, Assignee: "ana ruiz"})
	mustNoErr(t, err)
	if len(mine) != 1 || mine[0].ID != "KST-1" {
		t.Fatalf("assigned list %+v", mine)
	}
	free, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID, Unassigned: true})
	mustNoErr(t, err)
	if len(free) != 1 || free[0].ID != "KST-2" {
		t.Fatalf("unassigned list %+v", free)
	}

	// Clearing gives it to nobody.
	cleared, err := f.st.SetAssignee(f.ctx, f.proj.ID, "KST-1", "", "dana")
	mustNoErr(t, err)
	if cleared.Assignee != "" {
		t.Fatalf("assignee after clear %q", cleared.Assignee)
	}
	hist, err := f.st.History(f.ctx, cleared.UID)
	mustNoErr(t, err)
	var kinds []string
	for _, e := range hist {
		if e.Kind == EventAssignee {
			kinds = append(kinds, e.From+">"+e.To+"@"+e.Actor)
		}
	}
	if strings.Join(kinds, ",") != ">Ana Ruiz@dana,Ana Ruiz>@dana" {
		t.Fatalf("assignee history %v", kinds)
	}
}

func TestAssignee_Refused(t *testing.T) {
	f := newFixture(t)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{sqli()}, IngestOptions{})
	mustNoErr(t, err)
	for _, bad := range []string{"two\nlines", strings.Repeat("a", MaxAssigneeChars+1), "bell\x07"} {
		if _, err := f.st.SetAssignee(f.ctx, f.proj.ID, "KST-1", bad, "dana"); err == nil {
			t.Errorf("assignee %q was accepted", bad)
		}
	}
	if _, err := f.st.SetAssignee(f.ctx, f.proj.ID, "KST-9", "Ana", "dana"); !IsNotFound(err) {
		t.Fatalf("unknown finding: %v", err)
	}
}

func TestBusinessImpact_EngineTextEditAndClear(t *testing.T) {
	f := newFixture(t)
	in := sqli()
	in.BusinessImpact = "Customer records could be read by anyone."
	in.Source = "semgrep"
	_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	got, err := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	mustNoErr(t, err)
	// The tool's own note is kept, with the tool as its author.
	if got.BusinessImpact != in.BusinessImpact || got.BusinessImpactBy != "semgrep" || got.BusinessImpactAt == nil {
		t.Fatalf("engine impact %q by %q at %v", got.BusinessImpact, got.BusinessImpactBy, got.BusinessImpactAt)
	}

	f.clk.add(60_000_000_000)
	ed, err := f.st.SetBusinessImpact(f.ctx, f.proj.ID, "KST-1", "  Card numbers leak; fines under PCI DSS.\r\nAlso a press risk. key AKIAIOSFODNN7EXAMPLE ", "dana")
	mustNoErr(t, err)
	if !strings.HasPrefix(ed.BusinessImpact, "Card numbers leak; fines under PCI DSS.\nAlso a press risk.") || ed.BusinessImpactBy != "dana" {
		t.Fatalf("edited impact %q by %q", ed.BusinessImpact, ed.BusinessImpactBy)
	}
	if strings.Contains(ed.BusinessImpact, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("a secret in the impact note was stored: %q", ed.BusinessImpact)
	}
	if _, err := f.st.SetBusinessImpact(f.ctx, f.proj.ID, "KST-1", strings.Repeat("x", MaxImpactChars+1), "dana"); err == nil {
		t.Fatal("an overlong impact note was accepted")
	}
	cl, err := f.st.SetBusinessImpact(f.ctx, f.proj.ID, "KST-1", "   ", "dana")
	mustNoErr(t, err)
	if cl.BusinessImpact != "" || cl.BusinessImpactBy != "" || cl.BusinessImpactAt != nil {
		t.Fatalf("cleared impact %q by %q", cl.BusinessImpact, cl.BusinessImpactBy)
	}
	hist, err := f.st.History(f.ctx, cl.UID)
	mustNoErr(t, err)
	var tos []string
	for _, e := range hist {
		if e.Kind == EventImpact {
			tos = append(tos, e.To)
		}
	}
	if strings.Join(tos, ",") != "edited,cleared" {
		t.Fatalf("impact history %v", tos)
	}
}

func TestOccurrences_SameClassOnlyAndCounted(t *testing.T) {
	f := newFixture(t)
	writeFile(t, f.root, "src/admin.go", "package admin\n\nfunc A(q string) {\n\tdb.Query(\"x\" + q)\n}\n")
	sc := f.scan(t)
	a := sqli()
	// Same weakness from another rule and scanner: the same class.
	b := sqli()
	b.RuleID, b.Source, b.Location = "semgrep.go-sqli", "semgrep", core.Location{File: "src/admin.go", StartLine: 4}
	// A different weakness in the same file: not an occurrence.
	c := sqli()
	c.RuleID, c.CWE, c.Title, c.Location = "kestiro.xss", "CWE-79", "Reflected input", core.Location{File: "src/web.go", StartLine: 4}
	// Same rule, no CWE, another kind: not the same class either.
	d := Input{Finding: core.Finding{Kind: "config", RuleID: "kestiro.sql-injection", Title: "Odd config", Severity: core.SevLow,
		Location: core.Location{File: "src/web.go", StartLine: 1}}}
	_, err := f.st.Ingest(f.ctx, f.proj.ID, sc.ID, []Input{a, b, c, d}, IngestOptions{})
	mustNoErr(t, err)
	first, err := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	mustNoErr(t, err)
	occ, total, err := f.st.Occurrences(f.ctx, first, 0)
	mustNoErr(t, err)
	if total != 1 || len(occ) != 1 || occ[0].ID != "KST-2" || occ[0].Location.File != "src/admin.go" {
		t.Fatalf("occurrences %d %+v", total, occ)
	}
	// The limit cuts the list but not the count.
	none, total, err := f.st.Occurrences(f.ctx, first, 1)
	mustNoErr(t, err)
	if total != 1 || len(none) != 1 {
		t.Fatalf("limited occurrences %d %d", len(none), total)
	}
	// A finding with no other place in its class has none.
	xss, err := f.st.Get(f.ctx, f.proj.ID, "KST-3")
	mustNoErr(t, err)
	if occ, total, err := f.st.Occurrences(f.ctx, xss, 0); err != nil || total != 0 || len(occ) != 0 {
		t.Fatalf("xss occurrences %d %+v %v", total, occ, err)
	}
}
