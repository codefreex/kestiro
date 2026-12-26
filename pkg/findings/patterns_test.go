// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func patInput(file string, line int, snippet string) Input {
	in := Input{}
	in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/sql-concat", "CWE-89", "SQL query built from untrusted input"
	in.Severity, in.Label = core.SevMedium, core.LabelLead
	in.Location = core.Location{File: file, StartLine: line, Snippet: snippet}
	return in
}

func (f *fixture) ingest(t *testing.T, projectID string, ins ...Input) []string {
	t.Helper()
	res, err := f.st.Ingest(f.ctx, projectID, "", ins, IngestOptions{})
	mustNoErr(t, err)
	return res.IDs
}

const patSnippet = `rows := db.Query("SELECT * FROM users WHERE name='" + q + "'")`

// TestREQ_INT007_SuppressedNotReproducedStaysSuppressed: a finding a person
// marked not reproduced stays so on every scan, and a repeat of the same
// code and rule elsewhere in the project gets the same decision with an
// explanation and a way to undo it.
func TestREQ_INT007_SuppressedNotReproducedStaysSuppressed(t *testing.T) {
	f := newFixture(t)
	ids := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, patSnippet))
	if _, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusNotReproduced, Reason: "q is a constant table name", Actor: "ana"}); err != nil {
		t.Fatal(err)
	}
	pats, err := f.st.Patterns(f.ctx, f.proj.ID)
	mustNoErr(t, err)
	if len(pats) != 1 || !pats[0].Active || pats[0].SourceRef != "KST-1" || pats[0].Decision != core.StatusNotReproduced {
		t.Fatalf("patterns %+v", pats)
	}
	// The same finding on the next scan stays not reproduced.
	again := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, patSnippet))
	if again[0] != "KST-1" {
		t.Fatalf("re-scan created %s", again[0])
	}
	if got, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1"); got.Status != core.StatusNotReproduced {
		t.Fatalf("re-scan re-opened it: %s", got.Status)
	}
	// The same code copied to another file, with different spacing.
	writeFile(t, f.root, "src/admin.go", "package db\n\nfunc Admin(q string) {\n\trows   :=  db.Query(\"SELECT * FROM users WHERE name='\" + q + \"'\")\n}\n")
	rep := f.ingest(t, f.proj.ID, patInput("src/admin.go", 4, "rows   :=  db.Query(\"SELECT * FROM users WHERE name='\" + q + \"'\")"),
		patInput("src/web.go", 4, `w.Write([]byte(r.URL.Query().Get("q")))`))
	dup, other := mustGet(t, f, rep[0]), mustGet(t, f, rep[1])
	if dup.ID == "KST-1" || dup.Status != core.StatusNotReproduced {
		t.Fatalf("repeat not suppressed: %s %s", dup.ID, dup.Status)
	}
	if other.Status != core.StatusOpen {
		t.Fatalf("different code was suppressed: %s", other.Status)
	}
	hist, err := f.st.History(f.ctx, dup.UID)
	mustNoErr(t, err)
	last := hist[len(hist)-1]
	if last.To != string(core.StatusNotReproduced) || last.Actor != SystemActor || !strings.Contains(last.Reason, "KST-1") ||
		!strings.Contains(last.Reason, "q is a constant table name") || !strings.Contains(last.Reason, "kestiro memory forget "+pats[0].ID) {
		t.Fatalf("no explanation: %+v", last)
	}
	for _, banned := range []string{"false positive", "tenant", "workspace"} {
		if strings.Contains(strings.ToLower(last.Reason), banned) {
			t.Errorf("internal word %q in history", banned)
		}
	}
	if applied, _ := f.st.PatternFindings(f.ctx, pats[0].ID); len(applied) != 1 || applied[0] != dup.ID {
		t.Fatalf("applied %v", applied)
	}
	// Another project never sees this project's decisions.
	otherRoot := t.TempDir()
	op, err := f.st.EnsureProject(f.ctx, otherRoot, "other")
	mustNoErr(t, err)
	if x := f.ingest(t, op.ID, patInput("src/db.go", 4, patSnippet)); mustGetIn(t, f, op.ID, x[0]).Status != core.StatusOpen {
		t.Fatal("a decision crossed projects")
	}
	// Undo: forgetting the decision re-opens what it decided.
	reopened, err := f.st.ForgetPattern(f.ctx, pats[0].ID, "ana")
	mustNoErr(t, err)
	if len(reopened) != 1 || reopened[0] != dup.ID {
		t.Fatalf("reopened %v", reopened)
	}
	if mustGet(t, f, dup.ID).Status != core.StatusOpen || mustGet(t, f, "KST-1").Status != core.StatusNotReproduced {
		t.Fatal("forget changed the wrong findings")
	}
	if _, err := f.st.Pattern(f.ctx, pats[0].ID); !IsNotFound(err) {
		t.Fatalf("pattern still there: %v", err)
	}
}

// TestREQ_INT007_ReopeningTheSourceStopsTheDecision: re-opening the finding
// a decision was learned from stops it; re-opening a repeat keeps it open.
func TestREQ_INT007_ReopeningTheSourceStopsTheDecision(t *testing.T) {
	f := newFixture(t)
	ids := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, patSnippet))
	_, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusNotReproduced, Reason: "test data only", Actor: "ana"})
	mustNoErr(t, err)
	writeFile(t, f.root, "src/a.go", "x\n")
	rep := f.ingest(t, f.proj.ID, patInput("src/a.go", 1, patSnippet))
	if mustGet(t, f, rep[0]).Status != core.StatusNotReproduced {
		t.Fatal("repeat not suppressed")
	}
	// A person re-opens the repeat: it stays open, the decision stays.
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, rep[0], StatusChange{To: core.StatusOpen, Reason: "this one is real", Actor: "ben"})
	mustNoErr(t, err)
	pats, _ := f.st.Patterns(f.ctx, f.proj.ID)
	if len(pats) != 1 || !pats[0].Active {
		t.Fatalf("re-opening a repeat stopped the decision: %+v", pats)
	}
	if applied, _ := f.st.PatternFindings(f.ctx, pats[0].ID); len(applied) != 0 {
		t.Fatal("a person's re-open is still linked to the decision")
	}
	// A person re-opens the source: the decision stops.
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-1", StatusChange{To: core.StatusOpen, Reason: "we were wrong", Actor: "ana"})
	mustNoErr(t, err)
	pats, _ = f.st.Patterns(f.ctx, f.proj.ID)
	if pats[0].Active || !strings.Contains(pats[0].StoppedReason, "KST-1 was re-opened") {
		t.Fatalf("decision not stopped: %+v", pats[0])
	}
	writeFile(t, f.root, "src/b.go", "x\n")
	if x := f.ingest(t, f.proj.ID, patInput("src/b.go", 1, patSnippet)); mustGet(t, f, x[0]).Status != core.StatusOpen {
		t.Fatal("a stopped decision was applied")
	}
}

// TestREQ_INT007_AcceptedRiskRepeatsAndExpiry: an accepted risk carries over
// to repeats with the same approver and the same end date, never past it.
func TestREQ_INT007_AcceptedRiskRepeatsAndExpiry(t *testing.T) {
	f := newFixture(t)
	ids := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, patSnippet))
	exp := f.clk.t.Add(10 * 24 * time.Hour)
	_, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusAccepted, Reason: "internal tool", Approver: "Ana Ruiz", ExpiresAt: exp, Actor: "ana"})
	mustNoErr(t, err)
	writeFile(t, f.root, "src/a.go", "x\n")
	rep := mustGet(t, f, f.ingest(t, f.proj.ID, patInput("src/a.go", 1, patSnippet))[0])
	if rep.Status != core.StatusAccepted || rep.Acceptance == nil || rep.Acceptance.Approver != "Ana Ruiz" || !rep.Acceptance.ExpiresAt.Equal(exp) ||
		!strings.Contains(rep.Acceptance.Reason, "KST-1") {
		t.Fatalf("repeat %+v %+v", rep.Status, rep.Acceptance)
	}
	// After the end date both re-open and new repeats stay open.
	f.clk.add(11 * 24 * time.Hour)
	if mustGet(t, f, rep.ID).Status != core.StatusOpen {
		t.Fatal("repeat outlived the acceptance")
	}
	writeFile(t, f.root, "src/b.go", "x\n")
	if x := f.ingest(t, f.proj.ID, patInput("src/b.go", 1, patSnippet)); mustGet(t, f, x[0]).Status != core.StatusOpen {
		t.Fatal("an expired acceptance was applied")
	}
}

// TestREQ_INT007_SecretsMatchOnlyInTheSameFile: a dismissed test key must not
// hide a real key elsewhere that looks the same once masked.
func TestREQ_INT007_SecretsMatchOnlyInTheSameFile(t *testing.T) {
	f := newFixture(t)
	sec := func(file string) Input {
		in := Input{}
		in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "secrets", "secrets/aws-access-key", "AWS access key", core.SevHigh, core.LabelLikely
		in.Location = core.Location{File: file, StartLine: 1, Snippet: "key = AKIA" + "ABCDEFGHIJKLMNOP"}
		return in
	}
	writeFile(t, f.root, "test/fixture.go", "x\n")
	writeFile(t, f.root, "app/config.go", "x\n")
	ids := f.ingest(t, f.proj.ID, sec("test/fixture.go"))
	_, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusNotReproduced, Reason: "documented test key", Actor: "ana"})
	mustNoErr(t, err)
	if x := f.ingest(t, f.proj.ID, sec("app/config.go")); mustGet(t, f, x[0]).Status != core.StatusOpen {
		t.Fatal("a secret in another file was hidden by a dismissed test key")
	}
}

func mustGet(t *testing.T, f *fixture, ref string) *Finding {
	t.Helper()
	return mustGetIn(t, f, f.proj.ID, ref)
}

func mustGetIn(t *testing.T, f *fixture, projectID, ref string) *Finding {
	t.Helper()
	got, err := f.st.Get(f.ctx, projectID, ref)
	mustNoErr(t, err)
	return got
}

// TestREQ_INT007_ConfirmedFindingNeverGetsNotReproduced: a remembered "not
// reproduced" decision must not be applied to a new finding that arrives
// with a checked, signed proof. Kestiro would otherwise label a reproduced
// flaw "not reproduced" and hide it.
func TestREQ_INT007_ConfirmedFindingNeverGetsNotReproduced(t *testing.T) {
	f := newFixture(t)
	ids := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, patSnippet))
	if _, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusNotReproduced, Reason: "q is a constant table name", Actor: "ana"}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.root, "src/admin.go", "package db\n\nfunc Admin(q string) {\n\t"+patSnippet+"\n}\n")
	in := patInput("src/admin.go", 4, patSnippet)
	in.Label, in.EvidenceRef = core.LabelVerified, f.bundle(t)
	got := mustGet(t, f, f.ingest(t, f.proj.ID, in)[0])
	if got.Label != core.LabelVerified {
		t.Fatalf("fixture: the proof was not accepted (label %s)", got.Label)
	}
	if got.Status != core.StatusOpen {
		t.Fatalf("a confirmed finding was given the remembered decision %s", got.Status)
	}
	// An unconfirmed repeat still gets the decision.
	writeFile(t, f.root, "src/report.go", "package db\n\nfunc Report(q string) {\n\t"+patSnippet+"\n}\n")
	if rep := mustGet(t, f, f.ingest(t, f.proj.ID, patInput("src/report.go", 4, patSnippet))[0]); rep.Status != core.StatusNotReproduced {
		t.Fatalf("unconfirmed repeat: %s", rep.Status)
	}
}

// TestREQ_INT007_NoSnippetDecisionTiedToTheSameLine: a finding reported
// without a code snippet used to be matched on rule, file and title alone,
// so one "not reproduced" hid every later finding of that rule anywhere in
// the file, including new, different code. It is now tied to the same code
// line, read from the project.
func TestREQ_INT007_NoSnippetDecisionTiedToTheSameLine(t *testing.T) {
	f := newFixture(t)
	ids := f.ingest(t, f.proj.ID, patInput("src/db.go", 4, ""))
	if _, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusNotReproduced, Reason: "q is a constant table name", Actor: "ana"}); err != nil {
		t.Fatal(err)
	}
	// Different code in the same file, same rule and title: stays open.
	if got := mustGet(t, f, f.ingest(t, f.proj.ID, patInput("src/db.go", 5, ""))[0]); got.Status != core.StatusOpen {
		t.Fatalf("a decision on line 4 hid different code on line 5: %s", got.Status)
	}
	// The same line moved (code inserted above it) still gets the decision.
	writeFile(t, f.root, "src/db.go", "package db\n\n// Find looks a user up.\nfunc Find(q string) {\n\trows := db.Query(\"SELECT * FROM users WHERE name='\" + q + \"'\")\n\t_ = rows\n}\n")
	if got := mustGet(t, f, f.ingest(t, f.proj.ID, patInput("src/db.go", 5, ""))[0]); got.Status != core.StatusNotReproduced {
		t.Fatalf("the same code moved down a line lost the decision: %s %s", got.ID, got.Status)
	}
}
