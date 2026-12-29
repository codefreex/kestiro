// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestFindings_AssigneeImpactAndOccurrences covers the triage details over
// the API: assign (to a name, to "me", to nobody), filter the list by
// person, edit and clear the business impact, and the other places with the
// same flaw, all read back from the store.
func TestFindings_AssigneeImpactAndOccurrences(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	st := findings.New(e.db, findings.Options{})
	// Two more findings: the same weakness (CWE-89) elsewhere, and another one.
	_, err := st.Ingest(ctx, e.projectID, e.scanID, []findings.Input{
		{Finding: core.Finding{Kind: "code", RuleID: "semgrep.sqli", CWE: "CWE-89", Title: "SQL built from input in admin", Severity: core.SevHigh,
			Label: core.LabelLead, Location: core.Location{File: "admin.py", StartLine: 7}}, Source: "semgrep"},
		{Finding: core.Finding{Kind: "code", RuleID: "xss", CWE: "CWE-79", Title: "Reflected input", Severity: core.SevLow,
			Label: core.LabelLead, Location: core.Location{File: "web.py", StartLine: 3}}},
	}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/findings/" + e.findingUID

	// Occurrences: the other CWE-89 finding only, with a true count.
	var d FindingDetail
	e.get(path).json(t, &d)
	if d.OccurrencesTotal != 1 || len(d.Occurrences) != 1 || d.Occurrences[0].Location.File != "admin.py" || d.Occurrences[0].ID != "KST-2" {
		t.Fatalf("occurrences %d %+v", d.OccurrencesTotal, d.Occurrences)
	}
	if d.Assignee != "" || d.BusinessImpact != "" {
		t.Fatalf("a new finding has an assignee %q or an impact %q", d.Assignee, d.BusinessImpact)
	}

	// Assign to a name: the status is left alone.
	r := e.send("PATCH", path, map[string]any{"assignee": " Ana Ruiz "})
	if r.StatusCode != 200 {
		t.Fatalf("assign: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &d)
	if d.Assignee != "Ana Ruiz" || d.Status != "open" {
		t.Fatalf("after assign: %q %s", d.Assignee, d.Status)
	}
	last := d.History[len(d.History)-1]
	if last.Kind != "assignee" || last.To != "Ana Ruiz" {
		t.Fatalf("history %+v", last)
	}

	// The list filters by person, any case, and by nobody.
	var page FindingPage
	e.get("/api/v1/findings?assignee=ana%20ruiz").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].UID != e.findingUID || page.Items[0].Assignee != "Ana Ruiz" {
		t.Fatalf("assigned list %+v", page.Items)
	}
	e.get("/api/v1/findings?assignee=none").json(t, &page)
	if len(page.Items) != 2 {
		t.Fatalf("unassigned list has %d", len(page.Items))
	}

	// "me" is the person using the console, both ways.
	e.send("PATCH", path, map[string]any{"assignee": "me"}).json(t, &d)
	if d.Assignee != e.srv.o.Actor || d.Assignee == "" {
		t.Fatalf("assign to me: %q, actor %q", d.Assignee, e.srv.o.Actor)
	}
	e.get("/api/v1/findings?assignee=me").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].UID != e.findingUID {
		t.Fatalf("my list %+v", page.Items)
	}

	// A bad name is refused and nothing changes, the status included.
	r = e.send("PATCH", path, map[string]any{"assignee": "two\nlines", "status": "fixed"})
	if r.StatusCode != 422 {
		t.Fatalf("bad assignee: %d %s", r.StatusCode, r.body)
	}
	e.get(path).json(t, &d)
	if d.Status != "open" || d.Assignee != e.srv.o.Actor {
		t.Fatalf("a refused change was applied: %s %q", d.Status, d.Assignee)
	}
	if r := e.send("PATCH", path, map[string]any{"assignee": strings.Repeat("a", 201)}); r.StatusCode != 422 {
		t.Fatalf("long assignee: %d", r.StatusCode)
	}

	// Business impact: saved with who wrote it, secrets hidden, then cleared.
	gh := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	r = e.send("PATCH", path, map[string]any{"business_impact": "Orders table readable by anyone.\nToken " + gh + " leaks too."})
	if r.StatusCode != 200 {
		t.Fatalf("impact: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &d)
	if !strings.HasPrefix(d.BusinessImpact, "Orders table readable by anyone.") || d.BusinessImpactBy != e.srv.o.Actor || d.BusinessImpactAt == nil {
		t.Fatalf("impact %q by %q", d.BusinessImpact, d.BusinessImpactBy)
	}
	if strings.Contains(d.BusinessImpact, gh) {
		t.Fatalf("a secret was stored in the impact: %q", d.BusinessImpact)
	}
	if r := e.send("PATCH", path, map[string]any{"business_impact": strings.Repeat("x", findings.MaxImpactChars+1)}); r.StatusCode != 422 {
		t.Fatalf("long impact: %d", r.StatusCode)
	}
	var cleared FindingDetail // empty fields are left out of the answer: read into a fresh value
	e.send("PATCH", path, map[string]any{"business_impact": "", "assignee": ""}).json(t, &cleared)
	if cleared.BusinessImpact != "" || cleared.Assignee != "" || cleared.BusinessImpactBy != "" {
		t.Fatalf("after clearing: %q %q", cleared.BusinessImpact, cleared.Assignee)
	}

	// A body with nothing to change still needs a status.
	if r := e.send("PATCH", path, map[string]any{}); r.StatusCode != 422 {
		t.Fatalf("empty change: %d", r.StatusCode)
	}
	// Bulk changes do not assign.
	if r := e.send("POST", "/api/v1/findings/bulk", map[string]any{"ids": []string{e.findingUID}, "status": "open", "assignee": "Ana"}); r.StatusCode != 422 {
		t.Fatalf("bulk assign: %d", r.StatusCode)
	}
}

// KST numbers start again in each project. A thread links a finding with its
// project; a number alone opens it when only one project has that number.
func TestFindings_NumbersWithSeveralProjects(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	st := findings.New(e.db, findings.Options{})
	p, err := st.EnsureProject(ctx, t.TempDir(), "blog")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: findings.SystemActor})
	if err != nil {
		t.Fatal(err)
	}
	in := func(rule, title string) findings.Input {
		return findings.Input{Finding: core.Finding{Kind: "code", RuleID: rule, Title: title, Severity: core.SevLow, Label: core.LabelLead, Location: core.Location{File: rule + ".py", StartLine: 1}}}
	}
	if _, err := st.Ingest(ctx, p.ID, sc.ID, []findings.Input{in("a", "First of the blog"), in("b", "Second of the blog")}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	first, err := st.Get(ctx, p.ID, "KST-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.Get(ctx, p.ID, "KST-2")
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"KST-1@" + p.ID: first.UID, "KST-1@" + e.projectID: e.findingUID, "KST-2@" + p.ID: second.UID, "KST-2": second.UID, first.UID: first.UID,
	} {
		var d FindingDetail
		r := e.get("/api/v1/findings/" + ref)
		if r.StatusCode != 200 {
			t.Fatalf("%s: %d %s", ref, r.StatusCode, r.body)
		}
		if r.json(t, &d); d.UID != want {
			t.Errorf("%s opened %s (%s)", ref, d.UID, d.Title)
		}
	}
	for ref, want := range map[string]string{"KST-1": "More than one project has a KST-1", "KST-9": "There is no finding KST-9", "KST-2@" + e.projectID: "KST-2", "KST-1@nothing": "KST-1"} {
		if r := e.get("/api/v1/findings/" + ref); r.StatusCode != 404 || !strings.Contains(string(r.body), want) {
			t.Errorf("%s: %d %s", ref, r.StatusCode, r.body)
		}
	}
}
