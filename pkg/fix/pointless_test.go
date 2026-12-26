// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const (
	unsafeQuery = `	q := "SELECT id FROM orders WHERE customer = '" + r.URL.Query().Get("customer") + "'"`
	ordersCode  = `package shop

import (
	"database/sql"
	"net/http"
)

// Name is the name of the shop.
func Name() string { return "shop" }

// Orders lists the orders of a customer.
func Orders(db *sql.DB, r *http.Request) (*sql.Rows, error) {
` + unsafeQuery + `
	return db.Query(q)
}
`
	ordersTest = `package shop

import "testing"

func TestName(t *testing.T) {
	if Name() != "shop" {
		t.Fatal("wrong name")
	}
}
`
)

// TestREQ_FIX004_APatchThatChangesNothingIsNotAFix: when no test can show the
// flaw, the project's tests also pass on the old code. A patch that changes
// nothing then passes every test, and a weak reviewer approves it.
func TestREQ_FIX004_APatchThatChangesNothingIsNotAFix(t *testing.T) {
	fx := newFixture(t, map[string]string{"go.mod": goMod, "orders.go": ordersCode, "orders_test.go": ordersTest}, "claude-fixer", "gpt-checker")
	sc, err := scan.Run(context.Background(), scan.Options{Root: fx.root, FS: os.DirFS(fx.root), Kinds: []scan.Kind{scan.KindCode}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	in := findings.Input{}
	for _, h := range sc.Hits {
		if h.CWE == "CWE-89" {
			in.Kind, in.RuleID, in.CWE, in.Title, in.Severity, in.Label = "code", h.RuleID, h.CWE, h.Title, core.SevHigh, core.LabelLikely
			in.Location = core.Location{File: h.File, StartLine: h.Line}
		}
	}
	if in.RuleID == "" {
		t.Fatalf("the scan does not find the query: %+v", sc.Hits)
	}
	id := fx.add(t, in)

	edit := func(search, replace string) map[string]string {
		return map[string]string{"path": "orders.go", "search": search, "replace": replace}
	}
	name := `func Name() string { return "shop" }`
	answers := map[string]map[string]string{
		"1": edit(unsafeQuery, unsafeQuery),
		"2": edit(name, `func Name() string { return "" }`),
		"3": edit(name, `func Name() string { return "" }`),
		"4": edit(name, name+" // safe now"),
		"5": edit(unsafeQuery+"\n\treturn db.Query(q)", "\tq := \"SELECT id FROM orders WHERE customer = $1\"\n\treturn db.Query(q, r.URL.Query().Get(\"customer\"))"),
	}
	fx.fixer.Reply = func(c verifytest.ModelCall) string {
		if m := candRe.FindStringSubmatch(c.User); m != nil && strings.Contains(c.System, "fix engineer") {
			return patch("Change "+m[1], answers[m[1]])
		}
		if strings.Contains(c.System, "verification engineer") {
			return "I cannot write a test for this."
		}
		return verifytest.JSON(map[string]any{"root_cause": "The value is put into the query.", "exploit": "Reads every order.", "approach": "Pass the value on its own."})
	}
	o := fx.options(t)
	o.NoPR, o.Candidates = true, 5
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.Outcome != fix.OutcomeReady || res.Regression != nil {
		t.Fatalf("%v %+v", err, res)
	}
	c := res.Candidates
	if c[0].Discarded != "the patch changes nothing" || c[0].TestsPassed || c[0].Review != nil {
		t.Errorf("a patch that changes nothing: %+v", c[0])
	}
	if !strings.Contains(c[1].Discarded, "tests fail") || !strings.HasPrefix(c[2].Discarded, "the same patch as candidate 2, which was not accepted: the project's tests fail") {
		t.Errorf("the same patch again: %q %q", c[1].Discarded, c[2].Discarded)
	}
	if !c[3].StillReported || c[4].StillReported {
		t.Errorf("still reported: %v (only a comment), %v (the fix)", c[3].StillReported, c[4].StillReported)
	}
	if res.Winner != 5 || strings.Contains(strings.Join(res.Notes, "\n"), "still reports this place") {
		t.Errorf("winner %d, %v", res.Winner, res.Notes)
	}

	// With only the comment to choose from, whoever reviews it is told.
	answers["1"] = answers["4"]
	o.Candidates, o.EvidenceDir = 1, t.TempDir()
	if res, err = fix.Run(context.Background(), o, id); err != nil || res.Winner != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	for where, text := range map[string]string{"notes": strings.Join(res.Notes, "\n"), "pull request": res.PRBody} {
		if !strings.Contains(text, "Kestiro's own check still reports this place after the change") {
			t.Errorf("the %s do not say that the place is still reported:\n%s", where, text)
		}
	}
}
