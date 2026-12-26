// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

const orderCode = `const router = require("express").Router();
router.get("/orders/:id", async (req, res) => {
  const id = req.params.id;
  const order = await Order.findByPk(id);
  res.json(order);
});
`

func orderFinding(line int) Input {
	return Input{Finding: core.Finding{Kind: "code", RuleID: "access.other-users-record", CWE: "CWE-639",
		Title: "One user can open another user's order", Severity: core.SevHigh, Label: core.LabelLikely,
		Location: core.Location{File: "src/orders.js", StartLine: line, Snippet: "const order = await Order.findByPk(id);"}},
		DataFlow: []string{fmt.Sprintf(`The caller sends "id" from the address (src/orders.js:%d)`, line-2),
			fmt.Sprintf("src/orders.js:%d id", line-1), fmt.Sprintf("It chooses the order (src/orders.js:%d)", line)}}
}

func TestParseFlowStep(t *testing.T) {
	for in, want := range map[string]FlowStep{
		"src/a.js:3":                        {File: "src/a.js", Line: 3},
		"src/a.js:3 req.query.id":           {File: "src/a.js", Line: 3, Text: "req.query.id"},
		"my dir/a.js:12 name":               {File: "my dir/a.js", Line: 12, Text: "name"},
		`It reads the order (src/a.js:12)`:  {File: "src/a.js", Line: 12, Text: "It reads the order"},
		"Next page (app/(shop)/page.tsx:7)": {File: "app/(shop)/page.tsx", Line: 7, Text: "Next page"},
		`C:\app\a.go:9 main`:                {File: `C:\app\a.go`, Line: 9, Text: "main"},
		"Makefile:4":                        {File: "Makefile", Line: 4},
		"http://host:8080":                  {Text: "http://host:8080"},
		"The browser adds the cookie":       {Text: "The browser adds the cookie"},
		"parse_header":                      {Text: "parse_header"},
		"tool:delete_file":                  {Text: "tool:delete_file"},
	} {
		got := ParseFlowStep(in)
		if got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
		if back := ParseFlowStep(got.String()); back != got {
			t.Errorf("%q does not survive writing: %q → %+v", in, got.String(), back)
		}
	}
}

// The steps from the input to the flaw used to be thrown away: only a hash
// was stored, so no report could show them.
func TestREQ_DET021_StepsAreStoredWithTheFinding(t *testing.T) {
	f := newFixture(t)
	writeFile(t, f.root, "src/orders.js", orderCode)
	in := orderFinding(4)
	in.DataFlow[1] = "src/orders.js:3 " + "key=AKIA" + "IOSFODNN7EXAMPLE"
	_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	got, err := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	mustNoErr(t, err)
	if len(got.DataFlow) != 3 || got.DataFlow[0] != (FlowStep{File: "src/orders.js", Line: 2, Text: `The caller sends "id" from the address`}) ||
		got.DataFlow[2].Where() != "src/orders.js:4" {
		t.Fatalf("steps: %+v", got.DataFlow)
	}
	if strings.Contains(got.DataFlow[1].Text, "IOSFODNN7") {
		t.Errorf("a key is kept in the steps: %q", got.DataFlow[1].Text)
	}
	b, err := json.Marshal(got)
	mustNoErr(t, err)
	if !strings.Contains(string(b), `"data_flow":[{"file":"src/orders.js","line":2,`) {
		t.Errorf("JSON has no steps: %s", b)
	}
}

// Regression: the steps were hashed with their line numbers, so adding a
// line above a flaw made a second finding of it.
func TestREQ_DET021_MovedCodeKeepsItsFinding(t *testing.T) {
	f := newFixture(t)
	writeFile(t, f.root, "src/orders.js", orderCode)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{orderFinding(4)}, IngestOptions{})
	mustNoErr(t, err)
	writeFile(t, f.root, "src/orders.js", "// orders\n\n"+orderCode)
	r, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{orderFinding(6)}, IngestOptions{})
	mustNoErr(t, err)
	if r.Created != 0 || r.Seen != 1 {
		t.Fatalf("moved code is reported again: %+v", r)
	}
	got, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if got.Location.StartLine != 6 || got.DataFlow[0].Line != 4 || got.DataFlow[2].Line != 6 {
		t.Errorf("lines are not brought up to date: %d, %+v", got.Location.StartLine, got.DataFlow)
	}
	// Input that enters somewhere else is another way to the same line.
	other := orderFinding(6)
	other.DataFlow[1] = "src/orders.js:3 router"
	if r, err = f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{other}, IngestOptions{}); err != nil || r.Created != 1 {
		t.Fatalf("another way is not a finding of its own: %+v %v", r, err)
	}
}

// Findings stored by an earlier version keep their number and history.
func TestStepsOfEarlierVersionsAreTakenOver(t *testing.T) {
	f := newFixture(t)
	writeFile(t, f.root, "src/orders.js", orderCode)
	a, b := orderFinding(4), orderFinding(4)
	b.DataFlow[1] = "src/orders.js:2 req.params"
	r, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{a, b}, IngestOptions{})
	mustNoErr(t, err)
	if r.Created != 2 {
		t.Fatalf("%+v", r)
	}
	class := RuleClass(a.CWE, a.Kind, a.RuleID)
	lk := lineKey("", a.Location.Snippet, 4)
	for i, in := range []Input{a, b} {
		h := DataFlowHash(in.DataFlow)
		_, err := f.st.db.ExecContext(f.ctx, `UPDATE findings SET data_flow='', data_flow_hash=?, fingerprint=? WHERE project_id=? AND seq=?`,
			h, Fingerprint(class, "src/orders.js", lk, h), f.proj.ID, i+1)
		mustNoErr(t, err)
	}
	// In the other order: the old identity decides which one is which.
	r, err = f.st.Ingest(f.ctx, f.proj.ID, "", []Input{b, a}, IngestOptions{})
	mustNoErr(t, err)
	if r.Created != 0 || !reflect.DeepEqual(r.IDs, []string{"KST-2", "KST-1"}) {
		t.Fatalf("earlier findings were duplicated or mixed up: %+v", r)
	}
	if got, _ := f.st.Get(f.ctx, f.proj.ID, "KST-2"); len(got.DataFlow) != 3 || got.DataFlow[1].Text != "req.params" {
		t.Errorf("steps not filled in: %+v", got.DataFlow)
	}
}

// Export and import keep the steps, and importing into the project they
// came from adds nothing.
func TestStepsSurviveExportAndImport(t *testing.T) {
	src := newFixture(t)
	writeFile(t, src.root, "src/orders.js", orderCode)
	in := orderFinding(4)
	in.DataFlow = append(in.DataFlow, "The order is sent back")
	_, err := src.st.Ingest(src.ctx, src.proj.ID, "", []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	want, err := src.st.Get(src.ctx, src.proj.ID, "KST-1")
	mustNoErr(t, err)

	doc, err := src.st.Export(src.ctx, Filter{ProjectID: src.proj.ID})
	mustNoErr(t, err)
	kst, err := json.Marshal(doc)
	mustNoErr(t, err)
	srf, err := json.Marshal(ToSARIF([]Finding{*want}, SARIFOptions{}))
	mustNoErr(t, err)
	if err := sarif.Validate(srf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(srf), `"codeFlows":[{"threadFlows":[{"locations":[{"location":{"physicalLocation":`) {
		t.Errorf("SARIF has no code flow: %s", srf)
	}
	for name, data := range map[string][]byte{"kestiro": kst, "sarif": srf} {
		dst := newFixture(t) // without the source file
		r, err := dst.st.Import(dst.ctx, dst.proj.ID, strings.NewReader(string(data)), FormatAuto, "dev")
		mustNoErr(t, err)
		if r.Created != 1 {
			t.Fatalf("%s: %+v", name, r)
		}
		got, _ := dst.st.Get(dst.ctx, dst.proj.ID, "KST-1")
		if !reflect.DeepEqual(got.DataFlow, want.DataFlow) || got.DataFlowHash != want.DataFlowHash {
			t.Errorf("%s: steps %+v, want %+v", name, got.DataFlow, want.DataFlow)
		}
		back, err := src.st.Import(src.ctx, src.proj.ID, strings.NewReader(string(data)), FormatAuto, "dev")
		mustNoErr(t, err)
		if back.Created != 0 || back.Seen != 1 {
			t.Errorf("%s: importing back made a new finding: %+v", name, back)
		}
	}
}

func TestLongFlowsAreCut(t *testing.T) {
	var steps []string
	for i := 1; i <= 200; i++ {
		steps = append(steps, fmt.Sprintf("a.go:%d %s", i, strings.Repeat("x", 1000)))
	}
	got := cleanFlow("", steps)
	if len(got) != maxFlowSteps || got[0].Line != 1 || got[len(got)-1].Line != 200 || len(got[0].Text) > maxFlowStepText+4 {
		t.Errorf("%d steps, last %d, text %d", len(got), got[len(got)-1].Line, len(got[0].Text))
	}
}
