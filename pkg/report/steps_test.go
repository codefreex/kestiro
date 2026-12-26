// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// The way from the input to the flaw used to be missing from every report.
func TestReportsShowTheWayTheInputTravels(t *testing.T) {
	r := sample()
	r.Findings[0].DataFlow = []findings.FlowStep{
		{File: "src/web.go", Line: 12, Text: `The caller sends "q" from the <query> string`},
		{Text: "The text is joined into a query"},
		{File: "src/db.go", Line: 4},
	}
	r.Findings[2].DataFlow = []findings.FlowStep{{File: "src/x.go", Line: 7}} // only the line itself: nothing to show

	md := render(t, Markdown, r)
	for _, want := range []string{"**Step by step**", "1. The caller sends \"q\" from the &lt;query&gt; string · `src/web.go:12`",
		"2. The text is joined into a query\n", "3. `src/db.go:4`"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown has no %q:\n%s", want, md)
		}
	}
	htm := render(t, HTML, r)
	for _, want := range []string{"<h3>Step by step</h3><ol><li>", "&lt;query&gt; string · <code>src/web.go:12</code></li>", "<li><code>src/db.go:4</code></li></ol>"} {
		if !strings.Contains(htm, want) {
			t.Errorf("HTML has no %q", want)
		}
	}
	if strings.Count(md, "Step by step") != 1 || strings.Count(htm, "Step by step") != 1 {
		t.Error("steps are shown for a finding that has none")
	}

	var doc struct {
		Findings []struct {
			DataFlow []findings.FlowStep `json:"data_flow"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(render(t, JSON, r)), &doc); err != nil || len(doc.Findings[0].DataFlow) != 3 || doc.Findings[0].DataFlow[0].Line != 12 {
		t.Errorf("JSON steps: %+v %v", doc.Findings, err)
	}
	lg, err := sarif.Parse([]byte(render(t, SARIF, r)))
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range lg.Runs[0].Results {
		if strings.HasPrefix(res.Message.Text, "KST-1:") && (len(res.CodeFlows) != 1 || len(res.CodeFlows[0].ThreadFlows[0].Locations) != 3) {
			t.Errorf("SARIF code flow: %+v", res.CodeFlows)
		}
	}
}
