// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Regression: findings that reached FromCore with only an internal "EP-12"
// ID showed that ID in customer reports, and their unknown dates were
// written to CSV as 0001-01-01.
func TestFromCoreLegacyIDsAndUnknownDates(t *testing.T) {
	fs := FromCore([]core.Finding{{ID: "EP-12", Title: "Debug mode", Severity: core.SevLow}})
	if fs[0].ID != "KST-12" {
		t.Fatalf("id = %q", fs[0].ID)
	}
	out := render(t, CSV, &Report{Findings: fs, Version: "1.0.0"})
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if recs[1][0] != "KST-12" || recs[1][12] != "" || recs[1][13] != "" {
		t.Fatalf("row = %q", recs[1])
	}
	for _, f := range []Format{Markdown, HTML, CSV} {
		if o := render(t, f, &Report{Findings: fs}); strings.Contains(o, "EP-12") || strings.Contains(o, "0001") {
			t.Errorf("%s shows an internal ID or a zero date", f)
		}
	}
}

// Regression: a "|" in a file path or URL ended the Markdown table cell
// early, shifting every later column.
func TestMarkdownTableEscapesPipeInLocation(t *testing.T) {
	r := &Report{Findings: []findings.Finding{{Finding: core.Finding{ID: "KST-1", Title: "Open redirect", Severity: core.SevMedium,
		Label: core.LabelLead, Status: core.StatusOpen, Location: core.Location{File: "https://shop.example.com/a?x=1|2"}}}}}
	out := render(t, Markdown, r)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| KST-1 ") {
			cells := strings.Count(line, "|") - strings.Count(line, `\|`)
			if cells != 7 {
				t.Fatalf("table row has %d separators, want 7: %s", cells, line)
			}
			return
		}
	}
	t.Fatal("finding row not found")
}

// Regression: an advisory with only a CVSS 3.1 vector was shown under the
// heading "CVSS 4.0", and a finding without a vector had no number at all.
func TestREQ_DET022_ReportsShowTheRightScore(t *testing.T) {
	v3 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	r := &Report{Findings: []findings.Finding{
		{Finding: core.Finding{ID: "KST-1", Title: "a", Severity: core.SevCritical, Label: core.LabelLikely, Status: core.StatusOpen}, CVSSVector: v3},
		{Finding: core.Finding{ID: "KST-2", Title: "b", Severity: core.SevHigh, CWE: "CWE-89", Label: core.LabelLead, Status: core.StatusOpen}}}}
	for _, f := range []Format{Markdown, HTML, CSV} {
		out := render(t, f, r)
		if strings.Contains(out, "CVSS:3.1") || strings.Count(out, "CVSS:4.0/AV:N") != 2 {
			t.Errorf("%s: wrong vectors:\n%s", f, out)
		}
		if f != CSV && !strings.Contains(out, "worked out from the published 3.1 score 9.8") {
			t.Errorf("%s does not say where the number comes from", f)
		}
	}
}
