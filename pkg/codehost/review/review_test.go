// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

var update = flag.Bool("update", false, "rewrite golden files")

// kestiroSARIF writes findings the way `kestiro scan --format sarif` does.
func kestiroSARIF(t *testing.T, fs []findings.Finding) []byte {
	t.Helper()
	b, err := json.MarshalIndent(findings.ToSARIF(fs, findings.SARIFOptions{ToolVersion: "1.0.0", ScanID: "scn_test"}), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := sarif.Validate(b); err != nil {
		t.Fatalf("Kestiro wrote invalid SARIF: %v", err)
	}
	return b
}

func finding(id, rule, title string, sev core.Severity, label core.ProofLabel, file string, line int, fp string) findings.Finding {
	var f findings.Finding
	f.ID, f.RuleID, f.Title, f.Severity, f.Label = id, rule, title, sev, label
	f.Status = core.StatusOpen
	f.Kind = "code"
	f.Location = core.Location{File: file, StartLine: line}
	f.Fingerprint = fp
	return f
}

func demoChanges() *Changes {
	return FromPRFiles([]PRFile{
		{Filename: "app/db.py", Status: "modified", Patch: "@@ -1,2 +1,6 @@\n import os\n+q = 'SELECT ' + uid\n+cursor.execute(q)\n+key = 'AKIA'\n x = 1\n+y = 2"},
		{Filename: "web/view.js", Status: "added", Patch: "@@ -0,0 +1,2 @@\n+el.innerHTML = name;\n+eval(code);"},
	})
}

func demoFindings() []findings.Finding {
	sqli := finding("KST-1", "py-sqli", "SQL query built from user input", core.SevHigh, core.LabelLikely, "app/db.py", 2, "fp-sqli")
	sqli.Description = "The query joins text from the request; see [docs](https://evil.example) and ping @octocat #42."
	sqli.Remediation = "Use parameters: cursor.execute(q, (uid,)). <script>x</script>"
	key := finding("KST-2", "aws-key", "AWS access key in code", core.SevCritical, core.LabelLikely, "app/db.py", 4, "fp-key")
	xss := finding("KST-3", "js-xss", "HTML built from user input", core.SevMedium, core.LabelLead, "web/view.js", 1, "fp-xss")
	evalF := finding("KST-4", "js-eval", "eval of user input", core.SevHigh, core.LabelVerified, "web/view.js", 2, "fp-eval")
	evalF.EvidenceRef = "evidence/ev_1.json"
	fakeVerified := finding("KST-5", "py-exec", "Command run with user input", core.SevLow, core.LabelVerified, "app/db.py", 3, "fp-exec")
	outside := finding("KST-6", "py-weak-hash", "Weak hash", core.SevMedium, core.LabelLikely, "app/db.py", 5, "fp-hash")    // context line
	otherFile := finding("KST-7", "py-debug", "Debug mode on", core.SevHigh, core.LabelLikely, "settings.py", 3, "fp-debug") // not in the PR
	fixed := finding("KST-8", "js-x", "Fixed thing", core.SevHigh, core.LabelLikely, "web/view.js", 1, "fp-fixed")
	fixed.Status = core.StatusFixed
	return []findings.Finding{xss, sqli, key, evalF, fakeVerified, outside, otherFile, fixed}
}

func TestReviewBuildFromKestiroSARIF(t *testing.T) {
	items, err := ReadSARIF(kestiroSARIF(t, demoFindings()))
	if err != nil {
		t.Fatal(err)
	}
	p, sum := Build(items, demoChanges(), Options{CommitID: "abc123", Max: 3})

	if sum.Results != 8 || sum.Suppressed != 1 || sum.OnChangedLines != 5 || sum.Commented != 3 || sum.OverLimit != 2 || sum.OutsideChangedLines != 2 {
		t.Fatalf("summary %+v", sum)
	}
	if p.Event != "COMMENT" || p.CommitID != "abc123" || len(p.Comments) != 3 {
		t.Fatalf("payload %+v", p)
	}
	// Worst first: critical, then high (verified before likely), then the cap.
	wantOrder := []string{"app/db.py:4", "web/view.js:2", "app/db.py:2"}
	for i, c := range p.Comments {
		if got := fmt.Sprintf("%s:%d", c.Path, c.Line); got != wantOrder[i] || c.Side != "RIGHT" {
			t.Errorf("comment %d at %s side %s, want %s RIGHT", i, got, c.Side, wantOrder[i])
		}
	}
	if !strings.HasPrefix(p.Body, Marker+"\n") {
		t.Fatalf("body lacks the marker: %q", p.Body)
	}
	if !strings.Contains(p.Body, "2 more findings are not shown") || !strings.Contains(p.Body, "at most 3 comments") {
		t.Fatalf("body does not count the findings over the cap:\n%s", p.Body)
	}
	// Only the finding with a signed proof says Confirmed.
	if !strings.Contains(p.Comments[1].Body, findings.LabelText(core.LabelVerified)) {
		t.Fatalf("verified finding lost its label: %s", p.Comments[1].Body)
	}
	for _, c := range p.Comments {
		if c.Path != "web/view.js" && strings.Contains(c.Body, "Confirmed") {
			t.Fatalf("finding without proof labelled Confirmed: %s", c.Body)
		}
		for _, bad := range []string{"](", "<script", "@octocat", "#42"} {
			if strings.Contains(c.Body, bad) {
				t.Fatalf("comment not neutralised (%q): %s", bad, c.Body)
			}
		}
	}

	// Golden: the exact JSON GitHub receives.
	got, _ := json.MarshalIndent(p, "", "  ")
	golden := filepath.Join("testdata", "review.golden.json")
	if *update {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test -run TestReviewBuildFromKestiroSARIF -update)", err)
	}
	if !bytes.Equal(bytes.TrimSpace(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))), bytes.TrimSpace(got)) {
		t.Fatalf("payload differs from %s:\n%s", golden, got)
	}
}

func TestReviewVerifiedNeedsProof(t *testing.T) {
	withProof := finding("KST-1", "r", "t", core.SevHigh, core.LabelVerified, "a.go", 1, "fp1")
	withProof.EvidenceRef = "evidence/ev.json"
	noProof := finding("KST-2", "r", "t2", core.SevHigh, core.LabelVerified, "a.go", 2, "fp2")
	items, err := ReadSARIF(kestiroSARIF(t, []findings.Finding{withProof, noProof}))
	if err != nil {
		t.Fatal(err)
	}
	if items[0].Label != core.LabelVerified || items[1].Label != core.LabelLead {
		t.Fatalf("labels %s, %s", items[0].Label, items[1].Label)
	}
	// Third-party SARIF without Kestiro properties is a lead.
	other := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"R1","shortDescription":{"text":"Rule one"},"properties":{"security-severity":"9.8"}}]}},
		"results":[{"ruleId":"R1","level":"error","message":{"text":"bad [x](http://e)"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a%20b.go"},"region":{"startLine":3}}}],
		"properties":{"kestiro/label":"verified"}}]}]}`)
	items, err = ReadSARIF(other)
	if err != nil {
		t.Fatal(err)
	}
	it := items[0]
	if it.Label != core.LabelLead || it.Severity != core.SevCritical || it.Path != "src/a b.go" || it.Title != "Rule one" {
		t.Fatalf("third-party item %+v", it)
	}
}

func TestReviewBaselineRemovesKnownFindings(t *testing.T) {
	all := demoFindings()
	items, _ := ReadSARIF(kestiroSARIF(t, all))
	// Baseline by fingerprint: the key finding.
	base, _ := ReadSARIF(kestiroSARIF(t, []findings.Finding{all[2]}))
	_, sum := Build(items, demoChanges(), Options{Baseline: base})
	if sum.InBaseline != 1 || sum.OnChangedLines != 4 {
		t.Fatalf("fingerprint baseline: %+v", sum)
	}
	// Baseline without fingerprints: rule + file + message (a different
	// finding number in the message still matches).
	noFP := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[
		{"ruleId":"py-sqli","message":{"text":"KST-99:  sql query built from USER input"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/db.py"},"region":{"startLine":40}}}]}]}]}`)
	cur := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[
		{"ruleId":"py-sqli","message":{"text":"KST-1: SQL query built from user input"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/db.py"},"region":{"startLine":2}}}]}]}]}`)
	bi, _ := ReadSARIF(noFP)
	ci, _ := ReadSARIF(cur)
	p, sum := Build(ci, demoChanges(), Options{Baseline: bi})
	if sum.InBaseline != 1 || len(p.Comments) != 0 {
		t.Fatalf("message baseline: %+v", sum)
	}
	if !strings.Contains(p.Body, "no new findings") || !strings.Contains(p.Body, "already in the baseline") {
		t.Fatalf("body:\n%s", p.Body)
	}
}

func TestReviewCommentLengthCap(t *testing.T) {
	f := finding("KST-1", "r", strings.Repeat("T", 500), core.SevHigh, core.LabelLikely, "app/db.py", 2, "fp")
	f.Description = strings.Repeat("d", 5000)
	f.Remediation = strings.Repeat("r", 5000)
	items, _ := ReadSARIF(kestiroSARIF(t, []findings.Finding{f}))
	p, _ := Build(items, demoChanges(), Options{CommentMax: 400})
	if n := utf8.RuneCountInString(p.Comments[0].Body); n > 400 {
		t.Fatalf("comment is %d characters", n)
	}
	p, _ = Build(items, demoChanges(), Options{})
	if n := utf8.RuneCountInString(p.Comments[0].Body); n > DefaultCommentMax {
		t.Fatalf("comment is %d characters", n)
	}
}

func TestReviewDefaultMaxAndDeterminism(t *testing.T) {
	var fs []findings.Finding
	patch := "@@ -0,0 +1,80 @@\n" + strings.Repeat("+x\n", 80)
	ch := FromPRFiles([]PRFile{{Filename: "big.py", Patch: patch}})
	for i := 1; i <= 80; i++ {
		sev := core.SevLow
		if i%10 == 0 {
			sev = core.SevCritical
		}
		fs = append(fs, finding(fmt.Sprintf("KST-%d", i), fmt.Sprintf("r%02d", i), "t", sev, core.LabelLikely, "big.py", i, fmt.Sprintf("fp%d", i)))
	}
	items, _ := ReadSARIF(kestiroSARIF(t, fs))
	p1, sum := Build(items, ch, Options{})
	if len(p1.Comments) != DefaultMax || sum.OverLimit != 30 {
		t.Fatalf("got %d comments, %d over", len(p1.Comments), sum.OverLimit)
	}
	for i := 0; i < 8; i++ {
		if !strings.Contains(p1.Comments[i].Body, "Critical") {
			t.Fatalf("comment %d is not critical: the cap did not keep the worst", i)
		}
	}
	// Reverse input order: same output.
	rev := append([]Item(nil), items...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	p2, _ := Build(rev, ch, Options{})
	a, _ := json.Marshal(p1)
	b, _ := json.Marshal(p2)
	if !bytes.Equal(a, b) {
		t.Fatal("output depends on input order")
	}
	if _, s := Build(items, ch, Options{Max: 100000}); s.Commented != 80 {
		t.Fatalf("max not applied: %d", s.Commented)
	}
}

func TestReviewMultiLineRegionUsesFirstAddedLine(t *testing.T) {
	ch := FromPRFiles([]PRFile{{Filename: "a.py", Patch: "@@ -1,3 +1,4 @@\n a\n b\n+c\n d"}})
	items := []Item{{RuleID: "r", Path: "a.py", StartLine: 1, EndLine: 4, Severity: core.SevHigh, Title: "t"}}
	p, _ := Build(items, ch, Options{})
	if len(p.Comments) != 1 || p.Comments[0].Line != 3 {
		t.Fatalf("comments %+v", p.Comments)
	}
}
