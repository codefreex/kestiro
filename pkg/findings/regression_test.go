// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// Regression: an import whose own record says "fixed" re-opened a finding
// that was already fixed (re-importing an export, or a GitHub alert closed
// as fixed). Only a scanner that still sees the flaw may re-open it.
func TestImportDoesNotReopenFixedFindings(t *testing.T) {
	fixedAlert := `[{"number":9,"state":"fixed","rule":{"id":"js/sqli","severity":"error","security_severity_level":"critical",
	  "description":"SQL injection","tags":["external/cwe/cwe-089"]},"tool":{"name":"CodeQL"},
	  "most_recent_instance":{"location":{"path":"src/db.go","start_line":4},"message":{"text":"query from input"}}}]`
	f := newFixture(t)
	for i := 0; i < 2; i++ {
		res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(fixedAlert), FormatAuto, "dev")
		mustNoErr(t, err)
		if res.Reopened != 0 {
			t.Fatalf("import %d re-opened a fixed finding: %+v", i+1, res)
		}
	}
	g, err := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	mustNoErr(t, err)
	if g.Status != core.StatusFixed {
		t.Fatalf("status = %s, want fixed", g.Status)
	}

	// Kestiro's own export, imported back into the same project.
	doc, err := f.st.Export(f.ctx, Filter{ProjectID: f.proj.ID})
	mustNoErr(t, err)
	b, _ := json.Marshal(doc)
	res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(string(b)), FormatKestiro, "dev")
	mustNoErr(t, err)
	if g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1"); res.Reopened != 0 || g.Status != core.StatusFixed {
		t.Fatalf("export round trip re-opened: %+v %s", res, g.Status)
	}

	// A native scan that still sees the flaw does re-open it.
	res2, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{sqli()}, IngestOptions{})
	mustNoErr(t, err)
	if g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1"); res2.Reopened != 1 || g.Status != core.StatusOpen {
		t.Fatalf("native rescan did not re-open: %+v %s", res2, g.Status)
	}
}

// Regression: two identical flawed lines in one file collapsed into a single
// finding, so the second flaw was lost. Each gets its own finding; both keep
// their IDs across rescans and when lines are added above them.
func TestIdenticalLinesAreSeparateFindings(t *testing.T) {
	f := newFixture(t)
	body := "package db\n\nfunc A(q string) {\n\tdb.Query(\"SELECT \" + q)\n}\n\nfunc B(q string) {\n\tdb.Query(\"SELECT \" + q)\n}\n"
	writeFile(t, f.root, "src/dup.go", body)
	at := func(line int) Input {
		in := sqli()
		in.Location = core.Location{File: "src/dup.go", StartLine: line}
		return in
	}
	r1, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{at(4), at(8)}, IngestOptions{})
	mustNoErr(t, err)
	if r1.Created != 2 || r1.IDs[0] == r1.IDs[1] {
		t.Fatalf("identical lines merged: %+v", r1)
	}
	r2, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{at(4), at(8)}, IngestOptions{})
	mustNoErr(t, err)
	if r2.Created != 0 || strings.Join(r2.IDs, ",") != strings.Join(r1.IDs, ",") {
		t.Fatalf("rescan: %+v", r2)
	}
	writeFile(t, f.root, "src/dup.go", "// header\n// more\n"+body)
	r3, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{at(6), at(10)}, IngestOptions{})
	mustNoErr(t, err)
	if r3.Created != 0 || strings.Join(r3.IDs, ",") != strings.Join(r1.IDs, ",") {
		t.Fatalf("moved identical lines: %+v want %v", r3, r1.IDs)
	}
}

// Regression: a finding on a blank line keyed on the empty text, so every
// finding of one class on any blank line of a file was the same finding.
func TestBlankLineFallsBackToLineNumber(t *testing.T) {
	tests := []struct {
		src, snippet string
		line         int
		want         string
	}{
		{"   \t ", "", 5, "l:5"},
		{"", "  \n  x := 1", 7, "t:x := 1"},
		{"  y  =  2 ", "ignored", 3, "t:y = 2"},
	}
	for _, tt := range tests {
		if got := lineKey(tt.src, tt.snippet, tt.line); got != tt.want {
			t.Errorf("lineKey(%q,%q,%d) = %q want %q", tt.src, tt.snippet, tt.line, got, tt.want)
		}
	}
}

// Regression: control characters from an import file (terminal escape
// sequences, bidi overrides) were stored and later printed as-is.
func TestCleanTextAndIngestStripsControlCharacters(t *testing.T) {
	tests := []struct {
		in        string
		multiline bool
		want      string
	}{
		{"plain", false, "plain"},
		{"a\x1b[2Jb", false, "a\uFFFD[2Jb"},
		{"line1\r\nline2\rline3", true, "line1\nline2\nline3"},
		{"line1\nline2", false, "line1 line2"},
		{"tab\tok", false, "tab\tok"},
		{"x\u202Ey", true, "x<U+202E>y"},
		{"c1\u009bz\x7f", false, "c1\uFFFDz\uFFFD"},
	}
	for _, tt := range tests {
		if got := CleanText(tt.in, tt.multiline); got != tt.want {
			t.Errorf("CleanText(%q,%v) = %q want %q", tt.in, tt.multiline, got, tt.want)
		}
	}
	f := newFixture(t)
	in := xss()
	in.Title = "Reflected XSS\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"
	in.Description = "line\n\x1b[31mred\x1b[0m"
	in.Location.Snippet = "if isAdmin \u202E} {"
	in.Source = "Tool\x1b[2J"
	in.References = []string{"https://ok.example", "\x1b[1m"}
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	g, err := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	mustNoErr(t, err)
	for _, s := range append([]string{g.Title, g.Description, g.Location.Snippet, g.Source}, g.References...) {
		if strings.ContainsAny(s, "\x1b\x07\u202E") {
			t.Fatalf("control character stored: %q", s)
		}
	}
	if !strings.Contains(g.Location.Snippet, "<U+202E>") || !strings.Contains(g.Description, "\n") {
		t.Fatalf("snippet %q description %q", g.Location.Snippet, g.Description)
	}
}

// Regression: files outside the project were written to SARIF as "C:/x" with
// a %SRCROOT% base, which reads as a URI with the scheme "c"; and fixed
// findings, written as kind "pass", were dropped on import.
func TestSARIFAbsolutePathsAndFixedRoundTrip(t *testing.T) {
	uris := []struct{ in, want string }{
		{"src/a b.go", "src/a%20b.go"},
		{"C:/outside/a.go", "file:///C:/outside/a.go"},
		{"/etc/app.conf", "file:///etc/app.conf"},
		{"//server/share/x.go", "file://server/share/x.go"},
		{"https://shop.example.com/a", "https://shop.example.com/a"},
	}
	for _, u := range uris {
		if got := URIPath(u.in); got != u.want {
			t.Errorf("URIPath(%q) = %q want %q", u.in, got, u.want)
		}
	}
	fs := []Finding{
		{Finding: core.Finding{ID: "KST-1", Title: "Outside", Severity: core.SevLow, Label: core.LabelLead, Status: core.StatusOpen,
			Location: core.Location{File: "C:/outside/a.go", StartLine: 1}}},
	}
	b, _ := json.Marshal(ToSARIF(fs, SARIFOptions{}))
	if err := sarif.Validate(b); err != nil {
		t.Fatal(err)
	}
	lg, _ := sarif.Parse(b)
	if al := lg.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation; al.URIBaseID != "" || al.URI != "file:///C:/outside/a.go" {
		t.Fatalf("artifact location %+v", al)
	}
	bad := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"},
	  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///etc/x","uriBaseId":"%SRCROOT%"}}}]}]}]}`
	if err := sarif.Validate([]byte(bad)); err == nil || !strings.Contains(err.Error(), "uriBaseId") {
		t.Fatalf("absolute uri with base accepted: %v", err)
	}

	// A fixed finding survives a SARIF round trip into an empty store.
	src := newFixture(t)
	_, err := src.st.Ingest(src.ctx, src.proj.ID, "", []Input{sqli(), xss()}, IngestOptions{})
	mustNoErr(t, err)
	_, err = src.st.UpdateStatus(src.ctx, src.proj.ID, "KST-2", StatusChange{To: core.StatusFixed})
	mustNoErr(t, err)
	list, _ := src.st.List(src.ctx, Filter{ProjectID: src.proj.ID})
	data, _ := json.Marshal(ToSARIF(list, SARIFOptions{}))
	dst := newFixture(t)
	res, err := dst.st.Import(dst.ctx, dst.proj.ID, strings.NewReader(string(data)), FormatSARIF, "dev")
	mustNoErr(t, err)
	if res.Created != 2 {
		t.Fatalf("fixed finding dropped: %+v", res)
	}
	got, _ := dst.st.List(dst.ctx, Filter{ProjectID: dst.proj.ID, Statuses: []core.FindingStatus{core.StatusFixed}})
	if len(got) != 1 || got[0].Title != xss().Title {
		t.Fatalf("fixed after round trip: %+v", got)
	}
	// Other tools' passes are still not imported.
	other := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[{"ruleId":"r","kind":"pass","message":{"text":"ok"}}]}]}`
	if r, err := dst.st.Import(dst.ctx, dst.proj.ID, strings.NewReader(other), FormatSARIF, ""); err != nil || r.Created != 0 {
		t.Fatalf("pass imported: %+v %v", r, err)
	}
}

// A JSON report (kestiro report --format json) can be imported too.
func TestImportJSONReport(t *testing.T) {
	doc := `{"schema":"https://kestiro.io/report/v1","title":"t","findings":[{"id":"KST-4","kind":"code","rule_id":"r1",
	  "title":"Open redirect","severity":"medium","label":"lead","status":"open","location":{"file":"src/web.go","start_line":4}}]}`
	if DetectFormat([]byte(doc)) != FormatKestiro {
		t.Fatalf("detect = %q", DetectFormat([]byte(doc)))
	}
	f := newFixture(t)
	res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(doc), FormatAuto, "")
	mustNoErr(t, err)
	if res.Created != 1 {
		t.Fatalf("%+v", res)
	}
}

// Regression: on Windows, C:\Code\Shop and c:\code\shop are the same folder
// but became two projects with separate findings.
func TestProjectRootIsCaseInsensitiveOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("folder names are case-sensitive on this system")
	}
	f := newFixture(t)
	upper := strings.ToUpper(f.root)
	if upper == f.root {
		upper = strings.ToLower(f.root)
	}
	p, err := f.st.EnsureProject(f.ctx, upper, "")
	mustNoErr(t, err)
	if p.ID != f.proj.ID {
		t.Fatalf("%s and %s became two projects", f.root, upper)
	}
	q, err := f.st.ProjectByRoot(f.ctx, filepath.Clean(upper))
	mustNoErr(t, err)
	if q.ID != f.proj.ID {
		t.Fatal("lookup by other case failed")
	}
}

// The re-open after expiry only touches acceptances that really expired.
func TestReopenExpiredLeavesLiveAcceptances(t *testing.T) {
	f := newFixture(t)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{sqli(), xss()}, IngestOptions{})
	mustNoErr(t, err)
	now := f.clk.now()
	for ref, d := range map[string]time.Duration{"KST-1": 24 * time.Hour, "KST-2": 10 * 24 * time.Hour} {
		_, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ref, StatusChange{To: core.StatusAccepted, Reason: "r", Approver: "a", ExpiresAt: now.Add(d)})
		mustNoErr(t, err)
	}
	f.clk.add(48 * time.Hour)
	n, err := f.st.ReopenExpired(f.ctx)
	mustNoErr(t, err)
	a, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	b, _ := f.st.Get(f.ctx, f.proj.ID, "KST-2")
	if n != 1 || a.Status != core.StatusOpen || b.Status != core.StatusAccepted {
		t.Fatalf("reopened %d: %s %s", n, a.Status, b.Status)
	}
}
