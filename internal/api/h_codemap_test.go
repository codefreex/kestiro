// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
)

// flaskApp is a real SQL injection: request input reaches a query string.
const flaskApp = `import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT id, email FROM users WHERE name = '" + name + "'")
    return {"rows": cur.fetchall()}
`

// scannedProject writes a small project, scans it with the real scanner and
// stores the findings, as `kestiro scan` does.
func scannedProject(t *testing.T, e *testEnv) (projectID string, list []findings.Finding) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	write := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("api/app.py", flaskApp)
	write("api/util.py", "def add(a, b):\n    return a + b\n")
	write("README.md", "# shop\n")
	write("web/index.html", "<!doctype html><title>shop</title>\n")

	st := findings.New(e.db, findings.Options{})
	p, err := st.EnsureProject(ctx, dir, "codemap-shop")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(ctx, scan.Options{Root: dir, Kinds: []scan.Kind{scan.KindCode}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var ins []findings.Input
	for _, h := range res.Hits {
		ins = append(ins, findings.Input{Finding: core.Finding{Kind: string(h.Kind), RuleID: h.RuleID, CWE: h.CWE, Title: h.Title, Description: h.Description,
			Severity: h.Severity, Label: h.Label, Confidence: h.Confidence, Location: core.Location{File: h.File, StartLine: h.Line, Snippet: h.Snippet}},
			DataFlow: h.DataFlow})
	}
	if len(ins) == 0 {
		t.Fatal("the scanner found nothing in the Flask app")
	}
	sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: findings.SystemActor})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Ingest(ctx, p.ID, sc.ID, ins, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100}); err != nil {
		t.Fatal(err)
	}
	list, err = st.List(ctx, findings.Filter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	return p.ID, list
}

func TestCodeMap_ListsEveryFileWithOpenFindings(t *testing.T) {
	e := newTestEnv(t)
	pid, list := scannedProject(t, e)

	var m CodeMap
	r := e.get("/api/v1/projects/" + pid + "/codemap")
	if r.StatusCode != 200 {
		t.Fatalf("status %d: %s", r.StatusCode, r.body)
	}
	r.json(t, &m)
	if m.Inventory != "complete" || m.FilesTotal == nil || *m.FilesTotal != 4 {
		t.Fatalf("inventory %q, files_total %v", m.Inventory, m.FilesTotal)
	}
	if len(m.Files) != 4 {
		t.Fatalf("files: %+v", m.Files)
	}
	if m.OpenFindings != len(list) {
		t.Errorf("open findings %d, want %d", m.OpenFindings, len(list))
	}
	byPath := map[string]CodeMapFile{}
	for _, f := range m.Files {
		byPath[f.Path] = f
		if f.Bytes == nil {
			t.Errorf("%s has no size", f.Path)
		}
	}
	app := byPath["api/app.py"]
	if app.Findings == nil || app.Findings.Critical+app.Findings.High+app.Findings.Medium+app.Findings.Low+app.Findings.Info == 0 {
		t.Fatalf("api/app.py has no findings on the map: %+v", app)
	}
	if byPath["api/util.py"].Findings != nil || byPath["README.md"].Findings != nil {
		t.Error("files without findings must not carry counts")
	}
	if m.FilesWithFindings != 1 || app.Lang == "" {
		t.Errorf("files with findings %d, lang %q", m.FilesWithFindings, app.Lang)
	}

	// scope=findings skips the folder walk and lists only files with findings.
	var only CodeMap
	e.get("/api/v1/projects/"+pid+"/codemap?scope=findings").json(t, &only)
	if only.Inventory != "skipped" || only.FilesTotal != nil || len(only.Files) != 1 || only.Files[0].Path != "api/app.py" {
		t.Fatalf("scope=findings: %+v", only)
	}

	// A fixed finding leaves the map.
	for _, f := range list {
		e.send("PATCH", "/api/v1/findings/"+f.UID, map[string]any{"status": "fixed"})
	}
	var after CodeMap
	e.get("/api/v1/projects/"+pid+"/codemap").json(t, &after)
	if after.OpenFindings != 0 || after.FilesWithFindings != 0 {
		t.Fatalf("fixed findings still on the map: %+v", after)
	}
}

func TestCodeMap_FindingInADeletedFileIsMarkedMissing(t *testing.T) {
	e := newTestEnv(t)
	// The seeded project has a finding in app.py; delete the file.
	if err := os.Remove(filepath.Join(e.projectDir, "app.py")); err != nil {
		t.Fatal(err)
	}
	var m CodeMap
	e.get("/api/v1/projects/"+e.projectID+"/codemap").json(t, &m)
	var app *CodeMapFile
	for i := range m.Files {
		if m.Files[i].Path == "app.py" {
			app = &m.Files[i]
		}
	}
	if app == nil || !app.Missing || app.Findings == nil || app.Bytes != nil {
		t.Fatalf("app.py: %+v", app)
	}
}

func TestCodeMap_Problems(t *testing.T) {
	e := newTestEnv(t)
	if r := e.get("/api/v1/projects/nope/codemap"); r.StatusCode != 404 {
		t.Errorf("unknown project: %d", r.StatusCode)
	}
	if r := e.get("/api/v1/projects/" + e.projectID + "/codemap?scope=everything"); r.StatusCode != 422 {
		t.Errorf("bad scope: %d", r.StatusCode)
	}
	if r := e.get("/api/v1/findings/KST-999/flow"); r.StatusCode != 404 {
		t.Errorf("unknown finding: %d", r.StatusCode)
	}
}

func TestFindingFlow_TracesInputFromSourceToSink(t *testing.T) {
	e := newTestEnv(t)
	_, list := scannedProject(t, e)
	var sqli *findings.Finding
	for i := range list {
		if list[i].CWE == "CWE-89" {
			sqli = &list[i]
		}
	}
	if sqli == nil {
		t.Fatalf("no SQL injection finding: %+v", list)
	}
	var fl FindingFlow
	r := e.get("/api/v1/findings/" + sqli.UID + "/flow")
	if r.StatusCode != 200 {
		t.Fatalf("status %d: %s", r.StatusCode, r.body)
	}
	r.json(t, &fl)
	if fl.Status != "traced" || len(fl.Steps) < 2 {
		t.Fatalf("flow: %+v", fl)
	}
	src, sink := fl.Steps[0], fl.Steps[len(fl.Steps)-1]
	if src.Role != "source" || sink.Role != "sink" {
		t.Errorf("roles %q → %q", src.Role, sink.Role)
	}
	// The symbol is the scanner's name for the tainted value (the variable or its source).
	if src.Location.File != "api/app.py" || src.Location.StartLine != 8 || src.Symbol == "" || !strings.Contains(src.Location.Snippet, "request.args") {
		t.Errorf("source: %+v", src)
	}
	if sink.Location.StartLine != 11 || !strings.Contains(sink.Location.Snippet, "cur.execute") {
		t.Errorf("sink: %+v", sink)
	}
	if sink.Excerpt == nil || sink.Excerpt.StartLine != 8 || !strings.Contains(sink.Excerpt.Text, "request.args") {
		t.Errorf("excerpt: %+v", sink.Excerpt)
	}
	if fl.FindingID != sqli.ID {
		t.Errorf("finding id %q", fl.FindingID)
	}
}

func TestFindingFlow_NotFoundWhenTheCodeChanged(t *testing.T) {
	e := newTestEnv(t)
	// The seeded finding's rule is not one the analysis reports on app.py.
	var fl FindingFlow
	e.get("/api/v1/findings/"+e.findingUID+"/flow").json(t, &fl)
	if fl.Status != "not_found" || len(fl.Steps) != 0 {
		t.Fatalf("flow: %+v", fl)
	}
	// A deleted file is not found either.
	if err := os.Remove(filepath.Join(e.projectDir, "app.py")); err != nil {
		t.Fatal(err)
	}
	e.get("/api/v1/findings/"+e.findingUID+"/flow").json(t, &fl)
	if fl.Status != "not_found" {
		t.Fatalf("deleted file: %+v", fl)
	}
}

func TestFindingFlow_ParseFlow(t *testing.T) {
	got := parseFlow([]string{"a/b.py:8 name", "a/b.py:11", "bad", "x.py:zero", ":3"}, "a/b.py")
	want := []flowRef{{"a/b.py", 8, "name"}, {"a/b.py", 11, ""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if cleanRel(`.\src\x.go`) != "src/x.go" || cleanRel("./a/../b") != "b" {
		t.Error("cleanRel")
	}
}

// TestCodeMap_GoTypesMatchConsoleTypes keeps the console's codemap types in
// step with these Go types (field names and which ones may be absent).
func TestCodeMap_GoTypesMatchConsoleTypes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "codemap", "types.ts"))
	if err != nil {
		t.Fatalf("read the console codemap types: %v", err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	src = regexp.MustCompile(`//[^\n]*`).ReplaceAllString(src, "")
	pairs := map[string]any{"CodeMap": CodeMap{}, "CodeMapFile": CodeMapFile{}, "CodeMapCounts": CodeMapCounts{},
		"FindingFlow": FindingFlow{}, "CodeFlowStep": CodeFlowStep{}, "CodeExcerpt": CodeExcerpt{}}
	field := regexp.MustCompile(`(?m)^\s*(\w+)(\?)?\s*:`)
	for name, v := range pairs {
		m := regexp.MustCompile(`export interface ` + name + `(?:\s+extends\s+(\w+))?\s*\{([^}]*)\}`).FindStringSubmatch(src)
		if m == nil {
			t.Errorf("console type %s is missing", name)
			continue
		}
		ts := map[string]bool{}
		if m[1] == "DataFlowStep" {
			for k, opt := range map[string]bool{"index": false, "role": true, "location": false, "symbol": true, "note": true} {
				ts[k] = opt
			}
		}
		for _, fm := range field.FindAllStringSubmatch(m[2], -1) {
			ts[fm[1]] = fm[2] == "?"
		}
		gf := goFields(reflect.TypeOf(v))
		for k, omit := range gf {
			opt, ok := ts[k]
			if !ok {
				t.Errorf("%s.%s is missing in the console type", name, k)
			} else if opt != omit {
				t.Errorf("%s.%s: optional in console %v, omitempty in Go %v", name, k, opt, omit)
			}
		}
		for k := range ts {
			if _, ok := gf[k]; !ok {
				t.Errorf("%s.%s is in the console type but not in Go", name, k)
			}
		}
	}
}
