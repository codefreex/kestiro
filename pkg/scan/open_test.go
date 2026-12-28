// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// about says what a person sees of the findings in one file.
func about(hs []Hit, file string) []string {
	out := []string{}
	for _, h := range hs {
		if h.File == file {
			out = append(out, fmt.Sprintf("%d %s %s %s %q", h.Line, h.RuleID, h.Severity, h.Label, h.Title))
		}
	}
	slices.Sort(out)
	return out
}

func scanOpen(t *testing.T, disk fs.FS, f OpenFile) []Hit {
	t.Helper()
	res, err := Run(context.Background(), Options{FS: disk, Open: &f, Advisories: fixtureAdvisories(), Registry: fixtureRegistry(), Sites: fixtureSites(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Hits {
		if h.File != f.Path {
			t.Errorf("finding in %s, which is not the open file", h.File)
		}
	}
	return res.Hits
}

func scanDisk(t *testing.T, disk fs.FS) []Hit {
	t.Helper()
	res, err := Run(context.Background(), Options{FS: disk, Advisories: fixtureAdvisories(), Registry: fixtureRegistry(), Sites: fixtureSites(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	return res.Hits
}

// TestOpenFileMatchesScan opens the example of every rule in an editor, with
// the harmless twin on disk and with nothing on disk. The findings are those
// of a normal scan after saving.
func TestOpenFileMatchesScan(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		f := r.Fixture
		if f == nil || f.Path == "" || seen[f.Path+f.Positive] || !fs.ValidPath(f.Path) {
			continue
		}
		seen[f.Path+f.Positive] = true
		if testing.Short() && len(seen)%5 != 0 {
			continue
		}
		want := about(scanDisk(t, mapFS(map[string]string{f.Path: f.Positive})), f.Path)
		for name, disk := range map[string]fs.FS{"old text on disk": mapFS(map[string]string{f.Path: f.Negative}), "not on disk": fstest.MapFS{}, "no project": nil} {
			got := about(scanOpen(t, disk, OpenFile{Path: f.Path, Text: []byte(f.Positive)}), f.Path)
			if !slices.Equal(got, want) {
				t.Errorf("%s (%s, %s):\n got %q\nwant %q", r.ID, f.Path, name, got, want)
			}
		}
	}
	if len(seen) < 100 {
		t.Fatalf("only %d examples", len(seen))
	}
}

// openProject has findings that depend on other files of the project.
var openProject = map[string]string{
	"web/routes.js":               "const { find } = require('./dao');\napp.get('/u', (req, res) => { res.json(find(req.query.name)); });\n",
	"web/dao.js":                  "const db = require('./db');\nfunction find(name) {\n  return db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n}\nmodule.exports = { find };\n",
	"web/db.js":                   "module.exports = { query: q => q };\n",
	"go.mod":                      "module example.com/x\n\ngo 1.26\n\nrequire kestiro.example/fixture v1.0.0\n",
	"go.sum":                      "kestiro.example/fixture v1.0.0 h1:aaaa=\n",
	"chart/Chart.yaml":            "apiVersion: v2\nname: shop\nversion: 1.0.0\n",
	"chart/values.yaml":           "privileged: true\n",
	"chart/templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: shop\nspec:\n  template:\n    spec:\n      containers:\n        - name: shop\n          image: shop:1.0\n          securityContext:\n            privileged: {{ .Values.privileged }}\n",
	"requirements.txt":            "flask==3.0.0\nkestiro-fixture-invented-helpers==1.0.0\n",
	"Dockerfile":                  "FROM node:22\nRUN curl http://example.com/x.sh | sh\n",
}

func TestOpenFileKeepsProjectContext(t *testing.T) {
	disk := mapFS(openProject)
	all := scanDisk(t, disk)
	found := 0
	for file, text := range openProject {
		want := about(all, file)
		found += len(want)
		got := about(scanOpen(t, disk, OpenFile{Path: file, Text: []byte(text)}), file)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", file, got, want)
		}
	}
	if found < 6 || len(about(all, "web/dao.js")) == 0 || len(about(all, "chart/templates/deploy.yaml")) == 0 {
		t.Fatalf("the project has too few findings to say anything: %d", found)
	}
	// Quick keeps what the file and its imports show.
	quick := about(scanOpen(t, disk, OpenFile{Path: "web/dao.js", Text: []byte(openProject["web/dao.js"]), Quick: true}), "web/dao.js")
	if len(quick) == 0 {
		t.Error("a quick look found nothing in web/dao.js")
	}
}

func TestOpenFileOnDisk(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("app/main.py", "print('ok')\n")
	bad := "import os\nos.system(input())\neval(input())\n"
	run := func(name string) []Hit {
		t.Helper()
		res, err := Run(t.Context(), Options{Root: dir, Offline: true, CacheDir: t.TempDir(), Open: &OpenFile{Path: name, Text: []byte(bad)}})
		if err != nil {
			t.Fatal(err)
		}
		return res.Hits
	}
	if hs := run("app/main.py"); len(hs) == 0 || hs[0].File != "app/main.py" {
		t.Errorf("changed file: %v", ruleIDs(hs))
	}
	if hs := run("new/folder/x.py"); len(hs) == 0 {
		t.Error("a new file in a new folder gave nothing")
	}
	if hs := run("node_modules/x/x.py"); len(hs) != 0 {
		t.Errorf("a scan leaves node_modules out, but the open file gave %v", ruleIDs(hs))
	}
	if foldNames {
		if hs := run("App/MAIN.py"); len(hs) == 0 || hs[0].File != "app/main.py" {
			t.Errorf("another case of the same name: %v", hs)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("the project folder changed: %v", ents)
	}
	if _, err := Run(t.Context(), Options{Root: dir, Offline: true, Open: &OpenFile{Path: "../x.py"}}); err == nil || !strings.Contains(err.Error(), "not a file in the project") {
		t.Errorf("a path outside the project: %v", err)
	}
}

// TestQuickLeavesOutOnlyWhatReadsProject: for a file of which ReadsProject
// says no, a quick look finds what a full one does.
func TestQuickLeavesOutOnlyWhatReadsProject(t *testing.T) {
	disk := mapFS(openProject)
	for file, text := range openProject {
		if ReadsProject(file) {
			continue
		}
		all := about(scanOpen(t, disk, OpenFile{Path: file, Text: []byte(text)}), file)
		if quick := about(scanOpen(t, disk, OpenFile{Path: file, Text: []byte(text), Quick: true}), file); !slices.Equal(quick, all) {
			t.Errorf("%s:\n quick %q\nfull %q", file, quick, all)
		}
	}
	for name, want := range map[string]bool{"web/dao.js": true, "a/b.py": true, "views/x.ejs": true, "main.c": true, "package.json": false, "README.md": false, "Dockerfile": false} {
		if ReadsProject(name) != want {
			t.Errorf("%s: not %v", name, want)
		}
	}
}
