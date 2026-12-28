// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// noNames is a registry that has no package, and remembers what it was asked.
type noNames struct {
	mu    sync.Mutex
	asked []string
}

func (r *noNames) Info(_ context.Context, eco deps.Ecosystem, name string) (deps.Info, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, string(eco)+"|"+name)
	return deps.Info{}, nil
}

// TestREQ_DET005_TextsAskForNoNames: the words of a text for people, or of a
// file next to the project, are not sent to a registry as package names.
func TestREQ_DET005_TextsAskForNoNames(t *testing.T) {
	const text = "System requirements: 8 GB RAM\nYou need Python 3 or later.\n\nWindows\nIt also runs on a Mac.\n"
	reg := &noNames{}
	res, err := Run(context.Background(), Options{Kinds: []Kind{KindDeps}, Advisories: deps.Static{}, Registry: reg, FS: fstest.MapFS{
		"docs/system-requirements.txt": {Data: []byte(text)}, "requirements/login.txt": {Data: []byte("The password must be long.\nPasswords end after a year.\n")}, "docs/requirements.txt": {Data: []byte(text)},
	}})
	if err != nil || len(res.Hits) != 0 || len(reg.asked) != 0 {
		t.Errorf("%v: hits %v, asked for %q", err, ruleIDs(res.Hits), reg.asked)
	}
	top := t.TempDir()
	root := filepath.Join(top, "project")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, s := range map[string]string{"private.txt": "made-up-private-value\n", "project/requirements.txt": "-r notes\n"} {
		if err := os.WriteFile(filepath.Join(top, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join("..", "private.txt"), filepath.Join(root, "notes")); err != nil {
		t.Skipf("no links on this computer: %v", err)
	}
	for name, open := range map[string]*OpenFile{"scan": nil, "editor": {Path: "requirements.txt", Text: []byte("-r notes\n\n")}} {
		reg = &noNames{}
		res, err := Run(context.Background(), Options{Root: root, Open: open, Kinds: []Kind{KindDeps}, Advisories: deps.Static{}, Registry: reg})
		if err != nil {
			t.Fatal(err)
		}
		if notes := strings.Join(res.Notes, "\n"); len(res.Hits) != 0 || len(reg.asked) != 0 || !strings.Contains(notes, "behind a link") || strings.Contains(notes, "made-up") {
			t.Errorf("%s: hits %v, asked for %q, notes %s", name, ruleIDs(res.Hits), reg.asked, notes)
		}
	}
}

// TestREQ_DET005_ConstraintsAreNotFindings: a version that a project only
// limits is not reported as one it uses.
func TestREQ_DET005_ConstraintsAreNotFindings(t *testing.T) {
	bad := deps.Static{"PyPI|django|3.2.0": {log4Shell}}
	res := scanDeps(t, map[string]string{"requirements.txt": "-c constraints.txt\nflask==3.0.0", "constraints.txt": "flask==3.0.0\ndjango==3.2.0"}, Options{Advisories: bad})
	if len(res.Hits) != 0 || res.CoveragePct >= 100 || !strings.Contains(strings.Join(res.Notes, "\n"), "no list asks for") {
		t.Errorf("hits %v, coverage %v, notes %q", ruleIDs(res.Hits), res.CoveragePct, res.Notes)
	}
	if res = scanDeps(t, map[string]string{"requirements.txt": "-c constraints.txt\ndjango", "constraints.txt": "django==3.2.0"}, Options{Advisories: bad}); len(res.Hits) != 1 {
		t.Errorf("asked for: hits %v, notes %q", ruleIDs(res.Hits), res.Notes)
	}
}

// TestREQ_DET005_ListsStopWithTheScan: a build file that is made to grow does
// not hold up a scan whose time is over.
func TestREQ_DET005_ListsStopWithTheScan(t *testing.T) {
	const n = 2000
	text := "def l = [" + strings.Repeat("'a:b:1', ", n) + "]\ndependencies {\n" + strings.Repeat("  implementation l\n", n) + "}\n"
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := Run(ctx, Options{Kinds: []Kind{KindDeps}, Advisories: deps.Static{}, Registry: &noNames{}, FS: fstest.MapFS{"build.gradle": {Data: []byte(text)}}})
	if took := time.Since(start); err != nil || took > 3*time.Second {
		t.Errorf("%d KB took %s, %v", len(text)>>10, took, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if res, err = Run(ctx, Options{Kinds: []Kind{KindDeps}, FS: fstest.MapFS{"build.gradle": {Data: []byte(text)}}}); err != nil || !res.Partial {
		t.Errorf("%+v, %v", res, err)
	}
}

// TestREQ_DET005_AHugeBuildFileIsSaid: a build file that nobody writes by hand
// is not read, and a large one stops with the scan.
func TestREQ_DET005_AHugeBuildFileIsSaid(t *testing.T) {
	list := func(kb int) string {
		return "def l = [" + strings.Repeat("'a:b:1', ", kb*50) + "]\ndependencies {\n" + strings.Repeat("  implementation l\n", kb*28) + "}\n"
	}
	res := scanDeps(t, map[string]string{"build.gradle": list(1100)}, Options{Advisories: deps.Static{}})
	if !strings.Contains(strings.Join(res.Notes, "\n"), "Could not read build.gradle: larger than 1 MB") {
		t.Errorf("notes %q", res.Notes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err := Run(ctx, Options{Kinds: []Kind{KindDeps}, Advisories: deps.Static{}, Registry: &noNames{}, FS: fstest.MapFS{"build.gradle": {Data: []byte(list(1000))}}})
	t.Logf("1 MB, stopped after a second: %s", time.Since(start))
	if err != nil || time.Since(start) > 20*time.Second {
		t.Errorf("took %s, %v", time.Since(start), err)
	}
}
