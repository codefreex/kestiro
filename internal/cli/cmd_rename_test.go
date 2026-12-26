// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_GAP7_CommandNamesUseCustomerWords: the customer-facing names are
// kestiro coverage and kestiro recover; the first names (dome, rewind) still
// work, are left out of help, and print a note on stderr when typed.
func TestREQ_GAP7_CommandNamesUseCustomerWords(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	out, _, code := grdRun(t, "--help")
	if code != core.ExitOK {
		t.Fatalf("help: exit %d", code)
	}
	for _, want := range []string{"coverage", "recover", "tripwire", "runtime", "packages"} {
		if !strings.Contains(out, "  "+want+" ") {
			t.Errorf("root help does not list %q:\n%s", want, out)
		}
	}
	// Regression: canary, shield and pkgfw (internal words and an unclear
	// abbreviation) were top-level command names in help.
	for _, banned := range []string{"dome", "rewind", "canary", "shield", "pkgfw"} {
		if strings.Contains(strings.ToLower(out), banned) {
			t.Errorf("root help shows %q:\n%s", banned, out)
		}
	}
	for _, tc := range []struct{ name, legacy, title string }{
		{"coverage", "dome", "twelve security areas"},
		{"recover", "rewind", "Recovery"},
		{"tripwire", "canary", "Tripwires are decoys"},
		{"runtime", "shield", "Runtime monitoring watches live traffic"},
		{"packages", "pkgfw", "The package firewall"},
	} {
		help, _, code := grdRun(t, tc.name, "--help")
		if code != core.ExitOK || !strings.Contains(help, tc.title) {
			t.Fatalf("%s --help: exit %d\n%s", tc.name, code, help)
		}
		if strings.Contains(help, tc.legacy) {
			t.Errorf("%s --help shows the old name %q:\n%s", tc.name, tc.legacy, help)
		}
		// The old name still runs the same command.
		old, _, code := grdRun(t, tc.legacy, "--help")
		if code != core.ExitOK || !strings.Contains(old, tc.title) {
			t.Fatalf("%s --help (old name): exit %d\n%s", tc.legacy, code, old)
		}
	}
}

// TestLegacyCommandNamePrintsNote: typing the old name prints a note on
// stderr; the new name and --json do not.
func TestLegacyCommandNamePrintsNote(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	saved := cliArgs
	t.Cleanup(func() { cliArgs = saved })

	run := func(args ...string) (string, string) {
		cliArgs = func() []string { return args }
		out, errOut, _ := grdRun(t, args...)
		return out, errOut
	}
	_, errOut := run("dome", "map")
	if !strings.Contains(errOut, "kestiro dome is now kestiro coverage") {
		t.Fatalf("no note for the old name: %q", errOut)
	}
	_, errOut = run("coverage", "map")
	if strings.Contains(errOut, "is now") {
		t.Fatalf("note printed for the new name: %q", errOut)
	}
	out, errOut := run("--json", "dome", "map")
	if strings.Contains(errOut, "is now") || strings.Contains(out, "is now") {
		t.Fatalf("note printed with --json: out %q err %q", out, errOut)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{{"tripwire", []string{"canary", "list"}}, {"runtime", []string{"shield", "events"}}, {"packages", []string{"pkgfw", "log"}}} {
		_, errOut = run(tc.args...)
		if !strings.Contains(errOut, "kestiro "+tc.args[0]+" is now kestiro "+tc.name) {
			t.Errorf("no note for %s: %q", tc.args[0], errOut)
		}
	}
	// The note comes first even when the command itself then fails.
	_, errOut = run("rewind", "sessions")
	if !strings.Contains(errOut, "kestiro rewind is now kestiro recover") {
		t.Fatalf("no note for rewind: %q", errOut)
	}
}

// TestCoverageFilesMoveToCoverageFolder: new files are written to
// ~/.kestiro/coverage; files in the folders older versions used are read
// until the new folder has its own.
func TestCoverageFilesMoveToCoverageFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)

	// Nothing anywhere: the new folder.
	p, err := domeControlsPath("")
	if err != nil || p != filepath.Join(home, "coverage", "controls.yaml") {
		t.Fatalf("default controls path %q (%v)", p, err)
	}
	// A file left by an older version is still read.
	for _, old := range []string{"dome", "protection"} {
		if err := os.MkdirAll(filepath.Join(home, old, "playbooks"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, old, "controls.yaml"), []byte("controls: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if p, _ := domeControlsPath(""); p != filepath.Join(home, "protection", "controls.yaml") {
		t.Fatalf("old controls file not read: %q", p)
	}
	if d, _ := domePlaybookDir(""); d != filepath.Join(home, "protection", "playbooks") {
		t.Fatalf("old playbook folder not read: %q", d)
	}
	os.RemoveAll(filepath.Join(home, "protection"))
	if p, _ := domeControlsPath(""); p != filepath.Join(home, "dome", "controls.yaml") {
		t.Fatalf("oldest controls file not read: %q", p)
	}
	// Once the new folder has the file, it wins.
	if err := os.WriteFile(filepath.Join(home, "coverage", "controls.yaml"), []byte("controls: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, _ := domeControlsPath(""); p != filepath.Join(home, "coverage", "controls.yaml") {
		t.Fatalf("new controls file not preferred: %q", p)
	}
	// An explicit flag always wins.
	if p, _ := domeControlsPath("x.yaml"); p != "x.yaml" {
		t.Fatalf("flag ignored: %q", p)
	}
}

// TestCoverageMapInitWritesNewFolder: --init writes the example file into
// ~/.kestiro/coverage.
func TestCoverageMapInitWritesNewFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	out, errOut, code := grdRun(t, "coverage", "map", "--init")
	if code != core.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(home, "coverage", "controls.yaml")); err != nil {
		t.Fatalf("controls file not in the coverage folder: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(home, "dome")); err == nil {
		t.Fatal("the old folder was created")
	}
}

// TestBenchShowsCustomerName: the built-in suite is shown as the Kestiro
// agent-safety benchmark in help.
func TestBenchShowsCustomerName(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	out, _, code := grdRun(t, "bench", "--help")
	if code != core.ExitOK || !strings.Contains(out, "Kestiro agent-safety benchmark") || strings.Contains(out, "GuardBench") {
		t.Fatalf("bench help: exit %d\n%s", code, out)
	}
}
