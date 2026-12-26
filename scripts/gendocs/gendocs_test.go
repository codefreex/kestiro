// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestREQ_CLI005_DocsAreGeneratedFromTheCommandTree checks that every
// visible command has a page, that the page carries the command's exact
// --help output, and that -check notices any drift.
func TestREQ_CLI005_DocsAreGeneratedFromTheCommandTree(t *testing.T) {
	pages, cmds := Generate()
	root := Tree()
	n := 0
	Walk(root, func(c *cobra.Command) {
		n++
		page, ok := pages[pageName(c)]
		if !ok {
			t.Errorf("no page for %s", c.CommandPath())
			return
		}
		if !strings.Contains(string(page), HelpText(c)) {
			t.Errorf("page for %s does not match its --help output", c.CommandPath())
		}
	})
	if n != len(cmds) || n+1 != len(pages) {
		t.Fatalf("commands=%d json=%d pages=%d (pages include README.md)", n, len(cmds), len(pages))
	}

	dir := t.TempDir()
	if err := Write(dir, pages); err != nil {
		t.Fatal(err)
	}
	if diffs, err := Compare(dir, pages); err != nil || len(diffs) != 0 {
		t.Fatalf("fresh docs differ: %v %v", diffs, err)
	}
	// Edit a page by hand, add a stale page, delete one: all three are caught.
	_ = os.WriteFile(filepath.Join(dir, "kestiro_version.md"), []byte("edited by hand\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "kestiro_gone.md"), []byte("old\n"), 0o644)
	_ = os.Remove(filepath.Join(dir, "kestiro_update.md"))
	diffs, err := Compare(dir, pages)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"kestiro_gone.md: no such command any more", "kestiro_update.md: missing", "kestiro_version.md: differs"}
	if strings.Join(diffs, "|") != strings.Join(want, "|") {
		t.Fatalf("diffs = %v, want %v", diffs, want)
	}
	// Generation is deterministic.
	again, _ := Generate()
	for k, v := range pages {
		if string(again[k]) != string(v) {
			t.Fatalf("%s differs between two runs", k)
		}
	}
}

// TestREQ_CLI003_EveryCommandAcceptsJSONAndExitCodesAreDocumented walks the
// whole tree: every command must accept --json, and the reference must list
// every exit code from 04 §7.
func TestREQ_CLI003_EveryCommandAcceptsJSONAndExitCodesAreDocumented(t *testing.T) {
	Walk(Tree(), func(c *cobra.Command) {
		if c.Flag("json") == nil {
			t.Errorf("%s does not accept --json", c.CommandPath())
		}
	})
	pages, _ := Generate()
	idx := string(pages["README.md"])
	for _, e := range ExitCodes() {
		if !strings.Contains(idx, "| "+strconv.Itoa(e.Code)+" | "+e.Meaning+" |") {
			t.Errorf("exit code %d is not documented", e.Code)
		}
	}
	if len(ExitCodes()) != 6 {
		t.Fatalf("04 §7 defines 6 exit codes, reference lists %d", len(ExitCodes()))
	}
}
