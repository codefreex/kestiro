// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// coverageNames lists the control and playbook names the API reports.
func coverageNames(t *testing.T, e *testEnv) (controls, playbooks []string) {
	t.Helper()
	r := e.get("/api/v1/coverage/controls")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("controls: %d %s", r.StatusCode, r.body)
	}
	var cl ItemList[Control]
	r.json(t, &cl)
	for _, c := range cl.Items {
		// Kestiro's own running layers (kind "kestiro") come from what runs on
		// this computer, not from a coverage file; these tests are about files.
		if c.Kind == "kestiro" {
			continue
		}
		controls = append(controls, c.Name)
	}
	r = e.get("/api/v1/coverage/playbooks")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("playbooks: %d %s", r.StatusCode, r.body)
	}
	var pl ItemList[Playbook]
	r.json(t, &pl)
	for _, p := range pl.Items {
		playbooks = append(playbooks, p.ID)
	}
	return controls, playbooks
}

// The local API reads coverage files from ~/.kestiro/coverage, where
// `kestiro coverage map --init` writes them.
func TestCoverageReadsNewFolder(t *testing.T) {
	e := newTestEnv(t)
	c, p := coverageNames(t, e)
	if len(c) != 2 || len(p) != 1 || p[0] != e.playbookID {
		t.Fatalf("want 2 controls and playbook %q from ~/.kestiro/coverage, got controls %v playbooks %v", e.playbookID, c, p)
	}
}

// Existing users who only have the older ~/.kestiro/protection folder keep
// their controls and playbooks.
func TestCoverageFallsBackToProtectionFolder(t *testing.T) {
	e := newTestEnv(t)
	if err := os.Rename(filepath.Join(e.home, "coverage"), filepath.Join(e.home, "protection")); err != nil {
		t.Fatal(err)
	}
	c, p := coverageNames(t, e)
	if len(c) != 2 || len(p) != 1 {
		t.Fatalf("want the old folder's 2 controls and 1 playbook, got controls %v playbooks %v", c, p)
	}
}

// When both folders exist, the new folder wins, file by file (as in the CLI).
func TestCoverageNewFolderWinsOverOld(t *testing.T) {
	e := newTestEnv(t)
	old := filepath.Join(e.home, "protection")
	if err := os.MkdirAll(filepath.Join(old, "playbooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "controls.yaml"), []byte("controls:\n  - name: Old Control\n    domain: email\n    mode: watched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "playbooks", "old-one.yaml"), []byte(testPlaybook), 0o600); err != nil {
		t.Fatal(err)
	}
	c, p := coverageNames(t, e)
	for _, n := range c {
		if n == "Old Control" {
			t.Fatalf("old controls file read although the new one exists: %v", c)
		}
	}
	if len(p) != 1 || p[0] != e.playbookID {
		t.Fatalf("want only the new folder's playbook, got %v", p)
	}

	// Without a controls file in the new folder, the old one is used.
	if err := os.Remove(filepath.Join(e.home, "coverage", "controls.yaml")); err != nil {
		t.Fatal(err)
	}
	c, _ = coverageNames(t, e)
	if len(c) != 1 || c[0] != "Old Control" {
		t.Fatalf("want the old controls file, got %v", c)
	}
}
