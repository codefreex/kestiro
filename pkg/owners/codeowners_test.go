// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package owners

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndOwnersOf(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".github"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "# owners\n* @org/everyone\n/src/ @org/app\nsrc/pay.go @alice\n"
	if err := os.WriteFile(filepath.Join(dir, ".github", "CODEOWNERS"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(dir)
	if err != nil || f == nil {
		t.Fatalf("load: %v %+v", err, f)
	}
	m, ok := f.OwnersOf("src/pay.go")
	if !ok || len(m.Owners) == 0 {
		t.Fatalf("pay.go: %+v %v", m, ok)
	}
	if m.Owners[len(m.Owners)-1] != "@alice" && !contains(m.Owners, "@alice") {
		t.Errorf("pay.go owners %v, want @alice", m.Owners)
	}
	m, ok = f.OwnersOf("README.md")
	if !ok || !contains(m.Owners, "@org/everyone") {
		t.Errorf("README: %+v %v", m, ok)
	}
}

func TestLoadMissing(t *testing.T) {
	f, err := Load(t.TempDir())
	if err != nil || f != nil {
		t.Fatalf("missing file: %+v %v", f, err)
	}
}

func TestOfUsesCodeowners(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CODEOWNERS"), []byte("*.go @gophers\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Of(t.Context(), dir, "main.go", 1, 2)
	if c == nil || c.Source != "codeowners" || c.Name != "@gophers" {
		t.Fatalf("choice: %+v", c)
	}
}
