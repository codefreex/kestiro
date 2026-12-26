// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codegraph

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildGoCalls(t *testing.T) {
	dir := t.TempDir()
	src := `package shop

func Handle() {
	Save()
}

func Save() {}
`
	if err := os.WriteFile(filepath.Join(dir, "shop.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Build(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	callers := g.Callers("Save")
	if len(callers) == 0 {
		t.Fatalf("Save has no callers; nodes=%v edges=%v", g.Nodes, g.Edges)
	}
	found := false
	for _, n := range callers {
		if n.Name == "Handle" {
			found = true
		}
	}
	if !found {
		t.Errorf("callers of Save: %+v", callers)
	}
	callees := g.Callees("Handle")
	ok := false
	for _, n := range callees {
		if n.Name == "Save" {
			ok = true
		}
	}
	if !ok {
		t.Errorf("callees of Handle: %+v", callees)
	}
}

func TestBuildJS(t *testing.T) {
	dir := t.TempDir()
	src := `function load() {
  save();
}
function save() {}
`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Build(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Callers("save")) == 0 {
		t.Fatalf("js graph: nodes=%v edges=%v", g.Nodes, g.Edges)
	}
}
