// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package console

import (
	"io/fs"
	"strings"
	"testing"
)

// TestFS_ServesTheConsoleOrTheFallback checks that the fallback page is
// always embedded (so `go build` works without a console build), and that
// FS serves the built console when there is one and the fallback otherwise.
func TestFS_ServesTheConsoleOrTheFallback(t *testing.T) {
	fb, err := fs.ReadFile(files, "dist-fallback/index.html")
	if err != nil {
		t.Fatalf("the fallback page is not embedded: %v", err)
	}
	if !strings.Contains(string(fb), `pnpm --filter "@kestiro/console..." build`) {
		t.Error("the fallback page must give the build command that also builds the design system")
	}
	idx, err := fs.ReadFile(FS(), "index.html")
	if err != nil {
		t.Fatalf("FS has no index.html: %v", err)
	}
	if Built() {
		if string(idx) == string(fb) {
			t.Fatal("the console is built but FS serves the fallback page")
		}
		if _, err := fs.Stat(FS(), "assets"); err != nil {
			t.Fatalf("the built console has no assets folder: %v", err)
		}
	} else if string(idx) != string(fb) {
		t.Fatal("without a console build FS must serve the fallback page")
	}
}
