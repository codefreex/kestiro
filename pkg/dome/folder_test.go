// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFolderPathPrefersNewThenOldFolders(t *testing.T) {
	home := t.TempDir()
	write := func(folder string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(home, folder), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, folder, "controls.yaml"), []byte("controls: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := func(folder string) {
		t.Helper()
		if got := FolderPath(home, "controls.yaml"); got != filepath.Join(home, folder, "controls.yaml") {
			t.Fatalf("FolderPath = %s, want the %s folder", got, folder)
		}
	}
	want("coverage") // nothing anywhere: where new files go
	write("dome")
	want("dome")
	write("protection")
	want("protection")
	write("coverage")
	want("coverage")
}
