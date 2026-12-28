// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Characters that mean something in an address are part of the folder's name.
func TestOpenUsesExactlyTheNamedFile(t *testing.T) {
	for _, name := range []string{"a#b", "100%25", "50%", "it's my home", "a&_pragma=b"} {
		dir := filepath.Join(t.TempDir(), name)
		db, err := Open(context.Background(), filepath.Join(dir, "kestiro.db"))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var mode string
		if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
			t.Errorf("%s: the settings are lost: %q, %v", name, mode, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "kestiro.db")); err != nil {
			t.Errorf("%s: another file was opened: %v", name, err)
		}
		db.Close()
	}
	if got := FileURI("//server/share/a b#1.db"); got != "file:////server/share/a%20b%231.db" {
		t.Errorf("a file in a network folder: %s", got)
	}
}
