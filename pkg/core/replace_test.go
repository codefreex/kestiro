// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Windows does not replace a file that a program has open; a reader has it
// open for a moment only.
func TestReplaceFileWhileItIsRead(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "settings.json")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		f.Close()
	}()
	if err := ReplaceFile(from, to); err != nil {
		t.Fatalf("replaced while it is read: %v", err)
	}
	if b, err := os.ReadFile(to); err != nil || string(b) != "new" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestReplaceFileMissingSource(t *testing.T) {
	dir := t.TempDir()
	start := time.Now()
	if err := ReplaceFile(filepath.Join(dir, "none"), filepath.Join(dir, "to")); !os.IsNotExist(err) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("a missing file is not worth waiting for")
	}
}

// A reader that meets the moment of the replacement waits for it.
func TestReadFileWhileItIsReplaced(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(file, []byte("settings"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := os.WriteFile(file+".new", []byte("settings"), 0o600); err != nil {
				t.Error(err)
				return
			}
			if err := ReplaceFile(file+".new", file); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for start := time.Now(); time.Since(start) < time.Second; {
		if b, err := ReadFile(file); err != nil || string(b) != "settings" {
			t.Errorf("read while it is replaced: %q %v", b, err)
			break
		}
	}
	close(stop)
	<-done
}
