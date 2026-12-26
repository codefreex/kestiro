// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cloudclient

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A hook that reads the profile at the moment the background program saves
// it must not make the save fail (on Windows an open file cannot be
// replaced).
func TestProfileSavedWhileItIsRead(t *testing.T) {
	home := t.TempDir()
	p := &Profile{Server: "https://cloud.example", MachineID: "m1"}
	if err := p.Save(home); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(home, ProfileFile))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		f.Close()
	}()
	p.MachineID = "m2"
	if err := p.Save(home); err != nil {
		t.Fatalf("saved while a hook reads it: %v", err)
	}
	got, err := LoadProfile(home)
	if err != nil || got.MachineID != "m2" {
		t.Fatalf("got %+v, %v", got, err)
	}
	left, _ := filepath.Glob(filepath.Join(home, ".cloud-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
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
