// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A file that another program keeps for itself stays an error, and soon
// enough for the stop switch.
func TestReadFileGivesUp(t *testing.T) {
	file := filepath.Join(t.TempDir(), "kill.state")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	givesUp(t, file, sharingViolation)
}

// An old file that is being deleted while a program still has it open answers
// "access denied". Readers meet this too while a file is replaced.
func TestReadFileWaitsForAnOldFileToGo(t *testing.T) {
	file := filepath.Join(t.TempDir(), "set.json")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	const (
		share         = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
		deleteAccess  = 0x00010000
		deleteOnClose = 0x04000000
	)
	reader, err := syscall.CreateFile(name, syscall.GENERIC_READ, share, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(reader)
	h, err := syscall.CreateFile(name, deleteAccess, share, nil, syscall.OPEN_EXISTING, deleteOnClose, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	givesUp(t, file, accessDenied)
}

func givesUp(t *testing.T, file string, want error) {
	t.Helper()
	start := time.Now()
	if _, err := ReadFile(file); !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d < readWait || d > 900*time.Millisecond {
		t.Fatalf("gave up after %s", d)
	}
}
