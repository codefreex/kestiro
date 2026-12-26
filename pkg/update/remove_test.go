// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for an installed program that
// removes itself while it runs.
func TestMain(m *testing.M) {
	if os.Getenv("KESTIRO_TEST_REMOVE_SELF") == "1" {
		exe, _ := os.Executable()
		removed, err := RemoveProgram(exe)
		fmt.Println(strings.Join(removed, "\n"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRemoveProgramDeletesItselfWhileRunning(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, BinaryName(runtime.GOOS))
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	alias, other := filepath.Join(dir, "kst"), filepath.Join(dir, "other.txt")
	if runtime.GOOS == "windows" {
		alias += ".cmd"
		_ = os.WriteFile(alias, []byte("@\"%~dp0kestiro.exe\" %*\r\n"), 0o644)
	} else if err := os.Symlink("kestiro", alias); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(other, []byte("not ours"), 0o644)
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "KESTIRO_TEST_REMOVE_SELF=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		ents, _ := os.ReadDir(dir)
		if len(ents) == 1 && ents[0].Name() == "other.txt" {
			return
		}
		if time.Now().After(deadline) {
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			t.Fatalf("left behind: %v\n%s", names, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestRemoveProgramLeavesSomeoneElsesKst(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, BinaryName(runtime.GOOS))
	_ = os.WriteFile(exe, []byte("x"), 0o755)
	name := "kst"
	if runtime.GOOS == "windows" {
		name = "kst.cmd"
	}
	_ = os.WriteFile(filepath.Join(dir, name), []byte("@echo another tool\n"), 0o755)
	if _, err := RemoveProgram(exe); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatal("another tool's kst was deleted")
	}
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Fatal("the program is still there")
	}
}
