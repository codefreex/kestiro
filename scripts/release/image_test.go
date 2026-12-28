// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/update"
)

// TestREQ_CLI002_AnotherProgramIsAnotherFileInTheImageFolder: Docker compares
// files by size and time. Two versions whose programs have the same of both
// must still not be taken for each other.
func TestREQ_CLI002_AnotherProgramIsAnotherFileInTheImageFolder(t *testing.T) {
	when := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	names := map[string]bool{}
	for _, program := range []string{"the first program", "the other program"} {
		root := t.TempDir()
		for _, arch := range []string{"amd64", "arm64"} {
			p := binaryPath(root, update.Target{OS: "linux", Arch: arch})
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(program), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, when, when); err != nil {
				t.Fatal(err)
			}
		}
		if err := dockerContext(moduleDir(t), root, releaseInfo{Version: "1.0.0", Targets: []string{"linux/amd64", "linux/arm64"}}); err != nil {
			t.Fatal(err)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			got, _ := filepath.Glob(filepath.Join(root, dockerDir, "linux_"+arch, "*"))
			if want := fmt.Sprintf("kestiro-%x", sha256.Sum256([]byte(program))); len(got) != 1 || filepath.Base(got[0]) != want {
				t.Fatalf("%v, want one file %s", got, want)
			}
			names[filepath.Base(got[0])] = true
		}
		b, err := os.ReadFile(filepath.Join(root, dockerDir, "Dockerfile"))
		if err != nil || !strings.Contains(string(b), "linux_${TARGETARCH}/kestiro-* /usr/bin/kestiro") {
			t.Errorf("the image does not take the file by that name: %v", err)
		}
	}
	if len(names) != 2 {
		t.Errorf("%d names for 2 programs", len(names))
	}
}
