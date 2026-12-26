// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package helper

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper/build"
)

var module = filepath.Join("..", "..", "..", "..")

// The embedded programs must match the source in this repository, or a
// security fix in the tunnel would never reach a container.
func TestEmbeddedHelpersMatchTheSource(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	src, err := build.Sources(module)
	if err != nil {
		t.Fatal(err)
	}
	if src != m.Sources {
		t.Fatal("the embedded container helper is out of date: run go generate ./pkg/sandbox/tunnel/helper")
	}
	for _, arch := range build.Archs {
		b, err := Binary(arch)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(b, []byte("\x7fELF")) {
			t.Fatalf("the %s helper is not a Linux program", arch)
		}
		if runtime.Version() != m.Go {
			t.Logf("built with %s, this is %s: bytes not compared", m.Go, runtime.Version())
			continue
		}
		if _, err := exec.LookPath("go"); err != nil {
			t.Log("no Go toolchain on PATH: bytes not compared")
			continue
		}
		again, err := build.Binary(module, arch)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, again) {
			t.Fatalf("the embedded %s helper was not built from this source", arch)
		}
	}
	if _, err := Binary("riscv64"); err == nil {
		t.Fatal("an unsupported architecture must be refused")
	}
	if a, err := Binary("aarch64"); err != nil || len(a) == 0 {
		t.Fatalf("aarch64: %v", err)
	}
}
