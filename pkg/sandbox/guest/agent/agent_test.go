// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agent

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper/build"
)

var module = filepath.Join("..", "..", "..", "..")

// The embedded agent must match the source in this repository, or a security
// fix in it would never reach a virtual machine.
func TestEmbeddedAgentMatchesTheSource(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	src, err := build.Guest.Sources(module)
	if err != nil {
		t.Fatal(err)
	}
	if src != m.Sources {
		t.Fatal("the embedded agent is out of date: run go generate ./pkg/sandbox/guest/agent")
	}
	for _, arch := range build.Archs {
		b, err := Binary(arch)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(b, []byte("\x7fELF")) {
			t.Fatalf("the %s agent is not a Linux program", arch)
		}
		if runtime.Version() != m.Go {
			t.Logf("built with %s, this is %s: bytes not compared", m.Go, runtime.Version())
			continue
		}
		if _, err := exec.LookPath("go"); err != nil {
			t.Log("no Go toolchain on PATH: bytes not compared")
			continue
		}
		again, err := build.Guest.Binary(module, arch)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, again) {
			t.Fatalf("the embedded %s agent was not built from this source", arch)
		}
	}
	if _, err := Binary("riscv64"); err == nil {
		t.Fatal("an unsupported architecture must be refused")
	}
}
