// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"strings"
	"testing"
)

// A compile-and-run line from a model may chain known tools with && only.
func TestBuildLineTakesNoOtherShellSyntax(t *testing.T) {
	for _, ok := range []string{
		"cc -o /kestiro/home/t test/proof.c && /kestiro/home/t",
		"cmake --build build && ./build/proof",
	} {
		if err := checkBuildLine(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"cc a.c; ./a", "cc a.c | sh", "cc a.c & ./a", "cc a.c || ./a", "cc a.c &&& ./a", "cc a.c > /etc/passwd", "cc `id`", "cc $(id)", "cc $HOME/a.c",
		"cc a.c\nsh", "cc a.c \\", "cc {a,b}.c", "cc a.c && ", "&& cc a.c", "curl example.com && ./a", "sh -c ls", "/bin/sh x", "cc a.c && env sh",
		"cc " + strings.Repeat("a", 1100),
	} {
		if err := checkBuildLine(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
