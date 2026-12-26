// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"os/exec"
	"regexp"
	"strconv"
	"testing"
)

// Windows itself prints the same number.
func TestREQ_DET034_LockoutThresholdOfThisMachine(t *testing.T) {
	n, err := OSSystem{}.LockoutThreshold()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("net", "accounts").Output()
	if err != nil {
		t.Skip("net accounts does not run here")
	}
	m := regexp.MustCompile(`Lockout threshold:\s+(\d+|Never)`).FindSubmatch(out)
	if m == nil {
		t.Skip("another language")
	}
	if want, _ := strconv.Atoi(string(m[1])); n != want {
		t.Errorf("%d, Windows says %d", n, want)
	}
}
