// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"errors"
	"testing"
)

// Regression: a container that did not start was told to the customer as
// "Terraform does not accept the changed code".
func TestCheckTerraform_AContainerThatDidNotStartIsNoVerdict(t *testing.T) {
	const down = "docker: Error response from daemon: bind-mount /proc/1/ns/net: no such file or directory\n\nRun 'docker run --help' for more information"
	n := 0
	ok, out, err := judged(func() (bool, string, error) { n++; return false, down, nil })
	if ok || out != "" || !errors.Is(err, errNoTool) || n != 3 {
		t.Errorf("never started: %v %q %v after %d tries", ok, out, err, n)
	}
	n = 0
	ok, _, err = judged(func() (bool, string, error) {
		if n++; n == 1 {
			return false, down, nil
		}
		return true, "Success!", nil
	})
	if !ok || err != nil || n != 2 {
		t.Errorf("started the second time: %v %v after %d tries", ok, err, n)
	}
	n = 0
	ok, out, err = judged(func() (bool, string, error) { n++; return false, "Error: Unsupported argument", nil })
	if ok || err != nil || out == "" || n != 1 {
		t.Errorf("a module that is wrong: %v %q %v after %d tries", ok, out, err, n)
	}
}
