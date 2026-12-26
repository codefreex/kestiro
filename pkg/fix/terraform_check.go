// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/verify"
)

// CheckTerraform has OpenTofu read one Terraform module in dir, apart from
// this computer. An error means that it could not run, not that the module is
// wrong. It serves changes that were not written by a fix run, such as the
// repairs of connected cloud accounts.
func CheckTerraform(ctx context.Context, sb *verify.Sandbox, offline bool, dir, module string) (ok bool, out string, err error) {
	e := &engine{o: Options{Sandbox: sb, Offline: offline}}
	return judged(func() (bool, string, error) { return e.terraform(ctx, dir, module) })
}

// judged runs a check again when the container engine could not start it. Its
// message comes back like the output of the program, but it says nothing about
// the module, so it never counts against the module.
func judged(run func() (bool, string, error)) (ok bool, out string, err error) {
	for range 3 {
		if ok, out, err = run(); err != nil || ok || !engineFailed(out) {
			return ok, out, err
		}
	}
	first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	return false, "", fmt.Errorf("%w: the container could not start: %s", errNoTool, clipText(first, 200))
}

// engineFailed tells the words of "docker run" from those of the program.
func engineFailed(out string) bool {
	return strings.HasPrefix(strings.TrimSpace(out), "docker: Error response from daemon:")
}
