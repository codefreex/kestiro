// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build kestiro_e2e

package cli

import "os"

// Browser tests start kestiro ui from a script, which has no terminal. Only
// binaries built with -tags kestiro_e2e (cli/web/console/e2e/stack.mjs) let
// KESTIRO_E2E_INTERACTIVE=1 stand in for one; release builds never contain
// this file.
func init() {
	if os.Getenv("KESTIRO_E2E_INTERACTIVE") == "1" {
		uiInteractive = func() bool { return true }
	}
}
