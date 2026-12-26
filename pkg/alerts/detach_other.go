// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package alerts

import (
	"os/exec"
	"syscall"
)

// startDetached starts cmd in a session of its own, so it outlives this
// program and its terminal.
func startDetached(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}
