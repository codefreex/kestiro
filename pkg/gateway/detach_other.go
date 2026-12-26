// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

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
