// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// startInfraDetached starts cmd so that it outlives this program. A terminal
// may run its programs in a job that ends all of them; the new program
// leaves the job when the job allows it.
func startInfraDetached(cmd *exec.Cmd) error {
	const base = windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: base | windows.CREATE_BREAKAWAY_FROM_JOB}
	err := cmd.Start()
	if err == nil {
		return nil
	}
	again := exec.Command(cmd.Path, cmd.Args[1:]...)
	again.Dir, again.Env, again.Stdout, again.Stderr = cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr
	again.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: base}
	if err := again.Start(); err != nil {
		return err
	}
	*cmd = *again //nolint:govet // cmd is not used by anyone else yet
	return nil
}
