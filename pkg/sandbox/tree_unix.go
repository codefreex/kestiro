// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package sandbox

import (
	"os/exec"
	"sync"
	"syscall"
)

// processTree is a process group. kill signals the whole group, so
// grandchildren die with the child. Memory and process-count limits are not
// enforced here (see Basic).
type processTree struct {
	pgid int
	once sync.Once
}

func startTree(cmd *exec.Cmd, _ treeLimits) (*processTree, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &processTree{pgid: cmd.Process.Pid}, nil
}

func (t *processTree) kill() {
	_ = syscall.Kill(-t.pgid, syscall.SIGKILL)
}

func (t *processTree) stats() treeStats { return treeStats{} }

func (t *processTree) close() { t.once.Do(func() {}) }
