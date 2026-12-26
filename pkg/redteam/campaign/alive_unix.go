// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package campaign

import (
	"os"
	"syscall"
)

func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
