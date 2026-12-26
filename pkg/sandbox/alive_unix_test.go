// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package sandbox

import "syscall"

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
