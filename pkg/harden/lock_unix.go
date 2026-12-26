// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package harden

import (
	"os"
	"syscall"
)

// lockFile takes a file for this program alone until it is closed.
func lockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
