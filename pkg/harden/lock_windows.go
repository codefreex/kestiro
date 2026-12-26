// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes a file for this program alone until it is closed.
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}
