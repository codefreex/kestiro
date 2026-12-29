// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
)

// ReplaceFile renames from over to. Hooks, gateways and the console read
// each other's settings at any moment, and on Windows a program that has a
// file open (also a virus scanner) keeps it from being replaced: that lasts
// milliseconds, so there it is tried again for up to a second.
func ReplaceFile(from, to string) error {
	var err error
	for range 100 {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" || os.IsNotExist(err) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}

// readWait is how long ReadFile tries again. It is short, because the stop
// switch is read this way too and has to work within a second.
const readWait = 250 * time.Millisecond

// What Windows answers while another program has a file for itself
// (ERROR_SHARING_VIOLATION), and, less often, while the old file is on its way
// out (ERROR_ACCESS_DENIED).
const (
	sharingViolation = syscall.Errno(32)
	accessDenied     = syscall.Errno(5)
)

// ReadFile is os.ReadFile for a file that another program may replace at the
// same moment (see ReplaceFile). Windows refuses to open it while it is being
// replaced, which lasts about a millisecond, so there it is tried again for a
// quarter of a second. After that, and for every other error, the error is
// returned.
func ReadFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if runtime.GOOS != "windows" {
		return b, err
	}
	for end := time.Now().Add(readWait); (errors.Is(err, sharingViolation) || errors.Is(err, accessDenied)) && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
		b, err = os.ReadFile(path)
	}
	return b, err
}
