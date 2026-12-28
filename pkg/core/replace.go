// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"os"
	"runtime"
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
