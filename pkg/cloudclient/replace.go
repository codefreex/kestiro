// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cloudclient

import (
	"os"
	"time"
)

// ReplaceFile renames from over to. Hooks, gateways and the console read
// the Cloud files of a computer at any moment, and on Windows a program
// that has a file open keeps it from being replaced: that lasts
// milliseconds, so it is tried again for up to a second.
func ReplaceFile(from, to string) error {
	var err error
	for range 100 {
		if err = os.Rename(from, to); err == nil || os.IsNotExist(err) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}
