// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"fmt"
	"os"
	"syscall"
)

// fileNumber tells a file apart from another one that had its name before.
// It is "" when the disk does not say.
func fileNumber(f *os.File) string {
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	d, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x.%x", d.Dev, d.Ino, d.Birthtimespec.Sec, d.Birthtimespec.Nsec)
}
