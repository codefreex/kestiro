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
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d); err != nil || d.FileIndexHigh == 0 && d.FileIndexLow == 0 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x", d.VolumeSerialNumber, d.FileIndexHigh, d.FileIndexLow)
}
