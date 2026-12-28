// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// fileNumber tells a file apart from another one that had its name before.
// Linux gives the number of a deleted file to the next one, so the moment it
// was made belongs to it. It is "" when the disk does not say.
func fileNumber(f *os.File) string {
	var st unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &st); err != nil || st.Mask&unix.STATX_INO == 0 {
		return ""
	}
	made := ""
	if st.Mask&unix.STATX_BTIME != 0 {
		made = fmt.Sprintf("-%x.%x", st.Btime.Sec, st.Btime.Nsec)
	}
	return fmt.Sprintf("%x-%x-%x%s", st.Dev_major, st.Dev_minor, st.Ino, made)
}
