// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"path/filepath"
	"strings"
)

// sameDisk reports whether two folders are on the same drive.
func sameDisk(a, b string) (same, known bool) {
	x, err := filepath.Abs(a)
	if err != nil {
		return false, false
	}
	y, err := filepath.Abs(b)
	if err != nil {
		return false, false
	}
	v, w := filepath.VolumeName(x), filepath.VolumeName(y)
	return v != "" && strings.EqualFold(v, w), v != "" && w != ""
}
