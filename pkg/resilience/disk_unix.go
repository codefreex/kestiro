// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package resilience

import (
	"os"
	"syscall"
)

// sameDisk reports whether two folders are on the same file system.
func sameDisk(a, b string) (same, known bool) {
	x, err := os.Stat(a)
	if err != nil {
		return false, false
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, false
	}
	p, ok1 := x.Sys().(*syscall.Stat_t)
	q, ok2 := y.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return false, false
	}
	return p.Dev == q.Dev, true
}
