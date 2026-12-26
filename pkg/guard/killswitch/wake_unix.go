// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package killswitch

import "time"

func openWake(string) uintptr { return 0 }

func closeWake(uintptr) {}

func pulseWake(uintptr) {}

func waitWake(_ uintptr, d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}
