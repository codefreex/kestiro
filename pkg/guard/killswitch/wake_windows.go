// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build windows

package killswitch

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func wakeName(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	sum := sha256.Sum256([]byte(strings.ToLower(abs)))
	return `Local\kestiro-kill-` + hex.EncodeToString(sum[:8])
}

func openWake(path string) uintptr {
	name, err := windows.UTF16PtrFromString(wakeName(path))
	if err != nil {
		return 0
	}
	// CreateEvent returns a valid handle and ERROR_ALREADY_EXISTS when the
	// other process already created the doorbell. That is success.
	h, err := windows.CreateEvent(nil, 1, 0, name) // manual-reset, so every watcher wakes
	if h == 0 {
		_ = err
		return 0
	}
	return uintptr(h)
}

func closeWake(h uintptr) {
	if h != 0 {
		_ = windows.CloseHandle(windows.Handle(h))
	}
}

func pulseWake(h uintptr) {
	if h == 0 {
		return
	}
	_ = windows.SetEvent(windows.Handle(h))
}

// waitWake blocks until the doorbell is rung or d passes. d <= 0 only clears
// a pulse that another path already took.
func waitWake(h uintptr, d time.Duration) {
	if h == 0 {
		return
	}
	ms := uint32(0)
	if d > 0 {
		ms = uint32(d / time.Millisecond)
		if ms == 0 {
			ms = 1
		}
	}
	ev, err := windows.WaitForSingleObject(windows.Handle(h), ms)
	if err == nil && ev == 0 {
		_ = windows.ResetEvent(windows.Handle(h))
	}
}
