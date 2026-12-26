// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var userModals = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserModalsGet")

// LockoutThreshold reads after how many wrong passwords an account is locked,
// 0 for never. Every user may read it.
func (OSSystem) LockoutThreshold() (int, error) {
	if err := userModals.Find(); err != nil {
		return 0, err
	}
	var rules *struct{ duration, window, threshold uint32 }
	if code, _, _ := userModals.Call(0, 3, uintptr(unsafe.Pointer(&rules))); code != 0 {
		return 0, windows.Errno(code)
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(rules)))
	return int(rules.threshold), nil
}
