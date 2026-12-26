// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build windows

package killswitch

import (
	"context"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procSetThreadPriority = kernel32.NewProc("SetThreadPriority")
)

const threadPriorityHighest = 2

// raiseWatchPriority keeps the kill-switch file poll on the CPU when every
// processor is busy. The 1 second stop limit depends on that poll. Highest,
// not time-critical: time-critical starves the rest of the process.
func raiseWatchPriority() {
	_, _, _ = procSetThreadPriority.Call(uintptr(windows.CurrentThread()), threadPriorityHighest)
}

// watchSignalDir wakes Watch as soon as the signal folder changes, so a stop
// is not left waiting for the next poll.
func watchSignalDir(ctx context.Context, signalPath string, wake chan<- struct{}) {
	dir := filepath.Dir(signalPath)
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return
	}
	go func() {
		<-ctx.Done()
		_ = windows.CloseHandle(h)
	}()
	buf := make([]byte, 64*1024)
	mask := uint32(windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE | windows.FILE_NOTIFY_CHANGE_SIZE)
	for ctx.Err() == nil {
		var n uint32
		if err := windows.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), false, mask, &n, nil, 0); err != nil {
			return
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}
