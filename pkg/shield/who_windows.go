// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// ownerRows reads the system's list of TCP connections with their processes
// and returns the process of the connection that starts at port.
func ownerRows(family uint32, size, portAt, pidAt int, port uint16) int {
	const ownerPIDAll = 5
	n := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, n)
		code, _, _ := getTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, uintptr(family), ownerPIDAll, 0)
		if windows.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER {
			continue
		}
		if code != 0 {
			return 0
		}
		for i, at := uint32(0), 4; i < binary.LittleEndian.Uint32(buf) && at+size <= len(buf); i, at = i+1, at+size {
			if binary.BigEndian.Uint16(buf[at+portAt:]) == port {
				if pid := int(binary.LittleEndian.Uint32(buf[at+pidAt:])); pid != 0 {
					return pid
				}
			}
		}
		return 0
	}
	return 0
}

// processOfPort finds the local process whose connection starts at port.
func processOfPort(port uint16) *Process {
	pid := ownerRows(windows.AF_INET, 24, 8, 20, port)
	if pid == 0 {
		pid = ownerRows(windows.AF_INET6, 56, 20, 52, port)
	}
	if pid == 0 {
		return nil
	}
	return processByID(pid)
}

// processByID describes a running process.
func processByID(pid int) *Process {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	type entry struct {
		parent int
		name   string
	}
	all := map[int]entry{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		all[int(e.ProcessID)] = entry{int(e.ParentProcessID), windows.UTF16ToString(e.ExeFile[:])}
	}
	name, up := lineage(pid, func(pid int) (int, string, bool) {
		x, ok := all[pid]
		return x.parent, x.name, ok
	})
	if name == "" {
		return nil
	}
	return &Process{PID: pid, Name: name, Parents: up, User: processUser(pid)}
}

func processUser(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var t windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &t) != nil {
		return ""
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	name, _, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return ""
	}
	return name
}
