// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build windows

package sandbox

import (
	"fmt"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processTree holds a child and all its descendants in a Windows job object.
// The process is created suspended, put in the job, then resumed, so it
// cannot start a grandchild outside the job. Closing the job handle kills
// everything (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
type processTree struct {
	job       windows.Handle
	port      windows.Handle
	memLimit  int64
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	memoryHit bool
	pidsHit   bool
	watchDone chan struct{}
}

type jobAssociateCompletionPort struct {
	CompletionKey  uintptr
	CompletionPort windows.Handle
}

const (
	jobObjectAssociateCompletionPortInformation = 7
	jobMsgActiveProcessLimit                    = 3
	jobMsgProcessMemoryLimit                    = 9
	jobMsgJobMemoryLimit                        = 10
	jobPortKey                                  = 0x4b5354 // "KST"
	jobPortQuitKey                              = 0x515554 // "QUT"
)

var (
	ntdll           = windows.NewLazySystemDLL("ntdll.dll")
	ntResumeProcess = ntdll.NewProc("NtResumeProcess")
)

type jobCPURateControl struct {
	ControlFlags uint32
	CPURate      uint32
}

const (
	jobCPURateControlEnable  = 0x1
	jobCPURateControlHardCap = 0x4
)

func startTree(cmd *exec.Cmd, lim treeLimits) (*processTree, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}
	t := &processTree{job: job, memLimit: lim.memoryBytes, watchDone: make(chan struct{})}
	// Limit notifications arrive on a completion port. Hitting the memory
	// limit kills the whole tree at once, like an out-of-memory kill on Linux.
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("create job notification port: %w", err)
	}
	t.port = port
	assoc := jobAssociateCompletionPort{CompletionKey: jobPortKey, CompletionPort: port}
	if _, err := windows.SetInformationJobObject(job, jobObjectAssociateCompletionPortInformation,
		uintptr(unsafe.Pointer(&assoc)), uint32(unsafe.Sizeof(assoc))); err != nil {
		windows.CloseHandle(port)
		windows.CloseHandle(job)
		return nil, fmt.Errorf("watch job limits: %w", err)
	}
	go t.watch()
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	if lim.pids > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		info.BasicLimitInformation.ActiveProcessLimit = uint32(lim.pids)
	}
	if lim.memoryBytes > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		info.JobMemoryLimit = uintptr(lim.memoryBytes)
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.close()
		return nil, fmt.Errorf("set job limits: %w", err)
	}
	if lim.cpus > 0 {
		rate := int(lim.cpus / float64(runtime.NumCPU()) * 10000)
		if rate < 1 {
			rate = 1
		}
		if rate < 10000 {
			cr := jobCPURateControl{ControlFlags: jobCPURateControlEnable | jobCPURateControlHardCap, CPURate: uint32(rate)}
			// Best effort: CPU rate control is unavailable in some nested-job setups.
			_, _ = windows.SetInformationJobObject(job, windows.JobObjectCpuRateControlInformation,
				uintptr(unsafe.Pointer(&cr)), uint32(unsafe.Sizeof(cr)))
		}
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED | windows.CREATE_NEW_PROCESS_GROUP
	if err := cmd.Start(); err != nil {
		t.close()
		return nil, err
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME|
		windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		t.close()
		return nil, fmt.Errorf("open child process: %w", err)
	}
	defer windows.CloseHandle(ph)
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		_ = cmd.Process.Kill()
		t.close()
		return nil, fmt.Errorf("put child in job object: %w", err)
	}
	if r, _, _ := ntResumeProcess.Call(uintptr(ph)); r != 0 {
		t.kill()
		t.close()
		return nil, fmt.Errorf("resume child process: NTSTATUS 0x%x", r)
	}
	return t, nil
}

// kill terminates every process in the job.
func (t *processTree) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		_ = windows.TerminateJobObject(t.job, 1)
	}
}

// watch reads job notifications until close posts the quit key.
func (t *processTree) watch() {
	defer close(t.watchDone)
	for {
		var msg uint32
		var key uintptr
		var ov *windows.Overlapped
		if err := windows.GetQueuedCompletionStatus(t.port, &msg, &key, &ov, windows.INFINITE); err != nil {
			return
		}
		if key == jobPortQuitKey {
			return
		}
		if key != jobPortKey {
			continue
		}
		switch msg {
		case jobMsgJobMemoryLimit, jobMsgProcessMemoryLimit:
			t.mu.Lock()
			t.memoryHit = true
			if !t.closed {
				_ = windows.TerminateJobObject(t.job, 0xC0000017) // STATUS_NO_MEMORY
			}
			t.mu.Unlock()
		case jobMsgActiveProcessLimit:
			t.mu.Lock()
			t.pidsHit = true
			t.mu.Unlock()
		}
	}
}

func (t *processTree) stats() treeStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := treeStats{memoryHit: t.memoryHit, pidsHit: t.pidsHit}
	if st.memoryHit || t.closed || t.memLimit <= 0 {
		return st
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(t.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err == nil {
		// A failed allocation stops just below the limit.
		st.memoryHit = int64(info.PeakJobMemoryUsed) >= t.memLimit-t.memLimit/20
	}
	return st
}

func (t *processTree) close() {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.mu.Unlock()
		if t.port != 0 {
			_ = windows.PostQueuedCompletionStatus(t.port, 0, jobPortQuitKey, nil)
			<-t.watchDone
			windows.CloseHandle(t.port)
		}
		windows.CloseHandle(t.job)
	})
}
