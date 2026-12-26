// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package group ends every process of a control group. The program inside a
// virtual machine and the one that starts it both need that.
package group

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Kill ends every process in the control group dir (version 2).
func Kill(dir string) {
	if write(dir, "cgroup.kill", "1") {
		return
	}
	// That file came with Linux 5.14. Before, the group is stopped first, so
	// that nothing can start a new process faster than the old ones are ended.
	frozen := write(dir, "cgroup.freeze", "1")
	for range 200 {
		b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		pids := strings.Fields(string(b))
		if err != nil || len(pids) == 0 {
			break
		}
		for _, p := range pids {
			if pid, err := strconv.Atoi(p); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if frozen {
		write(dir, "cgroup.freeze", "0")
	}
}

// write is false when the kernel does not have the file.
func write(dir, name, value string) bool {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = f.WriteString(value)
	return err == nil
}
