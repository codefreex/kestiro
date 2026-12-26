// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package group

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestKillWithoutTheNewFile: Linux before 5.14 has no cgroup.kill, and then
// every process of the group is ended one by one. The group here is a folder
// with the same files, because the test computer has a newer kernel.
func TestKillWithoutTheNewFile(t *testing.T) {
	dir := t.TempDir()
	var pids string
	var cmds []*exec.Cmd
	for range 3 {
		c := exec.Command("sleep", "60")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, c)
		pids += strconv.Itoa(c.Process.Pid) + "\n"
	}
	for name, text := range map[string]string{"cgroup.procs": pids, "cgroup.freeze": "0"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	over := make(chan struct{})
	go func() { Kill(dir); close(over) }()
	for _, c := range cmds {
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case <-done:
			if ws := c.ProcessState.Sys().(syscall.WaitStatus); ws.Signal() != syscall.SIGKILL {
				t.Errorf("%v", ws)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a process of the group goes on")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0o600); err != nil { // as the kernel would
		t.Fatal(err)
	}
	select {
	case <-over:
	case <-time.After(10 * time.Second):
		t.Fatal("it waits for ever")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "cgroup.freeze")); string(b) != "0" {
		t.Errorf("the group stays stopped: %q", b)
	}
	Kill(filepath.Join(dir, "gone")) // nothing to do, and no trouble
}
