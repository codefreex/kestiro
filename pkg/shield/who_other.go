// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux && !windows

package shield

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func output(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, _ := exec.CommandContext(ctx, name, args...).Output()
	return strings.TrimSpace(string(b))
}

// processOfPort finds the local process whose connection starts at port. It
// asks lsof, which ships with macOS.
func processOfPort(port uint16) *Process {
	p := strconv.Itoa(int(port))
	pid := ""
	for _, l := range strings.Split(output("lsof", "-nP", "-iTCP:"+p, "-Fpn"), "\n") {
		if strings.HasPrefix(l, "p") {
			pid = l[1:]
		} else if from, _, ok := strings.Cut(l, "->"); ok && strings.HasSuffix(from, ":"+p) {
			n, _ := strconv.Atoi(pid)
			return processByID(n)
		}
	}
	return nil
}

// processByID describes a running process.
func processByID(pid int) *Process {
	name, up := lineage(pid, func(pid int) (int, string, bool) {
		pp, cmd, ok := strings.Cut(strings.TrimSpace(output("ps", "-o", "ppid=,command=", "-p", strconv.Itoa(pid))), " ")
		if !ok {
			return 0, "", false
		}
		n, _ := strconv.Atoi(pp)
		args := strings.Fields(cmd)
		if len(args) == 0 {
			return 0, "", false
		}
		return n, scriptOf(programName(args[0]), args), true
	})
	if name == "" {
		return nil
	}
	return &Process{PID: pid, Name: name, Parents: up, User: output("ps", "-o", "user=", "-p", strconv.Itoa(pid))}
}
