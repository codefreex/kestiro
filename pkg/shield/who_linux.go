// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bufio"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// processOfPort finds the local process whose connection starts at port.
func processOfPort(port uint16) *Process {
	inode := ""
	want := ":" + strings.ToUpper(strconv.FormatUint(uint64(port)+0x10000, 16)[1:])
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if p := strings.Fields(sc.Text()); len(p) > 9 && strings.HasSuffix(p[1], want) && p[9] != "0" {
				inode = p[9]
				break
			}
		}
		f.Close()
		if inode != "" {
			break
		}
	}
	if inode == "" {
		return nil
	}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if t, err := os.Readlink(fd); err == nil && t == "socket:["+inode+"]" {
			pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
			return processByID(pid)
		}
	}
	return nil
}

// processByID describes a running process.
func processByID(pid int) *Process {
	name, up := lineage(pid, func(pid int) (int, string, bool) {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return 0, "", false
		}
		s := string(b)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			return 0, "", false
		}
		f := strings.Fields(s[j+1:])
		if len(f) < 2 {
			return 0, "", false
		}
		pp, _ := strconv.Atoi(f[1])
		return pp, scriptName(pid, s[i+1:j]), true
	})
	if name == "" {
		return nil
	}
	p := &Process{PID: pid, Name: name, Parents: up}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if uid, ok := strings.CutPrefix(l, "Uid:"); ok {
				if f := strings.Fields(uid); len(f) > 1 {
					p.User = f[1]
					if u, err := user.LookupId(f[1]); err == nil {
						p.User = u.Username
					}
				}
			}
		}
	}
	return p
}

// scriptName gives the script a runtime runs: agents written in JavaScript
// or Python show up as node or python.
func scriptName(pid int, comm string) string {
	if comm != "node" && !strings.HasPrefix(comm, "python") && comm != "bun" {
		return comm
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return comm
	}
	return scriptOf(comm, strings.Split(string(b), "\x00"))
}
