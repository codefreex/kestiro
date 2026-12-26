// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package guest is the agent that runs inside Kestiro sandboxes.
//
// Two modes:
//
//   - init (Linux, PID 1 of a Firecracker microVM): lays a writable disk over
//     the read-only image, reads the job from the job block device, runs the
//     command as an unprivileged user inside a cgroup with memory, process
//     and CPU limits, writes the result to the result block device and ends
//     the machine.
//   - proxy-exec (any Linux container): exposes the host-side network
//     allowlist proxy, reached through a Unix socket, as a local HTTP proxy
//     port, then runs the command with HTTP(S)_PROXY pointing at it. The
//     container itself has no network, so the allowlist cannot be bypassed.
//
// Kestiro carries the finished program inside itself. After a change here or
// in package job, run: go generate ./pkg/sandbox/guest/agent
package guest

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Main runs the agent with the given arguments (without the program name)
// and returns the process exit code.
func Main(args []string) int {
	if os.Getpid() == 1 && (len(args) == 0 || args[0] != "proxy-exec") {
		return runInit() // a kernel passes on boot options it does not know
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "kestiro-guest runs inside Kestiro sandboxes. Usage: kestiro-guest proxy-exec --socket PATH --port N -- COMMAND [ARGS...]")
		return 2
	}
	switch args[0] {
	case "init":
		return runInit()
	case "proxy-exec":
		return proxyExec(args[1:])
	}
	fmt.Fprintf(os.Stderr, "kestiro-guest: unknown mode %q\n", args[0])
	return 2
}

// proxyExec implements the proxy-exec mode.
func proxyExec(args []string) int {
	fs := flag.NewFlagSet("proxy-exec", flag.ContinueOnError)
	sock := fs.String("socket", "", "Unix socket of the host network filter")
	port := fs.Int("port", 3128, "local proxy port inside the sandbox")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if *sock == "" || len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "kestiro-guest proxy-exec: --socket and a command are required")
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "kestiro-guest: start local proxy: %v\n", err)
		return 125
	}
	go Forward(ctx, ln, func() (net.Conn, error) { return net.Dial("unix", *sock) })

	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "kestiro-guest: start %s: %v\n", rest[0], err)
		return 127
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, os.Interrupt)
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	signal.Stop(sigs)
	ln.Close()
	if cmd.ProcessState != nil {
		if code := cmd.ProcessState.ExitCode(); code >= 0 {
			return code
		}
		return 137
	}
	if err != nil {
		return 126
	}
	return 0
}

// Forward accepts connections on ln and pipes each one to a new connection
// from dial, until ctx ends or ln is closed.
func Forward(ctx context.Context, ln net.Listener, dial func() (net.Conn, error)) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			up, err := dial()
			if err != nil {
				return
			}
			defer up.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(up, c)
				closeWrite(up)
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, up)
				closeWrite(c)
			}()
			wg.Wait()
		}(c)
	}
}

// lastPath is the PATH a command gets from env: the last one wins.
func lastPath(env []string) string {
	p := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			p = v
		}
	}
	return p
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
