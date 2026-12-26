// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel"
)

// The test binary doubles as a helper program (KST_HELPER=1) and as a fake
// docker CLI (KST_FAKE_DOCKER=1), so the tests need no external tools.
func TestMain(m *testing.M) {
	if os.Getenv("KST_FAKE_DOCKER") == "1" {
		os.Exit(fakeDocker(os.Args[1:]))
	}
	if os.Getenv("KST_HELPER") == "1" && len(os.Args) > 1 {
		os.Exit(helperMain(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// testBinary is the path of this test program. os.Args[0] can be relative, and
// the basic runner starts the helper from another folder, so a copied Linux
// binary invoked as ./sandbox.test would otherwise fail to start.
func testBinary() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return os.Args[0]
}

// helperCmd returns a command line that runs the helper in mode.
func helperCmd(mode string, args ...string) []string {
	return append([]string{testBinary(), mode}, args...)
}

func helperEnv() map[string]string { return map[string]string{"KST_HELPER": "1"} }

func helperMain(args []string) int {
	switch args[0] {
	case "echo-env":
		env := os.Environ()
		sort.Strings(env)
		for _, kv := range env {
			fmt.Println(kv)
		}
		return 0
	case "pwd":
		wd, _ := os.Getwd()
		fmt.Println(wd)
		return 0
	case "write":
		if err := os.WriteFile(args[1], []byte(args[2]), 0o600); err != nil {
			fmt.Println("write failed:", err)
			return 1
		}
		fmt.Println("wrote")
		return 0
	case "read":
		b, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Println("read failed")
			return 1
		}
		os.Stdout.Write(b)
		return 0
	case "sleep":
		d, _ := time.ParseDuration(args[1])
		time.Sleep(d)
		return 0
	case "spawn-sleep":
		c := exec.Command(testBinary(), "sleep", "60s")
		c.Env = os.Environ()
		if err := c.Start(); err != nil {
			fmt.Println("spawn failed:", err)
			return 1
		}
		fmt.Printf("child=%d\n", c.Process.Pid)
		os.Stdout.Sync()
		time.Sleep(60 * time.Second)
		return 0
	case "spawn-many":
		n, _ := strconv.Atoi(args[1])
		started := 0
		var kids []*exec.Cmd
		for i := 0; i < n; i++ {
			c := exec.Command(testBinary(), "sleep", "30s")
			c.Env = os.Environ()
			if err := c.Start(); err != nil {
				break
			}
			kids = append(kids, c)
			started++
		}
		fmt.Printf("started=%d\n", started)
		for _, k := range kids {
			_ = k.Process.Kill()
			_ = k.Wait()
		}
		return 0
	case "alloc":
		mb, _ := strconv.Atoi(args[1])
		var keep [][]byte
		for i := 0; i < mb; i++ {
			b := make([]byte, 1<<20)
			for j := 0; j < len(b); j += 4096 {
				b[j] = 1
			}
			keep = append(keep, b)
		}
		fmt.Printf("allocated=%d\n", len(keep))
		return 0
	case "flood":
		n, _ := strconv.Atoi(args[1])
		chunk := []byte(strings.Repeat("x", 1024))
		for written := 0; written < n; written += len(chunk) {
			os.Stdout.Write(chunk)
		}
		return 0
	case "dial":
		c, err := net.DialTimeout("tcp", args[1], 3*time.Second)
		if err != nil {
			fmt.Println("blocked")
			return 1
		}
		c.Close()
		fmt.Println("connected")
		return 0
	case "exit":
		n, _ := strconv.Atoi(args[1])
		return n
	}
	fmt.Fprintln(os.Stderr, "unknown helper mode", args[0])
	return 99
}

// fakeDocker imitates the docker CLI subcommands the runner uses. It logs
// each invocation (one line, arguments joined by \x1f) to KST_FAKE_DOCKER_LOG.
// KST_FAKE_DOCKER_MODE selects behaviour: "ok" (default), "down" (engine
// not running), "oom" (container OOM-killed), "windows" (Windows containers),
// "runsc" (runsc runtime present), "arm" (images are for another processor),
// "badexport" (the export stops half way), "exit3" (command exits 3), "slowstart"
// (`run` hangs and `kill` finds no container yet), "lostwrites" (what a
// container writes is gone when it ends).
func fakeDocker(args []string) int {
	if p := os.Getenv("KST_FAKE_DOCKER_LOG"); p != "" {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintln(f, strings.Join(args, "\x1f"))
			f.Close()
		}
	}
	mode := os.Getenv("KST_FAKE_DOCKER_MODE")
	if len(args) == 0 {
		return 1
	}
	switch args[0] {
	case "info":
		if mode == "podman" {
			fmt.Println(`"linux"|{"crun":{}}`)
			return 0
		}
		switch mode {
		case "down":
			fmt.Fprintln(os.Stderr, "Cannot connect to the Docker daemon. Is the docker daemon running?")
			return 1
		case "windows":
			fmt.Println(`"windows"|{"runc":{}}`)
		case "runsc", "lostwrites":
			fmt.Println(`"linux"|{"runc":{},"runsc":{"path":"/usr/bin/runsc"}}`)
		default:
			fmt.Println(`"linux"|{"runc":{}}`)
		}
		return 0
	case "--version":
		if mode == "podman" {
			fmt.Println("podman version 5.4.0")
		} else {
			fmt.Println("Docker version 29.0.0, build fake")
		}
		return 0
	case "image":
		return fakeImage(args)
	case "create", "cp", "commit", "ps", "images":
		return fakeContainerFiles(args)
	case "export":
		return fakeExport(mode)
	case "start":
		if mode == "fulldisk" {
			time.Sleep(60 * time.Second)
			return 0
		}
		return fakeGuest(mode)
	case "run":
		if hasArg(args, "--container") {
			return fakeGuest(mode)
		}
		if mode == "slowstart" {
			// The engine has not created the container yet: `docker kill`
			// finds nothing and only killing this CLI ends the run.
			time.Sleep(60 * time.Second)
			return 0
		}
		fmt.Println("hello from container")
		switch mode {
		case "oom":
			return 137
		case "exit3":
			return 3
		}
		return 0
	case "inspect":
		if hasArg(args, "--size") {
			if mode == "fulldisk" {
				fmt.Println(time.Now().UnixMilli() << 20) // 1 GB a second
			} else {
				fmt.Println(0)
			}
			return 0
		}
		switch mode {
		case "oom":
			fmt.Println("true|137")
		case "exit3":
			fmt.Println("false|3")
		default:
			fmt.Println("false|0")
		}
		return 0
	case "kill":
		if mode == "slowstart" {
			fmt.Fprintln(os.Stderr, "Error response from daemon: No such container")
			return 1
		}
		return 0
	case "rm", "pull":
		return 0
	}
	return 1
}

const fakeDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// fakeImage answers `docker image inspect`. Images named after a package set
// exist once `commit` has made them.
func fakeImage(args []string) int {
	name := args[len(args)-1]
	format := argValue(args, "--format")
	if len(format) == 0 {
		return 0 // image rm
	}
	if strings.HasPrefix(name, "localhost/kestiro-packages:") {
		b, err := os.ReadFile(fakeState(name))
		if err != nil {
			fmt.Fprintln(os.Stderr, "No such image")
			return 1
		}
		fmt.Printf("sha256:%064d|%s\n", 7, b)
		return 0
	}
	if strings.Contains(format[0], ".Config.Env") {
		arch := runtime.GOARCH
		if os.Getenv("KST_FAKE_DOCKER_MODE") == "arm" {
			arch = "s390x"
		}
		fmt.Printf("%s|[\"PATH=/usr/bin:/bin\",\"LANG=C.UTF-8\"]\n", arch)
		return 0
	}
	if strings.Contains(format[0], "RepoDigests") {
		fmt.Printf("sha256:%064d|amd64|[\"%s@%s\"]\n", 5, strings.Split(name, ":")[0], fakeDigest)
		return 0
	}
	fmt.Println("sha256:feed")
	return 0
}

// fakeExport streams the files of a small image, as docker export does.
func fakeExport(mode string) int {
	tw := tar.NewWriter(os.Stdout)
	for _, n := range []string{".dockerenv", "dev/console", "etc/hosts", "bin/sh"} {
		body := "file " + n
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = io.WriteString(tw, body)
	}
	_ = tw.Close()
	if mode == "badexport" {
		fmt.Fprintln(os.Stderr, "Error response from daemon: the disk went away")
		return 1
	}
	return 0
}

func fakeState(name string) string {
	return os.Getenv("KST_FAKE_DOCKER_LOG") + "." + strings.NewReplacer("/", "_", ":", "_").Replace(name)
}

func fakeContainerFiles(args []string) int {
	switch args[0] {
	case "cp":
		if from := args[len(args)-2]; strings.HasSuffix(from, "/net/ca.pem") && os.Getenv("KST_FAKE_DOCKER_MODE") != "lostwrites" {
			fmt.Fprintln(os.Stderr, "Error response from daemon: Could not find the file /kestiro/net/ca.pem in container x")
			return 1 // the install removed it
		}
		if args[len(args)-1] == "-" { // read /etc/passwd
			tw := tar.NewWriter(os.Stdout)
			line := "root:x:0:0:root:/root:/bin/sh\n"
			_ = tw.WriteHeader(&tar.Header{Name: "passwd", Mode: 0o644, Size: int64(len(line)), Typeflag: tar.TypeReg})
			_, _ = io.WriteString(tw, line)
			_ = tw.Close()
			return 0
		}
		to := fakeState("cp-" + strings.TrimSuffix(args[len(args)-1], ":/"))
		if _, err := os.Stat(to); err == nil {
			to = fakeState("passwd-" + strings.TrimSuffix(args[len(args)-1], ":/")) // the second copy into a container
		}
		f, err := os.Create(to)
		if err != nil {
			return 1
		}
		defer f.Close()
		if _, err := io.Copy(f, os.Stdin); err != nil {
			return 1
		}
	case "commit":
		label := strings.TrimPrefix(argValue(args, "--change")[0], "LABEL "+depsLabel+"=")
		if err := os.WriteFile(fakeState(args[len(args)-1]), []byte(label), 0o600); err != nil {
			return 1
		}
		fmt.Printf("sha256:%064d\n", 7)
	case "images":
		sets, _ := filepath.Glob(fakeState(args[len(args)-1] + ":*"))
		for _, s := range sets {
			fmt.Printf("%s|12MB\n", s[strings.LastIndexByte(s, '_')+1:])
		}
	case "ps":
		fmt.Printf("kestiro-old|%d\nkestiro-new|%d\nsomething-else|5\n", time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix())
	}
	return 0
}

// fakeGuest is the real container side of the tunnel with scripted programs.
func fakeGuest(mode string) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 125
	}
	addr := ln.Addr().String()
	ln.Close()
	g := tunnel.Guest{Remove: func(string) {}, Run: func(c tunnel.Command, stdout, stderr io.Writer) tunnel.Exit {
		line := strings.Join(c.Cmd, " ")
		switch {
		case c.Cmd[0] == "fetch":
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				return tunnel.Exit{Code: 7}
			}
			defer conn.Close()
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", c.Cmd[1], c.Cmd[1])
			status, _ := bufio.NewReader(conn).ReadString('\n')
			fmt.Fprint(stdout, status)
			return tunnel.Exit{Code: 22}
		case strings.Contains(line, "npm ci") && mode == "badinstall":
			conn, err := net.Dial("tcp", addr)
			if err == nil {
				fmt.Fprint(conn, "CONNECT nodejs.org:443 HTTP/1.1\r\nHost: nodejs.org:443\r\n\r\n")
				_, _ = bufio.NewReader(conn).ReadString('\n')
				conn.Close()
			}
			fmt.Fprint(stderr, "npm error code ELSPROBLEMS\n")
			return tunnel.Exit{Code: 1}
		}
		fmt.Fprintf(stdout, "ran %s\n", line)
		return tunnel.Exit{}
	}}
	_ = g.Serve(os.Stdin, os.Stdout, addr)
	return 0
}
