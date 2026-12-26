// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// BasicConfig configures the basic local runner.
type BasicConfig struct {
	// TempDir is where throw-away copies are made (default: the OS temp folder).
	TempDir string
	// LookupEnv reads host variables for Spec.PassEnv (default os.LookupEnv).
	LookupEnv func(string) (string, bool)
}

// Basic runs trusted test commands as a local process. It is not a sandbox:
// it gives no file-system or network isolation. It only adds a scrubbed
// environment, a temporary copy of the project (the original is never
// touched), a timeout, captured output limits and a kill of the whole
// process tree. On Windows the tree is held in a job object that also
// enforces the memory and process-count limits. On Linux and macOS, memory
// and process-count limits are not enforced by this runner.
//
// It refuses every purpose except PurposeTrustedTest, so verification, fixes
// and exploits can never run here.
type Basic struct {
	cfg BasicConfig
}

// NewBasic returns the basic runner.
func NewBasic(cfg BasicConfig) *Basic {
	if cfg.LookupEnv == nil {
		cfg.LookupEnv = os.LookupEnv
	}
	return &Basic{cfg: cfg}
}

// Name implements Runner.
func (b *Basic) Name() string { return "basic" }

// Isolation implements Runner.
func (b *Basic) Isolation() Level { return LevelNone }

// Available implements Runner.
func (b *Basic) Available(ctx context.Context) error {
	dir := b.cfg.TempDir
	if dir == "" {
		dir = os.TempDir()
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return unavailable("the temporary folder %s cannot be used", dir)
	}
	return nil
}

// Run implements Runner.
func (b *Basic) Run(ctx context.Context, spec Spec) (res Result, err error) {
	if spec.Purpose != PurposeTrustedTest {
		return Result{}, core.Refused("the basic runner gives no isolation, so it only runs your own test commands; %s needs a virtual machine or container sandbox",
			spec.Purpose.describe())
	}
	spec, err = Normalize(spec)
	if err != nil {
		return Result{}, err
	}
	res = Result{ID: core.NewID("sbx"), Runner: b.Name(), Isolation: b.Isolation(), Network: spec.Network}

	root, err := os.MkdirTemp(b.cfg.TempDir, "kestiro-sbx-")
	if err != nil {
		return res, fmt.Errorf("create a temporary folder: %w", err)
	}
	defer removeAllRetry(root)
	work := filepath.Join(root, "work")
	home := filepath.Join(root, "home")
	tmp := filepath.Join(root, "tmp")
	for _, d := range []string{work, home, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return res, fmt.Errorf("create a temporary folder: %w", err)
		}
	}
	if spec.WorkDir.HostPath != "" {
		// Read-only and copy both run on a copy: writes never reach the original.
		if err := copyTree(spec.WorkDir.HostPath, work); err != nil {
			return res, err
		}
	}

	env, err := b.environment(spec, home, tmp)
	if err != nil {
		return res, err
	}
	// The basic runner cannot block the network; it points well-behaved
	// tools at a proxy. With no network, that proxy address refuses
	// everything; with an access list, a local allowlist proxy is used.
	proxyURL := "http://127.0.0.1:9"
	if spec.Network == NetworkEgressAllowlist {
		px, err := NewEgressProxy(spec.Egress)
		if err != nil {
			return res, core.Usage("sandbox: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return res, fmt.Errorf("start network filter: %w", err)
		}
		go func() { _ = px.Serve(ln) }()
		defer func() {
			px.Close()
			res.EgressSeen = px.Seen()
		}()
		proxyURL = "http://" + ln.Addr().String()
	}
	env = append(env, proxyEnv(proxyURL, runtime.GOOS != "windows")...)

	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	cmd.Dir = work
	cmd.Env = env
	stdout, stderr := newCappedBuffer(spec.OutputLimit), newCappedBuffer(spec.OutputLimit)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if len(spec.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	cmd.WaitDelay = 5 * time.Second

	tree, err := startTree(cmd, treeLimits{memoryBytes: spec.MemoryBytes, pids: spec.Pids, cpus: spec.CPUs})
	if err != nil {
		return res, fmt.Errorf("start %s: %w", filepath.Base(spec.Cmd[0]), err)
	}
	res.Started = time.Now()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(spec.Timeout)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		res.TimedOut = true
		res.LimitHit = "time"
		tree.kill()
		waitErr = <-done
	case <-ctx.Done():
		tree.kill()
		<-done
		tree.close()
		return res, ctx.Err()
	}
	// Anything the command left behind in its tree dies with it.
	tree.kill()
	res.Duration = time.Since(res.Started)
	switch st := tree.stats(); {
	case st.memoryHit:
		res.OOMKilled = true
		res.LimitHit = "memory"
	case st.pidsHit && !res.TimedOut:
		res.LimitHit = "pids"
	}
	tree.close()

	res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
	res.Truncated = stdout.truncated || stderr.truncated
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) && !errors.Is(waitErr, exec.ErrWaitDelay) && !res.TimedOut {
			return res, fmt.Errorf("wait for command: %w", waitErr)
		}
	}
	if res.TimedOut && res.ExitCode == 0 {
		res.ExitCode = -1
	}
	return res, nil
}

// environment builds the scrubbed environment: only what the OS needs to
// start programs, the project's own explicit variables and PassEnv.
func (b *Basic) environment(spec Spec, home, tmp string) ([]string, error) {
	user, err := resolveEnv(spec, b.cfg.LookupEnv)
	if err != nil {
		return nil, err
	}
	var base []string
	keep := func(k string) {
		if v, ok := os.LookupEnv(k); ok {
			base = append(base, k+"="+v)
		}
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "PATH",
			"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS"} {
			keep(k)
		}
		base = append(base, "TEMP="+tmp, "TMP="+tmp, "USERPROFILE="+home, "HOME="+home,
			"APPDATA="+filepath.Join(home, "AppData", "Roaming"), "LOCALAPPDATA="+filepath.Join(home, "AppData", "Local"))
	} else {
		keep("PATH")
		base = append(base, "HOME="+home, "TMPDIR="+tmp, "LANG=C.UTF-8")
	}
	return mergeEnv(base, user), nil
}

// proxyEnv returns the proxy variables. Lower-case duplicates are added
// only where variable names are case-sensitive (not on Windows).
func proxyEnv(u string, lowerToo bool) []string {
	env := []string{"HTTP_PROXY=" + u, "HTTPS_PROXY=" + u, "ALL_PROXY=" + u, "NO_PROXY="}
	if lowerToo {
		env = append(env, "http_proxy="+u, "https_proxy="+u, "all_proxy="+u, "no_proxy=")
	}
	return env
}

// mergeEnv returns base overridden by extra (later wins, case-insensitive on Windows).
func mergeEnv(base, extra []string) []string {
	idx := map[string]int{}
	out := make([]string, 0, len(base)+len(extra))
	key := func(kv string) string {
		k := kv
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' && i > 0 {
				k = kv[:i]
				break
			}
		}
		if runtime.GOOS == "windows" {
			return upperASCII(k)
		}
		return k
	}
	for _, list := range [][]string{base, extra} {
		for _, kv := range list {
			k := key(kv)
			if i, ok := idx[k]; ok {
				out[i] = kv
				continue
			}
			idx[k] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

func upperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// removeAllRetry removes a folder, retrying briefly: on Windows a killed
// process may hold file handles for a moment.
func removeAllRetry(dir string) {
	for i := 0; i < 20; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type treeLimits struct {
	memoryBytes int64
	pids        int
	cpus        float64
}

type treeStats struct {
	memoryHit bool
	pidsHit   bool
}
