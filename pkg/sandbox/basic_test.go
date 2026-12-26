// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func basicSpec(mode string, args ...string) Spec {
	return Spec{Purpose: PurposeTrustedTest, Cmd: helperCmd(mode, args...), Env: helperEnv(), Timeout: 30 * time.Second}
}

// TestREQ_ENT010_BasicNeverRunsUntrusted proves the basic runner refuses
// verification, fix and exploit jobs even when called directly.
func TestREQ_ENT010_BasicNeverRunsUntrusted(t *testing.T) {
	b := NewBasic(BasicConfig{})
	for _, p := range []Purpose{PurposeVerify, PurposeFix, PurposeExploit, "unknown"} {
		t.Run(string(p), func(t *testing.T) {
			s := basicSpec("exit", "0")
			s.Purpose = p
			_, err := b.Run(context.Background(), s)
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("want refusal, got %v", err)
			}
			if !strings.Contains(err.Error(), "no isolation") {
				t.Fatalf("message should explain why: %v", err)
			}
		})
	}
}

func TestREQ_ENT010_BasicScrubsEnvironment(t *testing.T) {
	t.Setenv("KST_SECRETISH_VAR", "should-not-leak")
	t.Setenv("KST_PASSED", "visible")
	s := basicSpec("echo-env")
	s.PassEnv = []string{"KST_PASSED"}
	s.Env["KST_EXPLICIT"] = "set"
	res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s %s", res.ExitCode, out, res.Stderr)
	}
	for _, want := range []string{"KST_PASSED=visible", "KST_EXPLICIT=set", "HTTP_PROXY=http://127.0.0.1:9"} {
		if !strings.Contains(out, want) {
			t.Fatalf("environment lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "should-not-leak") {
		t.Fatal("host variable leaked into the basic runner")
	}
	if res.Runner != "basic" || res.Isolation != LevelNone {
		t.Fatalf("result must record backend: %+v", res)
	}
}

func TestREQ_ENT010_BasicWorksOnACopy(t *testing.T) {
	proj := t.TempDir()
	if err := os.WriteFile(filepath.Join(proj, "keep.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []MountMode{MountCopy, MountReadOnly} {
		t.Run(string(mode), func(t *testing.T) {
			s := basicSpec("write", "keep.txt", "changed")
			s.WorkDir = Mount{HostPath: proj, Mode: mode}
			res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res.Stdout), "wrote") {
				t.Fatalf("command should write to its copy: %s %s", res.Stdout, res.Stderr)
			}
			b, _ := os.ReadFile(filepath.Join(proj, "keep.txt"))
			if string(b) != "original" {
				t.Fatalf("original project changed: %q", b)
			}
		})
	}
	// The copy is visible to the command.
	s := basicSpec("read", "keep.txt")
	s.WorkDir = Mount{HostPath: proj}
	res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
	if err != nil || string(res.Stdout) != "original" {
		t.Fatalf("copy not visible: %q %v", res.Stdout, err)
	}
}

func TestREQ_ENT010_BasicTimeoutKillsProcessTree(t *testing.T) {
	s := basicSpec("spawn-sleep")
	s.Timeout = 3 * time.Second
	start := time.Now()
	res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.LimitHit != "time" {
		t.Fatalf("want timeout, got %+v", res)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("timeout took %s", took)
	}
	m := regexp.MustCompile(`child=(\d+)`).FindStringSubmatch(string(res.Stdout))
	if m == nil {
		t.Fatalf("helper did not report its child: %q %q", res.Stdout, res.Stderr)
	}
	pid, _ := strconv.Atoi(m[1])
	deadline := time.Now().Add(5 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("grandchild %d survived the timeout", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestREQ_ENT010_BasicOutputLimit(t *testing.T) {
	s := basicSpec("flood", "200000")
	s.OutputLimit = 1000
	res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != 1000 || !res.Truncated || res.ExitCode != 0 {
		t.Fatalf("got %d bytes truncated=%v exit=%d", len(res.Stdout), res.Truncated, res.ExitCode)
	}
}

func TestBasicExitCodeAndCancel(t *testing.T) {
	res, err := NewBasic(BasicConfig{}).Run(context.Background(), basicSpec("exit", "7"))
	if err != nil || res.ExitCode != 7 {
		t.Fatalf("exit code: %d %v", res.ExitCode, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := NewBasic(BasicConfig{}).Run(ctx, basicSpec("sleep", "30s")); err == nil {
		t.Fatal("cancelled run must return the context error")
	}
}

// TestREQ_ENT010_BasicJobObjectLimits checks the Windows job object limits.
// On Linux and macOS the basic runner does not enforce memory or process
// limits (documented); isolated runners do.
func TestREQ_ENT010_BasicJobObjectLimits(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("memory and process limits of the basic runner use Windows job objects; on this OS only the isolated runners enforce them")
	}
	t.Run("pids", func(t *testing.T) {
		s := basicSpec("spawn-many", "20")
		s.Pids = 4
		res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`started=(\d+)`).FindStringSubmatch(string(res.Stdout))
		if m == nil {
			t.Fatalf("no report: %q %q", res.Stdout, res.Stderr)
		}
		if n, _ := strconv.Atoi(m[1]); n >= 4 {
			t.Fatalf("started %d children with a limit of 4 processes", n)
		}
	})
	t.Run("memory", func(t *testing.T) {
		s := basicSpec("alloc", "400")
		s.MemoryBytes = 64 << 20
		s.Timeout = 20 * time.Second
		start := time.Now()
		res, err := NewBasic(BasicConfig{}).Run(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.Stdout), "allocated=400") || res.ExitCode == 0 {
			t.Fatalf("allocation beyond the memory limit succeeded: %+v", res)
		}
		if took := time.Since(start); took > 15*time.Second {
			t.Fatalf("memory limit should stop the tree at once, took %s", took)
		}
		if !res.OOMKilled || res.LimitHit != "memory" {
			t.Fatalf("memory limit not reported: oom=%v limit=%q", res.OOMKilled, res.LimitHit)
		}
	})
}

func TestCopyTreeSkipsLinksOutside(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	outside := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(outside, []byte("host"), 0o600)
	os.MkdirAll(filepath.Join(src, "sub"), 0o700)
	os.WriteFile(filepath.Join(src, "sub", "a.txt"), []byte("a"), 0o600)
	linkOK := os.Symlink(outside, filepath.Join(src, "escape")) == nil
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "sub", "a.txt")); err != nil || string(b) != "a" {
		t.Fatalf("file not copied: %v", err)
	}
	if linkOK {
		if _, err := os.Lstat(filepath.Join(dst, "escape")); err == nil {
			t.Fatal("link pointing outside the project was copied")
		}
	}
}
