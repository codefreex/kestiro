// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package toolchain

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeEnv is a machine with a few tools installed at fake paths.
func fakeEnv(t *testing.T, onPath map[string]string, outputs map[string]string) Env {
	t.Helper()
	return Env{
		LookPath: func(name string) (string, error) {
			if p, ok := onPath[name]; ok {
				return p, nil
			}
			return "", exec.ErrNotFound
		},
		Getenv: func(string) string { return "" },
		Stat:   os.Stat,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			key := filepath.Base(name) + " " + strings.Join(args, " ")
			for k, v := range outputs {
				if strings.HasPrefix(key, k) {
					return []byte(v), nil
				}
			}
			return nil, errors.New("exit status 1")
		},
		GOOS: "linux",
	}
}

func byID(sts []Status) map[string]Status {
	m := map[string]Status{}
	for _, s := range sts {
		m[s.ID] = s
	}
	return m
}

func TestREQ_WP3_ToolsDoctorListsLicenceAndVersion(t *testing.T) {
	env := fakeEnv(t,
		map[string]string{"rizin": "/usr/bin/rizin", "afl-fuzz": "/usr/bin/afl-fuzz", "clang": "/usr/bin/clang", "go": "/usr/bin/go", "qemu-system-x86_64": "/usr/bin/qemu-system-x86_64"},
		map[string]string{
			"rizin -v":                     "rizin 0.7.3 @ linux-x86-64\ncommit: abc",
			"afl-fuzz -h":                  "afl-fuzz++4.21c based on afl by Michal Zalewski\n",
			"clang --version":              "Ubuntu clang version 18.1.3 (1ubuntu1)\nTarget: x86_64-pc-linux-gnu",
			"go version":                   "go version go1.27.5 linux/amd64",
			"qemu-system-x86_64 --version": "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1)",
		})
	got := byID(Detect(context.Background(), env, nil))
	if len(got) != len(Registry()) {
		t.Fatalf("detected %d tools, registry has %d", len(got), len(Registry()))
	}
	want := map[string]struct{ version, licence string }{
		"rizin":       {"0.7.3", "LGPL-3.0-only"},
		"aflplusplus": {"4.21c", "Apache-2.0"},
		"libfuzzer":   {"18.1.3", "Apache-2.0 WITH LLVM-exception"},
		"go":          {"1.27.5", "BSD-3-Clause"},
		"qemu":        {"8.2.2", "GPL-2.0-only"},
	}
	for id, w := range want {
		s := got[id]
		if !s.Found || s.Version != w.version || s.Licence != w.licence || s.RunsAs != RunsAs {
			t.Errorf("%s: %+v, want found %s %s", id, s, w.version, w.licence)
		}
	}
	for _, id := range []string{"ghidra", "angr", "syzkaller", "gitleaks"} {
		s := got[id]
		if s.Found || s.InstallHint == "" {
			t.Errorf("%s: found=%v hint=%q; want missing with an install hint", id, s.Found, s.InstallHint)
		}
	}
	if !got["rizin"].Copyleft || !got["qemu"].Copyleft || got["ghidra"].Copyleft {
		t.Error("GPL/LGPL tools must be marked as user-installed only")
	}
}

func TestToolchain_GhidraFromInstallFolder(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "support"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "Ghidra"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"support/analyzeHeadless", "support/analyzeHeadless.bat"} {
		if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(n)), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "Ghidra", "application.properties"), []byte("application.name=Ghidra\napplication.version=11.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "windows"} {
		env := fakeEnv(t, nil, nil)
		env.GOOS = goos
		env.Getenv = func(k string) string {
			if k == "GHIDRA_INSTALL_DIR" {
				return home
			}
			return ""
		}
		s, err := Require(context.Background(), env, "ghidra")
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		wantExt := ""
		if goos == "windows" {
			wantExt = ".bat"
		}
		if s.Version != "11.2.1" || filepath.Ext(s.Path) != wantExt || s.Home != home {
			t.Errorf("%s: %+v", goos, s)
		}
	}
}

func TestToolchain_TooOldAndMissing(t *testing.T) {
	env := fakeEnv(t, map[string]string{"rizin": "/usr/bin/rizin"}, map[string]string{"rizin -v": "rizin 0.4.1 @ linux"})
	_, err := Require(context.Background(), env, "rizin")
	var me *MissingError
	if !errors.As(err, &me) || !me.Status.TooOld || !strings.Contains(err.Error(), "0.6") {
		t.Fatalf("old rizin: %v", err)
	}
	_, err = Require(context.Background(), env, "ghidra")
	if !errors.As(err, &me) || !strings.Contains(err.Error(), "Ghidra") || !strings.Contains(err.Error(), "GHIDRA_INSTALL_DIR") {
		t.Fatalf("missing ghidra: %v", err)
	}
	if _, err := Find(context.Background(), env, "ida"); err == nil {
		t.Fatal("unknown tool accepted")
	}
}

func TestToolchain_PythonModule(t *testing.T) {
	env := fakeEnv(t, map[string]string{"python3": "/usr/bin/python3"}, map[string]string{"python3 -c import angr": "9.2.130"})
	s, _ := Find(context.Background(), env, "angr")
	if !s.Found || s.Version != "9.2.130" {
		t.Fatalf("angr: %+v", s)
	}
	// Python without the module is not angr.
	env = fakeEnv(t, map[string]string{"python3": "/usr/bin/python3"}, nil)
	s, _ = Find(context.Background(), env, "angr")
	if s.Found || s.Path != "" || !strings.Contains(s.Note, "angr") {
		t.Fatalf("python without angr: %+v", s)
	}
}

func TestToolchain_SavedPath(t *testing.T) {
	home := t.TempDir()
	exe := filepath.Join(home, "rizin-bin")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetPath("rizin", exe); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPath("rizin", filepath.Join(home, "nope")); err == nil {
		t.Fatal("a path that does not exist was saved")
	}
	if err := c.SetPath("ghidra", home); err == nil {
		t.Fatal("a folder without Ghidra was saved")
	}
	fi, err := os.Stat(filepath.Join(home, ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("config mode %v, want 0600", perm)
	}
	c2, _ := LoadConfig(home)
	env := fakeEnv(t, nil, map[string]string{"rizin-bin -v": "rizin 0.7.0 @ x"})
	env.Config = c2
	s, _ := Find(context.Background(), env, "rizin")
	if !s.Found || s.Path != exe || s.Version != "0.7.0" {
		t.Fatalf("saved path: %+v", s)
	}
}

func TestToolchain_ScrubbedEnvDropsSecrets(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_should_never_leak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "x")
	t.Setenv("JAVA_HOME", "/opt/java")
	env := strings.Join(ScrubbedEnv(map[string]string{"KESTIRO_OUT": "a"}), "\n")
	if strings.Contains(env, "ghp_") || strings.Contains(env, "AWS_SECRET") {
		t.Fatal("a credential reached the tool environment")
	}
	if !strings.Contains(env, "JAVA_HOME=/opt/java") || !strings.Contains(env, "KESTIRO_OUT=a") {
		t.Fatal("needed variables are missing")
	}
}

func TestToolchain_CompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"10.3", "11.2.1", -1}, {"4.21c", "4.0", 1}, {"1.27.5", "1.18", 1}, {"0.6", "0.6.0", 0}, {"v2.1", "2.0.9", 1}}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestToolchain_RealMachine runs detection on this machine. It only checks
// that what is found has a path; it never needs a tool to be installed.
func TestToolchain_RealMachine(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	env := SystemEnv()
	env.Config = &Config{Paths: map[string]string{}}
	for _, s := range Detect(context.Background(), env, nil) {
		if s.Found && s.Path == "" {
			t.Errorf("%s found without a path", s.ID)
		}
		if s.Found {
			t.Logf("found %s %s at %s", s.ID, s.Version, s.Path)
		}
	}
}

func TestToolchain_RunScannerWithFakeProcess(t *testing.T) {
	const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[]}]}`
	var got []string
	run := func(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
		got = append([]string{name}, args...)
		for i, a := range args {
			if a == "--report-path" {
				return nil, os.WriteFile(args[i+1], []byte(sarif), 0o600)
			}
		}
		return nil, errors.New("unexpected arguments")
	}
	st := Status{ID: "gitleaks", Name: "Gitleaks", Found: true, Path: "/usr/bin/gitleaks"}
	b, err := RunScanner(context.Background(), st, "/repo", ScanOptions{Run: run})
	if err != nil || string(b) != sarif {
		t.Fatalf("run: %v %s", err, b)
	}
	line := strings.Join(got, " ")
	for _, want := range []string{"detect --source /repo", "--redact", "--report-format sarif", "--no-git"} {
		if !strings.Contains(line, want) {
			t.Errorf("command misses %q: %s", want, line)
		}
	}
	// Semgrep without rules is refused before anything runs.
	if _, err := RunScanner(context.Background(), Status{ID: "semgrep", Name: "Semgrep CE", Found: true, Path: "x"}, "/repo", ScanOptions{Run: run}); err == nil || !strings.Contains(err.Error(), "--rules") {
		t.Fatalf("semgrep without rules: %v", err)
	}
	// A missing tool says so.
	var me *MissingError
	if _, err := RunScanner(context.Background(), Status{ID: "trivy", Name: "Trivy", InstallHint: "brew install trivy"}, "/repo", ScanOptions{Run: run}); !errors.As(err, &me) {
		t.Fatalf("missing trivy: %v", err)
	}
	// A scanner that writes nothing reports its output, redacted.
	bad := func(context.Context, string, string, ...string) ([]byte, error) {
		return []byte("fatal: token " + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789" + " rejected"), errors.New("exit status 2")
	}
	_, err = RunScanner(context.Background(), st, "/repo", ScanOptions{Run: bad})
	if err == nil || strings.Contains(err.Error(), "ghp_abcdefghijklmnop") {
		t.Fatalf("failed scanner: %v", err)
	}
	args, _ := ScannerArgs(Status{ID: "osv-scanner", Version: "2.0.1"}, "/r", "/o", "")
	if args[0] != "scan" {
		t.Errorf("osv-scanner 2 args: %v", args)
	}
}
