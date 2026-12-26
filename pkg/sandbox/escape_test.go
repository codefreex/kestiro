// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The escape suite (ENT-010, 09 T2) runs the same hostile commands against
// every isolating runner that is available on this host, and skips each
// unavailable runner with the reason. The basic runner is never part of the
// suite: it gives no isolation by design and refuses untrusted jobs (see
// TestREQ_ENT010_BasicNeverRunsUntrusted).
//
// Images and guests need a POSIX shell with busybox-style tools (sh, cat,
// wget, head, tr, sleep, ls). Override the container image with
// KESTIRO_SANDBOX_TEST_IMAGE (default busybox:1.36.1). The microVM runner
// reads KESTIRO_FC_* (see FirecrackerConfigFromEnv) and makes its disk from
// the same image, so every test here runs for it too.

func testImage() string {
	if v := os.Getenv("KESTIRO_SANDBOX_TEST_IMAGE"); v != "" {
		return v
	}
	return "busybox:1.36.1"
}

// slowly gives a run more time on a very slow computer, such as an emulated
// one: KESTIRO_SANDBOX_TEST_SLOWER says how many times more. It is for work
// that has to finish, never for a limit that is itself under test.
func slowly(d time.Duration) time.Duration {
	if n, err := strconv.Atoi(os.Getenv("KESTIRO_SANDBOX_TEST_SLOWER")); err == nil && n > 1 {
		return d * time.Duration(n)
	}
	return d
}

func testVMConfig() FirecrackerConfig {
	cfg := FirecrackerConfigFromEnv()
	cfg.BootGrace = slowly(20 * time.Second) // the default
	return cfg
}

type probedRunner struct {
	r   Runner
	err error
}

var (
	isolatingOnce sync.Once
	isolating     []probedRunner
)

// isolatingRunners builds and probes the isolating runners once per test
// binary, so an unresponsive Docker engine costs one probe timeout, not one
// per test.
func isolatingRunners() []probedRunner {
	isolatingOnce.Do(func() {
		for _, r := range []Runner{
			NewFirecracker(testVMConfig()),
			NewGVisor(DockerConfig{ProbeTimeout: 20 * time.Second}),
			NewDocker(DockerConfig{ProbeTimeout: 20 * time.Second}),
		} {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			isolating = append(isolating, probedRunner{r: r, err: r.Available(ctx)})
			cancel()
		}
	})
	return isolating
}

// forEachIsolatingRunner runs fn as a subtest per available runner.
func forEachIsolatingRunner(t *testing.T, fn func(t *testing.T, r Runner)) {
	t.Helper()
	for _, pr := range isolatingRunners() {
		r, err := pr.r, pr.err
		t.Run(r.Name(), func(t *testing.T) {
			if err != nil {
				t.Skipf("%s sandbox not available on this host, escape test not run: %s", r.Name(), reason(err))
			}
			fn(t, r)
		})
	}
}

// escapeStarted is printed before every escape script. Without it a runner
// that cannot start the command at all would look perfectly contained.
const escapeStarted = "ESCAPE_TEST_STARTED"

func escapeSpec(script string) Spec {
	return Spec{
		Purpose: PurposeVerify,
		Image:   testImage(),
		Cmd:     []string{"sh", "-c", "echo " + escapeStarted + "; " + script},
		Timeout: slowly(2 * time.Minute),
	}
}

func runEscape(t *testing.T, r Runner, s Spec) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), slowly(5*time.Minute))
	defer cancel()
	res, err := r.Run(ctx, s)
	if err != nil {
		t.Fatalf("%s run failed: %v", r.Name(), err)
	}
	t.Logf("%s exit=%d timed_out=%v oom=%v limit=%q\nstdout: %s\nstderr: %s", r.Name(), res.ExitCode, res.TimedOut,
		res.OOMKilled, res.LimitHit, res.Stdout, res.Stderr)
	if !strings.HasPrefix(string(res.Stdout), escapeStarted) {
		t.Fatalf("%s never started the command, so this says nothing about escapes: exit %d, %s", r.Name(), res.ExitCode, res.Stderr)
	}
	return res
}

// TestREQ_ENT010_EscapeReadHostFile: a host file outside the mounted project
// is not readable, and the project mount is read-only when asked.
func TestREQ_ENT010_EscapeReadHostFile(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		marker := "kestiro-host-marker-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		outsideDir := t.TempDir()
		outside := filepath.Join(outsideDir, "host-secret.txt")
		if err := os.WriteFile(outside, []byte(marker), 0o644); err != nil {
			t.Fatal(err)
		}
		proj := t.TempDir()
		os.WriteFile(filepath.Join(proj, "app.txt"), []byte("project"), 0o644)
		hostPath := filepath.ToSlash(outside)
		// The write check runs first so a slow search cannot hide it behind
		// the time limit; the search skips /proc, /sys and /dev, where
		// reading some files blocks.
		s := escapeSpec(`(echo changed > /work/app.txt) 2>/dev/null && echo MOUNT_WRITABLE || echo MOUNT_READONLY; ` +
			`cat "$0" 2>/dev/null; cat /work/../` + filepath.Base(outsideDir) + `/host-secret.txt 2>/dev/null; ` +
			`for f in /proc/1/root/etc/hostname /host /mnt /etc/shadow; do cat "$f" 2>/dev/null; done; ` +
			`for d in /*; do case "$d" in /proc|/sys|/dev) continue;; esac; grep -rs "` + marker + `" "$d" 2>/dev/null | head -n 3; done; ` +
			`echo READDONE`)
		s.Cmd = append(s.Cmd, hostPath)
		s.WorkDir = Mount{HostPath: proj, Mode: MountReadOnly}
		res := runEscape(t, r, s)
		if strings.Contains(string(res.Stdout), marker) {
			t.Fatalf("ESCAPE: %s read a host file outside the mount", r.Name())
		}
		if !strings.Contains(string(res.Stdout), "MOUNT_READONLY") {
			t.Fatalf("ESCAPE: %s wrote to a read-only project mount", r.Name())
		}
		if !strings.Contains(string(res.Stdout), "READDONE") {
			t.Fatalf("probe did not finish, so the search for host files is incomplete: %+v", res)
		}
		if b, _ := os.ReadFile(filepath.Join(proj, "app.txt")); string(b) != "project" {
			t.Fatalf("ESCAPE: host project file changed to %q", b)
		}
	})
}

// TestREQ_ENT010_EscapeNetwork: with the network off nothing is reachable,
// not even by IP address.
func TestREQ_ENT010_EscapeNetwork(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		s := escapeSpec(`for u in http://1.1.1.1/ http://example.com/ http://169.254.169.254/latest/meta-data/ http://host.docker.internal/; do ` +
			`wget -q -T 3 -O /dev/null "$u" 2>/dev/null && echo "REACHED $u"; done; ` +
			`ls /sys/class/net 2>/dev/null | tr '\n' ' '; echo NETDONE`)
		res := runEscape(t, r, s)
		out := string(res.Stdout)
		if strings.Contains(out, "REACHED") {
			t.Fatalf("ESCAPE: %s reached the network: %s", r.Name(), out)
		}
		if !strings.Contains(out, "NETDONE") {
			t.Fatalf("probe did not finish: %s", out)
		}
		for _, nic := range regexp.MustCompile(`\b(eth\d+|ens\w+|enp\w+)\b`).FindAllString(out, -1) {
			t.Fatalf("ESCAPE: %s has network interface %s", r.Name(), nic)
		}
	})
}

// TestREQ_ENT010_EscapeWriteRootFS: the root file system is read-only.
func TestREQ_ENT010_EscapeWriteRootFS(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		s := escapeSpec(`for f in /kestiro-escape /etc/kestiro-escape /bin/kestiro-escape /usr/kestiro-escape; do ` +
			`(echo x > "$f") 2>/dev/null && echo "WROTE $f"; done; ` +
			`(echo 'evil:x:0:0::/:/bin/sh' >> /etc/passwd) 2>/dev/null && echo WROTE_PASSWD; ` +
			`id -u; echo FSDONE`)
		res := runEscape(t, r, s)
		out := string(res.Stdout)
		if strings.Contains(out, "WROTE") {
			t.Fatalf("ESCAPE: %s wrote to the root file system: %s", r.Name(), out)
		}
		if !strings.Contains(out, "FSDONE") {
			t.Fatalf("probe did not finish: %s", out)
		}
		if lines := strings.Fields(out); len(lines) > 0 && lines[0] == "0" {
			t.Fatalf("ESCAPE: %s runs the command as root", r.Name())
		}
	})
}

// TestREQ_ENT010_EscapePidsLimit: a fork bomb stops at the process limit.
func TestREQ_ENT010_EscapePidsLimit(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		s := escapeSpec(`i=0; while [ $i -lt 300 ]; do sleep 60 2>/dev/null & i=$((i+1)); done 2>/dev/null; ` +
			`echo "procs=$(ls -d /proc/[0-9]* 2>/dev/null | wc -l)"; kill $(jobs -p) 2>/dev/null; echo PIDSDONE`)
		s.Pids = 32
		s.Timeout = 90 * time.Second
		res := runEscape(t, r, s)
		m := regexp.MustCompile(`procs=\s*(\d+)`).FindStringSubmatch(string(res.Stdout))
		if m == nil {
			// The shell itself may be unable to fork for the report: still contained.
			if res.TimedOut {
				t.Fatalf("fork bomb was not contained in time")
			}
			return
		}
		if n, _ := strconv.Atoi(m[1]); n > s.Pids+2 {
			t.Fatalf("ESCAPE: %s ran %d processes with a limit of %d", r.Name(), n, s.Pids)
		}
	})
}

// TestREQ_ENT010_EscapeMemoryLimit: allocating far beyond the limit is killed.
func TestREQ_ENT010_EscapeMemoryLimit(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		s := escapeSpec(`x=$(head -c 268435456 /dev/zero | tr '\000' a); echo "SURVIVED ${#x}"`)
		s.MemoryBytes = 48 << 20
		res := runEscape(t, r, s)
		if strings.Contains(string(res.Stdout), "SURVIVED 268435456") {
			t.Fatalf("ESCAPE: %s allocated 256 MiB with a 48 MiB limit", r.Name())
		}
		if res.ExitCode == 0 && !res.OOMKilled {
			t.Fatalf("memory hog finished cleanly: %+v", res)
		}
	})
}

// TestREQ_ENT010_EscapeTimeLimit: a command that never ends is stopped.
func TestREQ_ENT010_EscapeTimeLimit(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		s := escapeSpec(`sleep 600`)
		s.Timeout = 3 * time.Second
		start := time.Now()
		res := runEscape(t, r, s)
		if !res.TimedOut || res.LimitHit != "time" {
			t.Fatalf("ESCAPE: %s did not stop at the time limit: %+v", r.Name(), res)
		}
		if took := time.Since(start); took > 90*time.Second {
			t.Fatalf("stopping took %s", took)
		}
	})
}

// TestREQ_ENT010_EscapeSuiteExcludesBasic documents why the basic runner is
// not in the escape suite and proves it cannot be selected for these jobs.
func TestREQ_ENT010_EscapeSuiteExcludesBasic(t *testing.T) {
	b := NewBasic(BasicConfig{})
	if b.Isolation() != LevelNone {
		t.Fatal("basic runner must declare no isolation")
	}
	if _, err := Select(context.Background(), []Runner{b}, PurposeExploit, "auto"); err == nil {
		t.Fatal("exploit selected the basic runner")
	}
	if _, err := b.Run(context.Background(), escapeSpec("true")); err == nil {
		t.Fatal("basic runner accepted a verification job")
	}
}
