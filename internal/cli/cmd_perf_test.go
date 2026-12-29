// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestREQ_DET025_ComparesBenchmarkFiles(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, base int) string {
		var sb strings.Builder
		for i := range 12 {
			fmt.Fprintf(&sb, "BenchmarkParse-8 1000 %d ns/op\nBenchmarkSort-8 1000 %d ns/op\n", base+i, 500+i)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	before, after := file("before.txt", 1000), file("after.txt", 1200)
	out, errOut, code := scnRun(t, "perf", "compare", before, after, "--json")
	if code != core.ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var a perfAnswer
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatal(err)
	}
	if a.Slower != 1 || a.Comparisons[0].Name != "BenchmarkParse" || a.Comparisons[1].Result != "same" {
		t.Fatalf("%+v", a)
	}
	if out, _, code := scnRun(t, "perf", "compare", before, before); code != core.ExitOK || !strings.Contains(out, "No slowdown of 10% or more was found.") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, _, code := scnRun(t, "perf", "compare", before, filepath.Join(dir, "none")); code != core.ExitUsage {
		t.Fatalf("a missing file gives exit %d", code)
	}
}

// A project whose new version is slower, measured from Git. The new version
// waits 0.7 seconds more, far beyond what a busy machine adds to most runs, so
// the answer does not depend on luck. That 20% is enough is tested in pkg/perf.
func TestREQ_DET025_ComparesWithAnOlderVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("starting PowerShell takes longer than the program that is measured")
	}
	repo := t.TempDir()
	git := func(args ...string) {
		c := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	script := func(seconds string) {
		if err := os.WriteFile(filepath.Join(repo, "job.sh"), []byte("cat built >/dev/null && sleep "+seconds+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	script("0")
	git("add", "job.sh")
	git("commit", "-qm", "one")
	script("0.7")
	out, errOut, code := scnRun(t, "perf", "bench", "--project", repo, "--base", "HEAD", "--setup", "touch built", "--command", "sh job.sh", "--runs", "12")
	if code != core.ExitFindings || !strings.Contains(out, "1 became slower") {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
	if b, err := exec.Command("git", "-C", repo, "worktree", "list").Output(); err != nil || strings.Count(string(b), "\n") != 1 {
		t.Fatalf("the temporary folder is still registered: %s %v", b, err)
	}
	if _, errOut, code := scnRun(t, "perf", "bench", "--project", repo, "--base", "nope", "--command", "true"); code != core.ExitUsage || !strings.Contains(errOut, "no version") {
		t.Fatalf("exit %d %s", code, errOut)
	}
}
