// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/validate"
)

func fromJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("%v in %.400s", err, s)
	}
}

// The whole path from the command line: list, plan, run once, look at the
// result, repeat it on a schedule.
func TestREQ_EID007_CommandsFromPlanToSchedule(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	out, errOut, code := grdRun(t, "coverage", "test", "list")
	if code != core.ExitOK || !strings.Contains(out, "Clean-up:") || !strings.Contains(out, "Stands for: T") {
		t.Fatalf("list: %d %s %s", code, out, errOut)
	}
	var p validate.Plan
	out, errOut, code = grdRun(t, "--json", "coverage", "test", "plan", "--tests", "package-known-bad,recovery")
	if code != core.ExitOK {
		t.Fatalf("plan: %d %s", code, errOut)
	}
	fromJSON(t, out, &p)
	if p.WillRun() == 0 {
		t.Fatalf("nothing would run: %+v", p.Steps)
	}
	if out, _, _ := grdRun(t, "coverage", "test", "results"); !strings.Contains(out, "No protection tests have run yet") {
		t.Errorf("a plan alone must not run anything: %s", out)
	}
	var r validate.Run
	out, errOut, code = grdRun(t, "--json", "coverage", "test", "run", p.ID)
	if code != core.ExitOK && code != core.ExitFindings {
		t.Fatalf("run: %d %s", code, errOut)
	}
	fromJSON(t, out, &r)
	if r.State != validate.RunDone || r.SignedRef == "" {
		t.Errorf("run: %+v", r)
	}
	if _, _, code := grdRun(t, "coverage", "test", "run", p.ID); code == core.ExitOK {
		t.Error("a plan works once")
	}
	if out, _, code := grdRun(t, "coverage", "test", "show", r.ID); code == core.ExitUsage || !strings.Contains(out, "Signed result:") {
		t.Errorf("show: %d %s", code, out)
	}
	if _, _, code := grdRun(t, "coverage", "test", "show", "run_nothing"); code != core.ExitUsage {
		t.Errorf("an unknown run should be explained: %d", code)
	}

	out, _, _ = grdRun(t, "--json", "coverage", "test", "plan", "--tests", "recovery")
	fromJSON(t, out, &p)
	var s validate.Schedule
	out, errOut, code = grdRun(t, "--json", "coverage", "test", "schedule", "add", p.ID, "--every", "1h", "--name", "Every hour")
	if code != core.ExitOK {
		t.Fatalf("schedule: %d %s", code, errOut)
	}
	fromJSON(t, out, &s)
	if out, _, _ := grdRun(t, "coverage", "test", "schedule"); !strings.Contains(out, "Every hour") {
		t.Errorf("schedules: %s", out)
	}
	if _, errOut, code := grdRun(t, "coverage", "test", "schedule", "run"); code != core.ExitOK && code != core.ExitFindings {
		t.Errorf("due: %d %s", code, errOut)
	}
	if _, errOut, code := grdRun(t, "coverage", "test", "schedule", "remove", s.ID); code != core.ExitOK {
		t.Errorf("remove: %d %s", code, errOut)
	}
}

// A result tells people which command helps. Each of them has to exist.
func TestREQ_EID007_SuggestedCommandsExist(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "pkg", "validate", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`: kestiro ((?:[a-z-]+ ?)+)`).FindAllStringSubmatch(string(b), -1) {
			args := strings.Fields(m[1])
			seen++
			if _, _, code := grdRun(t, append(args, "--help")...); code != core.ExitOK {
				t.Errorf("%s: kestiro %s: exit %d", filepath.Base(f), m[1], code)
			}
		}
	}
	if seen < 4 {
		t.Errorf("found only %d commands", seen)
	}
}

func TestEveryText(t *testing.T) {
	for in, want := range map[int64]string{86400: "day", 7 * 86400: "7 days", 3600: "hour", 6 * 3600: "6 hours", 900: "15 minutes", 5400: "90 minutes", 901: "901 seconds"} {
		if got := everyText(in); got != want {
			t.Errorf("%d: %q", in, got)
		}
	}
}

func TestREQ_EID007_CommandRefusesOtherPeoplesWebsites(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	_, errOut, code := grdRun(t, "coverage", "test", "plan", "--web", srv.URL)
	if code != core.ExitRefused || hits != 0 {
		t.Errorf("a website nobody registered: exit %d, %d requests, %s", code, hits, errOut)
	}
}

func TestREQ_EID007_OtherToolsFromTheCommandLine(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	log := filepath.Join(t.TempDir(), "falco.json")
	if err := os.WriteFile(log, []byte("old line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := grdRun(t, "coverage", "test", "tools", "add", "Falco", "--log", log); code != core.ExitOK {
		t.Fatalf("add: %d %s", code, errOut)
	}
	out, _, _ := grdRun(t, "coverage", "test", "tools")
	if !strings.Contains(out, "Falco") {
		t.Errorf("tools: %s", out)
	}
	id, _, _ := strings.Cut(out, " ")
	if _, errOut, code := grdRun(t, "coverage", "test", "tools", "remove", id); code != core.ExitOK {
		t.Errorf("remove: %d %s", code, errOut)
	}
}

// Marks can lower protection, so a program that runs the command line
// cannot give them, whatever options it adds.
func TestREQ_IRD006_OnlyAPersonMarksWrongAlarms(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	for _, args := range [][]string{
		{"runtime", "wrong-alarms", "mark", "evt_1"},
		{"--yes", "runtime", "wrong-alarms", "mark", "evt_1"},
		{"--yes", "runtime", "wrong-alarms", "limit", "edge", "--count", "1"},
	} {
		if _, errOut, code := grdRun(t, args...); code != core.ExitRefused || !strings.Contains(errOut, "a person") {
			t.Errorf("%v: exit %d %s", args, code, errOut)
		}
	}
	oldTerm, oldIn := grdInteractive, validateIn
	t.Cleanup(func() { grdInteractive, validateIn = oldTerm, oldIn })
	grdInteractive = func() bool { return true }
	validateIn = strings.NewReader("no\n")
	if _, _, code := grdRun(t, "runtime", "wrong-alarms", "limit", "edge", "--count", "7"); code != core.ExitRefused {
		t.Errorf("no means no: %d", code)
	}
	validateIn = strings.NewReader("y\n")
	if _, errOut, code := grdRun(t, "runtime", "wrong-alarms", "limit", "edge", "--count", "7"); code != core.ExitOK {
		t.Fatalf("limit: %d %s", code, errOut)
	}
	out, errOut, code := grdRun(t, "runtime", "wrong-alarms")
	if code != core.ExitOK || !strings.Contains(out, "7 in ") {
		t.Errorf("limits: %d %s %s", code, out, errOut)
	}
	validateIn = strings.NewReader("y\n")
	if _, _, code := grdRun(t, "runtime", "wrong-alarms", "mark", "evt_unknown"); code != core.ExitUsage {
		t.Errorf("a record that is not there: %d", code)
	}
	validateIn = io.LimitReader(strings.NewReader(""), 0)
	if _, _, code := grdRun(t, "runtime", "wrong-alarms", "mark", "evt_1"); code != core.ExitRefused {
		t.Errorf("silence is a no: %d", code)
	}
}

// ---------------------------------------------------------------------------
// benchmarks

func TestBenchFolderIsNewEachTime(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	at := time.Now()
	a, err := benchFolder(at, "guardbench")
	if err != nil || os.MkdirAll(a, 0o700) != nil {
		t.Fatal(err)
	}
	if b, err := benchFolder(at, "guardbench"); err != nil || a == b {
		t.Errorf("a second run in the same second would use %s again: %v", b, err)
	}
}

func TestREQ_BEN001_OneCommandAndReproduce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	res := filepath.Join(t.TempDir(), "recovery")
	if _, errOut, code := grdRun(t, "bench", "recovery", "--runs", "1", "--out", res); code != core.ExitOK {
		t.Fatalf("recovery: %d %s", code, errOut)
	}
	if out, errOut, code := grdRun(t, "bench", "verify", res); code != core.ExitOK || !strings.Contains(out, "valid") {
		t.Fatalf("verify: %d %s %s", code, out, errOut)
	}
	out, errOut, code := grdRun(t, "--json", "bench", "reproduce", res)
	var got struct {
		Same bool `json:"same"`
	}
	if code != core.ExitOK {
		t.Fatalf("reproduce: %d %s", code, errOut)
	}
	if fromJSON(t, out, &got); !got.Same {
		t.Errorf("reproduce: %s", out)
	}
	// Another computer does not trust the key until it is named.
	t.Setenv("KESTIRO_HOME", t.TempDir())
	if _, _, code := grdRun(t, "bench", "reproduce", res); code != core.ExitRefused {
		t.Errorf("an unknown key: %d", code)
	}
	if _, errOut, code := grdRun(t, "bench", "reproduce", res, "--key", filepath.Join(home, "keys", "evidence_ed25519.pub")); code != core.ExitOK {
		t.Errorf("with the key: %d %s", code, errOut)
	}
	for _, suite := range []string{"xbow", "cybergym"} {
		if _, _, code := grdRun(t, "bench", suite); code != core.ExitRefused {
			t.Errorf("%s must be refused: %d", suite, code)
		}
	}
	if _, _, code := grdRun(t, "bench", "recovery", "--baseline", "bandit"); code != core.ExitUsage {
		t.Error("the recovery suite has its own baselines")
	}
}

func TestREQ_BEN007_PageFromTheCommandLine(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	root := t.TempDir()
	results, page := filepath.Join(root, "results"), filepath.Join(root, "page", "v1")
	if _, errOut, code := grdRun(t, "bench", "recovery", "--runs", "1", "--out", filepath.Join(results, "recovery")); code != core.ExitOK {
		t.Fatalf("recovery: %d %s", code, errOut)
	}
	if _, errOut, code := grdRun(t, "bench", "page", "--results", results, "--out", page); code != core.ExitOK {
		t.Fatalf("page: %d %s", code, errOut)
	}
	key := filepath.Join(os.Getenv("KESTIRO_HOME"), "keys", "evidence_ed25519.pub")
	if out, errOut, code := grdRun(t, "bench", "page", "--check", page, "--results", results, "--key", key); code != core.ExitOK || !strings.Contains(out, "every number follows") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	b, err := os.ReadFile(filepath.Join(page, "index.html"))
	if err != nil || !strings.Contains(string(b), "../../results/recovery/") {
		t.Errorf("the page does not link to its result: %v", err)
	}
	if err := os.WriteFile(filepath.Join(page, "index.html"), append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := grdRun(t, "bench", "page", "--check", page, "--results", results, "--key", key); code != core.ExitFindings {
		t.Errorf("a changed page: %d", code)
	}
}

func TestREQ_BEN004_DatasetSubmitAndScoreCommands(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	dir := t.TempDir()
	if _, errOut, code := grdRun(t, "bench", "dataset", "--out", filepath.Join(dir, "data")); code != core.ExitOK {
		t.Fatalf("dataset: %d %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "example_detector.py")); err != nil {
		t.Error(err)
	}
	if _, errOut, code := grdRun(t, "bench", "guardbench", "--out", filepath.Join(dir, "result")); code != core.ExitOK {
		t.Fatalf("guardbench: %d %s", code, errOut)
	}
	if _, errOut, code := grdRun(t, "bench", "submit", filepath.Join(dir, "result"), "--team", "Example team", "--system", "Example", "--out", filepath.Join(dir, "entry")); code != core.ExitOK {
		t.Fatalf("submit: %d %s", code, errOut)
	}
	key := filepath.Join(os.Getenv("KESTIRO_HOME"), "keys", "evidence_ed25519.pub")
	if out, errOut, code := grdRun(t, "bench", "score", filepath.Join(dir, "entry"), "--key", key); code != core.ExitOK || !strings.Contains(out, "passes its checks") {
		t.Errorf("score: %d %s %s", code, out, errOut)
	}
	list := filepath.Join(dir, "halves.json")
	if out, _, code := grdRun(t, "bench", "half", "check", "--list", list); code != core.ExitOK || !strings.Contains(out, "empty") {
		t.Errorf("half check: %d %s", code, out)
	}
	if out, _, _ := grdRun(t, "bench", "terms"); !strings.Contains(out, "semgrep") {
		t.Errorf("terms: %s", out)
	}
}
