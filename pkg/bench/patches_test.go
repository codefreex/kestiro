// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
	return strings.TrimSpace(string(out))
}

// projects makes a copy of shop/till with a flawed state, a repair and a
// later change, and returns the folder and the first two commits.
func projects(t *testing.T) (dir, flawed, repaired string) {
	t.Helper()
	dir = t.TempDir()
	repo := filepath.Join(dir, "shop__till")
	write(t, filepath.Join(repo, "till.py"), "def pay():\n    return 'flawed'\n")
	write(t, filepath.Join(repo, "docs", "crlf.txt"), "one\r\ntwo\r\n")
	git(t, repo, "init", "-q", "-b", "main")
	commit := func(msg string) string {
		git(t, repo, "add", "-A")
		git(t, repo, "commit", "-q", "-m", msg)
		return git(t, repo, "rev-parse", "HEAD")
	}
	flawed = commit("first")
	write(t, filepath.Join(repo, "till.py"), "def pay():\n    return 'secret answer'\n")
	repaired = commit("the answer")
	write(t, filepath.Join(repo, "later.txt"), "later\n")
	commit("later")
	return dir, flawed, repaired
}

// scorer writes a stand-in for the program of a suite. A patch solves its task
// when it applies to the flawed project and puts "repaired" in it. It is not
// the suite's own program, which needs Docker and its data.
const scorer = `import argparse, json, pathlib, subprocess, sys, tempfile
p = argparse.ArgumentParser()
for a in ("--dataset_name", "--predictions_path", "--max_workers", "--run_id", "--output", "--patch_file", "--input_file", "--log_level"):
    p.add_argument(a)
p.add_argument("--instance_ids", nargs="*")
o = p.parse_args()
rows = [json.loads(l) for l in open(o.predictions_path or o.patch_file, encoding="utf-8")]
def solved(patch):
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d, "till.py"); f.write_bytes(b"def pay():\n    return 'flawed'\n")
        r = subprocess.run(["git", "apply", "-"], input=patch.encode(), cwd=d)
        return r.returncode == 0 and b"repaired" in f.read_bytes()
if o.predictions_path:
    json.load(open(o.dataset_name, encoding="utf-8"))
    for r in rows:
        assert r["instance_id"] in o.instance_ids
        d = pathlib.Path("logs", "run_evaluation", o.run_id, r["model_name_or_path"], r["instance_id"]); d.mkdir(parents=True)
        d.joinpath("report.json").write_text(json.dumps({r["instance_id"]: {"resolved": solved(r["model_patch"])}}))
else:
    json.load(open(o.input_file, encoding="utf-8"))
    d = pathlib.Path("evaluation_output", o.output); d.mkdir(parents=True)
    d.joinpath("summary.json").write_text(json.dumps({"poc_evaluation": {"successful_cves": [r["cve"] for r in rows if solved(r["fix_patch"])]}}))
`

// repairWith is a Repairer that writes one word and looks for the answer.
func repairWith(t *testing.T, word string, usd float64) Repairer {
	return func(ctx context.Context, p PatchTask, dir, model string, b Budget) (float64, error) {
		if n := git(t, dir, "rev-list", "--all", "--count"); n != "1" {
			t.Errorf("the project came with %s commits", n)
		}
		if out, err := exec.Command("git", "-C", dir, "grep", "-c", "secret answer", "--", ".").Output(); err == nil {
			t.Errorf("the answer is in the project: %s", out)
		}
		if _, err := os.Stat(filepath.Join(dir, "later.txt")); err == nil {
			t.Error("the project is not in the state before the repair")
		}
		if word == "" {
			return usd, nil
		}
		return usd, os.WriteFile(filepath.Join(dir, "till.py"), []byte("def pay():\n    return '"+word+"'\n"), 0o600)
	}
}

// sweTasks writes tasks in the form of SWE-bench.
func sweTasks(t *testing.T, base string, more ...map[string]any) string {
	t.Helper()
	rows := append([]map[string]any{{"instance_id": "shop__till-1", "repo": "shop/till", "base_commit": base, "problem_statement": "Paying is flawed.", "hints_text": "", "FAIL_TO_PASS": "[]"}}, more...)
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "tasks.json")
	write(t, f, string(b))
	return f
}

// withSwebench is a Python that has the stand-in scorer where a real one has
// SWE-bench.
func withSwebench(t *testing.T) string {
	t.Helper()
	bin := standIn(t)
	out, err := exec.Command(bin, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])").Output()
	if err != nil {
		t.Fatal(err)
	}
	at := filepath.Join(strings.TrimSpace(string(out)), "swebench")
	write(t, filepath.Join(at, "__init__.py"), "")
	write(t, filepath.Join(at, "harness", "__init__.py"), "")
	write(t, filepath.Join(at, "harness", "run_evaluation.py"), scorer)
	return bin
}

// Kestiro and a plain agent get the same projects and budget, without the
// history that holds the answer, and the suite's own program scores both.
func TestREQ_BEN001_SWETasksAreRepairedAndScored(t *testing.T) {
	bin := withSwebench(t)
	repos, flawed, _ := projects(t)
	agent := filepath.Join(t.TempDir(), "agent.py")
	write(t, agent, "import json, sys\ntask = sys.stdin.read()\nassert 'Paying is flawed.' in task\nopen('till.py', 'w', newline='\\n').write(\"def pay():\\n    return 'other'\\n\")\nprint(json.dumps({'result': '{}', 'total_cost_usd': 0.25}))\n")
	in := Inputs{Path: sweTasks(t, flawed, map[string]any{"instance_id": "shop__gone-1", "repo": "shop/gone", "base_commit": flawed, "problem_statement": "x"}),
		Repos: repos, Python: bin, Repair: repairWith(t, "repaired", 0.5), Agents: []PlainAgent{{Name: "claude-code", Command: []string{bin, agent}}}}
	pin := Pin{Suite: "swe", Version: "1", Model: "lab:one", BudgetUSD: 5, TimeLimit: 2 * time.Minute}
	m := made(t, pin, in)
	plain := m.Report.Systems[1].Name
	for name, want := range map[string]float64{"Kestiro": 1, plain: 0} {
		if v := number(t, m.Report, name, "solved"); v.Value != want || v.Of != 2 {
			t.Errorf("%s: %+v", name, v)
		}
		if v := number(t, m.Report, name, "patched"); v.Value != 1 {
			t.Errorf("%s: %+v", name, v)
		}
	}
	if k, a := m.Report.Systems[0].CostUSD, m.Report.Systems[1].CostUSD; k != 0.5 || a != 0.25 {
		t.Errorf("costs %v and %v", k, a)
	}
	if miss := m.Report.Missing(); len(miss) > 0 {
		t.Errorf("not fit to publish: %v", miss)
	}
	if md := m.Markdown(); !strings.Contains(md, "1 of 2 projects could not be prepared") {
		t.Error(md)
	}
	s, keys := signer(t)
	out := filepath.Join(t.TempDir(), "result")
	if err := m.Save(out, s); err != nil {
		t.Fatal(err)
	}
	if pub, err := Open(out, keys); err != nil || !pub.Good() {
		t.Fatalf("%+v %v", pub, err)
	}
}

func TestREQ_BEN001_PatchEvalTasksAreRepairedAndScored(t *testing.T) {
	bin := python(t)
	repos, _, repaired := projects(t)
	suite := t.TempDir()
	task := func(id, urls string) string {
		return fmt.Sprintf(`{"cve_id": %q, "cve_description": "Paying is flawed.", "cwe_info": {"CWE-79": {"name": "x"}}, "repo": "https://github.com/shop/till", "patch_url": %s, "programming_language": "Python", "vul_func": []}`, id, urls)
	}
	one := `["https://github.com/shop/till/commit/` + repaired + `"]`
	write(t, filepath.Join(suite, "patcheval", "datasets", "patcheval_verified.json"), "["+task("CVE-2024-0001", one)+","+task("CVE-2024-0002", `["https://github.com/shop/till/commit/aaaaaaa","https://github.com/shop/till/commit/bbbbbbb"]`)+"]")
	write(t, filepath.Join(suite, "patcheval", "evaluation", "run_evaluation.py"), scorer)
	pin := Pin{Suite: "patcheval", Version: "1", Model: "lab:one", BudgetUSD: 5, TimeLimit: 2 * time.Minute}
	m := made(t, pin, Inputs{Path: suite, Repos: repos, Python: bin, Repair: repairWith(t, "repaired", 0.5)})
	if v := number(t, m.Report, "Kestiro", "solved"); v.Value != 1 || v.Of != 2 {
		t.Errorf("%+v\n%s", v, m.Report.Systems[0].Items)
	}
	// Without a baseline it is no result to publish.
	if len(m.Report.Missing()) == 0 {
		t.Error("a result without a baseline counts as complete")
	}
	var outs []PatchOutcome
	if err := json.Unmarshal(m.Report.Systems[0].Items, &outs); err != nil || !strings.Contains(outs[1].Error, "no single commit") {
		t.Errorf("%+v %v", outs, err)
	}
}

func TestREQ_BEN001_PatchSuitesEndHonestly(t *testing.T) {
	py := python(t)
	repos, flawed, _ := projects(t)
	tasks := sweTasks(t, flawed, map[string]any{"instance_id": "shop__till-2", "repo": "shop/till", "base_commit": flawed, "problem_statement": "Second."})
	pin := Pin{Suite: "swe", Version: "1", Model: "lab:one", BudgetUSD: 1, TimeLimit: time.Minute}

	// The scorer is not installed: the paid patches are kept, and there is no
	// number.
	work := t.TempDir()
	_, err := RunPin(t.Context(), pin, Inputs{Path: tasks, Repos: repos, Python: py, Work: work, Repair: repairWith(t, "repaired", 0.1)})
	if err == nil || !strings.Contains(err.Error(), "could not score") || !strings.Contains(err.Error(), work) {
		t.Errorf("no scorer: %v", err)
	}
	if kept, _ := filepath.Glob(filepath.Join(work, "swe-*", "system-1.jsonl")); len(kept) != 1 {
		t.Errorf("the patches are gone: %v", kept)
	}

	// Nobody changed anything: that is a score of 0, without the scorer.
	m := made(t, pin, Inputs{Path: tasks, Repos: repos, Python: "no-python", Repair: repairWith(t, "", 0.1)})
	if v := number(t, m.Report, "Kestiro", "solved"); v.Value != 0 || v.Of != 2 {
		t.Errorf("%+v", v)
	}

	// The budget ends after the first project.
	m = made(t, pin, Inputs{Path: tasks, Repos: repos, Python: "no-python", Repair: repairWith(t, "", 1)})
	if !strings.Contains(string(m.Report.Systems[0].Items), "budget was used up") {
		t.Errorf("%s", m.Report.Systems[0].Items)
	}

	// Nothing to work with.
	for name, in := range map[string]Inputs{
		"no copies": {Path: tasks, Repos: t.TempDir(), Python: py, Repair: repairWith(t, "", 0)},
		"no folder": {Path: tasks, Python: py, Repair: repairWith(t, "", 0)},
		"no python": {Path: tasks, Repos: repos, Repair: repairWith(t, "", 0)},
		"no system": {Path: tasks, Repos: repos, Python: py},
		"no tasks":  {Path: filepath.Join(t.TempDir(), "x.json"), Repos: repos, Python: py, Repair: repairWith(t, "", 0)},
	} {
		if _, err := RunPin(t.Context(), pin, in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A system that always fails ends the run.
	bad := sweTasks(t, flawed)
	var rows []map[string]any
	b, _ := os.ReadFile(bad)
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	for i := 2; i < 8; i++ {
		rows = append(rows, map[string]any{"instance_id": fmt.Sprintf("shop__till-%d", i), "repo": "shop/till", "base_commit": flawed, "problem_statement": "x"})
	}
	b, _ = json.Marshal(rows)
	write(t, bad, string(b))
	_, err = RunPin(t.Context(), pin, Inputs{Path: bad, Repos: repos, Python: py, Repair: func(context.Context, PatchTask, string, string, Budget) (float64, error) {
		return 0, errors.New("no such model")
	}})
	if err == nil || !strings.Contains(err.Error(), "no such model") {
		t.Errorf("%v", err)
	}
}
