// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

func needProgram(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s is not on this computer", name)
	}
}

func workflow(step string) string {
	return "on: issues\npermissions:\n  contents: read\nenv:\n  TARGET: ${{ github.ref_name }}\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n" + step
}

// writePrograms puts shell scripts in dir, as programs.
func writePrograms(t *testing.T, dir string, programs map[string]string) {
	t.Helper()
	for name, text := range programs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// madeUpTools are the commands in pipelines that no computer has. A script
// goes on without them, because bash asks a function what to do. Bash before
// version 4 does not ask, and macOS has 3.2, so there they exist. The images
// that Kestiro uses have version 5.
var madeUpTools = map[string]string{"label-tool": "exit 0", "apk": "exit 0"}

func toolsForOldBash(t *testing.T) {
	t.Helper()
	out, err := exec.Command("bash", "-c", "echo ${BASH_VERSINFO[0]}").Output()
	if v, aerr := strconv.Atoi(strings.TrimSpace(string(out))); err != nil || aerr != nil || v >= 4 {
		return
	}
	dir := t.TempDir()
	writePrograms(t, dir, madeUpTools)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// pipelines are pipeline files with one finding each. ran says whether a
// stranger's text can run a command there.
var pipelines = []struct {
	name, file, text string
	rule             string
	ran              bool
	needs            string // a program that this case needs here
}{
	{"double quotes", ".github/workflows/a.yml", workflow("      - run: |\n          set -u\n          label-tool list --repo \"$TARGET\"\n          echo \"New: ${{ github.event.issue.title }}\"\n"), "ci.github-script-injection", true, "bash"},
	{"single quotes", ".github/workflows/a.yml", workflow("      - run: |\n          echo 'New issue ${{ github.event.issue.number }}: ${{ github.event.issue.title }}'\n"), "ci.github-script-injection", true, "bash"},
	{"a branch name", ".github/workflows/a.yml", workflow("      - run: |\n          git checkout ${{ github.head_ref }}\n"), "ci.github-script-injection", true, "bash"},
	{"a body in a comment", ".github/workflows/a.yml", workflow("      - run: |\n          # ${{ github.event.issue.body }}\n          true\n"), "ci.github-script-injection", true, "bash"},
	{"after a step that ends", ".github/workflows/a.yml", workflow("      - run: |\n          exit 0\n          echo \"${{ github.event.issue.title }}\"\n"), "ci.github-script-injection", false, "bash"},
	{"github-script", ".github/workflows/a.yml", workflow("      - uses: actions/github-script@v7\n        with:\n          script: |\n            const { data } = await github.rest.issues.get({ issue_number: context.issue.number });\n            await github.rest.issues.createComment({\n              body: \"Thanks for ${{ github.event.issue.title }}\",\n            });\n"), "ci.github-script-injection", true, "node"},
	{"gitlab eval", ".gitlab-ci.yml", "notify:\n  image: alpine:3.20\n  before_script:\n    - apk add curl\n  script:\n    - eval \"echo $CI_MERGE_REQUEST_TITLE\"\n", "ci.gitlab-eval-injection", true, "bash"},
}

func pipelineFinding(t *testing.T, e *env, file, rule string) string {
	t.Helper()
	res, err := scan.Run(context.Background(), scan.Options{Root: e.root, FS: os.DirFS(e.root), Kinds: []scan.Kind{scan.KindCI}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Hits {
		if h.RuleID == rule {
			in := findings.Input{}
			in.Kind, in.RuleID, in.CWE, in.Title = "ci", rule, h.CWE, h.Title
			in.Severity, in.Label = core.SevHigh, core.LabelLikely
			in.Location = core.Location{File: file, StartLine: h.Line}
			return e.add(t, in)
		}
	}
	t.Fatalf("the scan does not find %s", rule)
	return ""
}

// runPipelines checks every case on runner (nil: this computer). always runs
// cases whose program is missing on this computer too.
func runPipelines(t *testing.T, runner sandbox.Runner, always bool) {
	for _, c := range pipelines {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t, map[string]string{c.file: c.text, "README.md": "x\n"})
			t.Setenv("KESTIRO_HOME", t.TempDir())
			if !always {
				needProgram(t, c.needs)
				toolsForOldBash(t)
			}
			id := pipelineFinding(t, e, c.file, c.rule)
			o := e.opts(t, nil) // no model
			if runner != nil {
				o.Sandbox.Runners = []sandbox.Runner{runner}
			}
			res, err := verify.Run(context.Background(), o, id)
			if err != nil {
				t.Fatal(err)
			}
			if !c.ran {
				if res.Outcome != verify.Inconclusive || res.Label != core.LabelLikely || res.Proof != "" || !strings.Contains(res.Reason, "ran here, but no command") {
					t.Fatalf("%+v", res)
				}
				return
			}
			if res.Outcome != verify.Reproduced || res.Label != core.LabelVerified || res.Method != verify.MethodScript || !strings.Contains(res.Reason, "a command inside the text in place of") {
				b, _ := os.ReadFile(filepath.Join(res.Proof, "output.txt"))
				t.Fatalf("%+v\n%s\nthe run printed:\n%s", res, b, e.runner.LastOutput())
			}
			for _, f := range []string{"result.json", "output.txt", "run.sh"} {
				if _, err := os.Stat(filepath.Join(res.Proof, f)); err != nil {
					t.Fatal(err)
				}
			}
			b, _ := os.ReadFile(filepath.Join(res.Proof, "output.txt"))
			ordinary, _, _ := strings.Cut(string(b), "--- text 1")
			if strings.Contains(ordinary, verify.MarkerPrefix) || !strings.Contains(string(b), verify.MarkerPrefix) {
				t.Fatalf("the output does not show the difference:\n%s", b)
			}
		})
	}
}

// TestREQ_DET020_PipelineScriptsAreConfirmedByRunningThem: a finding about a
// stranger's text in a pipeline script is Confirmed when a command in such a
// text ran, without a model. When it did not run, the finding stays Likely.
func TestREQ_DET020_PipelineScriptsAreConfirmedByRunningThem(t *testing.T) {
	runPipelines(t, nil, false)
}

// TestREQ_DET020_PipelineScriptsInARealContainer: the same cases in the images
// and the isolation that people have.
func TestREQ_DET020_PipelineScriptsInARealContainer(t *testing.T) {
	if os.Getenv("KESTIRO_REAL_PIPELINES") == "" {
		t.Skip("set KESTIRO_REAL_PIPELINES=1 to run this with Docker")
	}
	r := sandbox.NewDocker(sandbox.DockerConfig{})
	if err := r.Available(context.Background()); err != nil {
		t.Fatal(err)
	}
	runPipelines(t, r, true)
}

// TestREQ_DET020_OtherSettingsAreNotConfirmed: that a rule matches is not a
// reproduced flaw.
func TestREQ_DET020_OtherSettingsAreNotConfirmed(t *testing.T) {
	const file = ".github/workflows/a.yml"
	e := setup(t, map[string]string{file: "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"})
	res, err := verify.Run(context.Background(), e.opts(t, nil), pipelineFinding(t, e, file, "ci.github-broad-token-permissions"))
	if err != nil || res.Outcome != verify.Inconclusive || res.Label != core.LabelLikely || res.Proof != "" || !strings.Contains(res.Reason, "does not become Confirmed") {
		t.Fatalf("%v %+v", err, res)
	}
	if n := len(e.runner.Runs); n != 0 {
		t.Fatalf("%d runs", n)
	}
	// Once the setting is gone the finding is not reproduced.
	if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(file)), []byte("on: push\npermissions:\n  contents: read\njobs: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err = verify.Run(context.Background(), e.opts(t, nil), res.ID); err != nil || res.Outcome != verify.NotReproduced {
		t.Fatalf("%v %+v", err, res)
	}
}

// TestREQ_DET020_AFlawThatReturnsIsListedAgain: when verify finds that a
// setting is gone, the finding is closed, but nothing is remembered: the same
// setting is listed again when it returns, and also in another file.
func TestREQ_DET020_AFlawThatReturnsIsListedAgain(t *testing.T) {
	const bad, good = "on: push\npermissions: write-all\njobs: {}\n", "on: push\npermissions:\n  contents: read\njobs: {}\n"
	const file, rule = ".github/workflows/a.yml", "ci.github-broad-token-permissions"
	e := setup(t, map[string]string{file: bad})
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status := func(id string) core.FindingStatus {
		t.Helper()
		f, err := e.st.Get(context.Background(), e.project.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		return f.Status
	}
	id := pipelineFinding(t, e, file, rule)
	write(file, good)
	o := e.opts(t, nil)
	o.Actor = "ana"
	res, err := verify.Run(context.Background(), o, id)
	if err != nil || res.Outcome != verify.NotReproduced || res.Status != core.StatusFixed || status(id) != core.StatusFixed {
		t.Fatalf("%v %+v", err, res)
	}
	if pats, err := e.st.Patterns(context.Background(), e.project.ID); err != nil || len(pats) != 0 {
		t.Fatalf("a result of Kestiro was remembered as a decision of a person: %v %+v", err, pats)
	}
	write(file, bad)
	if again := pipelineFinding(t, e, file, rule); again != id || status(id) != core.StatusOpen {
		t.Fatalf("%s is %s after the setting came back as %s", id, status(id), again)
	}
	write(".github/workflows/b.yml", bad)
	if other := pipelineFinding(t, e, ".github/workflows/b.yml", rule); other == id || status(other) != core.StatusOpen {
		t.Fatalf("%s is %s", other, status(other))
	}
}

// TestREQ_DET020_AnotherFlawInTheFileIsAnotherFinding: closing one open port
// closes its finding, although the same rule still matches the other port.
func TestREQ_DET020_AnotherFlawInTheFileIsAnotherFinding(t *testing.T) {
	port := func(name, port, from string) string {
		return "resource \"aws_security_group\" \"" + name + "\" {\n  ingress {\n    from_port   = " + port + "\n    to_port     = " + port +
			"\n    protocol    = \"tcp\"\n    cidr_blocks = [\"" + from + "\"]\n  }\n}\n"
	}
	const rule, world = "config.terraform-open-firewall", "0.0.0.0/0"
	e := setup(t, map[string]string{"main.tf": port("web", "22", world) + port("db", "5432", world)})
	ids := map[string]string{} // title -> finding
	res, err := scan.Run(context.Background(), scan.Options{Root: e.root, FS: os.DirFS(e.root), Kinds: []scan.Kind{scan.KindConfig}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Hits {
		in := findings.Input{}
		in.Kind, in.RuleID, in.CWE, in.Title, in.Severity, in.Label = string(h.Kind), h.RuleID, h.CWE, h.Title, h.Severity, core.LabelLikely
		in.Location = core.Location{File: h.File, StartLine: h.Line, Snippet: h.Snippet}
		if h.RuleID == rule {
			ids[h.Title] = e.add(t, in)
		}
	}
	ssh, db := ids["Firewall open to the whole internet on port 22"], ids["Firewall open to the whole internet on port 5432"]
	if len(ids) != 2 || ssh == "" || db == "" {
		t.Fatalf("%v", ids)
	}
	if err := os.WriteFile(filepath.Join(e.root, "main.tf"), []byte(port("web", "22", "10.0.0.0/8")+port("db", "5432", world)), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := verify.Run(context.Background(), e.opts(t, nil), ssh); err != nil || r.Outcome != verify.NotReproduced || r.Status != core.StatusFixed || !strings.Contains(r.Reason, "still has "+db) {
		t.Fatalf("the closed port: %v %+v", err, r)
	}
	if r, err := verify.Run(context.Background(), e.opts(t, nil), db); err != nil || r.Outcome != verify.Inconclusive || r.Status != core.StatusOpen {
		t.Fatalf("the open port: %v %+v", err, r)
	}
	// A match that belongs to no known finding never closes one.
	if err := os.WriteFile(filepath.Join(e.root, "main.tf"), []byte(port("web", "3389", world)), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := verify.Run(context.Background(), e.opts(t, nil), db); err != nil || r.Outcome != verify.Inconclusive || r.Status != core.StatusOpen {
		t.Fatalf("an unknown port: %v %+v", err, r)
	}
}

// TestREQ_DET020_NotReproducedIsNotRemembered: that a test of a model did not
// show a flaw says nothing about the same code in another file.
func TestREQ_DET020_NotReproducedIsNotRemembered(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": safe})
	in := xss()
	in.Location.Snippet = "return greeting(name)"
	id := e.add(t, in)
	_, model := codeModel(t, false)
	o := e.opts(t, model)
	o.Actor = "ana"
	res, err := verify.Run(context.Background(), o, id)
	if err != nil || res.Outcome != verify.NotReproduced || res.Status != core.StatusNotReproduced {
		t.Fatalf("%v %+v", err, res)
	}
	in.Location.File = "other.go"
	f, err := e.st.Get(context.Background(), e.project.ID, e.add(t, in))
	if err != nil || f.Status != core.StatusOpen {
		t.Fatalf("%v %+v", err, f)
	}
}

// TestREQ_DET020_ScanConfirmsPipelineScriptsWithoutAModel: a scan checks them
// also when no model is connected, and says what waits for one.
func TestREQ_DET020_ScanConfirmsPipelineScriptsWithoutAModel(t *testing.T) {
	needProgram(t, "bash")
	toolsForOldBash(t)
	c := pipelines[0]
	e := setup(t, map[string]string{c.file: c.text, "go.mod": goShop["go.mod"], "greet.go": goShop["greet.go"]})
	t.Setenv("KESTIRO_HOME", t.TempDir())
	code := e.add(t, xss())
	id := pipelineFinding(t, e, c.file, c.rule)
	res, err := verify.RunAuto(context.Background(), e.auto(t, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Confirmed != 1 || len(res.Items) != 1 || res.Items[0].ID != id || res.Stopped != verify.StoppedNoModel || len(res.Left) != 1 || res.Left[0] != code {
		t.Fatalf("%+v\nthe run printed:\n%s", res, e.runner.LastOutput())
	}
}

// TestREQ_DET020_PipelineScriptsRunWithTheProgramsOfMacOS: macOS has no
// program timeout, and a bash that does not ask about missing commands.
func TestREQ_DET020_PipelineScriptsRunWithTheProgramsOfMacOS(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("there is no shell on this computer")
	}
	needProgram(t, "bash")
	dir := t.TempDir()
	shDir := dir
	if runtime.GOOS == "windows" {
		out, err := exec.Command("cygpath", "-u", dir).Output()
		if err != nil {
			t.Skip("the shell of this computer is not the one of Git")
		}
		shDir = strings.TrimSpace(string(out))
	}
	programs := map[string]string{"git": "exit 0"}
	for k, v := range madeUpTools {
		programs[k] = v
	}
	for _, p := range []string{"sh", "bash", "env", "mkdir", "cat", "grep", "base64", "perl"} {
		real, err := exec.Command(sh, "-c", "command -v "+p).Output()
		if err != nil {
			t.Skipf("%s is not on this computer", p)
		}
		programs[p] = "exec '" + strings.TrimSpace(string(real)) + `' "$@"`
	}
	programs["bash"] = "BASH_ENV='" + shDir + "/old' " + programs["bash"]
	writePrograms(t, dir, programs)
	if err := os.WriteFile(filepath.Join(dir, "old"), []byte("unset -f command_not_found_handle\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(c int) (*verify.Result, *env) {
		p := pipelines[c]
		e := setup(t, map[string]string{p.file: p.text, "README.md": "x\n"})
		t.Setenv("KESTIRO_HOME", t.TempDir())
		e.runner.Env["PATH"] = dir
		res, err := verify.Run(context.Background(), e.opts(t, nil), pipelineFinding(t, e, p.file, p.rule))
		if err != nil {
			t.Fatal(err)
		}
		return res, e
	}
	for i, c := range pipelines {
		if c.needs != "bash" {
			continue
		}
		if res, e := check(i); (res.Outcome == verify.Reproduced) != c.ran || !strings.Contains(e.runner.LastOutput(), "--- exit 0") {
			t.Errorf("%s: %+v\nthe run printed:\n%s", c.name, res, e.runner.LastOutput())
		}
	}
	// A script that never started did not "run here".
	if err := os.Remove(filepath.Join(dir, "bash")); err != nil {
		t.Fatal(err)
	}
	if res, e := check(0); res.Outcome != verify.Inconclusive || !strings.Contains(res.Reason, "did not start, because bash is not installed") {
		t.Errorf("without bash: %+v\nthe run printed:\n%s", res, e.runner.LastOutput())
	}
}

// A branch name is only useful to a stranger when Git accepts it.
func TestBranchTextIsAValidBranchName(t *testing.T) {
	root := verifytest.Repo(t, map[string]string{"a": "a"})
	for _, text := range verify.OutsiderTexts(scan.OutsiderScript{Shell: "bash", Text: "${{ github.head_ref }}"}, "0123456789abcdef1") {
		if _, err := safegit.Text(context.Background(), root, "check-ref-format", "--branch", text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}
