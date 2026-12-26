// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// installs is a runner that installs packages in a step of its own, and
// cannot do so when go.mod asks for a version that does not exist.
type installs struct{ *verifytest.LocalRunner }

func (r installs) Prepare(_ context.Context, ps sandbox.PrepareSpec) (*sandbox.Prepared, error) {
	if b, _ := os.ReadFile(filepath.Join(ps.WorkDir, "go.mod")); strings.Contains(string(b), "v9.9.9") {
		return nil, &sandbox.PrepareError{Stage: sandbox.StagePackages, ExitCode: 1, Output: "unknown revision v9.9.9"}
	}
	return &sandbox.Prepared{}, nil
}

// A candidate that asks for packages nobody can install is ruled out. It does
// not end the fix: the next candidate is still tried.
func TestREQ_FIX004_ACandidateWhosePackagesCannotBeInstalled(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	fx.fixer.Reply = func(c verifytest.ModelCall) string {
		m := candRe.FindStringSubmatch(c.User)
		if m == nil || !strings.Contains(c.System, "fix engineer") {
			return fixerReply(c)
		}
		if m[1] == "1" {
			return patch("Use a package that escapes.", map[string]string{"path": "go.mod", "search": goMod, "replace": goMod + "\nrequire example.com/none v9.9.9\n"})
		}
		return patch("Escape the name.", map[string]string{"path": "greet.go", "search": "package shop\n", "replace": "package shop\n\nimport \"html\"\n"},
			map[string]string{"path": "greet.go", "search": `"<p>Hello " + name + "</p>"`, "replace": `"<p>Hello " + html.EscapeString(name) + "</p>"`})
	}
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR, o.Candidates, o.Sandbox.Runners = true, 2, []sandbox.Runner{installs{fx.runner}}
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Candidates[0]
	if !strings.Contains(c.Discarded, "cannot be installed with this change") || !strings.Contains(c.TestLog, "unknown revision") || c.TestsPassed {
		t.Fatalf("%+v", c)
	}
	if res.Outcome != fix.OutcomeReady || res.Candidates[1].Discarded != "" {
		t.Fatalf("%+v %+v", res, res.Candidates[1])
	}
}

// goTest is a regression test whose body is given; "@" is the marker.
func goTest(nonce, body string) string {
	return verifytest.JSON(map[string]any{"path": "greet_regression_test.go", "language": "go",
		"command": []string{"go", "test", "-count=1", "-run", "TestKestiroRegressionXSS", "./"},
		"content": "package shop\n\nimport (\n\t\"os\"\n\t\"strings\"\n\t\"testing\"\n)\n\nvar _ = os.Args\n\nfunc TestKestiroRegressionXSS(t *testing.T) {\n" +
			strings.ReplaceAll(body, "@", "KESTIRO_PROOF:\" + \""+nonce) + "\n}\n"})
}

func patch(summary string, edits ...map[string]string) string {
	return verifytest.JSON(map[string]any{"summary": summary, "edits": edits})
}

// fixWith runs one fix. test is the body of the regression test (nil keeps the
// usual one) and cands are the patches the model writes ("" keeps the usual one).
func fixWith(t *testing.T, files map[string]string, test func(try int) string, cands ...string) (*fixture, *fix.Result) {
	t.Helper()
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	tries := 0
	fx.fixer.Reply = func(c verifytest.ModelCall) string {
		if test != nil && strings.Contains(c.System, "verification engineer") {
			tries++
			return goTest(verifytest.Nonce(c.User), test(tries))
		}
		if m := candRe.FindStringSubmatch(c.User); m != nil && strings.Contains(c.System, "fix engineer") {
			if n := int(m[1][0] - '0'); n <= len(cands) && cands[n-1] != "" {
				return cands[n-1]
			}
		}
		return fixerReply(c)
	}
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR, o.Candidates = true, max(1, len(cands))
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	return fx, res
}

var realFix = []map[string]string{
	{"path": "greet.go", "search": "package shop\n", "replace": "package shop\n\nimport \"html\"\n"},
	{"path": "greet.go", "search": `	return "<p>Hello " + name + "</p>"`, "replace": `	return "<p>Hello " + html.EscapeString(name) + "</p>"`},
}

// skipping is a file that keeps the tests with word in their name from running.
func skipping(word string) map[string]string {
	return map[string]string{"path": "main_test.go", "search": "", "replace": "package shop\n\nimport (\n\t\"flag\"\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {\n\tflag.Parse()\n" +
		"\t_ = flag.Set(\"test.skip\", \"" + word + "\")\n\tos.Exit(m.Run())\n}\n"}
}

// TestREQ_FIX003_ACommandThatRunsNoTestIsNotAPass: the command of the
// regression test ends well with the change, but it ran no test.
func TestREQ_FIX003_ACommandThatRunsNoTestIsNotAPass(t *testing.T) {
	_, res := fixWith(t, shopFiles(), nil, patch("Do not run the test.", skipping("Kestiro")))
	c := res.Candidates[0]
	if res.Outcome != fix.OutcomeNoFix || !c.TestsPassed || c.RegressionPassed == nil || *c.RegressionPassed || c.ProofGone == nil || *c.ProofGone ||
		!strings.Contains(c.Discarded, "ran no test") || c.Review != nil {
		t.Fatalf("%s %+v", res.Outcome, c)
	}
}

// TestREQ_FIX004_ASuiteThatRunsNoTestIsNotAPass: the same for the project's
// own tests.
func TestREQ_FIX004_ASuiteThatRunsNoTestIsNotAPass(t *testing.T) {
	_, res := fixWith(t, shopFiles(), nil, patch("Escape the name.", append([]map[string]string{skipping("Test")}, realFix...)...))
	c := res.Candidates[0]
	if res.Outcome != fix.OutcomeNoFix || c.TestsPassed || !strings.Contains(c.Discarded, "the test command runs no tests with this change") {
		t.Fatalf("%s %+v", res.Outcome, c)
	}
}

// TestREQ_FIX004_AProjectWithoutTests: Kestiro's own test still judges the
// fix, and nothing claims that the project's tests passed.
func TestREQ_FIX004_AProjectWithoutTests(t *testing.T) {
	files := map[string]string{"go.mod": goMod, "greet.go": vulnerable}
	_, res := fixWith(t, files, nil)
	if res.Outcome != fix.OutcomeReady || !res.NoTests || !strings.Contains(strings.Join(res.Notes, "\n"), "ran no tests, so it says nothing about a fix") {
		t.Fatalf("%s %+v %v", res.Outcome, res.Candidates[0], res.Notes)
	}
	if !strings.Contains(res.PRBody, "ran no tests, so it says nothing about this change") || strings.Contains(res.PRBody, "go test -count=1 ./...`) pass") {
		t.Fatalf("pull request text:\n%s", res.PRBody)
	}
	// Without a test for the flaw either, nothing checks the change.
	_, res = fixWith(t, files, func(int) string { return `	t.Log("nothing to see")` })
	if c := res.Candidates[0]; res.Outcome != fix.OutcomeNoFix || !strings.Contains(c.Discarded, "nothing could check this change") {
		t.Fatalf("%s %+v", res.Outcome, c)
	}
}

// TestREQ_FIX009_SettingsWithoutAnyTests: a project that has only settings
// files is repaired too. Kestiro's own check judges the change, and nothing
// says that tests passed.
func TestREQ_FIX009_SettingsWithoutAnyTests(t *testing.T) {
	// The other open port has a finding of its own.
	const second = "resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port   = 3389\n    to_port     = 3389\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"
	files := map[string]string{"main.tf": "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n" + second}
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	edit := func(port, to string) map[string]string {
		s := "    to_port     = " + port + "\n    cidr_blocks = "
		return map[string]string{"path": "main.tf", "search": s + "[\"0.0.0.0/0\"]", "replace": s + to}
	}
	open, broken, other := edit("22", "[\"10.0.0.0/8\"]"), edit("22", "[\"10.0.0.0/8\"]\n  }"), edit("3389", "[\"10.0.0.0/8\"]")
	fx.fixer.Reply = func(c verifytest.ModelCall) string {
		if m := candRe.FindStringSubmatch(c.User); m != nil && strings.Contains(c.System, "fix engineer") {
			return patch("Change "+m[1], map[string]map[string]string{"1": other, "2": broken, "3": open}[m[1]])
		}
		return verifytest.JSON(map[string]any{"root_cause": "Anyone can reach the port.", "exploit": "Password guessing.", "approach": "Allow only your own network."})
	}
	sc, err := scan.Run(context.Background(), scan.Options{Root: fx.root, FS: os.DirFS(fx.root), Kinds: []scan.Kind{scan.KindConfig}, Offline: true})
	if err != nil || len(sc.Hits) != 2 || sc.Hits[0].Line > 6 {
		t.Fatalf("the scan does not find the open ports: %v %+v", err, sc)
	}
	hit := sc.Hits[0]
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "config", hit.RuleID, hit.Title, core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: hit.File, StartLine: hit.Line}
	id := fx.add(t, in)
	o := fx.options(t)
	o.NoPR, o.Candidates, o.TestCmd = true, 3, ""
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.Outcome != fix.OutcomeReady || res.Winner != 3 || !res.NoTests || res.TestCmd != "" {
		t.Fatalf("%v %+v", err, res)
	}
	if a, b := res.Candidates[0], res.Candidates[1]; a.Discarded != "the flaw is still there" || !strings.HasPrefix(b.Discarded, "changed files are invalid") {
		t.Fatalf("%q %q", a.Discarded, b.Discarded)
	}
	if len(fx.runner.Commands()) != 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "has no tests that Kestiro knows") || !strings.Contains(res.PRBody, "This project has no tests, so no test says anything about this change.") ||
		strings.Contains(res.PRBody, ") pass") {
		t.Fatalf("%v\n%v\n%s", fx.runner.Commands(), res.Notes, res.PRBody)
	}
	// A flaw in code needs a way to run it.
	if _, err := fix.Run(context.Background(), o, fx.add(t, xss())); err == nil || !strings.Contains(err.Error(), "no test command is known") {
		t.Fatalf("%v", err)
	}
}

// TestREQ_FIX003_TheTestGoesThroughTheCode: a test that only reads the source
// text is written again, and a change that the test never runs is not a fix.
func TestREQ_FIX003_TheTestGoesThroughTheCode(t *testing.T) {
	const reads = `	b, _ := os.ReadFile("greet.go")
	if !strings.Contains(string(b), "EscapeString") {
		t.Fatal("@")
	}`
	const runs = `	if strings.Contains(Greeting("<script>x</script>"), "<script>") {
		t.Fatal("@")
	}`
	fx, res := fixWith(t, shopFiles(), func(try int) string {
		if try == 1 {
			return reads
		}
		return runs
	})
	if res.Outcome != fix.OutcomeReady || res.Regression.GoesThrough != "line 5 of greet.go" || !strings.Contains(res.PRBody, "It goes through line 5 of greet.go of the old code.") {
		t.Fatalf("%s %+v\n%s", res.Outcome, res.Regression, res.PRBody)
	}
	told := false
	for _, c := range fx.fixer.Calls() {
		told = told || strings.Contains(c.User, "never gets to line 5 of greet.go, so it shows something else")
	}
	if !told {
		t.Fatal("the model was not told why its first test was refused")
	}

	files := shopFiles()
	files["other.go"] = "package shop\n\nfunc Other(s string) string {\n\treturn s\n}\n"
	const both = `	b, _ := os.ReadFile("other.go")
	if strings.Contains(Greeting("<script>x</script>"), "<script>") && !strings.Contains(string(b), "EscapeString") {
		t.Fatal("@")
	}`
	_, res = fixWith(t, files, func(int) string { return both }, patch("Escape the wrong text.",
		map[string]string{"path": "other.go", "search": "package shop\n", "replace": "package shop\n\nimport \"html\"\n"},
		map[string]string{"path": "other.go", "search": "\treturn s\n", "replace": "\treturn html.EscapeString(s)\n"}))
	if c := res.Candidates[0]; res.Outcome != fix.OutcomeNoFix || c.ProofGone == nil || *c.ProofGone || !strings.Contains(c.Discarded, "the regression test does not go through the change") {
		t.Fatalf("%s %+v", res.Outcome, c)
	}
}

// TestREQ_INT009_AStoppedFixContinues: a fix that is stopped at any paid step
// continues there. No model answer is asked for twice.
func TestREQ_INT009_AStoppedFixContinues(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR, o.Candidates = true, 2
	var stop context.CancelFunc
	at := ""
	asked := map[string]int{}
	name := func(c verifytest.ModelCall) string {
		switch {
		case strings.Contains(c.System, "Explain the root cause"):
			return "root cause"
		case strings.Contains(c.System, "verification engineer"):
			return "test"
		case strings.Contains(c.System, "independent reviewer"):
			return "review"
		}
		return "patch " + candRe.FindStringSubmatch(c.User)[1]
	}
	reply := func(answer func(verifytest.ModelCall) string) func(verifytest.ModelCall) string {
		return func(c verifytest.ModelCall) string {
			n := name(c)
			if n == at {
				at = ""
				stop() // before the answer is there: this one is asked for again
				return "too late"
			}
			asked[n]++
			return answer(c)
		}
	}
	fx.fixer.Reply, fx.checker.Reply = reply(fixerReply), reply(reviewerReply)
	refs := func() string {
		out, _ := exec.Command("git", "-C", fx.root, "for-each-ref", "refs/kestiro").Output()
		return string(out)
	}
	for _, step := range []string{"test", "patch 1", "patch 2", "review"} {
		ctx, cancel := context.WithCancel(context.Background())
		stop, at = cancel, step
		if _, err := fix.Run(ctx, o, id); !errors.Is(err, context.Canceled) {
			t.Fatalf("stopped at the %s: %v", step, err)
		}
		if left, err := checkpoint.Unfinished(context.Background(), fx.db, fx.project.ID, "fix"); err != nil || len(left) != 1 {
			t.Fatalf("saved work: %v %+v", err, left)
		}
	}
	runs := len(fx.runner.Commands())
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.Outcome != fix.OutcomeReady || res.Winner != 1 || !res.Resumed || res.Candidates[1].TestsPassed || res.Candidates[0].Diff == "" {
		t.Fatalf("%v %+v", err, res)
	}
	for _, n := range []string{"root cause", "test", "patch 1", "patch 2", "review"} {
		if asked[n] != 1 {
			t.Errorf("%s was answered %d times", n, asked[n])
		}
	}
	if again := len(fx.runner.Commands()) - runs; again != 0 {
		t.Errorf("%d builds and tests ran a second time", again)
	}
	if left, _ := checkpoint.Unfinished(context.Background(), fx.db, fx.project.ID, "fix"); len(left) != 0 || refs() != "" {
		t.Fatalf("left behind: %+v %s", left, refs())
	}
	if out, err := exec.Command("git", "-C", fx.root, "show", res.Branch+":greet.go").Output(); err != nil || !strings.Contains(string(out), "html.EscapeString") {
		t.Fatalf("the branch: %v %s", err, out)
	}

	// Another commit is another input: nothing is used again.
	at = "patch 1"
	ctx, cancel := context.WithCancel(context.Background())
	stop = cancel
	_, _ = fix.Run(ctx, o, id)
	if out, err := exec.Command("git", "-C", fx.root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--allow-empty", "-qm", "next").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	before := asked["root cause"]
	if res, err = fix.Run(context.Background(), o, id); err != nil || res.Resumed || asked["root cause"] != before+1 {
		t.Fatalf("%v %+v", err, res)
	}
}
