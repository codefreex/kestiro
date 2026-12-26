// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/github/githubtest"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const goMod = "module example.com/shop\n\ngo 1.22\n"

const vulnerable = `package shop

// Greeting renders a greeting as HTML.
func Greeting(name string) string {
	return "<p>Hello " + name + "</p>"
}
`

const existingTest = `package shop

import (
	"strings"
	"testing"
)

func TestGreetingHasName(t *testing.T) {
	if !strings.Contains(Greeting("Bob"), "Bob") {
		t.Fatal("name missing")
	}
}
`

func regressionTest(nonce string) string {
	return verifytest.JSON(map[string]any{"path": "greet_regression_test.go", "language": "go",
		"command": []string{"go", "test", "-count=1", "-run", "TestKestiroRegressionXSS", "./"},
		"content": `package shop

import (
	"strings"
	"testing"
)

func TestKestiroRegressionXSS(t *testing.T) {
	if strings.Contains(Greeting("<script>x</script>"), "<script>") {
		t.Fatal("unescaped HTML: " + "KESTIRO_PROOF:" + "` + nonce + `")
	}
}
`})
}

var candRe = regexp.MustCompile(`This is candidate (\d+) of`)

// fixerReply plays the fixing model: candidate 1 is right, 2 breaks the
// existing test, 3 does not apply.
func fixerReply(c verifytest.ModelCall) string {
	switch {
	case strings.Contains(c.System, "Explain the root cause"):
		return verifytest.JSON(map[string]any{"root_cause": "Greeting puts the name into HTML without escaping it.",
			"exploit": "A name containing a script tag runs in the visitor's browser.", "approach": "Escape the name with html.EscapeString.", "files": []string{"greet.go"}})
	case strings.Contains(c.System, "verification engineer"):
		return regressionTest(verifytest.Nonce(c.User))
	case strings.Contains(c.System, "fix engineer"):
		m := candRe.FindStringSubmatch(c.User)
		n := "1"
		if m != nil {
			n = m[1]
		}
		switch n {
		case "1":
			return "```json\n" + verifytest.JSON(map[string]any{"summary": "Escape the name with html.EscapeString before building the HTML.",
				"edits": []map[string]string{
					{"path": "greet.go", "search": "package shop\n", "replace": "package shop\n\nimport \"html\"\n"},
					{"path": "greet.go", "search": `	return "<p>Hello " + name + "</p>"`, "replace": `	return "<p>Hello " + html.EscapeString(name) + "</p>"`},
				}}) + "\n```"
		case "2":
			return verifytest.JSON(map[string]any{"summary": "Return an empty string.",
				"edits": []map[string]string{{"path": "greet.go", "search": `	return "<p>Hello " + name + "</p>"`, "replace": `	return ""`}}})
		default:
			return verifytest.JSON(map[string]any{"summary": "Edit a line that is not there.",
				"edits": []map[string]string{{"path": "greet.go", "search": "this text is not in the file", "replace": "x"}}})
		}
	}
	return "unexpected prompt"
}

func reviewerReply(c verifytest.ModelCall) string {
	if !strings.Contains(c.System, "independent reviewer") {
		return "the reviewer was asked to do something else"
	}
	return verifytest.JSON(map[string]any{"score": 0.91, "verdict": "approve", "correctness": "ok", "security": "escapes all input", "notes": "Looks right."})
}

type fixture struct {
	root    string
	head    string
	st      *findings.Store
	db      *store.DB
	project *findings.Project
	signer  *evidence.Signer
	runner  *verifytest.LocalRunner
	fixer   *verifytest.Model
	checker *verifytest.Model
	models  *router.Router
	gh      *githubtest.Server
}

func newFixture(t *testing.T, files map[string]string, fixerModel, checkerModel string) *fixture {
	t.Helper()
	fx := &fixture{root: verifytest.Repo(t, files)}
	if out, err := exec.Command("git", "-C", fx.root, "remote", "add", "origin", "https://github.com/acme/shop.git").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	fx.head = verifytest.Head(t, fx.root)
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	fx.db = db
	fx.signer, _ = evidence.NewSigner()
	fx.st = findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{fx.signer.Pub}})
	fx.project, _ = fx.st.EnsureProject(context.Background(), fx.root, "shop")
	fx.runner = verifytest.NewLocalRunner(t)
	fx.fixer = verifytest.NewModel(t, fixerReply)
	fx.checker = verifytest.NewModel(t, reviewerReply)
	fx.models = verifytest.Router(t, fx.fixer, fixerModel, fx.checker, checkerModel)
	fx.gh = githubtest.New("acme", "shop", "main", "tok")
	t.Cleanup(fx.gh.Close)
	fx.gh.AddCommit(fx.head, "main", files)
	return fx
}

func (fx *fixture) add(t *testing.T, in findings.Input) string {
	t.Helper()
	res, err := fx.st.Ingest(context.Background(), fx.project.ID, "", []findings.Input{in}, findings.IngestOptions{Import: in.Source != ""})
	if err != nil || res.IDs[0] == "" {
		t.Fatalf("ingest %v %+v", err, res)
	}
	return res.IDs[0]
}

func (fx *fixture) options(t *testing.T) fix.Options {
	return fix.Options{Store: fx.st, ProjectID: fx.project.ID, Root: fx.root, Models: fx.models, Candidates: 3,
		TestCmd: "go test -count=1 ./...", Sandbox: &verify.Sandbox{Runners: []sandbox.Runner{fx.runner}, DB: fx.db},
		Draft: true, Host: gitHub(t, fx.gh.URL, nil), Signer: fx.signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir(), Offline: true}
}

// gitHub opens acme/shop on a server that speaks the GitHub API.
func gitHub(t *testing.T, base string, hc *http.Client) codehost.Host {
	t.Helper()
	h, err := codehost.New(codehost.GitHub, base, "tok", "acme/shop", hc)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func xss() findings.Input {
	in := findings.Input{}
	in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/xss-concat", "CWE-79", "User input placed in HTML without escaping"
	in.Severity, in.Label = core.SevHigh, core.LabelLikely
	in.Description = "The name parameter is concatenated into HTML."
	in.Location = core.Location{File: "greet.go", StartLine: 5}
	return in
}

func shopFiles() map[string]string {
	return map[string]string{"go.mod": goMod, "greet.go": vulnerable, "greet_test.go": existingTest}
}

// TestREQ_FIX002_EndToEndDraftPR covers FIX-001 to FIX-006, FIX-008 and
// FIX-015 in one run against a fake model server, a temp Git repository
// and a fake GitHub: three candidates are generated, the broken ones are
// discarded, the good one wins, a failing test is committed before the
// fix, a reviewer from a different family approves it and a draft pull
// request with the four explanation sections is opened on a new branch.
func TestREQ_FIX002_EndToEndDraftPR(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	res, err := fix.Run(context.Background(), fx.options(t), id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != fix.OutcomeReady || res.Winner != 1 {
		t.Fatalf("outcome %s winner %d notes %v cands %+v", res.Outcome, res.Winner, res.Notes, res.Candidates)
	}
	// FIX-001: a root cause is named.
	if res.RootCause == nil || !strings.Contains(res.RootCause.Cause, "without escaping") {
		t.Errorf("root cause %+v", res.RootCause)
	}
	// FIX-002 / FIX-004: three candidates; broken ones discarded.
	if len(res.Candidates) != 3 {
		t.Fatalf("%d candidates", len(res.Candidates))
	}
	byN := map[int]*fix.Candidate{}
	for _, c := range res.Candidates {
		byN[c.N] = c
	}
	if !byN[1].TestsPassed || byN[1].Discarded != "" {
		t.Errorf("candidate 1: %+v", byN[1])
	}
	if byN[2].TestsPassed || !strings.Contains(byN[2].Discarded, "tests fail") {
		t.Errorf("candidate 2 should break the tests: %+v", byN[2])
	}
	if !strings.Contains(byN[3].Discarded, "did not apply") {
		t.Errorf("candidate 3 should not apply: %+v", byN[3])
	}
	// FIX-003: the regression test failed before and passes after.
	if res.Regression == nil || !res.Regression.FailedBefore || byN[1].RegressionPassed == nil || !*byN[1].RegressionPassed {
		t.Fatalf("regression %+v / %+v", res.Regression, byN[1])
	}
	// FIX-005: different families, and only the reviewer server saw reviews.
	if res.FixerFamily == res.VerifierFamily || res.FixerFamily != "anthropic" || res.VerifierFamily != "openai" {
		t.Errorf("families %s / %s", res.FixerFamily, res.VerifierFamily)
	}
	for _, c := range fx.checker.Calls() {
		if !strings.Contains(c.System, "independent reviewer") {
			t.Errorf("reviewer got a non-review call")
		}
	}
	for _, c := range fx.fixer.Calls() {
		if strings.Contains(c.System, "independent reviewer") {
			t.Errorf("the fixing model reviewed its own patch")
		}
	}
	if byN[1].Review == nil || byN[1].Review.Score != 0.91 {
		t.Errorf("review %+v", byN[1].Review)
	}
	// FIX-008: a new branch locally and on GitHub; default branch untouched.
	if res.Branch != "kestiro/fix-"+id {
		t.Errorf("branch %s", res.Branch)
	}
	if out, err := exec.Command("git", "-C", fx.root, "rev-parse", "refs/heads/"+res.Branch).Output(); err != nil || strings.TrimSpace(string(out)) != res.Commit {
		t.Errorf("local branch: %v %s", err, out)
	}
	if verifytest.Head(t, fx.root) != fx.head {
		t.Error("the checked-out branch moved")
	}
	if sha, _ := fx.gh.Ref("main"); sha != fx.head {
		t.Error("main moved on GitHub")
	}
	remoteHead, ok := fx.gh.Ref(res.Branch)
	if !ok {
		t.Fatal("branch not on GitHub")
	}
	// Test first: the parent commit holds the test and the old code.
	parents, msg := fx.gh.Parents(remoteHead)
	if !strings.HasPrefix(msg, "Fix "+id) || len(parents) != 1 {
		t.Fatalf("head commit %q %v", msg, parents)
	}
	testOnly := fx.gh.Files(parents[0])
	if testOnly["greet.go"] != vulnerable || testOnly["greet_regression_test.go"] == "" {
		t.Errorf("first commit should add only the failing test")
	}
	if !strings.Contains(fx.gh.Files(remoteHead)["greet.go"], "html.EscapeString(name)") {
		t.Error("fix not published")
	}
	pulls := fx.gh.Pulls()
	if len(pulls) != 1 || !pulls[0].Draft || pulls[0].Base != "main" || pulls[0].Head != res.Branch {
		t.Fatalf("pulls %+v", pulls)
	}
	if !strings.HasPrefix(pulls[0].Title, "[Kestiro] Fix "+id) {
		t.Errorf("title %q", pulls[0].Title)
	}
	// FIX-015: four sections and the footer.
	for _, s := range fix.PRSections {
		if !strings.Contains(pulls[0].Body, s) {
			t.Errorf("body lacks %q", s)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(pulls[0].Body), "Found and fixed by Kestiro") {
		t.Error("footer missing")
	}
	for _, banned := range []string{"DSSE", "in-toto", "predicate", "EP-", "L2", "autonomy"} {
		if strings.Contains(pulls[0].Body, banned) {
			t.Errorf("internal word %q in PR body", banned)
		}
	}
	// Evidence is signed; the finding is being fixed.
	if rep := evidence.Verify(res.Proof, []ed25519.PublicKey{fx.signer.Pub}); rep.Result != evidence.Valid {
		t.Errorf("evidence: %v", rep.Reasons)
	}
	f, _ := fx.st.Get(context.Background(), fx.project.ID, id)
	if f.Status != core.StatusFixing {
		t.Errorf("status %s", f.Status)
	}
	// Every candidate ran in the sandbox, never on the host directly.
	if len(fx.runner.Commands()) < 5 {
		t.Errorf("only %d sandbox runs", len(fx.runner.Commands()))
	}
}

// TestREQ_FIX008_RefusesDefaultAndProtectedBranch: asking for the default
// branch or a protected one is refused with exit 3 before any model call
// or change.
func TestREQ_FIX008_RefusesDefaultAndProtectedBranch(t *testing.T) {
	cases := []struct {
		name      string
		branch    string
		protected []string
		ghProtect string
		noPR      bool
	}{
		{"default branch", "main", nil, "", false},
		{"default branch, local only", "main", nil, "", true},
		{"built-in protected name", "release/1.0", nil, "", true},
		{"project protected pattern", "deploy/prod", []string{"deploy/*"}, "", true},
		{"protected on GitHub", "kestiro/fix-guarded", nil, "kestiro/fix-guarded", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
			if tc.ghProtect != "" {
				fx.gh.Protect(tc.ghProtect, fx.head)
			}
			id := fx.add(t, xss())
			o := fx.options(t)
			o.Branch, o.ProtectedBranches, o.NoPR = tc.branch, tc.protected, tc.noPR
			_, err := fix.Run(context.Background(), o, id)
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("want exit 3, got %d: %v", core.CodeOf(err), err)
			}
			if n := len(fx.fixer.Calls()) + len(fx.checker.Calls()); n != 0 {
				t.Errorf("%d model calls before refusing", n)
			}
			if len(fx.gh.Pulls()) != 0 {
				t.Error("a pull request was opened")
			}
		})
	}
}

// TestREQ_FIX005_SameFamilyRefused: a reviewer from the fixer's family is
// refused (exit 3) even when served by a different provider.
func TestREQ_FIX005_SameFamilyRefused(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "claude-checker")
	id := fx.add(t, xss())
	_, err := fix.Run(context.Background(), fx.options(t), id)
	if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "different model family") {
		t.Fatalf("got %v", err)
	}
}

// TestREQ_FIX014_ImportedFindingFixed: a finding imported from another
// scanner (Semgrep) is fixed like Kestiro's own.
func TestREQ_FIX014_ImportedFindingFixed(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	in := xss()
	in.Source, in.RuleID, in.Label = "Semgrep", "go.lang.security.xss", core.LabelLead
	id := fx.add(t, in)
	o := fx.options(t)
	o.NoPR, o.Candidates = true, 1
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.Outcome != fix.OutcomeReady {
		t.Fatalf("%v %+v", err, res)
	}
	if res.PR != nil || len(fx.gh.Requests()) != 0 {
		t.Error("--no-pr must not talk to GitHub")
	}
	if _, err := exec.Command("git", "-C", fx.root, "rev-parse", "refs/heads/kestiro/fix-"+id).Output(); err != nil {
		t.Error("local branch missing")
	}
}

func TestRedBaselineRefused(t *testing.T) {
	files := shopFiles()
	files["greet_test.go"] = strings.Replace(existingTest, `"Bob")`, `"Bob") + "x"[:0]`, 1)
	files["broken_test.go"] = "package shop\n\nimport \"testing\"\n\nfunc TestAlwaysFails(t *testing.T) { t.Fatal(\"red\") }\n"
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR = true
	_, err := fix.Run(context.Background(), o, id)
	if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "already fail") {
		t.Fatalf("got %v", err)
	}
}

func TestNoSandboxRefused(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR = true
	o.Sandbox.Runners = []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})}
	_, err := fix.Run(context.Background(), o, id)
	if core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("got %v", err)
	}
}

// TestREQ_FIX007_DependencyUpgradeEndToEnd: a vulnerable dependency is fixed
// by a version upgrade candidate that passes the project's tests.
func TestREQ_FIX007_DependencyUpgradeEndToEnd(t *testing.T) {
	files := map[string]string{
		"go.mod":       "module example.com/shop\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n",
		"main.go":      "package shop\n\nimport \"example.com/lib\"\n\nfunc Use() string { return lib.Name() }\n",
		"main_test.go": "package shop\n\nimport \"testing\"\n\nfunc TestUse(t *testing.T) { if Use() == \"\" { t.Fatal(\"empty\") } }\n",
	}
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-xxxx-yyyy-zzzz", "example.com/lib 1.0.0: path traversal", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "go.mod", StartLine: 5, Snippet: "example.com/lib@1.0.0"}
	in.Remediation = "Upgrade example.com/lib to 1.2.0 or later, then regenerate go.mod."
	id := fx.add(t, in)
	// A local module proxy serves both versions, so the sandboxed tests can
	// resolve the dependency without the internet.
	fx.runner.Env["GOPROXY"] = goProxy(t, "example.com/lib", "v1.0.0", "v1.2.0")
	fx.runner.Env["GOFLAGS"] = "-mod=mod -modcacherw"
	o := fx.options(t)
	o.NoPR, o.Candidates = true, 1
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != fix.OutcomeReady || res.Candidates[0].Source != "upgrade" {
		t.Fatalf("%+v %+v", res, res.Candidates[0])
	}
	c := res.Candidates[0]
	if c.ProofGone == nil || !*c.ProofGone || c.Breaking {
		t.Fatalf("candidate %+v", c)
	}
	out, _ := exec.Command("git", "-C", fx.root, "show", res.Commit+":go.mod").Output()
	if !strings.Contains(string(out), "example.com/lib v1.2.0") {
		t.Fatalf("go.mod on branch:\n%s", out)
	}
}

// noModels is a person who connected no model, or only one.
type noModels struct {
	fix.Models
	review bool
}

func (m noModels) Chain(task, override string) ([]router.ModelRef, error) {
	if m.review && task == "verify" {
		return m.Models.Chain(task, override)
	}
	return nil, core.Usage("no model is set")
}

// TestREQ_TI006_AnUpgradeNeedsNoWritingModel: Kestiro works out a safe version
// by itself. With one model the change is still reviewed; with none it is
// tested and labelled, and nothing else is fixed that way.
func TestREQ_TI006_AnUpgradeNeedsNoWritingModel(t *testing.T) {
	files := map[string]string{
		"go.mod":       "module example.com/shop\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n",
		"main.go":      "package shop\n\nimport \"example.com/lib\"\n\nfunc Use() string { return lib.Name() }\n",
		"main_test.go": "package shop\n\nimport \"testing\"\n\nfunc TestUse(t *testing.T) { if Use() == \"\" { t.Fatal(\"empty\") } }\n",
	}
	for _, reviewed := range []bool{false, true} {
		fx := newFixture(t, files, "claude-fixer", "gpt-checker")
		in := findings.Input{}
		in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-xxxx-yyyy-zzzz", "example.com/lib 1.0.0: path traversal", core.SevHigh, core.LabelLikely
		in.Location = core.Location{File: "go.mod", StartLine: 5, Snippet: "example.com/lib@1.0.0"}
		in.Remediation = "Upgrade example.com/lib to 1.2.0 or later, then regenerate go.mod."
		id := fx.add(t, in)
		fx.runner.Env["GOPROXY"] = goProxy(t, "example.com/lib", "v1.0.0", "v1.2.0")
		fx.runner.Env["GOFLAGS"] = "-mod=mod -modcacherw"
		o := fx.options(t)
		o.NoPR, o.Candidates, o.Models = true, 3, noModels{o.Models, reviewed}
		res, err := fix.Run(context.Background(), o, id)
		if err != nil {
			t.Fatal(err)
		}
		c := res.Candidates[0]
		if res.Outcome != fix.OutcomeReady || len(res.Candidates) != 1 || c.Tests == nil || c.Tests.Passed != 1 || c.Unreviewed == reviewed || (c.Review != nil) != reviewed || res.Fixer != "" || (res.Verifier != "") != reviewed {
			t.Fatalf("reviewed %v: %+v %+v", reviewed, res, c)
		}
		if strings.Contains(res.PRBody, "No model is connected") == reviewed || strings.Contains(res.PRBody, "A model (checklab:gpt-checker) reviewed the change") != reviewed {
			t.Errorf("reviewed %v: %s", reviewed, res.PRBody)
		}
		if len(fx.fixer.Calls()) != 0 {
			t.Error("a model wrote something")
		}
		code := findings.Input{}
		code.Kind, code.RuleID, code.Title, code.Severity, code.Label = "code", "x", "A code flaw", core.SevHigh, core.LabelLikely
		code.Location = core.Location{File: "main.go", StartLine: 5}
		if _, err := fix.Run(context.Background(), o, fx.add(t, code)); err == nil || !strings.Contains(err.Error(), "no model is set") {
			t.Errorf("a code flaw without a model: %v", err)
		}
	}
}

// TestREQ_FIX009_SettingsRepair: a settings finding is fixed when Kestiro's
// rule no longer matches and the YAML still parses.
func TestREQ_FIX009_SettingsRepair(t *testing.T) {
	compose := "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n"
	files := map[string]string{"go.mod": goMod, "doc.go": "package shop\n", "docker-compose.yml": compose}
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	fx.fixer.Reply = func(c verifytest.ModelCall) string {
		if strings.Contains(c.System, "fix engineer") {
			return verifytest.JSON(map[string]any{"summary": "Stop running the web container in privileged mode.",
				"edits": []map[string]string{{"path": "docker-compose.yml", "search": "    privileged: true\n", "replace": "    privileged: false\n"}}})
		}
		return verifytest.JSON(map[string]any{"root_cause": "The container runs privileged.", "exploit": "Escape to the host.", "approach": "Turn it off."})
	}
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "config", "config.compose-privileged", "Container runs in privileged mode", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "docker-compose.yml", StartLine: 4}
	id := fx.add(t, in)
	f, _ := fx.st.Get(context.Background(), fx.project.ID, id)
	if still, err := verify.RuleStillMatches(context.Background(), fx.root, f); err != nil || !still {
		t.Fatalf("the rule should match the seeded file: %v %v", still, err)
	}
	o := fx.options(t)
	o.NoPR, o.Candidates, o.TestCmd = true, 1, "go vet ./..."
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.Outcome != fix.OutcomeReady {
		t.Fatalf("%v %+v %+v", err, res, res.Candidates)
	}
	c := res.Candidates[0]
	if c.ProofGone == nil || !*c.ProofGone || c.Valid == nil || !*c.Valid {
		t.Fatalf("candidate %+v", c)
	}
}

// TestREQ_FIX006_RankingDeterministic: the same candidates always rank the
// same way, whatever order they arrive in.
func TestREQ_FIX006_RankingDeterministic(t *testing.T) {
	yes, no := true, false
	mk := func() []*fix.Candidate {
		return []*fix.Candidate{
			{N: 1, TestsPassed: true, ProofGone: &yes, Added: 10, Review: &fix.Review{Score: 0.9, Verdict: "approve"}, StyleScore: 1},
			{N: 2, TestsPassed: true, ProofGone: &yes, Added: 4, Review: &fix.Review{Score: 0.7, Verdict: "approve"}, StyleScore: 1},
			{N: 3, TestsPassed: true, ProofGone: &yes, Added: 4, Review: &fix.Review{Score: 0.8, Verdict: "approve"}, StyleScore: 0.5},
			{N: 4, TestsPassed: false, Added: 1, Discarded: "tests fail"},
			{N: 5, TestsPassed: true, ProofGone: &no, Added: 1, Review: &fix.Review{Score: 1, Verdict: "approve"}},
			{N: 6, TestsPassed: true, Added: 4, Review: &fix.Review{Score: 0.8, Verdict: "approve"}, StyleScore: 0.9},
		}
	}
	want := []int{3, 2, 1, 6, 5, 4}
	orders := [][]int{{0, 1, 2, 3, 4, 5}, {5, 4, 3, 2, 1, 0}, {2, 0, 5, 1, 4, 3}}
	for _, ord := range orders {
		base := mk()
		in := make([]*fix.Candidate, len(base))
		for i, j := range ord {
			in[i] = base[j]
		}
		var got []int
		for _, c := range fix.Rank(in) {
			got = append(got, c.N)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("order %v ranked %v, want %v", ord, got, want)
		}
	}
}

func TestApplyEdits(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		edits   []fix.Edit
		want    string
		wantErr string
	}{
		{"simple", "a\nb\nc\n", []fix.Edit{{Path: "f.txt", Search: "b\n", Replace: "B\n"}}, "a\nB\nc\n", ""},
		{"crlf file", "a\r\nb\r\nc\r\n", []fix.Edit{{Path: "f.txt", Search: "a\nb\n", Replace: "x\ny\n"}}, "x\r\ny\r\nc\r\n", ""},
		{"trailing spaces", "a  \nb\n", []fix.Edit{{Path: "f.txt", Search: "a\nb", Replace: "z"}}, "z\n", ""},
		{"ambiguous", "x\nx\n", []fix.Edit{{Path: "f.txt", Search: "x", Replace: "y"}}, "", "occurs 2 times"},
		{"missing", "a\n", []fix.Edit{{Path: "f.txt", Search: "q", Replace: "y"}}, "", "not found"},
		{"escape", "a\n", []fix.Edit{{Path: "../f.txt", Search: "a", Replace: "y"}}, "", "not a clean path"},
		{"git dir", "a\n", []fix.Edit{{Path: ".git/config", Search: "", Replace: "y"}}, "", "never changes"},
		{"test file", "a\n", []fix.Edit{{Path: "t_test.go", Search: "", Replace: "y"}}, "", "regression test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "f.txt"), []byte(tc.file), 0o600)
			_, err := fix.ApplyEdits(dir, tc.edits, []string{"t_test.go"})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "f.txt"))
			if string(b) != tc.want {
				t.Fatalf("got %q want %q", b, tc.want)
			}
		})
	}
}

func TestFamily(t *testing.T) {
	cases := []struct {
		ref  router.ModelRef
		kind string
		want string
	}{
		{router.ModelRef{Provider: "anthropic", Model: "claude-sonnet-5-5"}, "anthropic", "anthropic"},
		{router.ModelRef{Provider: "openrouter", Model: "anthropic/claude-opus"}, "openai-compatible", "anthropic"},
		{router.ModelRef{Provider: "openai", Model: "gpt-6-luna"}, "openai", "openai"},
		{router.ModelRef{Provider: "ollama", Model: "qwen3-coder:30b"}, "openai-compatible", "qwen"},
		{router.ModelRef{Provider: "google", Model: "gemini-3-pro"}, "gemini", "google"},
		{router.ModelRef{Provider: "mybox", Model: "house-model"}, "openai-compatible", "provider mybox"},
		{router.ModelRef{Provider: "azure", Model: "my-deployment"}, "openai", "openai"},
	}
	for _, c := range cases {
		if got := fix.Family(c.ref, c.kind); got != c.want {
			t.Errorf("%v: %s, want %s", c.ref, got, c.want)
		}
	}
}

func TestPlanUpgrade(t *testing.T) {
	cases := []struct {
		name, file, manifest, content string
		snippet, remediation          string
		wantEdit                      string
		breaking                      bool
	}{
		{"npm direct", "package-lock.json", "package.json", `{"name":"x","dependencies":{"lodash":"^4.17.15"}}`,
			"lodash@4.17.15", "Upgrade lodash to 4.17.21 or later", `"lodash":"^4.17.21"`, false},
		{"npm transitive", "package-lock.json", "package.json", "{\n  \"name\": \"x\"\n}",
			"minimist@1.2.5", "Upgrade minimist to 1.2.6 or later", `"overrides": {`, false},
		{"python pin", "requirements.txt", "requirements.txt", "flask==1.1.4\nrequests==2.0.0\n",
			"requests@2.0.0", "Upgrade requests to 2.31.0 or later", "requests==2.31.0", false},
		{"go major", "go.mod", "go.mod", "module m\n\ngo 1.22\n\nrequire example.com/x v1.4.0\n",
			"example.com/x@1.4.0", "Upgrade example.com/x to 2.0.1 or later", "example.com/x v2.0.1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, tc.manifest), []byte(tc.content), 0o600)
			if tc.file == "package-lock.json" {
				name, ver, _ := strings.Cut(tc.snippet, "@")
				lock := `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/` + name + `":{"version":"` + ver + `"}}}`
				_ = os.WriteFile(filepath.Join(dir, tc.file), []byte(lock), 0o600)
			}
			f := &findings.Finding{}
			f.Kind, f.Location, f.Remediation = "deps", core.Location{File: tc.file, Snippet: tc.snippet}, tc.remediation
			u := fix.PlanUpgrade(dir, f)
			if u == nil {
				t.Fatal("no upgrade planned")
			}
			if _, err := fix.ApplyEdits(dir, u.Edits, nil); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(filepath.Join(dir, tc.manifest))
			if !strings.Contains(string(b), tc.wantEdit) || u.Breaking != tc.breaking {
				t.Fatalf("breaking=%v content:\n%s", u.Breaking, b)
			}
		})
	}
}

func TestValidateFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(n, c string) { _ = os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600) }
	write("ok.yml", "a: 1\n---\nb: [1, 2]\n")
	write("bad.yml", "a: [1, 2\n")
	write("bad.json", "{")
	write("main.tf", "resource \"x\" \"y\" {\n  a = \"b\"\n")
	probs, checked := fix.ValidateFiles(dir, []string{"ok.yml", "bad.yml", "bad.json", "main.tf"})
	if !checked || len(probs) != 3 {
		t.Fatalf("%v %v", checked, probs)
	}
}

func TestStyleScore(t *testing.T) {
	diff := "+++ b/a.go\n+\tgood()\n+    bad()\n+trailing \n"
	if got := fix.StyleScore(diff, map[string]string{"a.go": "func x() {\n\tone()\n\ttwo()\n}\n"}); got != 0.33 {
		t.Fatalf("got %v", got)
	}
}

// goProxy writes a file-based Go module proxy holding versions of a tiny
// module and returns its GOPROXY value.
func goProxy(t *testing.T, mod string, versions ...string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, filepath.FromSlash(mod), "@v")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	gomod := "module " + mod + "\n\ngo 1.22\n"
	for _, v := range versions {
		_ = os.WriteFile(filepath.Join(dir, v+".info"), []byte(`{"Version":"`+v+`","Time":"2024-01-01T00:00:00Z"}`), 0o600)
		_ = os.WriteFile(filepath.Join(dir, v+".mod"), []byte(gomod), 0o600)
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range map[string]string{"go.mod": gomod, "lib.go": "package lib\n\nfunc Name() string { return \"lib " + v + "\" }\n"} {
			w, _ := zw.Create(mod + "@" + v + "/" + name)
			_, _ = w.Write([]byte(body))
		}
		_ = zw.Close()
		_ = os.WriteFile(filepath.Join(dir, v+".zip"), buf.Bytes(), 0o600)
	}
	_ = os.WriteFile(filepath.Join(dir, "list"), []byte(strings.Join(versions, "\n")+"\n"), 0o600)
	u := filepath.ToSlash(root)
	if !strings.HasPrefix(u, "/") {
		u = "/" + u
	}
	return "file://" + u
}

// localRun fixes one XSS finding with n candidates and no pull request.
func localRun(t *testing.T, n int) (*fixture, string, *fix.Result) {
	t.Helper()
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR, o.Candidates = true, n
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	return fx, id, res
}

// TestREQ_FIX001_RootCauseNamed: the root cause is named, and the analysis
// saw the enclosing function and the code that calls it.
func TestREQ_FIX001_RootCauseNamed(t *testing.T) {
	files := shopFiles()
	files["page.go"] = "package shop\n\nfunc Page(user string) string { return Greeting(user) }\n"
	fx := newFixture(t, files, "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	o := fx.options(t)
	o.NoPR, o.Candidates = true, 1
	res, err := fix.Run(context.Background(), o, id)
	if err != nil || res.RootCause == nil || res.RootCause.Cause == "" || res.RootCause.Exploit == "" {
		t.Fatalf("%v %+v", err, res)
	}
	var prompt string
	for _, c := range fx.fixer.Calls() {
		if strings.Contains(c.System, "Explain the root cause") {
			prompt = c.User
		}
	}
	for _, want := range []string{"inside Greeting", "page.go:3", "greet.go (lines"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("root-cause prompt lacks %q", want)
		}
	}
}

// TestREQ_FIX003_FailingTestFirst: a regression test is written first, fails
// on the unchanged code in the sandbox, is committed before the fix, and
// passes after it.
func TestREQ_FIX003_FailingTestFirst(t *testing.T) {
	fx, id, res := localRun(t, 1)
	if res.Outcome != fix.OutcomeReady || res.Regression == nil || !res.Regression.FailedBefore {
		t.Fatalf("%+v %+v", res, res.Regression)
	}
	c := res.Candidates[0]
	if c.RegressionPassed == nil || !*c.RegressionPassed {
		t.Fatalf("regression test did not pass after the fix: %+v", c)
	}
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", fx.root}, args...)...).Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	subjects := strings.Split(git("log", "--format=%s", "main.."+res.Branch), "\n")
	if len(subjects) != 2 || !strings.HasPrefix(subjects[1], "Add a failing test for "+id) || !strings.HasPrefix(subjects[0], "Fix "+id) {
		t.Fatalf("commits %q", subjects)
	}
	if git("show", res.Branch+"~1:greet.go") != strings.TrimSpace(vulnerable) {
		t.Error("the test commit must not contain the fix")
	}
	if !strings.Contains(git("show", res.Branch+"~1:greet_regression_test.go"), "KESTIRO_PROOF") {
		t.Error("regression test missing from the first commit")
	}
}

// TestREQ_FIX004_BreakingCandidatesDiscarded: a candidate that breaks an
// existing test is discarded; only candidates that pass the full suite in
// the sandbox can win.
func TestREQ_FIX004_BreakingCandidatesDiscarded(t *testing.T) {
	fx, _, res := localRun(t, 2)
	if len(res.Candidates) != 2 || res.Winner != 1 {
		t.Fatalf("%+v", res)
	}
	broken := res.Candidates[1]
	if broken.TestsPassed || broken.Usable() || !strings.Contains(broken.Discarded, "tests fail") {
		t.Fatalf("candidate 2: %+v", broken)
	}
	ran := 0
	for _, cmd := range fx.runner.Commands() {
		// Go is asked to name every test, so a shell starts the command.
		line := strings.Join(cmd, " ")
		if line == "go test -count=1 ./..." || strings.HasPrefix(line, "sh -c export GOFLAGS=") && strings.HasSuffix(line, "; exec go test -count=1 ./...") {
			ran++
		}
	}
	if ran < 3 { // baseline plus both candidates
		t.Fatalf("full test suite ran %d times in the sandbox", ran)
	}
}

// TestREQ_FIX015_PRBodyHasFourSections: every pull request body explains
// what was wrong, how it could be exploited, what changed and how it was
// tested, in plain words, and ends with the Kestiro footer.
func TestREQ_FIX015_PRBodyHasFourSections(t *testing.T) {
	yes := true
	f := &findings.Finding{}
	f.ID, f.Title, f.Severity, f.Description = "KST-7", "SQL built from user input", core.SevCritical, "The id parameter is concatenated into SQL."
	f.Location = core.Location{File: "db.go", StartLine: 12}
	f.Source = "Semgrep"
	win := &fix.Candidate{N: 2, Summary: "Use a parameterised query.", Files: []string{"db.go"}, Added: 3, Deleted: 1, TestsPassed: true,
		RegressionPassed: &yes, ProofGone: &yes, Review: &fix.Review{Model: "openai:gpt-6", Score: 0.93, Verdict: "approve"}}
	cases := []struct {
		name string
		res  *fix.Result
	}{
		{"with root cause and test", &fix.Result{RootCause: &fix.RootCause{Cause: "User input reaches the query.", Exploit: "An attacker can read every row."},
			Regression: &fix.RegressionInfo{Path: "db_test.go"}, TestCmd: "go test ./...", Isolation: "container", ProofKey: "abcdef0123456789",
			Candidates: []*fix.Candidate{{N: 1, Discarded: "the project's tests fail with this change"}, win}}},
		{"no root cause, no test", &fix.Result{TestCmd: "npm test", Candidates: []*fix.Candidate{win}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fix.PRBody(tc.res, f, win)
			last := -1
			for _, s := range fix.PRSections {
				i := strings.Index(body, s)
				if i < 0 || i < last {
					t.Fatalf("section %q missing or out of order:\n%s", s, body)
				}
				last = i
			}
			if !strings.HasSuffix(strings.TrimSpace(body), "Found and fixed by Kestiro") {
				t.Error("footer missing")
			}
			if !strings.Contains(body, "KST-7") || strings.Contains(body, "EP-7") {
				t.Error("finding ID must be shown as KST-7")
			}
			if !strings.HasPrefix(fix.PRTitle(f), "[Kestiro] Fix KST-7: ") {
				t.Errorf("title %q", fix.PRTitle(f))
			}
		})
	}
}

// TestApplyEditsRefusesLinks: a model's edit cannot write through a
// symbolic link that points outside the worktree.
func TestApplyEditsRefusesLinks(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "docs")); err != nil {
		t.Skipf("symbolic links are not available here: %v", err)
	}
	_, err := fix.ApplyEdits(dir, []fix.Edit{{Path: "docs/authorized_keys", Search: "", Replace: "ssh-ed25519 AAAA"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "authorized_keys")); err == nil {
		t.Fatal("a file was written outside the worktree")
	}
}

// countingTransport records requests instead of sending them.
type countingTransport struct{ n int }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n++
	return nil, fmt.Errorf("no network in this test")
}

// TestNonGitHubRemoteNeverGetsAPIGitHubCalls: with a GitLab remote, fix
// refuses before it uses the token against api.github.com, where the same
// owner/name could be someone else's repository.
func TestNonGitHubRemoteNeverGetsAPIGitHubCalls(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	if out, err := exec.Command("git", "-C", fx.root, "remote", "set-url", "origin", "git@gitlab.com:acme/shop.git").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	id := fx.add(t, xss())
	tr := &countingTransport{}
	o := fx.options(t)
	o.Host = gitHub(t, "", &http.Client{Transport: tr})
	_, err := fix.Run(context.Background(), o, id)
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "gitlab.com") {
		t.Fatalf("got %v", err)
	}
	if tr.n != 0 {
		t.Fatalf("%d requests went to api.github.com", tr.n)
	}
	if n := len(fx.fixer.Calls()) + len(fx.checker.Calls()); n != 0 {
		t.Errorf("%d model calls", n)
	}
}
