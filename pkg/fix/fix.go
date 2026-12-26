// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package fix turns a finding into a tested fix on a new branch and, when
// asked, a draft pull request (FIX-001 to FIX-009, FIX-014, FIX-015).
//
// For one finding it:
//  1. refuses to write to the default branch or a protected branch (exit 3),
//     and refuses when the reviewing model is from the same family as the
//     model writing the fix;
//  2. runs the project's tests on the unchanged code in isolation (they
//     must pass, or no candidate could be judged), and its linters;
//  3. asks the model for the root cause, using the code around the finding,
//     the enclosing function and its callers;
//  4. writes a regression test first (reusing the test from a signed proof
//     when there is one) and checks that it fails on the unchanged code;
//  5. generates N candidate patches (a deterministic version upgrade comes
//     first for vulnerable dependencies), each in its own Git worktree with
//     the failing test committed before the fix;
//  6. puts each candidate into the project's style, runs its linters, the
//     build, the full test suite and the regression test in the sandbox,
//     re-checks the flaw, and has changed settings files read by the tools
//     they are for;
//  7. has a model from a different family review each passing candidate;
//  8. ranks them deterministically and keeps the best usable one as the
//     branch kestiro/fix-KST-<n>, with a signed evidence bundle;
//  9. publishes the branch and opens a draft pull request on the project's
//     code host (unless --no-pr), and marks the finding as being fixed.
//
// A fix that no failing test shows to work is labelled that way (Shown).
//
// Nothing is merged and no existing branch is ever changed.
package fix

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
)

// Candidate count limits (04 §5.2).
const (
	DefaultCandidates = 3
	MaxCandidates     = 8
)

// BuiltinProtected are branch names Kestiro never writes to, in addition to
// the repository's default branch and the project's protected_branches.
var BuiltinProtected = []string{"main", "master", "trunk", "develop", "production", "prod", "release", "release/*", "releases/*", "hotfix/*"}

// Options configure Run.
type Options struct {
	Store     *findings.Store
	ProjectID string
	Root      string

	Models        Models
	FixModel      string
	VerifierModel string
	Scope         budget.Scope
	Candidates    int

	TestCmd  string
	BuildCmd string
	Sandbox  *verify.Sandbox
	Offline  bool
	// Registry reads checksums and release notes of upgraded packages, and
	// Advisories checks that the new version has no known flaw of its own.
	// Without them an upgrade says that nobody looked.
	Registry   *Registry
	Advisories deps.Source

	// Branch overrides kestiro/fix-KST-<n>.
	Branch string
	// DefaultBranch is the repository's default branch when known.
	DefaultBranch     string
	ProtectedBranches []string
	Remote            string

	NoPR  bool
	Draft bool
	// Host is the project's repository on its code host. It is needed unless
	// NoPR is set.
	Host codehost.Host

	Signer      *evidence.Signer
	EvidenceDir string

	Actor   string
	TempDir string
	Now     func() time.Time
	Log     func(string)
	// OnStep is told about every step as it starts and ends.
	OnStep func(Step)

	// Memory is the fix memory (FIX-013): earlier fixes of similar
	// findings go into the candidate prompt, and the outcome is saved
	// after the checks. Nil turns it off. Memory never stops a fix.
	Memory *memory.Store
	// MemoryOrg is the organization the CLI is signed in to ("" when
	// none); memory is never shared across organizations.
	MemoryOrg string
	// MemoryEval leaves the repository under test out of memory lookups
	// (an evaluation run must not see its own repository's answers).
	MemoryEval bool
}

// Outcome of a fix run.
type Outcome string

const (
	OutcomeReady Outcome = "ready"
	OutcomeNoFix Outcome = "no_fix"
)

// Text is the customer wording.
func (o Outcome) Text() string {
	if o == OutcomeReady {
		return "Fix ready for review"
	}
	return "No candidate passed every check"
}

// RegressionInfo describes the regression test.
type RegressionInfo struct {
	Path         string   `json:"path"`
	Command      []string `json:"command"`
	Reused       bool     `json:"reused_from_proof"`
	FailedBefore bool     `json:"failed_before_fix"`
	// GoesThrough is the reported code that a second run showed the test to
	// go through ("" when it could not be checked).
	GoesThrough string `json:"goes_through,omitempty"`
	// Marker is what the test prints while the flaw is there.
	Marker string `json:"marker,omitempty"`
	test   *verify.ProofTest
}

// Result is one fix run.
type Result struct {
	ID             string          `json:"id"`
	Title          string          `json:"title"`
	Outcome        Outcome         `json:"outcome"`
	Text           string          `json:"outcome_text"`
	Branch         string          `json:"branch,omitempty"`
	Commit         string          `json:"commit,omitempty"`
	Base           string          `json:"base_commit"`
	DefaultBranch  string          `json:"default_branch,omitempty"`
	Remote         string          `json:"remote,omitempty"`
	Fixer          string          `json:"fix_model"`
	FixerFamily    string          `json:"fix_model_family"`
	Verifier       string          `json:"review_model"`
	VerifierFamily string          `json:"review_model_family"`
	RootCause      *RootCause      `json:"root_cause,omitempty"`
	Regression     *RegressionInfo `json:"regression_test,omitempty"`
	Candidates     []*Candidate    `json:"candidates"`
	Winner         int             `json:"winner,omitempty"`
	// Shown says how the used candidate was shown to work: failing_test,
	// own_check or none.
	Shown    string  `json:"shown_by,omitempty"`
	PR       *PRInfo `json:"pull_request,omitempty"`
	PRBody   string  `json:"-"`
	Proof    string  `json:"proof,omitempty"`
	ProofKey string  `json:"proof_key,omitempty"`
	TestCmd  string  `json:"test_command"`
	// NoTests is true when the test command ran no test on the unchanged
	// code, so it says nothing about a fix.
	NoTests bool `json:"no_tests_ran,omitempty"`
	// TestsBefore and LintersBefore are what the unchanged code gave.
	TestsBefore   *TestCounts  `json:"tests_before,omitempty"`
	LintersBefore []LintResult `json:"linters_before,omitempty"`
	// Resumed is true when steps of an earlier, interrupted run were used.
	Resumed   bool            `json:"resumed,omitempty"`
	BuildCmd  string          `json:"build_command,omitempty"`
	Isolation string          `json:"isolation,omitempty"`
	Notes     []string        `json:"notes,omitempty"`
	Models    verify.ModelUse `json:"models"`
	Memory    *MemoryUse      `json:"memory,omitempty"`
	// Steps are what the run did, in order.
	Steps []Step `json:"steps,omitempty"`
}

type engine struct {
	onStep   func(Step)
	o        Options
	f        *findings.Finding
	ri       verify.RepoInfo
	res      *Result
	lang     verify.Lang
	network  bool
	fixer    router.ModelRef
	verifier router.ModelRef // empty when no model is connected
	vfamily  string
	runID    string
	refs     []string
	base     *verify.Workspace
	memo     string // fix memory block for the candidate prompt
	saved    *checkpoint.Run
	// noWriter says why no model can write a fix. The version change that
	// Kestiro works out by itself needs none, so it is still tried.
	noWriter error
	// enough is set when the budget or a policy stopped the work.
	enough  bool
	linters []linter
	lintOut []string        // what each linter printed about the unchanged code
	asked   map[string]bool // changed files whose style before the fix is known
	styled  map[string]bool // "tool file" pairs where the file was in order
}

func refusedf(format string, a ...any) error { return core.Refused(format, a...) }

func (e *engine) log(format string, a ...any) {
	if e.o.Log != nil {
		e.o.Log(redact.String(fmt.Sprintf(format, a...)))
	}
}

func (e *engine) note(format string, a ...any) {
	e.res.Notes = append(e.res.Notes, redact.String(fmt.Sprintf(format, a...)))
}

func (e *engine) now() time.Time {
	if e.o.Now != nil {
		return e.o.Now().UTC()
	}
	return time.Now().UTC()
}

// Run fixes one finding (ref is KST-12, 12 or an internal id).
func Run(ctx context.Context, o Options, ref string) (res *Result, err error) {
	if o.Store == nil || o.Models == nil || o.Sandbox == nil {
		return nil, errors.New("fix: store, models and sandbox are required")
	}
	if o.Candidates == 0 {
		o.Candidates = DefaultCandidates
	}
	if o.Candidates < 1 || o.Candidates > MaxCandidates {
		return nil, core.Usage("--candidates must be between 1 and %d", MaxCandidates)
	}
	if o.Remote == "" {
		o.Remote = "origin"
	}
	if o.Actor == "" {
		o.Actor = "kestiro fix"
	}
	f, err := o.Store.Get(ctx, o.ProjectID, ref)
	if err != nil {
		return nil, err
	}
	switch f.Status {
	case core.StatusFixed:
		return nil, core.Usage("%s is already marked fixed", f.ID)
	case core.StatusAccepted:
		return nil, core.Usage("%s is an accepted risk; change its status before fixing it", f.ID)
	}
	e := &engine{o: o, f: f, runID: verify.NewNonce()[:10],
		res: &Result{ID: f.ID, Title: f.Title, Remote: o.Remote, TestCmd: strings.TrimSpace(o.TestCmd), BuildCmd: strings.TrimSpace(o.BuildCmd)}}
	e.onStep, _ = ctx.Value(stepsKey{}).(func(Step))
	defer e.cleanupRefs()
	defer func() {
		if err != nil {
			e.stopSteps(shortErr(err))
		}
	}()
	done := e.step(StepPrepare, 0, "Checking the project, the models and the isolation")
	if err := e.prepare(ctx); err != nil {
		return nil, err
	}
	done(StepDone, e.ready(), nil)
	defer e.base.Close()
	if err := e.openSaved(ctx); err != nil {
		return nil, err
	}
	if err := e.baseline(ctx); err != nil {
		return nil, err
	}
	if err := e.lintBaseline(ctx); err != nil {
		return nil, err
	}
	e.rootCause(ctx)
	if err := e.regressionTest(ctx); err != nil {
		return nil, err
	}
	e.recall(ctx)
	if err := e.candidates(ctx); err != nil {
		return nil, err
	}
	if err := e.reviewAll(ctx); err != nil {
		return nil, err
	}
	if err := e.answerReview(ctx); err != nil {
		return nil, err
	}
	ranked := Rank(e.res.Candidates)
	win := usable(ranked)
	e.learn(ctx, win, ranked)
	pick := e.step(StepPick, 0, "Choosing the best candidate")
	if win == nil {
		pick(StepFailed, strings.TrimSuffix(OutcomeNoFix.Text()+". "+WhyNoFix(ranked), " "), nil)
		e.res.Outcome = OutcomeNoFix
		e.res.Text = OutcomeNoFix.Text()
		return e.res, e.saved.Finish(ctx)
	}
	pick(StepDone, fmt.Sprintf("Candidate %d. %s", win.N, ShownText(win.Shown)), nil)
	res, err = e.finish(ctx, win)
	if err != nil {
		return res, err // the paid steps stay saved for the next try
	}
	return res, e.saved.Finish(ctx)
}

// prepare checks the repository, the branch, the models and the sandbox
// before anything is spent.
func (e *engine) prepare(ctx context.Context) error {
	o := e.o
	e.ri = verify.Inspect(ctx, o.Root, o.Remote)
	if !e.ri.IsGit || e.ri.Head == "" {
		return core.Usage("kestiro fix needs a Git repository with at least one commit")
	}
	e.res.Base = e.ri.Head
	e.lang = verify.DetectLang(o.Root, e.f.Location.File)
	if e.res.TestCmd == "" {
		e.res.TestCmd = ownTests(e.lang)
	}
	if e.res.TestCmd == "" && !recheckable(e.f) {
		return core.Usage("no test command is known for this project; pass one with --test-cmd (for example --test-cmd \"go test ./...\")")
	}
	var err error
	var ff string
	e.fixer, e.verifier, ff, e.vfamily, err = pickModels(o.Models, o.FixModel, o.VerifierModel)
	if err != nil {
		if scan.Kind(e.f.Kind) != scan.KindDeps {
			return err
		}
		// No model writes a version change, so one model is enough to review it.
		e.noWriter, e.fixer, ff = err, router.ModelRef{}, ""
		e.verifier, e.vfamily = router.ModelRef{}, ""
		if vc, verr := o.Models.Chain("verify", o.VerifierModel); verr == nil {
			e.verifier, e.vfamily = vc[0], familyOf(o.Models, vc[0])
		}
	}
	e.res.Fixer, e.res.FixerFamily, e.res.Verifier, e.res.VerifierFamily = refText(e.fixer), ff, refText(e.verifier), e.vfamily

	def := o.DefaultBranch
	if !o.NoPR {
		if def, err = e.openHost(ctx); err != nil {
			return err
		}
	}
	if def == "" {
		def = detectDefault(ctx, o.Root, o.Remote)
	}
	e.res.DefaultBranch = def
	branch, err := e.chooseBranch(ctx, def)
	if err != nil {
		return err
	}
	e.res.Branch = branch

	e.o.Sandbox = o.Sandbox.ForLang(e.lang)
	r, err := e.o.Sandbox.Select(ctx, sandbox.PurposeFix)
	if err != nil {
		return err
	}
	e.res.Isolation = r.Isolation().String()
	e.network = !o.Offline && e.o.Sandbox.NeedsNetwork(e.lang)
	e.base, err = verify.NewWorkspace(ctx, o.Root, o.TempDir, true)
	if err != nil {
		return err
	}
	if e.ri.Dirty {
		e.note("You have uncommitted changes; the fix is built on your last commit (%s) and does not include them.", e.ri.Head[:10])
	}
	return nil
}

// recheckable reports whether Kestiro can check a fix by looking for the flaw
// again, so that a project with only settings files and no tests can be
// repaired too.
func recheckable(f *findings.Finding) bool {
	switch scan.Kind(f.Kind) {
	case scan.KindSecrets, scan.KindConfig, scan.KindCI, scan.KindDeps:
		return true
	}
	return false
}

// ownTests is the usual test command of the project that the flawed file is
// in, the one that kestiro verify check runs too ("" when none is known).
func ownTests(l verify.Lang) string {
	cmd := l.InDir(l.Plan.Test)
	if len(cmd) == 3 && cmd[0] == "sh" && cmd[1] == "-c" {
		return cmd[2]
	}
	return verify.ShellJoin(cmd)
}

// detectDefault reads the remote's HEAD, else assumes main or master.
func detectDefault(ctx context.Context, root, remote string) string {
	if s, err := verify.Git(ctx, root, "symbolic-ref", "--short", "-q", "refs/remotes/"+remote+"/HEAD"); err == nil && s != "" {
		return strings.TrimPrefix(s, remote+"/")
	}
	for _, b := range []string{"main", "master"} {
		if _, err := verify.Git(ctx, root, "rev-parse", "--verify", "-q", "refs/heads/"+b); err == nil {
			return b
		}
	}
	return ""
}

// CheckBranch refuses (exit 3) when branch is the default branch or a
// protected one (built-in names, the project's protected_branches).
func CheckBranch(branch, defaultBranch string, protected []string) error {
	if strings.TrimSpace(branch) == "" {
		return core.Usage("the branch name is empty")
	}
	if defaultBranch != "" && strings.EqualFold(branch, defaultBranch) {
		return core.Refused("%s is the default branch; Kestiro never writes fixes to it. Fixes go to a new branch", branch)
	}
	if ok, pat := github.MatchProtected(branch, protected); ok {
		return core.Refused("%s is a protected branch (matches %q in your project settings); Kestiro never writes to it", branch, pat)
	}
	if ok, pat := github.MatchProtected(branch, BuiltinProtected); ok {
		return core.Refused("%s is a protected branch name (%s); Kestiro never writes to it", branch, pat)
	}
	return nil
}

func (e *engine) chooseBranch(ctx context.Context, def string) (string, error) {
	o := e.o
	base := o.Branch
	explicit := base != ""
	if !explicit {
		base = "kestiro/fix-" + e.f.ID
	}
	if err := CheckBranch(base, def, o.ProtectedBranches); err != nil {
		return "", err
	}
	if _, err := verify.Git(ctx, o.Root, "check-ref-format", "--branch", base); err != nil {
		return "", core.Usage("%q is not a valid branch name", base)
	}
	for i := 1; i <= 9; i++ {
		name := base
		if i > 1 {
			name = base + "-" + strconv.Itoa(i)
		}
		_, localErr := verify.Git(ctx, o.Root, "rev-parse", "--verify", "-q", "refs/heads/"+name)
		taken := localErr == nil
		if !taken && !o.NoPR {
			_, exists, err := o.Host.CheckBranch(ctx, name, o.ProtectedBranches)
			if err != nil {
				return "", err
			}
			taken = exists
		}
		if !taken {
			return name, nil
		}
		if explicit {
			return "", core.Usage("the branch %s already exists; Kestiro never changes an existing branch. Choose another with --branch", name)
		}
	}
	return "", core.Usage("branches %s to %s-9 all exist; delete old fix branches or choose a name with --branch", base, base)
}

// run executes a command in the sandbox for the fix purpose.
func (e *engine) run(ctx context.Context, dir string, cmd []string) (sandbox.Result, error) {
	return e.isolated(ctx, verify.RunSpec{Dir: dir, Cmd: cmd, Network: e.network})
}

// cutOff is what package managers say when a download broke off.
var cutOff = regexp.MustCompile(`(?i)premature end of|connection (?:was )?(?:reset|closed|aborted|broken|timed out)|broken pipe|unexpected eof|incompleteread|read timed out|socket hang up|econnreset|etimedout|bad gateway|service unavailable|temporary failure`)

// isolated runs a command in isolation. When a download broke off, it tries
// once more: that says nothing about the change.
func (e *engine) isolated(ctx context.Context, rs verify.RunSpec) (sandbox.Result, error) {
	rs.Purpose, rs.Lang = sandbox.PurposeFix, e.lang
	r, err := e.o.Sandbox.Run(ctx, rs)
	var pe *verify.PackagesError
	broke := errors.As(err, &pe) && cutOff.MatchString(pe.Output) || err == nil && rs.Online && !passed(r) && cutOff.Match(r.Stderr)
	if broke && ctx.Err() == nil {
		e.log("A download broke off. Trying once more")
		r, err = e.o.Sandbox.Run(ctx, rs)
	}
	if err == nil {
		err = ctx.Err() // a run that was cut off says nothing
	}
	return r, err
}

// ready says in one line what the run works with.
func (e *engine) ready() string {
	s := "On commit " + e.ri.Head[:10] + ", isolated with " + e.res.Isolation
	if e.res.TestCmd != "" {
		s += ". Tests: " + e.res.TestCmd
	}
	return s
}

// runTests runs the project's test command and reads what it says about its
// tests. Some test runners name the tests only when they are asked to.
func (e *engine) runTests(ctx context.Context, dir string) (sandbox.Result, *TestCounts, bool, error) {
	cmd := verify.SplitCommand(e.res.TestCmd)
	run := cmd
	ask := map[string]string{"go": `export GOFLAGS="$GOFLAGS -v"`, "python": `export PYTEST_ADDOPTS="$PYTEST_ADDOPTS -rA"`, "ruby": `export SPEC_OPTS="$SPEC_OPTS --format documentation"`}[e.lang.Name]
	if e.lang.Plan.Manager == "gradle" {
		ask = gradleNames
	}
	if ask != "" {
		run = []string{"sh", "-c", ask + "; exec " + verify.ShellJoin(cmd)}
	}
	r, err := e.isolated(ctx, verify.RunSpec{Dir: dir, Cmd: run, Network: e.network, OutputLimit: 8 << 20})
	if err != nil {
		return r, nil, false, err
	}
	return r, CountTests(r), verify.NoTestsRan(cmd, r), nil
}

// gradleNames lets Gradle, which is silent about tests that pass, name each
// test. The script lies in Gradle's own folder and not in the project.
const gradleNames = `d="${GRADLE_USER_HOME:-$HOME/.gradle}/init.d"; mkdir -p "$d" 2>/dev/null && printf '%s' '` +
	`allprojects { afterEvaluate { tasks.withType(Test).configureEach { testLogging.events("passed", "failed", "skipped") } } }` +
	`' > "$d/kestiro-tests.gradle" 2>/dev/null`

func passed(r sandbox.Result) bool { return r.ExitCode == 0 && !r.TimedOut && r.LimitHit == "" }

// savedBaseline is what the unchanged code gave.
type savedBaseline struct {
	NoTests bool        `json:"no_tests"`
	Tests   *TestCounts `json:"tests,omitempty"`
}

// baseline runs the build and tests on the unchanged code.
func (e *engine) baseline(ctx context.Context) error {
	var was savedBaseline
	if e.load(ctx, "unchanged", &was) {
		e.res.NoTests, e.res.TestsBefore = was.NoTests, was.Tests
		e.step(StepBaseline, 0, "Running your tests on the unchanged code")(StepDone, "Done in the run before", was.Tests)
		e.noteNoTests()
		return nil
	}
	if e.res.BuildCmd != "" {
		done := e.step(StepBaseline, 0, "Building the unchanged code in isolation")
		r, err := e.run(ctx, e.base.Dir, verify.SplitCommand(e.res.BuildCmd))
		if err != nil {
			return err
		}
		if !passed(r) {
			return core.Refused("your build (%s) fails before any change (exit code %d), so no fix could be checked. Fix the build or pass a working --build-cmd.\n%s",
				e.res.BuildCmd, r.ExitCode, verify.Output(r, 2000))
		}
		done(StepDone, "", nil)
	}
	if e.res.TestCmd == "" {
		e.res.NoTests = true
		e.noteNoTests()
		e.save(ctx, "unchanged", savedBaseline{NoTests: true})
		return nil
	}
	done := e.step(StepBaseline, 0, "Running your tests on the unchanged code in isolation")
	r, counts, none, err := e.runTests(ctx, e.base.Dir)
	if err != nil {
		return err
	}
	if !passed(r) {
		why := fmt.Sprintf("exit code %d", r.ExitCode)
		if r.TimedOut {
			why = "they ran out of time"
		}
		return core.Refused("your tests (%s) already fail before any change (%s), so Kestiro cannot tell whether a fix breaks something. "+
			"Fix the tests or pass a narrower --test-cmd.\n%s", e.res.TestCmd, why, verify.Output(r, 2000))
	}
	e.res.NoTests, e.res.TestsBefore = none, counts
	e.noteNoTests()
	said := counts.String()
	switch {
	case none:
		said = "The command ran no tests"
	case counts == nil:
		said = "They pass. Your test command does not say how many there are"
	}
	done(StepDone, said, counts)
	e.save(ctx, "unchanged", savedBaseline{NoTests: none, Tests: counts})
	return nil
}

func (e *engine) noteNoTests() {
	switch {
	case e.res.NoTests && e.res.TestCmd == "":
		e.note("This project has no tests that Kestiro knows, so no test says anything about a fix. Only Kestiro's own check of the flaw and the review judge it. Name a test command with --test-cmd.")
	case e.res.NoTests:
		e.note("Your test command (%s) ran no tests, so it says nothing about a fix. Only Kestiro's own check of the flaw and the review judge it.", e.res.TestCmd)
	}
}

func (e *engine) rootCause(ctx context.Context) {
	if e.noWriter != nil {
		return // the vulnerable version is the cause
	}
	done := e.step(StepRootCause, 0, "Finding the root cause")
	rc, res, err := paid(ctx, e, "root-cause", func() (*RootCause, *router.Result, error) {
		return analyse(ctx, e.o.Models, e.f, e.base.Dir, e.o.FixModel, e.o.Scope)
	})
	e.track(res)
	if err != nil {
		e.note("The root-cause analysis did not finish (%s); candidates were written from the finding alone.", shortErr(err))
		done(StepFailed, shortErr(err), nil)
		return
	}
	e.res.RootCause = rc
	done(StepDone, rc.Cause, nil)
}

func (e *engine) track(r *router.Result) {
	if r == nil {
		return
	}
	e.res.Models.CostUSD += r.CostUSD
	ref := r.Provider + ":" + r.Model
	for _, m := range e.res.Models.Models {
		if m == ref {
			return
		}
	}
	e.res.Models.Models = append(e.res.Models.Models, ref)
}

func shortErr(err error) string {
	s := redact.String(err.Error())
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// regressionTest reuses the proof test or writes a new one, and checks it
// fails on the unchanged code (FIX-003).
func (e *engine) regressionTest(ctx context.Context) error {
	title := "Looking for a test that fails because of the flaw"
	if recheckable(e.f) {
		title = "Choosing how to check that the flaw is gone"
	}
	done := e.step(StepFailing, 0, title)
	if !e.loadRegression(ctx) {
		first := len(e.res.Notes)
		use, err := e.findRegression(ctx)
		if err != nil {
			return err
		}
		e.saveRegression(ctx, e.res.Notes[first:], use)
	}
	switch reg := e.res.Regression; {
	case reg != nil:
		done(StepDone, reg.Path+" fails on the unchanged code", nil)
	case recheckable(e.f):
		done(StepDone, "Kestiro looks for the flaw again after each change", nil)
	default:
		done(StepFailed, "No failing test could be written. A fix is labelled that way and is never merged without a person", nil)
	}
	return nil
}

func (e *engine) findRegression(ctx context.Context) (spent verify.ModelUse, err error) {
	kind := scan.Kind(e.f.Kind)
	if kind == scan.KindSecrets || kind == scan.KindConfig || kind == scan.KindCI || kind == scan.KindDeps {
		if pt := proofTestFrom(e.f, e.o.Store.Trusted()); pt != nil && kind == scan.KindDeps {
			return spent, e.checkRegression(ctx, pt, true)
		}
		return spent, nil // checked by re-running the finding's own check instead
	}
	if pt := proofTestFrom(e.f, e.o.Store.Trusted()); pt != nil {
		if err := e.checkRegression(ctx, pt, true); err != nil || e.res.Regression != nil {
			return spent, err
		}
	}
	var prev *verify.ProofTest
	prevOut := ""
	for attempt := 1; attempt <= 2; attempt++ {
		e.log("Writing a failing test first (try %d of 2)", attempt)
		pt, use, err := e.writeTest(ctx, attempt, prev, prevOut)
		e.res.Models.Merge(use)
		spent.Merge(use)
		if err != nil {
			if ctx.Err() != nil {
				return spent, ctx.Err() // stopped: the test is asked for again
			}
			var ee *core.ExitError
			if errors.As(err, &ee) && !onlyThisAnswer(err) {
				return spent, err
			}
			prevOut = err.Error()
			continue
		}
		tr, ctl, err := e.tryTest(ctx, pt)
		if err != nil {
			return spent, err
		}
		if tr.Reproduced() && !ctl.Elsewhere() {
			e.keepRegression(pt, ctl, false)
			return spent, nil
		}
		if tr.Clean() {
			e.note("The test Kestiro wrote (%s) already passes on the unchanged code, so it cannot show the fix works; it was not kept.", pt.Path)
			return spent, nil
		}
		prev, prevOut = pt, tr.Output
		if ctl != nil {
			prevOut = "This test does not prove the finding: " + ctl.Why() + ". Write one that runs the reported code.\n" + tr.Output
		}
	}
	e.note("No test that reproduces the flaw could be written; candidates are judged by your tests and the review only.")
	return spent, nil
}

// tryTest runs a test on the unchanged code. When it shows the flaw, a second
// run checks that it goes through the reported line.
func (e *engine) tryTest(ctx context.Context, pt *verify.ProofTest) (*verify.TestRun, *verify.Control, error) {
	defer os.Remove(filepath.Join(e.base.Dir, filepath.FromSlash(pt.Path)))
	tr, err := e.o.Sandbox.RunProofTest(ctx, sandbox.PurposeFix, e.base.Dir, pt, e.lang, e.network)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err // stopped: this run says nothing
	}
	if !tr.Reproduced() || scan.Kind(e.f.Kind) == scan.KindDeps {
		return tr, nil, nil
	}
	ctl, err := e.secondRun(ctx, e.base.Dir, e.f.Location, pt, tr.Result.Duration, false)
	return tr, ctl, err
}

// secondRun runs pt again on a copy whose program ends before the line of loc.
func (e *engine) secondRun(ctx context.Context, dir string, loc core.Location, pt *verify.ProofTest, first time.Duration, clean bool) (*verify.Control, error) {
	return verify.SecondRun{Dir: dir, Location: loc, Path: pt.Path, Command: pt.Command, Marker: pt.Marker(), First: first, Limit: e.o.Sandbox.Timeout, Clean: clean,
		Log: func(s string) { e.log("%s", s) }, Run: func(ctx context.Context, cmd []string, timeout time.Duration) (sandbox.Result, error) {
			short := *e.o.Sandbox
			short.Timeout = timeout
			return short.Run(ctx, verify.RunSpec{Purpose: sandbox.PurposeFix, Dir: dir, Cmd: cmd, Lang: e.lang, Network: e.network})
		}}.Do(ctx)
}

func (e *engine) keepRegression(pt *verify.ProofTest, ctl *verify.Control, reused bool) {
	e.res.Regression = &RegressionInfo{Path: pt.Path, Command: pt.Command, Reused: reused, FailedBefore: true, Marker: pt.Marker(), test: pt}
	switch {
	case ctl.Goes():
		e.res.Regression.GoesThrough = ctl.At()
	case scan.Kind(e.f.Kind) != scan.KindDeps:
		e.note("Kestiro could not check that the new test (%s) goes through the reported line. Read the test before you merge.", pt.Path)
	}
}

func rootCauseText(rc *RootCause) string {
	if rc == nil {
		return ""
	}
	return "Root cause found earlier: " + rc.Cause
}

// ProofTest is the test inside the signed proof of f (nil when there is none).
func ProofTest(f *findings.Finding, trusted []ed25519.PublicKey) *verify.ProofTest {
	return proofTestFrom(f, trusted)
}

// proofTestFrom reads the proof test from a confirmed finding's bundle. The
// bundle's signature is checked first: a proof that was changed after it
// was signed is never reused (its test would be committed to the fix).
func proofTestFrom(f *findings.Finding, trusted []ed25519.PublicKey) *verify.ProofTest {
	if f.Label != core.LabelVerified || f.EvidenceRef == "" {
		return nil
	}
	if rep := evidence.Verify(f.EvidenceRef, trusted); rep.Result != evidence.Valid {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(f.EvidenceRef, "result.json"))
	if err != nil {
		return nil
	}
	var r struct {
		Test *struct {
			Path    string   `json:"path"`
			Command []string `json:"command"`
			Marker  string   `json:"marker"`
			File    string   `json:"file"`
		} `json:"test"`
	}
	if json.Unmarshal(b, &r) != nil || r.Test == nil || r.Test.File == "" || filepath.Base(r.Test.File) != r.Test.File {
		return nil
	}
	content, err := os.ReadFile(filepath.Join(f.EvidenceRef, r.Test.File))
	if err != nil {
		return nil
	}
	p, err := verify.SafeRel(r.Test.Path)
	if err != nil || !strings.HasPrefix(r.Test.Marker, verify.MarkerPrefix) || len(r.Test.Command) == 0 {
		return nil
	}
	return &verify.ProofTest{Path: p, Command: r.Test.Command, Nonce: strings.TrimPrefix(r.Test.Marker, verify.MarkerPrefix), Content: string(content)}
}

func (e *engine) checkRegression(ctx context.Context, pt *verify.ProofTest, reused bool) error {
	if _, err := os.Stat(filepath.Join(e.base.Dir, filepath.FromSlash(pt.Path))); err == nil {
		e.note("The proof test path %s now exists in the project, so the proof test was not reused.", pt.Path)
		return nil
	}
	tr, ctl, err := e.tryTest(ctx, pt)
	if err != nil {
		return err
	}
	switch {
	case !tr.Reproduced():
		e.note("The test from the finding's proof no longer fails on the current code, so it was not reused.")
	case ctl.Elsewhere():
		e.note("The test from the finding's proof was not reused: %s.", ctl.Why())
	default:
		e.keepRegression(pt, ctl, reused)
	}
	return nil
}

// candidates generates and tests every candidate.
func (e *engine) candidates(ctx context.Context) error {
	var upgrade *Upgrade
	if scan.Kind(e.f.Kind) == scan.KindDeps {
		upgrade = e.planUpgrade(ctx)
	}
	tries := e.o.Candidates
	if e.noWriter != nil {
		if upgrade == nil {
			return e.noWriter
		}
		tries = 1
	}
	for n := 1; n <= tries && !e.enough; n++ {
		var err error
		if n == 1 && upgrade != nil {
			c := e.newCandidate("upgrade")
			c.Summary, c.Breaking, c.Upgrade = upgrade.Summary(), upgrade.Breaking, upgrade
			err = e.check(ctx, c, upgrade.Edits, upgrade)
		} else {
			err = e.candidate(ctx, fmt.Sprintf("Writing candidate %d of %d", n, e.o.Candidates), e.o.Candidates)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// answerReview has the model answer the reviewer: when no candidate can be used
// and the reviewer turned one down, the objections go to the model that writes
// the fix, for at most as many extra candidates as there were at first. The
// reviewer judges those like the others.
func (e *engine) answerReview(ctx context.Context) error {
	for i := 1; i <= e.o.Candidates && !e.enough && e.noWriter == nil; i++ {
		objected := slices.ContainsFunc(e.res.Candidates, func(c *Candidate) bool { return c.Review != nil && !c.Review.Approved() })
		if !objected || usable(e.res.Candidates) != nil {
			return nil
		}
		title := fmt.Sprintf("Writing a new candidate that answers the reviewer (try %d of %d)", i, e.o.Candidates)
		if err := e.candidate(ctx, title, len(e.res.Candidates)+1); err != nil {
			return err
		}
		if err := e.reviewAll(ctx); err != nil {
			return err
		}
	}
	return nil
}

func usable(cs []*Candidate) *Candidate {
	for _, c := range cs {
		if c.Usable() {
			return c
		}
	}
	return nil
}

func (e *engine) newCandidate(source string) *Candidate {
	c := &Candidate{N: len(e.res.Candidates) + 1, Source: source}
	e.res.Candidates = append(e.res.Candidates, c)
	return c
}

// candidate has the model write one more candidate and checks it.
func (e *engine) candidate(ctx context.Context, title string, total int) error {
	testPath := ""
	if e.res.Regression != nil {
		testPath = e.res.Regression.Path
	}
	before := earlier(e.res.Candidates)
	c := e.newCandidate("model")
	done := e.step(StepWrite, c.N, title)
	cp, res, err := paid(ctx, e, fmt.Sprintf("patch-%d", c.N), func() (*CandidatePatch, *router.Result, error) {
		return writeCandidate(ctx, e.o.Models, e.f, e.base.Dir, e.o.FixModel, e.o.Scope, e.res.RootCause, c.N, total, before, testPath, e.memo)
	})
	e.track(res)
	if err != nil {
		done(StepFailed, shortErr(err), nil)
	} else {
		done(StepDone, cp.Summary, nil)
	}
	if res != nil {
		c.Model = res.Provider + ":" + res.Model
		if fam := familyOf(e.o.Models, router.ModelRef{Provider: res.Provider, Model: res.Model}); fam == e.vfamily {
			c.Discarded = "written by a model from the reviewer's family (" + fam + ")"
			return nil
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err() // stopped: this candidate is asked for again
		}
		var ee *core.ExitError
		if errors.As(err, &ee) && !onlyThisAnswer(err) {
			if ee.Code == core.ExitRefused || ee.Code == core.ExitPartial {
				// Budget or policy stop: keep what was tested so far.
				c.Discarded, e.enough = "not written: "+shortErr(err), true
				e.note("Stopped writing candidates: %s", shortErr(err))
				return nil
			}
			return err
		}
		c.Discarded = "the model's patch was not usable (" + shortErr(err) + ")"
		return nil
	}
	c.Summary, c.PromptSHA256 = cp.Summary, cp.PromptSHA256
	return e.check(ctx, c, cp.Edits, nil)
}

// check builds and tests a candidate, unless an interrupted run did.
func (e *engine) check(ctx context.Context, c *Candidate, edits []Edit, up *Upgrade) error {
	if e.loadCandidate(ctx, c) {
		return nil
	}
	first := len(e.res.Notes)
	if err := e.tryCandidate(ctx, c, edits, up); err != nil && !e.notInstallable(ctx, c, err) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	e.saveCandidate(ctx, c, e.res.Notes[first:])
	return nil
}

// keep gives a candidate's commit a name of its own until the fix is done.
func (e *engine) keep(ctx context.Context, n int, sha string) {
	ref := "refs/kestiro/fix/" + e.runID + "/" + strconv.Itoa(n)
	if _, err := verify.Git(ctx, e.o.Root, "update-ref", ref, sha); err == nil {
		e.refs = append(e.refs, ref)
	}
}

func boolp(b bool) *bool { return &b }

// tryCandidate builds the candidate in its own worktree and checks it.
func (e *engine) tryCandidate(ctx context.Context, c *Candidate, edits []Edit, up *Upgrade) error {
	ws, err := verify.NewWorkspace(ctx, e.o.Root, e.o.TempDir, true)
	if err != nil {
		return err
	}
	defer ws.Close()
	parent := e.ri.Head
	var forbidden []string
	reg := e.res.Regression
	if reg != nil {
		forbidden = []string{reg.Path}
		if err := verify.WriteTest(ws.Dir, reg.test); err != nil {
			return err
		}
		sha, err := verify.GitCommit(ctx, ws.Dir, "Add a failing test for "+e.f.ID+"\n\nThe test shows the flaw: it fails until the fix in the next commit.")
		if err != nil {
			return err
		}
		parent = sha
	}
	if p := changesTests(ws.Dir, e.f.Location, e.f.Kind, edits); up == nil && p != "" {
		c.Discarded = "it changes " + p + ", a test that your project already has. A fix has to pass your tests as they are"
		return nil
	}
	var files []string
	if up == nil || len(edits) > 0 { // some upgrades only change the lock file
		if files, err = ApplyEdits(ws.Dir, edits, forbidden); err != nil {
			c.Discarded = "the patch did not apply: " + shortErr(err)
			return nil
		}
	}
	if up != nil {
		if why := e.lockUpgrade(ctx, ws.Dir, c, up); why != "" {
			c.Discarded = why
			return nil
		}
	}
	style := files
	if reg != nil {
		// The commit before this one keeps the test exactly as it failed.
		style = append(slices.Clone(files), reg.Path)
	}
	if err := e.lintCandidate(ctx, ws.Dir, style, c); err != nil {
		return err
	}
	msg := "Fix " + e.f.ID + ": " + e.f.Title + "\n\n" + c.Summary + "\n\n" + github.BodyFooter
	sha, err := verify.GitCommit(ctx, ws.Dir, redact.String(msg))
	if err != nil {
		return err
	}
	c.Commit = sha
	e.keep(ctx, c.N, sha)
	if ns, err := verify.Git(ctx, ws.Dir, "diff", "--numstat", "--relative", parent, sha); err == nil {
		for _, l := range strings.Split(ns, "\n") {
			fs := strings.Fields(l)
			if len(fs) >= 3 {
				a, _ := strconv.Atoi(fs[0])
				d, _ := strconv.Atoi(fs[1])
				c.Added += a
				c.Deleted += d
			}
		}
	}
	diff, _ := verify.Git(ctx, ws.Dir, "diff", "--relative", parent, sha)
	c.Diff = redact.String(diff)
	if why := pointless(diff, c, e.res.Candidates); why != "" {
		c.Discarded = why
		return nil
	}
	if names, err := verify.Git(ctx, ws.Dir, "diff", "--name-only", "--relative", parent, sha); err == nil && names != "" {
		files = strings.Split(names, "\n")
	}
	c.Files = files
	orig := map[string]string{}
	for _, f := range files {
		if b, err := os.ReadFile(filepath.Join(e.base.Dir, filepath.FromSlash(f))); err == nil {
			orig[f] = string(b)
		}
	}
	c.StyleScore = StyleScore(diff, orig)

	var log strings.Builder
	defer func() { c.Shown = shownBy(scan.Kind(e.f.Kind), reg, c) }()
	if e.res.BuildCmd != "" {
		done := e.step(StepBuild, c.N, fmt.Sprintf("Building candidate %d in isolation", c.N))
		r, err := e.run(ctx, ws.Dir, verify.SplitCommand(e.res.BuildCmd))
		if err != nil {
			return err
		}
		c.BuildPassed = boolp(passed(r))
		fmt.Fprintf(&log, "Build (%s): exit %d\n", e.res.BuildCmd, r.ExitCode)
		if !passed(r) {
			c.Discarded = "the build fails with this change"
			c.TestLog = log.String() + verify.Output(r, 4000)
			done(StepFailed, "The build fails with this change", nil)
			return nil
		}
		done(StepDone, "", nil)
	}
	if e.res.TestCmd == "" {
		e.log("Checking candidate %d", c.N)
		log.WriteString("This project has no tests.\n")
		c.TestsPassed = true // nothing failed; NoTests says that none ran
	} else if done, err := e.projectTests(ctx, ws.Dir, c, &log); done || err != nil {
		return err
	}
	flaw := e.step(StepFlaw, c.N, fmt.Sprintf("Checking that the flaw is gone in candidate %d", c.N))
	if reg != nil {
		tr, err := e.run(ctx, ws.Dir, reg.Command)
		if err != nil {
			return err
		}
		all := string(tr.Stdout) + string(tr.Stderr)
		why := ""
		switch {
		case strings.Contains(all, reg.test.Marker()):
			why = "the regression test still shows the flaw"
		case !passed(tr):
			why = "the regression test does not pass"
		case verify.NoTestsRan(reg.Command, tr):
			why = "the command of the regression test ran no test, so it says nothing about the flaw"
		default:
			if why, err = e.throughChange(ctx, ws.Dir, parent, sha, reg, tr.Duration, &log); err != nil {
				return err
			}
		}
		c.RegressionPassed, c.ProofGone = boolp(why == ""), boolp(why == "")
		fmt.Fprintf(&log, "Regression test (%s): exit %d\n", reg.Path, tr.ExitCode)
		if why != "" {
			c.Discarded = why
			fmt.Fprintf(&log, "Not accepted: %s\n", why)
		}
	} else if gone, checked := e.proofGone(ctx, ws.Dir); checked {
		c.ProofGone = boolp(gone)
		fmt.Fprintf(&log, "Flaw re-check: gone=%v\n", gone)
		if !gone {
			c.Discarded = "the flaw is still there"
		}
	} else if e.res.NoTests {
		c.Discarded = "nothing could check this change: there is no test for the flaw, and the project's test command runs no tests"
	} else if gone, checked := e.placeClean(ctx, ws.Dir); checked && !gone {
		// The change may still be right: the value can be checked before it
		// gets here. So it is not refused, but whoever reviews it has to know.
		c.StillReported = true
		log.WriteString("Kestiro's own check still reports this place.\n")
	}
	switch {
	case c.Discarded != "":
		flaw(StepFailed, c.Discarded, nil)
	case c.ProofGone != nil && *c.ProofGone:
		flaw(StepDone, ShownText(shownBy(scan.Kind(e.f.Kind), reg, c)), nil)
	default:
		flaw(StepSkipped, "Nothing here can show whether the flaw is gone", nil)
	}
	if probs, checked := validateFiles(ws.Dir, files, e.base.Dir); checked {
		c.Valid = boolp(len(probs) == 0)
		if len(probs) > 0 {
			c.Discarded = "changed files are invalid: " + strings.Join(probs, "; ")
		}
	}
	if c.Discarded == "" {
		if err := e.checkFiles(ctx, ws.Dir, c); err != nil {
			return err
		}
	}
	c.TestLog = log.String()
	return nil
}

// notInstallable rules a candidate out when the packages could not be
// installed after it changed the files that decide about them. The unchanged
// project could be installed, so the other candidates are still worth a try.
func (e *engine) notInstallable(ctx context.Context, c *Candidate, err error) bool {
	var pe *verify.PackagesError
	if ctx.Err() != nil || !errors.As(err, &pe) {
		return false
	}
	for _, f := range e.lang.Plan.Files {
		if slices.Contains(c.Files, f) {
			c.TestsPassed = false
			c.Discarded = "the project's packages cannot be installed with this change"
			c.TestLog = redact.String(strings.TrimSpace(pe.Err.Error() + "\n" + pe.Output))
			return true
		}
	}
	return false
}

// projectTests runs the project's own tests on a candidate. done is true when
// they rule it out.
func (e *engine) projectTests(ctx context.Context, dir string, c *Candidate, log *strings.Builder) (done bool, err error) {
	end := e.step(StepTests, c.N, fmt.Sprintf("Running your tests with candidate %d", c.N))
	r, counts, ranNone, err := e.runTests(ctx, dir)
	if err != nil {
		return false, err
	}
	c.Tests = counts.compare(e.res.TestsBefore)
	defer func() {
		if c.TestsPassed {
			end(StepDone, orText(counts.String(), "They pass"), counts)
		} else {
			end(StepFailed, c.Discarded, counts)
		}
	}()
	c.TestsPassed = passed(r) && (!ranNone || e.res.NoTests)
	fmt.Fprintf(log, "Tests (%s): exit %d in %s\n", e.res.TestCmd, r.ExitCode, r.Duration.Round(time.Millisecond))
	if ranNone {
		log.WriteString("The test command ran no tests.\n")
	}
	if gone := counts.lost(e.res.TestsBefore); c.TestsPassed && len(gone) > 0 {
		c.TestsPassed = false
		c.Discarded = fmt.Sprintf("%d of the project's tests do not run any more with this change (%s)", len(gone), clipText(strings.Join(gone, ", "), 200))
		c.TestLog = log.String() + verify.Output(r, 4000)
		return true, nil
	}
	if c.TestsPassed {
		return false, nil
	}
	c.Discarded = "the project's tests fail with this change"
	if ranNone {
		c.Discarded = "the test command runs no tests with this change"
	}
	// The regression test is one of the project's tests now. When it still
	// shows the flaw, that is the reason, and not that something broke.
	if reg := e.res.Regression; reg != nil && reg.test != nil && !ranNone && strings.Contains(string(r.Stdout)+string(r.Stderr), reg.test.Marker()) {
		c.RegressionPassed, c.ProofGone = boolp(false), boolp(false)
		if c.Tests != nil && c.Tests.Failed == 1 {
			c.Discarded = "the flaw is still there: " + reg.Path + " still fails"
		} else {
			c.Discarded += ", and the flaw is still there"
		}
	}
	c.TestLog = log.String() + verify.Output(r, 4000)
	return true, nil
}

// throughChange checks that the regression test, which passes now, does so
// because of the change: with the program ending where the change begins, it
// must no longer pass. It returns why the result cannot be used. A change in a
// file that is not code, or that no run can tell anything about, is noted.
func (e *engine) throughChange(ctx context.Context, dir, parent, sha string, reg *RegressionInfo, first time.Duration, log *strings.Builder) (string, error) {
	if scan.Kind(e.f.Kind) == scan.KindDeps {
		return "", nil // the change is another version of a package
	}
	diff, err := verify.Git(ctx, dir, "diff", "-U0", "--no-color", "--no-ext-diff", "--relative", parent, sha)
	if err != nil {
		return "", err
	}
	last := ""
	places := changedAt(diff, e.f.Location)
	for tried := 0; len(places) > 0 && tried < maxPlaces; tried++ {
		loc := places[0]
		places = places[1:]
		ctl, err := e.secondRun(ctx, dir, loc, reg.test, first, true)
		if err != nil {
			return "", err
		}
		if ctl.Goes() {
			fmt.Fprintf(log, "The regression test goes through the change at %s.\n", ctl.At())
			return "", nil
		}
		if !ctl.Elsewhere() {
			last = ""
			break
		}
		last = ctl.Why()
		// The change begins with a function of its own that this test had no
		// reason to call, such as one that answers "not found". What counts is
		// the code after it.
		if after, ok := afterFunction(diff, loc); ok && ctl.StopLine > ctl.Line {
			places = append([]core.Location{after}, places...)
		}
	}
	if last != "" {
		return "the regression test does not go through the change: " + last, nil
	}
	log.WriteString("Kestiro could not check that the regression test goes through the change.\n")
	return "", nil
}

// maxPlaces is how many places of a change the regression test is tried on.
const maxPlaces = 5

// afterFunction is the first line with an effect after the function that begins
// at loc, in the same part of the change. It goes by the indentation: a line of
// the function lies deeper than its first.
func afterFunction(diff string, loc core.Location) (core.Location, bool) {
	file, at, own := "", 0, -1
	for _, l := range strings.Split(diff, "\n") {
		if strings.HasPrefix(l, "+++ ") {
			file, at = strings.TrimPrefix(strings.TrimSpace(l[4:]), "b/"), 0
			continue
		}
		if m := hunk.FindStringSubmatch(l); m != nil {
			if own >= 0 {
				break
			}
			at, _ = strconv.Atoi(m[1])
			continue
		}
		if file != loc.File || at == 0 || !strings.HasPrefix(l, "+") {
			continue
		}
		code := strings.TrimRight(l[1:], " \t\r")
		deep := len(code) - len(strings.TrimLeft(code, " \t"))
		switch {
		case at == loc.StartLine:
			own = deep
		case own >= 0 && deep <= own && !noEffect.MatchString(code) && strings.Trim(code, " \t(){}[];,") != "":
			return core.Location{File: file, StartLine: at}, true
		}
		at++
	}
	return core.Location{}, false
}

var hunk = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// noEffect are lines that change nothing by themselves: comments, and names
// that other lines of the change then use.
var noEffect = regexp.MustCompile(`^\s*(?:$|//|/\*|\*|#(?:\s|include\b|$)|import\b|from\s+\S+\s+import\b|package\b|use\s+[\w\\:]|using\s+[\w.]+;|require(?:_relative)?\s*\(?['"]|(?:const|let|var)\s+[^=]+=\s*require\()`)

// goImport is a line of a Go import block.
var goImport = regexp.MustCompile(`^\s*(?:[\w.]+\s+)?"[\w./~-]+"\s*$`)

// changedAt returns up to three places that a change begins at, the one closest
// to the reported line first. Parts that only add imports or comments are left
// out: no test can tell whether it goes through those.
func changedAt(diff string, near core.Location) []core.Location {
	var out []core.Location
	file, open := "", false // open: the last part has no line with an effect yet
	for _, l := range strings.Split(diff, "\n") {
		if open && strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++ ") {
			if open = noEffect.MatchString(l[1:]) || strings.HasSuffix(file, ".go") && goImport.MatchString(l[1:]); open {
				out[len(out)-1].StartLine++
			}
			continue
		}
		if open && (strings.HasPrefix(l, "@@") || strings.HasPrefix(l, "diff ")) {
			out, open = out[:len(out)-1], false
		}
		if strings.HasPrefix(l, "+++ ") {
			if file = strings.TrimPrefix(strings.TrimSpace(l[4:]), "b/"); file == "/dev/null" {
				file = ""
			}
		} else if m := hunk.FindStringSubmatch(l); m != nil && file != "" {
			n, _ := strconv.Atoi(m[1])
			if m[2] == "0" {
				n++ // lines were only taken out: the one after them
			}
			out, open = append(out, core.Location{File: file, StartLine: n}), m[2] != "0"
		}
	}
	if open {
		out = out[:len(out)-1]
	}
	far := func(l core.Location) int {
		d := l.StartLine - near.StartLine
		if d < 0 {
			d = -d
		}
		if l.File != near.File {
			d += 1 << 20
		}
		return d
	}
	sort.SliceStable(out, func(i, j int) bool { return far(out[i]) < far(out[j]) })
	return out[:min(3, len(out))]
}

// proofGone re-runs the finding's own check where there is no test.
func (e *engine) proofGone(ctx context.Context, dir string) (gone, checked bool) {
	switch scan.Kind(e.f.Kind) {
	case scan.KindSecrets:
		_, still := verify.SecretAt(dir, e.f)
		return !still, true
	case scan.KindConfig, scan.KindCI:
		if e.f.Source != findings.SystemActor && scan.RuleByID(e.f.RuleID) == nil {
			return false, false
		}
		full, err := verify.SafeJoin(dir, e.f.Location.File)
		if err != nil {
			return false, false
		}
		if _, err := os.Stat(full); err != nil {
			return true, true
		}
		return e.ruleGone(ctx, dir)
	case scan.KindDeps:
		p, err := PackageNow(ctx, dir, e.f)
		if err != nil || p.Unknown != "" || p.Found && p.Fixed == "" {
			return false, false
		}
		return len(p.Flawed) == 0, true
	}
	return false, false
}

// placeClean is ruleGone for code: whether the rule that found the flaw is
// quiet about its place now. checked is false when that says nothing, because
// the rule does not find the flaw in the old code from this file alone.
func (e *engine) placeClean(ctx context.Context, dir string) (gone, checked bool) {
	if e.f.Source != findings.SystemActor || scan.RuleByID(e.f.RuleID) == nil {
		return false, false
	}
	if _, err := verify.SafeJoin(dir, e.f.Location.File); err != nil {
		return false, false
	}
	before, err := verify.RuleLines(ctx, e.base.Dir, e.f)
	if err != nil || !slices.Contains(before, e.f.Location.StartLine) {
		return false, false
	}
	return e.ruleGone(ctx, dir)
}

// ruleGone runs the finding's rule on its file again.
func (e *engine) ruleGone(ctx context.Context, dir string) (gone, checked bool) {
	now, err := verify.RuleLines(ctx, dir, e.f)
	if err != nil {
		return false, false
	}
	if len(now) == 0 {
		return true, true
	}
	// The file may hold the same flaw in other places. Only the reported
	// one has to go.
	before, err := verify.RuleLines(ctx, e.base.Dir, e.f)
	if err != nil || len(now) >= len(before) {
		return false, err == nil
	}
	diff, err := verify.Git(ctx, dir, "diff", "-U0", "--relative", e.ri.Head, "HEAD", "--", e.f.Location.File)
	if err != nil {
		return false, false
	}
	from, to := movedTo(diff, e.f.Location.StartLine)
	for _, l := range now {
		if l >= from && l <= to {
			return false, true
		}
	}
	return true, true
}

var hunkHead = regexp.MustCompile(`(?m)^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// movedTo is where a line of the old file is in the new one, by a diff
// without context lines. A changed line gives all lines that replace it (none:
// to is before from).
func movedTo(diff string, line int) (from, to int) {
	num := func(s string) int {
		if s == "" {
			return 1
		}
		n, _ := strconv.Atoi(s)
		return n
	}
	shift := 0
	for _, m := range hunkHead.FindAllStringSubmatch(diff, -1) {
		old, oldN, now, nowN := num(m[1]), num(m[2]), num(m[3]), num(m[4])
		switch {
		case oldN == 0 && old < line, oldN > 0 && old+oldN <= line:
			shift += nowN - oldN
		case oldN > 0 && old <= line:
			return now, now + nowN - 1
		}
	}
	return line + shift, line + shift
}

// reviewAll asks the reviewer about every candidate that passed its checks.
func (e *engine) reviewAll(ctx context.Context) error {
	for _, c := range e.res.Candidates {
		if c.Discarded != "" || !c.TestsPassed || c.Review != nil || c.Unreviewed {
			continue
		}
		if e.verifier == (router.ModelRef{}) {
			c.Unreviewed = true
			e.step(StepReview, c.N, "Reviewing the change")(StepSkipped, unreviewed, nil)
			e.note("%s", unreviewed)
			continue
		}
		done := e.step(StepReview, c.N, fmt.Sprintf("A second model (%s) reviews candidate %d", e.verifier, c.N))
		rv, res, err := paid(ctx, e, fmt.Sprintf("review-%d", c.N), func() (*Review, *router.Result, error) {
			return review(ctx, e.o.Models, e.f, e.verifier, e.o.Scope, e.res.RootCause, c.Diff, c.TestLog)
		})
		e.track(res)
		if err != nil {
			done(StepFailed, shortErr(err), nil)
			if ctx.Err() != nil {
				return ctx.Err() // stopped: the review is asked for again
			}
			var ee *core.ExitError
			if errors.As(err, &ee) && (ee.Code == core.ExitRefused || ee.Code == core.ExitPartial) {
				c.Discarded, e.enough = "not reviewed: "+shortErr(err), true
				e.note("Stopped reviewing: %s", shortErr(err))
				return nil
			}
			c.Discarded = "the review did not finish (" + shortErr(err) + ")"
			continue
		}
		rv.Model, rv.Family = e.verifier.String(), e.vfamily
		if res != nil {
			rv.Model = res.Provider + ":" + res.Model
		}
		c.Review = rv
		if !rv.Approved() {
			c.Discarded = "the reviewer did not approve it"
			if why := rv.Reason(); why != "" {
				c.Discarded += ": " + why
			}
			done(StepFailed, fmt.Sprintf("Not approved (%.2f). %s", rv.Score, rv.Reason()), nil)
		} else {
			done(StepDone, fmt.Sprintf("Approved (%.2f). %s", rv.Score, rv.Notes), nil)
		}
	}
	return nil
}

// unreviewed is what people read about an upgrade that no model reviewed.
const unreviewed = "No model is connected, so no model reviewed this version change. Kestiro never merges a change like this on its own"

func refText(r router.ModelRef) string {
	if r == (router.ModelRef{}) {
		return ""
	}
	return r.String()
}

func (e *engine) cleanupRefs() {
	for _, r := range e.refs {
		_, _ = verify.Git(context.Background(), e.o.Root, "update-ref", "-d", r)
	}
}

// finish keeps the winner as the fix branch, signs the evidence, opens the
// pull request and marks the finding.
func (e *engine) finish(ctx context.Context, win *Candidate) (*Result, error) {
	o, res := e.o, e.res
	res.Winner, res.Commit, res.Shown = win.N, win.Commit, win.Shown
	if _, err := verify.Git(ctx, o.Root, "branch", res.Branch, win.Commit); err != nil {
		return nil, err
	}
	res.Outcome, res.Text = OutcomeReady, OutcomeReady.Text()
	if win.StillReported {
		e.note(stillReported)
	}
	if err := e.writeEvidence(ctx, win); err != nil {
		return nil, err
	}
	res.PRBody = PRBody(res, e.f, win)
	reason := "fix ready on branch " + res.Branch
	if !o.NoPR {
		done := e.step(StepPropose, 0, "Opening the "+o.Host.Kind().Request()+" on "+o.Host.Kind().Name())
		pr, err := Propose(ctx, Proposal{Host: o.Host, Root: o.Root, Base: e.ri.Head, Commit: win.Commit, Branch: res.Branch, Onto: res.DefaultBranch,
			Protected: o.ProtectedBranches, Title: PRTitle(e.f), Body: res.PRBody, Draft: o.Draft, Status: StatusLine(e.f.ID, res.Shown)})
		if err != nil {
			return res, err
		}
		done(StepDone, pr.URL, nil)
		res.PR = pr
		reason = fmt.Sprintf("fix proposed in %s #%d (%s)", o.Host.Kind().Request(), pr.Number, res.Branch)
	}
	if _, err := o.Store.UpdateStatus(ctx, o.ProjectID, e.f.UID, findings.StatusChange{To: core.StatusFixing, Reason: reason, Actor: o.Actor}); err != nil {
		e.note("The finding's status could not be updated: %s", shortErr(err))
	}
	return res, nil
}

func (e *engine) writeEvidence(ctx context.Context, win *Candidate) error {
	o, res := e.o, e.res
	if o.Signer == nil || o.EvidenceDir == "" {
		e.note("No signing key is set up, so no signed evidence was written.")
		return nil
	}
	dir := filepath.Join(o.EvidenceDir, safe(o.ProjectID), safe(e.f.ID)+"-fix-"+e.now().Format("20060102T150405Z")+"-"+verify.NewNonce()[:6])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create evidence folder: %w", err)
	}
	put := func(name, content string) error {
		return os.WriteFile(filepath.Join(dir, name), []byte(redact.String(content)), 0o600)
	}
	summary, _ := json.MarshalIndent(map[string]any{
		"finding": map[string]any{"id": e.f.ID, "title": e.f.Title, "rule": e.f.RuleID, "kind": e.f.Kind, "file": e.f.Location.File,
			"line": e.f.Location.StartLine, "source": e.f.Source},
		"branch": res.Branch, "commit": win.Commit, "base_commit": res.Base, "fix_model": res.Fixer, "fix_model_family": res.FixerFamily,
		"review_model": res.Verifier, "review_model_family": res.VerifierFamily, "test_command": res.TestCmd, "build_command": res.BuildCmd,
		"isolation": res.Isolation, "shown_by": res.Shown, "tests_before": res.TestsBefore, "linters_before": res.LintersBefore, "root_cause": res.RootCause, "regression_test": res.Regression, "candidates": res.Candidates, "winner": win.N,
		"created_at": e.now().Format(time.RFC3339),
	}, "", "  ")
	for name, content := range map[string]string{"fix.json": string(summary), "fix.patch": win.Diff, "tests.txt": win.TestLog} {
		if err := put(name, content); err != nil {
			return fmt.Errorf("write evidence: %w", err)
		}
	}
	if res.Regression != nil && res.Regression.test != nil {
		if err := put("regression-"+filepath.Base(res.Regression.Path), res.Regression.test.Content); err != nil {
			return err
		}
	}
	pred := evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Models: res.Models.Models, Repository: redact.String(e.ri.Remote),
		Commit: win.Commit, Kind: "fix-proof", Counts: map[string]int{"candidates": len(res.Candidates)}}
	env, err := evidence.Bundle(dir, pred, o.Signer)
	if err != nil {
		return fmt.Errorf("sign evidence: %w", err)
	}
	res.Proof = dir
	if len(env.Signatures) > 0 {
		res.ProofKey = env.Signatures[0].KeyID
	}
	return nil
}

func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}
