// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package verify reproduces a finding in an isolated sandbox and labels it
// (DET-020). A finding becomes Confirmed only when a reproduction succeeds,
// its proof is written to a signed evidence bundle and the finding store
// accepts that bundle. A check that ran and could not show the flaw marks
// the finding "not reproduced". A check that could not run changes nothing.
//
// How each kind of finding is checked:
//   - Code (and AI, front-end, CMS, MCP code): the model writes a new test
//     that fails while the flaw exists. The project's packages are installed
//     first, in a step of their own that reaches only the project's package
//     registries (--offline uses packages installed earlier). The test then
//     runs with no network at all. Reproduced when it fails and prints a
//     one-time marker.
//   - Secrets: a live check against the provider, off by default because it
//     sends the secret to the provider. Without it, Kestiro only confirms the
//     value is still in the file and leaves the label alone.
//   - Dependencies: Kestiro confirms the vulnerable version is still
//     declared and that the project's code imports the package, then runs a
//     generated reachability test in the sandbox.
//   - Settings and CI files: Kestiro's own rule is re-run on the file. If it
//     no longer matches, the finding is not reproduced. If it still matches
//     and the finding is about a script that runs a stranger's text, that
//     script is run with such a text, and the finding is reproduced when a
//     command in the text ran. For all others the label is left alone: that a
//     rule matches is not a reproduced flaw.
package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
)

// Outcome of a verification.
type Outcome string

const (
	Reproduced    Outcome = "reproduced"
	NotReproduced Outcome = "not_reproduced"
	Inconclusive  Outcome = "inconclusive"
)

// Text is the customer wording.
func (o Outcome) Text() string {
	switch o {
	case Reproduced:
		return "Confirmed (proof attached)"
	case NotReproduced:
		return "Not reproduced"
	case Inconclusive:
		return "Could not check"
	}
	return string(o)
}

// Method names how a finding was checked.
const (
	MethodTest         = "generated test"
	MethodLive         = "live check with the provider"
	MethodPresence     = "value still in the file"
	MethodReachability = "reachability test"
	MethodVersion      = "declared version"
	MethodRule         = "rule re-check"
)

// Options configure Run.
type Options struct {
	Store     *findings.Store
	ProjectID string
	// Root is the project folder.
	Root string
	// Model writes proof tests; nil means code findings cannot be checked.
	Model     Completer
	ModelName string
	Scope     budget.Scope
	Sandbox   *Sandbox
	// Live allows live secret checks (off by default).
	Live bool
	// Rotate configures provider endpoints for live checks.
	Rotate rotate.Options
	// Signer signs proof bundles; EvidenceDir is where they are kept.
	Signer      *evidence.Signer
	EvidenceDir string
	// Offline blocks package registry access in the sandbox.
	Offline bool
	Actor   string
	TempDir string
	// Attempts is how many tests the model may write (default 2: one repair).
	Attempts int
	// DB keeps finished steps, so a check that was killed continues without
	// paying the model twice (default: the sandbox's database).
	DB  *store.DB
	Now func() time.Time
	Log func(string)

	// keepOpen leaves the finding as it is when the test does not show the
	// flaw (checks nobody asked for one by one, see RunAuto).
	keepOpen bool
}

// SandboxInfo is what a proof records about the run.
type SandboxInfo struct {
	RunID     string `json:"run_id"`
	Runner    string `json:"runner"`
	Isolation string `json:"isolation"`
	Image     string `json:"image,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Network   string `json:"network"`
	Duration  string `json:"duration"`
	// Note says why a stronger available isolation was not used.
	Note string `json:"note,omitempty"`
	// Packages is the separate step that installed the project's packages.
	Packages *sandbox.PackagesInfo `json:"packages,omitempty"`
}

// Result is one verification.
type Result struct {
	ID       string             `json:"id"`
	Title    string             `json:"title"`
	Kind     string             `json:"kind"`
	Outcome  Outcome            `json:"outcome"`
	Text     string             `json:"outcome_text"`
	Method   string             `json:"method"`
	Reason   string             `json:"reason"`
	Label    core.ProofLabel    `json:"label"`
	Status   core.FindingStatus `json:"status"`
	Proof    string             `json:"proof,omitempty"`
	ProofKey string             `json:"proof_key,omitempty"`
	Sandbox  *SandboxInfo       `json:"sandbox,omitempty"`
	Test     *ProofTest         `json:"test,omitempty"`
	Models   ModelUse           `json:"models"`
	// Resumed is true when steps of an earlier, interrupted check were used.
	Resumed bool `json:"resumed,omitempty"`
	// Blocked says what was missing when the check could not run.
	Blocked string `json:"blocked,omitempty"`
}

// BlockedPackages means the project's packages could not be installed.
const BlockedPackages = "packages"

func (o *Options) log(format string, a ...any) {
	if o.Log != nil {
		o.Log(redact.String(fmt.Sprintf(format, a...)))
	}
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// Run verifies one finding (ref is KST-12, 12 or an internal id).
func Run(ctx context.Context, o Options, ref string) (*Result, error) {
	if o.Store == nil {
		return nil, errors.New("verify: no finding store")
	}
	if o.Attempts <= 0 {
		o.Attempts = 2
	}
	if o.Actor == "" {
		o.Actor = "kestiro verify"
	}
	f, err := o.Store.Get(ctx, o.ProjectID, ref)
	if err != nil {
		return nil, err
	}
	res := &Result{ID: f.ID, Title: f.Title, Kind: f.Kind, Label: f.Label, Status: f.Status}
	var out *check
	switch scan.Kind(f.Kind) {
	case scan.KindSecrets:
		out, err = o.verifySecret(ctx, f)
	case scan.KindDeps:
		out, err = o.verifyDependency(ctx, f)
	case scan.KindConfig, scan.KindCI:
		out, err = o.verifyRule(ctx, f)
	default:
		out, err = o.verifyWithTest(ctx, f, GoalReproduce, "")
	}
	if err != nil {
		return nil, err
	}
	res.Method, res.Reason, res.Outcome, res.Models, res.Test, res.Resumed = out.method, out.reason, out.outcome, out.models, out.test, out.resumed
	res.Blocked = out.blocked
	if out.run != nil {
		res.Sandbox = out.run
	}
	switch out.outcome {
	case Reproduced:
		dir, err := o.writeProof(ctx, f, out)
		if err != nil {
			return nil, err
		}
		nf, rep, err := o.Store.Verify(ctx, o.ProjectID, f.UID, dir, o.Actor)
		if err != nil {
			return nil, err
		}
		if nf.Status == core.StatusNotReproduced || nf.Status == core.StatusFixed {
			// The flaw is there, so it goes back on the list of open findings.
			// An accepted risk stays accepted: a person decided that.
			nf, err = o.Store.UpdateStatus(ctx, o.ProjectID, f.UID, findings.StatusChange{To: core.StatusOpen,
				Reason: "kestiro verify (" + out.method + "): the flaw was reproduced", Actor: o.Actor})
			if err != nil {
				return nil, err
			}
		}
		res.Proof, res.ProofKey, res.Label, res.Status = dir, rep.KeyID, nf.Label, nf.Status
	case NotReproduced:
		if o.keepOpen {
			break
		}
		// What is no longer in the project is fixed: a scan that sees it again
		// puts it back on the list. This is Kestiro's own result, not a
		// person's decision, so it is never remembered for other findings.
		to := core.StatusNotReproduced
		if out.gone || o.provenRuleGone(ctx, f) {
			to = core.StatusFixed
		}
		nf, err := o.Store.UpdateStatus(ctx, o.ProjectID, f.UID, findings.StatusChange{To: to,
			Reason: "kestiro verify (" + out.method + "): " + out.reason, Actor: findings.SystemActor})
		if err != nil {
			return nil, err
		}
		res.Label, res.Status = nf.Label, nf.Status
	}
	res.Text = res.Outcome.Text()
	// The result is stored, so the saved steps are no longer needed.
	if err := out.saved.Finish(ctx); err != nil {
		o.log("%v", err)
	}
	return res, nil
}

// check is the internal result of one method.
type check struct {
	outcome Outcome
	method  string
	reason  string
	models  ModelUse
	test    *ProofTest
	run     *SandboxInfo
	output  string
	// files are extra proof files (name -> content).
	files  map[string]string
	commit string
	dirty  bool
	facts  map[string]any
	// saved holds the steps of this check, for continuing after a crash.
	saved   *checkpoint.Run
	resumed bool
	blocked string
	// gone means that what the scanner matched is no longer in the project.
	gone bool
}

// savedTest is a paid model answer, and savedRun a finished run of it that
// was not clean.
type savedTest struct {
	Test    ProofTest `json:"test"`
	Content string    `json:"content"`
	Use     ModelUse  `json:"use"`
}

type savedRun struct {
	Why    string       `json:"why"`
	Output string       `json:"output"`
	Run    *SandboxInfo `json:"run"`
}

// openSaved finds the steps of an interrupted check of the same finding on
// the same code.
func (o *Options) openSaved(ctx context.Context, f *findings.Finding, goal Goal, extra string) (*checkpoint.Run, error) {
	db := o.DB
	if db == nil && o.Sandbox != nil {
		db = o.Sandbox.DB
	}
	if db == nil {
		return nil, nil
	}
	return checkpoint.Open(ctx, db, checkpoint.Job{Kind: "verify", ProjectID: o.ProjectID, Subject: f.UID, Fingerprint: o.fingerprint(f, goal, extra)})
}

// fingerprint names the finding, the code it is in and the model asked.
func (o *Options) fingerprint(f *findings.Finding, goal Goal, extra string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d|%s|%s\n", goal, f.RuleID, f.Title, f.Location.File, f.Location.StartLine, extra, o.ModelName)
	if full, err := SafeJoin(o.Root, f.Location.File); err == nil {
		if fh, err := os.Open(full); err == nil {
			_, _ = io.Copy(h, io.LimitReader(fh, 32<<20))
			fh.Close()
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func inconclusive(method, format string, a ...any) *check {
	return &check{outcome: Inconclusive, method: method, reason: fmt.Sprintf(format, a...)}
}

func runInfo(r sandbox.Result) *SandboxInfo {
	return &SandboxInfo{RunID: r.ID, Runner: r.Runner, Isolation: r.Isolation.String(), Image: r.Image, ExitCode: r.ExitCode,
		Network: string(r.Network), Duration: r.Duration.Round(time.Millisecond).String(), Packages: r.Packages}
}

// verifyWithTest has the model write a failing test and runs it.
func (o *Options) verifyWithTest(ctx context.Context, f *findings.Finding, goal Goal, extra string) (*check, error) {
	method := MethodTest
	if goal == GoalReachability {
		method = MethodReachability
	}
	if o.Model == nil {
		return inconclusive(method, "no model is connected to write the test (connect one with kestiro models connect)"), nil
	}
	if o.Sandbox == nil {
		return inconclusive(method, "no isolated place to run it is set up"), nil
	}
	lang := DetectLang(o.Root, f.Location.File)
	sb := o.Sandbox.ForLang(lang)
	if _, err := sb.Select(ctx, sandbox.PurposeVerify); err != nil {
		var ee *core.ExitError
		if errors.As(err, &ee) && ee.Code == core.ExitRefused {
			return inconclusive(method, "%s", ee.Err.Error()), nil
		}
		return nil, err
	}
	if sb.Log == nil {
		sb.Log = o.Log
	}
	network := goal == GoalReachability || sb.NeedsNetwork(lang)
	if o.Offline {
		network = false
	}
	ws, err := NewWorkspace(ctx, o.Root, o.TempDir, false)
	if err != nil {
		return nil, err
	}
	defer ws.Close()
	if err := ws.Need(o.Root, f.Location.File); err != nil {
		return nil, err
	}
	saved, err := o.openSaved(ctx, f, goal, extra)
	if err != nil {
		return nil, err
	}
	c := &check{method: method, commit: ws.Commit, dirty: ws.Dirty, saved: saved}
	// Install the project's packages before paying a model: without them no
	// test can run.
	if err := sb.Install(ctx, RunSpec{Purpose: sandbox.PurposeVerify, Dir: ws.Dir, Lang: lang, Network: network}); err != nil {
		var pe *PackagesError
		if !errors.As(err, &pe) {
			return nil, err
		}
		c.saved, c.blocked = nil, BlockedPackages // keep what an earlier try saved
		c.outcome, c.reason = Inconclusive, redact.String(pe.Error())
		return c, nil
	}
	var prev *ProofTest
	var prevOut string
	for attempt := 1; attempt <= o.Attempts; attempt++ {
		var st savedTest
		var sr savedRun
		have, err := saved.Load(ctx, fmt.Sprintf("test-%d", attempt), &st)
		if err != nil {
			return nil, err
		}
		if have {
			c.resumed = true
			c.models.Merge(st.Use)
			st.Test.Content = st.Content
			if ran, err := saved.Load(ctx, fmt.Sprintf("run-%d", attempt), &sr); err != nil {
				return nil, err
			} else if ran {
				prev, prevOut, c.test, c.run, c.output = &st.Test, sr.Output, &st.Test, sr.Run, sr.Output
				c.outcome, c.reason = Inconclusive, sr.Why
				continue
			}
		}
		pt, use := &st.Test, ModelUse{}
		if have {
			o.log("Using the test the model already wrote for %s", f.ID)
		} else {
			pt, use, err = GenerateProofTest(ctx, o.Model, TestRequest{Finding: f, Root: ws.Dir, Goal: goal, Task: "verify", Model: o.ModelName,
				Scope: o.Scope, Extra: extra, Previous: prev, PreviousOutput: prevOut, Lang: lang})
			if err == nil {
				if err := saved.Save(ctx, fmt.Sprintf("test-%d", attempt), savedTest{Test: *pt, Content: pt.Content, Use: use}); err != nil {
					return nil, err
				}
			}
		}
		c.models.Merge(use)
		if err != nil {
			var ee *core.ExitError
			if errors.As(err, &ee) || budget.IsExceeded(err) || ctx.Err() != nil {
				return nil, err // budget, no model, refusals: stop
			}
			o.log("The model's test was not usable: %v", err)
			prevOut = err.Error()
			if attempt == o.Attempts {
				c.outcome, c.reason = Inconclusive, "the model did not produce a usable test ("+redact.String(err.Error())+")"
				return c, nil
			}
			continue
		}
		o.log("Running %s in isolation (try %d of %d)", pt.Path, attempt, o.Attempts)
		tr, err := sb.RunProofTest(ctx, sandbox.PurposeVerify, ws.Dir, pt, lang, network)
		if err != nil {
			var pe *PackagesError
			if errors.As(err, &pe) {
				c.saved, c.blocked = nil, BlockedPackages
				c.outcome, c.reason = Inconclusive, redact.String(pe.Error())
				return c, nil
			}
			return nil, err
		}
		c.test, c.run, c.output = pt, runInfo(tr.Result), tr.Output
		c.run.Note = sb.Note()
		var ctl *Control
		if (tr.Reproduced() || tr.Clean()) && goal != GoalReachability {
			if ctl, err = o.control(ctx, sb, ws.Dir, f.Location, pt, lang, network, tr.Result.Duration, tr.Clean()); err != nil {
				return nil, err
			}
			if ctl != nil && tr.Reproduced() {
				c.facts, c.files = map[string]any{"control": ctl}, map[string]string{"second-run.txt": ctl.Output}
			}
		}
		switch {
		case tr.Reproduced() && (ctl == nil || ctl.Goes()):
			c.outcome = Reproduced
			c.reason = fmt.Sprintf("the test %s failed and showed the flaw%s", pt.Path, goesThrough(ctl, f, goal))
			return c, nil
		case tr.Clean() && (ctl == nil || ctl.Goes()):
			c.outcome = NotReproduced
			c.reason = fmt.Sprintf("the test %s passed: the flaw did not show%s", pt.Path, goesThrough(ctl, f, goal))
			return c, nil
		case ctl != nil && !ctl.Elsewhere():
			// Another test would end the same way, so no model is asked again.
			what := "failed and showed a flaw"
			if tr.Clean() {
				what = "passed"
			}
			c.outcome, c.facts, c.files = Inconclusive, nil, nil
			c.reason = fmt.Sprintf("the test %s %s, but %s", pt.Path, what, ctl.Why())
			return c, nil
		}
		why := fmt.Sprintf("the test did not run cleanly (exit code %d)", tr.ExitCode)
		if ctl != nil {
			why = ctl.Why()
			tr.Output = "This test does not prove the finding: " + why + ". Write one that runs the reported code.\n" + tr.Output
			c.facts, c.files = nil, nil
		} else if tr.TimedOut {
			why = "the test ran out of time"
		} else if tr.Result.LimitHit == "disk" {
			why = "the test was stopped because it wrote more than 10 GB to the disk"
		} else if tr.ExitCode == 0 && tr.MarkerSeen {
			why = "the test printed the marker but did not fail"
		} else if tr.NoTests {
			why = "the command succeeded without running the test"
		}
		o.log("%s", why)
		prev, prevOut = pt, tr.Output
		if err := ctx.Err(); err != nil {
			return nil, err // stopped by the user: this run says nothing
		}
		if err := saved.Save(ctx, fmt.Sprintf("run-%d", attempt), savedRun{Why: why, Output: tr.Output, Run: c.run}); err != nil {
			return nil, err
		}
		// The next test must be a new file name if the old one stays.
		_ = os.Remove(filepath.Join(ws.Dir, filepath.FromSlash(pt.Path)))
		c.outcome, c.reason = Inconclusive, why
	}
	return c, nil
}

// goesThrough is what a second run showed. Files such as templates have none.
func goesThrough(ctl *Control, f *findings.Finding, goal Goal) string {
	if ctl != nil {
		return "; it goes through " + ctl.At()
	}
	if goal == GoalReachability || f.Location.StartLine < 1 {
		return ""
	}
	return fmt.Sprintf("; for this kind of file Kestiro cannot check that it goes through line %d of %s", f.Location.StartLine, f.Location.File)
}

// ---------------------------------------------------------------------------
// Secrets

// SecretAt reads the credential at a finding's location from the project.
// For AWS it pairs the access key ID with the secret access key in the same
// file. ok is false when no supported value is there any more.
func SecretAt(root string, f *findings.Finding) (rotate.Credential, bool) {
	full, err := SafeJoin(root, f.Location.File)
	if err != nil {
		return rotate.Credential{}, false
	}
	data, err := os.ReadFile(full)
	if err != nil || len(data) > 8<<20 {
		return rotate.Credential{}, false
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	start, end := f.Location.StartLine, f.Location.EndLine
	if end < start {
		end = start
	}
	pick := func(lo, hi int) []string {
		var vals []string
		for i := lo; i <= hi && i <= len(lines); i++ {
			if i < 1 {
				continue
			}
			l := lines[i-1]
			for _, m := range redact.Find(l, redact.Options{}) {
				vals = append(vals, l[m.Start:m.End])
			}
		}
		return vals
	}
	for _, v := range pick(start, end) {
		p, kind, ok := rotate.Detect(v)
		if !ok {
			p, kind, ok = rotate.DetectRule(f.RuleID, v)
		}
		if !ok {
			continue
		}
		c := rotate.Credential{Provider: p, Kind: kind, Value: v}
		if p == "aws" {
			c.ID = v
			c.Value = nearest(lines, start, awsSecretRe, 1)
		} else if more, found := rotate.FindIn(text, start, end); found && more.Provider == p {
			return more, true // with the parts that stand elsewhere in the file
		}
		return c, true
	}
	// A finding on the secret key line: pair it with the key ID.
	if sec := awsSecretRe.FindStringSubmatch(strings.Join(lines[max(0, start-1):min(len(lines), end)], "\n")); sec != nil {
		if id := nearest(lines, start, awsIDRe, 0); id != "" {
			return rotate.Credential{Provider: "aws", Kind: "AWS access key", ID: id, Value: sec[1]}, true
		}
	}
	return rotate.FindIn(text, start, end)
}

// nearest returns group g of the match of re closest to line (1-based), so
// a file with several AWS keys pairs each ID with the secret next to it.
func nearest(lines []string, line int, re *regexp.Regexp, g int) string {
	best, dist := "", -1
	for i, l := range lines {
		m := re.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		d := i + 1 - line
		if d < 0 {
			d = -d
		}
		if dist < 0 || d < dist {
			best, dist = m[g], d
		}
	}
	return best
}

var (
	awsSecretRe = regexp.MustCompile(`(?i)aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`)
	awsIDRe     = regexp.MustCompile(`\bAKIA[A-Z2-7]{16}\b`)
)

func (o *Options) verifySecret(ctx context.Context, f *findings.Finding) (*check, error) {
	if _, err := SafeJoin(o.Root, f.Location.File); err != nil {
		return inconclusive(MethodPresence, "the finding's file cannot be read inside the project (%v), so nothing was checked", err), nil
	}
	cred, ok := SecretAt(o.Root, f)
	if !ok {
		return inconclusive(MethodPresence, "the value is no longer at %s line %d. If it was ever committed it may still be in the Git history; rotate it to be safe",
			f.Location.File, f.Location.StartLine), nil
	}
	if !o.Live {
		return inconclusive(MethodPresence, "the %s %s is still in %s. The live check is off because it sends the value to the provider; run with --live to check whether it still works, or rotate it with kestiro rotate %s",
			cred.Kind, cred.Masked(), f.Location.File, f.ID), nil
	}
	if cred.Provider == "aws" && cred.Value == "" {
		return inconclusive(MethodLive, "the AWS access key ID %s is in %s, but its secret access key is not in the same file, so it cannot be checked", cred.ID, f.Location.File), nil
	}
	prov, err := rotate.NewProvider(cred.Provider, o.Rotate)
	if err != nil {
		return inconclusive(MethodLive, "%v", err), nil
	}
	o.log("Asking %s whether %s still works", prov.Label(), cred.Masked())
	st, err := prov.Check(ctx, cred)
	if err != nil {
		return inconclusive(MethodLive, "the check with %s failed: %s", prov.Label(), redact.String(err.Error())), nil
	}
	c := &check{method: MethodLive, facts: map[string]any{
		"provider": prov.Label(), "credential": cred.Masked(), "credential_kind": cred.Kind, "live": st.Live,
		"account": st.Account, "provider_answer": st.Detail, "http_status": st.HTTPStatus, "checked_at": o.now().Format(time.RFC3339),
	}}
	if st.Live {
		c.outcome = Reproduced
		c.reason = fmt.Sprintf("%s accepted %s (%s): the leaked credential works", prov.Label(), cred.Masked(), orDash(st.Account))
	} else {
		c.outcome = NotReproduced
		c.reason = fmt.Sprintf("%s rejected %s: %s", prov.Label(), cred.Masked(), st.Detail)
	}
	return c, nil
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------------------
// Dependencies

var fixedRe = regexp.MustCompile(`Upgrade (\S+) to (\S+) or later`)

// DependencyFacts are what Kestiro knows about a vulnerable dependency.
type DependencyFacts struct {
	Package   deps.Package `json:"package"`
	Found     bool         `json:"found"`
	Declared  string       `json:"declared_version"`
	Reported  string       `json:"reported_version"`
	Fixed     string       `json:"fixed_version,omitempty"`
	Advisory  string       `json:"advisory"`
	Reach     string       `json:"reach"`
	ReachedAt string       `json:"reached_at,omitempty"`
	// UpgradeTo is the version the advice names. It is newer than Fixed when
	// that one still has other known flaws.
	UpgradeTo string `json:"-"`
}

// Dependency reads the finding's package and its current state.
func Dependency(root string, f *findings.Finding) DependencyFacts {
	df := DependencyFacts{Advisory: f.RuleID}
	name, ver := splitNameVersion(f.Location.Snippet)
	df.Reported = ver
	if m := fixedRe.FindStringSubmatch(f.Remediation); m != nil {
		df.UpgradeTo = strings.TrimRight(m[2], ",.")
		df.Fixed = df.UpgradeTo
		if own := deps.AloneFix(f.Remediation); own != "" {
			df.Fixed = own
		}
		if name == "" {
			name = m[1]
		}
	}
	fsys := os.DirFS(root)
	pkgs, _ := deps.Discover(fsys, []string{f.Location.File})
	for _, p := range pkgs {
		if deps.SameName(p.Ecosystem, p.Name, name) {
			df.Package, df.Found, df.Declared = p, true, p.Version
			break
		}
	}
	if !df.Found {
		df.Package = deps.Package{Name: name, Version: ver, File: f.Location.File}
		return df
	}
	files, _ := scan.ListFiles(context.Background(), fsys)
	var paths []string
	for _, fl := range files {
		paths = append(paths, fl.Rel)
	}
	ix := deps.BuildImportIndex(paths, func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(root, filepath.FromSlash(p))) })
	r := ix.Reach(df.Package, nil)
	switch r.State {
	case deps.ReachCalled, deps.ReachImported, deps.ReachNotCalled:
		df.Reach, df.ReachedAt = "imported", r.Where
	case deps.ReachNotImported:
		df.Reach = "not imported"
	default:
		df.Reach = "unknown"
	}
	return df
}

func splitNameVersion(s string) (string, string) {
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func (o *Options) verifyDependency(ctx context.Context, f *findings.Finding) (*check, error) {
	now, err := PackageNow(ctx, o.Root, f)
	if err != nil {
		return nil, err
	}
	df := now.DependencyFacts
	if len(now.Flawed) > 0 {
		df.Declared = now.Flawed[0] // a lock file can hold several copies
	}
	facts := map[string]any{"dependency": df}
	switch {
	case now.Unknown != "":
		return &check{outcome: Inconclusive, method: MethodVersion, facts: facts,
			reason: fmt.Sprintf("the version of %s that your project uses is not known: %s", df.Package.Name, now.Unknown)}, nil
	case !now.Found:
		return &check{outcome: NotReproduced, gone: true, method: MethodVersion, facts: facts,
			reason: fmt.Sprintf("%s is no longer declared in %s", df.Package.Name, f.Location.File)}, nil
	case df.Fixed != "" && len(now.Flawed) == 0:
		return &check{outcome: NotReproduced, gone: true, method: MethodVersion, facts: facts,
			reason: fmt.Sprintf("%s is now at %s, which includes the fix (%s)", df.Package.Name, strings.Join(now.Clean, ", "), df.Fixed)}, nil
	}
	if df.Reach == "not imported" {
		return &check{outcome: Inconclusive, method: MethodVersion, facts: facts,
			reason: fmt.Sprintf("%s %s is still declared, but your code does not import it directly, so a reachability test cannot be written", df.Package.Name, df.Declared)}, nil
	}
	extra := fmt.Sprintf("Vulnerable dependency: %s %s (%s), advisory %s.", df.Package.Name, df.Declared, df.Package.Ecosystem, df.Advisory)
	if df.Fixed != "" {
		extra += " Fixed in " + df.Fixed + "."
	}
	if df.ReachedAt != "" {
		extra += " The project imports it at " + df.ReachedAt + "."
	}
	if len(f.References) > 0 {
		extra += " References: " + strings.Join(f.References, ", ")
	}
	c, err := o.verifyWithTest(ctx, f, GoalReachability, extra)
	if err != nil {
		return nil, err
	}
	if c.facts == nil {
		c.facts = facts
	}
	if c.outcome == NotReproduced {
		// A passing reachability test does not prove the package is safe;
		// keep the label and say so.
		c.outcome = Inconclusive
		c.reason = "the reachability test passed, so the vulnerable behaviour did not show in the way your code uses the package; the vulnerable version is still declared"
	}
	return c, nil
}

// CompareVersions compares dotted versions (a leading v is ignored;
// pre-release parts sort before the release). It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	norm := func(s string) ([]int, string) {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		pre := ""
		if i := strings.IndexAny(s, "-+"); i >= 0 {
			pre, s = s[i:], s[:i]
		}
		var out []int
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(strings.TrimLeft(p, "^~=<> "))
			out = append(out, n)
		}
		return out, pre
	}
	x, xp := norm(a)
	y, yp := norm(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var xi, yi int
		if i < len(x) {
			xi = x[i]
		}
		if i < len(y) {
			yi = y[i]
		}
		if xi != yi {
			if xi < yi {
				return -1
			}
			return 1
		}
	}
	switch {
	case xp == yp:
		return 0
	case xp == "":
		return 1
	case yp == "":
		return -1
	case xp < yp:
		return -1
	}
	return 1
}

// ---------------------------------------------------------------------------
// Settings and CI files

// RuleStillMatches re-runs Kestiro's rule for f on its file.
func RuleStillMatches(ctx context.Context, root string, f *findings.Finding) (bool, error) {
	at, err := RuleLines(ctx, root, f)
	return len(at) > 0, err
}

// RuleLines are the lines of the finding's file where its rule matches now.
func RuleLines(ctx context.Context, root string, f *findings.Finding) ([]int, error) {
	hits, err := ruleHits(ctx, root, f)
	if err != nil {
		return nil, err
	}
	var at []int
	for _, h := range hits {
		at = append(at, h.Line)
	}
	return at, nil
}

func ruleHits(ctx context.Context, root string, f *findings.Finding) ([]scan.Hit, error) {
	res, err := scan.Run(ctx, scan.Options{Root: root, FS: os.DirFS(root), Kinds: []scan.Kind{scan.Kind(f.Kind)},
		Files: []string{f.Location.File}, Offline: true})
	if err != nil {
		return nil, err
	}
	var hits []scan.Hit
	for _, h := range res.Hits {
		if h.RuleID == f.RuleID && filepath.ToSlash(h.File) == f.Location.File {
			hits = append(hits, h)
		}
	}
	return hits, nil
}

// ruleGone reports whether f's rule no longer matches what f is about. Its
// file may still hold other flaws of that rule (another open port): f is only
// gone then when each of them has another title and is another finding.
func (o *Options) ruleGone(ctx context.Context, f *findings.Finding) (gone bool, others []string, err error) {
	hits, err := ruleHits(ctx, o.Root, f)
	if err != nil || len(hits) == 0 {
		return err == nil, nil, err
	}
	list, err := o.Store.List(ctx, findings.Filter{ProjectID: o.ProjectID, Kinds: []string{f.Kind}, FilePrefix: f.Location.File})
	if err != nil {
		return false, nil, err
	}
	known := map[string]string{}
	for _, g := range list {
		if g.UID != f.UID && g.RuleID == f.RuleID && g.Location.File == f.Location.File {
			known[g.Title] = g.ID
		}
	}
	for _, h := range hits {
		title := strings.TrimSpace(redact.String(h.Title))
		id := known[title]
		if title == f.Title || id == "" {
			return false, nil, nil
		}
		if !slices.Contains(others, id) {
			others = append(others, id)
		}
	}
	return true, others, nil
}

// provenRuleGone reports whether a flaw that was Confirmed before no longer
// matches Kestiro's own rule either. Its proof just stopped working too.
func (o *Options) provenRuleGone(ctx context.Context, f *findings.Finding) bool {
	if f.Label != core.LabelVerified || f.Source != findings.SystemActor || scan.RuleByID(f.RuleID) == nil {
		return false
	}
	gone, _, err := o.ruleGone(ctx, f)
	return err == nil && gone
}

func (o *Options) verifyRule(ctx context.Context, f *findings.Finding) (*check, error) {
	full, err := SafeJoin(o.Root, f.Location.File)
	if err != nil {
		return inconclusive(MethodRule, "the finding's file cannot be read inside the project (%v), so nothing was checked", err), nil
	}
	if _, err := os.Stat(full); err != nil {
		return &check{outcome: NotReproduced, gone: true, method: MethodRule, reason: f.Location.File + " no longer exists"}, nil
	}
	if f.Source != findings.SystemActor && scan.RuleByID(f.RuleID) == nil {
		return inconclusive(MethodRule, "this finding came from %s; Kestiro has no matching rule to re-check it", f.Source), nil
	}
	gone, others, err := o.ruleGone(ctx, f)
	if err != nil {
		return inconclusive(MethodRule, "the re-check failed: %v", err), nil
	}
	if gone {
		reason := "the setting is no longer in " + f.Location.File
		if len(others) > 0 {
			reason += "; the file still has " + strings.Join(others, ", ")
		}
		return &check{outcome: NotReproduced, gone: true, method: MethodRule, reason: reason}, nil
	}
	if c, err := o.verifyPipeline(ctx, f); c != nil || err != nil {
		return c, err
	}
	return inconclusive(MethodRule, "the setting is still in %s. Kestiro reads it from the file; there is nothing to run that would show the flaw, so it does not become Confirmed. Fix it with kestiro fix %s", f.Location.File, f.ID), nil
}

// ---------------------------------------------------------------------------
// Proof bundles

func (o *Options) writeProof(ctx context.Context, f *findings.Finding, c *check) (string, error) {
	if o.Signer == nil || o.EvidenceDir == "" {
		return "", core.Refused("no signing key is set up, so the proof cannot be signed and the finding stays unconfirmed")
	}
	stamp := o.now().Format("20060102T150405Z")
	dir := filepath.Join(o.EvidenceDir, safeName(o.ProjectID), safeName(f.ID)+"-"+stamp+"-"+NewNonce()[:6])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create proof folder: %w", err)
	}
	ri := Inspect(ctx, o.Root, "")
	commit := c.commit
	if commit == "" {
		commit = ri.Head
	}
	result := map[string]any{
		"finding": map[string]any{"id": f.ID, "rule": f.RuleID, "title": f.Title, "kind": f.Kind, "severity": f.Severity,
			"file": f.Location.File, "line": f.Location.StartLine, "cwe": f.CWE, "source": f.Source},
		"outcome": c.outcome, "method": c.method, "reason": c.reason, "checked_at": o.now().Format(time.RFC3339),
		"commit": commit, "dirty": c.dirty || ri.Dirty,
	}
	if c.run != nil {
		result["sandbox"] = c.run
	}
	if c.test != nil {
		result["test"] = map[string]any{"path": c.test.Path, "command": c.test.Command, "marker": c.test.Marker(), "file": "proof-" + filepath.Base(c.test.Path)}
		if err := writeFile(dir, "proof-"+filepath.Base(c.test.Path), c.test.Content); err != nil {
			return "", err
		}
	}
	for k, v := range c.facts {
		result[k] = v
	}
	b, _ := json.MarshalIndent(result, "", "  ")
	if err := writeFile(dir, "result.json", redact.String(string(b))); err != nil {
		return "", err
	}
	if c.output != "" {
		if err := writeFile(dir, "output.txt", c.output); err != nil {
			return "", err
		}
	}
	for name, content := range c.files {
		if err := writeFile(dir, name, redact.String(content)); err != nil {
			return "", err
		}
	}
	pred := evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Models: c.models.Models, Repository: redact.String(ri.Remote),
		Commit: commit, Dirty: c.dirty || ri.Dirty, Kind: "finding-proof", Counts: map[string]int{"findings": 1}}
	if f.LastSeenScan != "" {
		pred.ScanIDs = []string{f.LastSeenScan}
	}
	if _, err := evidence.Bundle(dir, pred, o.Signer); err != nil {
		return "", fmt.Errorf("sign proof: %w", err)
	}
	return dir, nil
}

func writeFile(dir, name, content string) error {
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		return fmt.Errorf("write proof: %w", err)
	}
	return nil
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.\-]+`)

func safeName(s string) string {
	s = unsafeName.ReplaceAllString(s, "-")
	if s == "" {
		return "x"
	}
	return s
}

// HTTPClient is the client used for live checks when none is configured.
var HTTPClient = &http.Client{Timeout: 30 * time.Second}
