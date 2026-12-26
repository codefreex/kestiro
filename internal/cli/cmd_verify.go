// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// ---------------------------------------------------------------------------
// Shared by verify, fix and rotate (prefixed vfy).

// vfySandboxRunners returns the sandbox backends (tests replace it).
var vfySandboxRunners = sandbox.DefaultRunners

// vfyRotateOptions configures provider endpoints (tests replace it).
var vfyRotateOptions = func() rotate.Options { return rotate.Options{} }

// vfyEnv bundles what verify and fix need from the local install.
type vfyEnv struct {
	db      *store.DB
	st      *findings.Store
	project *findings.Project
	signer  *evidence.Signer
	evDir   string
}

// vfyOpen opens the database, the signing key (created on first use) and the
// finding store, trusting the local key so its proofs can confirm findings.
func vfyOpen(ctx context.Context, app *App) (*vfyEnv, error) {
	return vfyOpenAt(ctx, app, app.Project())
}

// vfyOpenAt is vfyOpen for the project in the folder root.
func vfyOpenAt(ctx context.Context, app *App, root string) (*vfyEnv, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	kd, err := fndKeyDir()
	if err != nil {
		return nil, err
	}
	signer, err := evidence.LoadOrCreateSigner(kd)
	if err != nil {
		return nil, fmt.Errorf("open the signing key: %w", err)
	}
	keys, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	have := false
	for _, k := range keys {
		if bytes.Equal(k, signer.Pub) {
			have = true
		}
	}
	if !have {
		keys = append(keys, ed25519.PublicKey(signer.Pub))
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	st := findings.New(db, findings.Options{Trusted: keys})
	p, err := st.ProjectByRoot(ctx, root)
	if err != nil {
		if findings.IsNotFound(err) {
			return nil, core.Usage("no findings are recorded for %s yet; run kestiro scan first", root)
		}
		return nil, err
	}
	return &vfyEnv{db: db, st: st, project: p, signer: signer, evDir: filepath.Join(home, "evidence")}, nil
}

// vfyErr maps package errors to exit codes.
func vfyErr(err error) error {
	if err == nil {
		return nil
	}
	var fe *findings.Error
	if errors.As(err, &fe) {
		return fndErr(err)
	}
	return err
}

// vfyWorst keeps the most serious exit code (5 > 3 > 4 > 1 > 2 > 0).
func vfyWorst(a, b int) int {
	rank := map[int]int{core.ExitOK: 0, core.ExitUsage: 1, core.ExitFindings: 2, core.ExitPartial: 3, core.ExitRefused: 4, core.ExitInternal: 5}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// vfyMergePlans adds two cost plans together for --plan output.
func vfyMergePlans(a, b *budget.CostPlan) *budget.CostPlan {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := *b
	out.Lines = append(append([]budget.PlanLine(nil), a.Lines...), b.Lines...)
	out.LowUSD, out.HighUSD = a.LowUSD+b.LowUSD, a.HighUSD+b.HighUSD
	out.Notes = append(append([]string(nil), a.Notes...), b.Notes...)
	if out.RemainingUSD >= 0 {
		out.Fits = out.HighUSD <= out.RemainingUSD
		out.MayStopEarly = !out.Fits && out.LowUSD <= out.RemainingUSD
	}
	return &out
}

// ---------------------------------------------------------------------------
// Verifier independence (INT-016). The router labels a verify or review
// call answered by the same model, or the same provider, as the default
// model that did the work; verify and fix show that note so nobody takes a
// check by the same model for an independent one.

// IndependenceNote says a check was less independent than it should be.
type IndependenceNote struct {
	// Level is same_model or same_provider.
	Level string `json:"level"`
	// Model is the model that made the check, as provider:model.
	Model string `json:"model"`
	Text  string `json:"text"`
}

func independenceText(level string) string {
	switch level {
	case router.SameModel:
		return "The check was made by the same model that did the work, so it is not independent. Set a different reviewer with kestiro models set verifier <provider:model>."
	case router.SameProvider:
		return "The check was made by a model from the same provider as the one that did the work, so it is less independent. A reviewer from another provider is better."
	}
	return ""
}

// vfyIndependence collects the independence labels of model answers.
type vfyIndependence struct {
	mu   sync.Mutex
	note *IndependenceNote
}

func (v *vfyIndependence) observe(res *router.Result) {
	if res == nil || res.Independence == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// The same model is the weaker check; it wins over the same provider.
	if v.note != nil && (v.note.Level == router.SameModel || res.Independence != router.SameModel) {
		return
	}
	v.note = &IndependenceNote{Level: res.Independence, Model: res.Provider + ":" + res.Model, Text: independenceText(res.Independence)}
}

// take returns the note collected since the last take and resets it.
func (v *vfyIndependence) take() *IndependenceNote {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := v.note
	v.note = nil
	return n
}

// vfyWatchCompleter passes model calls through and records independence.
type vfyWatchCompleter struct {
	inner verify.Completer
	ind   *vfyIndependence
}

func (c vfyWatchCompleter) Complete(ctx context.Context, req router.Request) (*router.Result, error) {
	res, err := c.inner.Complete(ctx, req)
	if err == nil {
		c.ind.observe(res)
	}
	return res, err
}

// vfyOutput is one verify result as printed, with the independence note.
type vfyOutput struct {
	*verify.Result
	Independence *IndependenceNote `json:"independence,omitempty"`
}

func printIndependence(w io.Writer, n *IndependenceNote) {
	if n != nil {
		fmt.Fprintf(w, "  Independence: %s (checked by %s)\n", n.Text, n.Model)
	}
}

// ---------------------------------------------------------------------------
// kestiro verify

type vfyRun struct {
	live     bool
	sandbox  string
	image    string
	plan     bool
	attempts int
	upload   bool
	resume   bool
}

func newVerifyCmd(app *App) *cobra.Command {
	var run vfyRun
	cmd := &cobra.Command{
		Use:   "verify <finding>...",
		Short: "Reproduce a finding in isolation and label it",
		Long: `Tries to reproduce each finding in isolation (a virtual machine or a container, never
directly on your computer). A finding becomes Confirmed only when the reproduction works and its proof
is saved in a signed evidence file. If the check runs and the flaw does not show, the finding is marked
Not reproduced. If the vulnerable setting or package version is no longer in the project, the finding is
marked Fixed, and a later scan lists it again if it comes back. If the check cannot run, nothing changes
and the command exits with code 4.

How findings are checked:
  code          the project's packages are installed first, from its own registries only; then a model
                writes a new test that fails while the flaw exists, and it runs with the network off
  secrets       a live check with the provider, only with --live (it sends the value to the provider)
  dependencies  the vulnerable version must still be declared and imported; then a reachability test runs
  CI scripts    a script that puts a stranger's text into its commands runs with a hostile text; no
                model is needed
  settings      Kestiro's rule is checked again on the file; the finding stays Likely

Examples:
  kestiro verify KST-12
  kestiro verify KST-3 KST-7 --isolation docker
  kestiro verify KST-9 --live
  kestiro verify KST-12 --upload
  kestiro verify --resume
  kestiro verify check        see whether this project's packages install and its tests run

A check that was stopped continues where it was: run it again, or use --resume for all of them. What
the model already wrote is used again, so you do not pay for it twice.

With --upload the checked findings are sent to your Kestiro Cloud organization with their signed
proofs. Kestiro Cloud checks each proof against this machine's key (link it first with
kestiro cloud link) and only then shows the finding as Confirmed; otherwise it shows Likely.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if run.resume {
				return cobra.NoArgs(cmd, args)
			}
			if len(args) == 0 {
				return core.Usage("name a finding, for example kestiro verify KST-1 (kestiro findings list shows them), or continue stopped checks with --resume")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error { return runVerify(cmd, app, run, args) },
	}
	f := cmd.Flags()
	f.BoolVar(&run.live, "live", false, "for secrets: ask the provider whether the value still works (sends it to the provider)")
	isolationFlag(f, &run.sandbox, sandbox.PreferAuto, "isolation to use: auto, microvm, gvisor or docker")
	f.StringVar(&run.image, "image", "", "container image for the test (default: chosen from the project's language)")
	f.BoolVar(&run.plan, "plan", false, "show the cost range, then stop without spending")
	f.IntVar(&run.attempts, "attempts", 2, "tests the model may write per finding (1 to 4)")
	f.BoolVar(&run.upload, "upload", false, "also send the checked findings and their signed proofs to your Kestiro Cloud organization")
	f.BoolVar(&run.resume, "resume", false, "continue the checks that were stopped before they finished")
	cmd.AddCommand(newVerifyCheckCmd(app), newVerifySettingsCmd(app), newVerifyRegistryCmd(app), newVerifyPackagesCmd(app))
	return cmd
}

func runVerify(cmd *cobra.Command, app *App, run vfyRun, refs []string) error {
	ctx := cmd.Context()
	if run.attempts < 1 || run.attempts > 4 {
		return core.Usage("--attempts must be between 1 and 4")
	}
	if run.sandbox == sandbox.PreferBasic {
		return core.Refused("verification needs real isolation (Docker or stronger); the basic runner only runs your own test commands")
	}
	if run.live && app.Offline {
		return core.Usage("--live asks the provider over the network, so it cannot be used with --offline")
	}
	if run.upload && app.Offline {
		return core.Refused("--offline is set, so the results cannot be sent to Kestiro Cloud")
	}
	env, err := vfyOpen(ctx, app)
	if err != nil {
		return err
	}
	if run.resume {
		if refs, err = vfyUnfinished(ctx, env); err != nil {
			return err
		}
		if len(refs) == 0 {
			return app.Print([]vfyOutput{}, func(w io.Writer) { fmt.Fprintln(w, "Nothing to continue: every check finished.") })
		}
		app.Infof("Continuing with %s", strings.Join(refs, ", "))
	}
	var model verify.Completer
	var rtRouter *router.Router
	var scope budget.Scope
	ind := &vfyIndependence{}
	if rt, err := newModelRuntime(cmd, app, "verify"); err == nil {
		model, rtRouter, scope = vfyWatchCompleter{inner: rt.Router, ind: ind}, rt.Router, rt.Scope
	} else {
		app.Debugf("no model available: %v", err)
	}
	if run.plan {
		if rtRouter == nil {
			return core.Usage("no model is set up; connect one with kestiro models connect")
		}
		var cp *budget.CostPlan
		for _, ref := range refs {
			f, err := env.st.Get(ctx, env.project.ID, ref)
			if err != nil {
				return vfyErr(err)
			}
			req := router.Request{Task: "verify", Model: app.Model, Scope: scope, MaxTokens: 6000,
				Messages: []router.Message{{Role: router.RoleUser, Content: verify.FindingBrief(f) + verify.CodeContext(app.Project(), f, 24000)}}}
			p, err := rtRouter.Plan(ctx, req, run.attempts)
			if err != nil {
				return err
			}
			cp = vfyMergePlans(cp, p)
		}
		return printCostPlan(app, cp)
	}
	o := verify.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, Model: model, ModelName: app.Model, Scope: scope,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: run.sandbox, Image: run.image, DB: env.db},
		Live:    run.live, Rotate: vfyRotateOptions(), Signer: env.signer, EvidenceDir: env.evDir, Offline: app.Offline,
		Actor: fndActor(), Attempts: run.attempts, Log: func(s string) { app.Infof("%s", s) },
	}
	var results []vfyOutput
	code := core.ExitOK
	var firstErr error
	queue, err := vfyOpenQueue(ctx, env, refs)
	if err != nil {
		return err
	}
	ctx, end, on, err := vfyStopWithAgents(ctx, app)
	if err != nil {
		return err
	}
	defer end()
	if on != nil {
		return vfyAgentsStopped(on, "kestiro verify --resume")
	}
	for _, ref := range refs {
		ind.take()
		res, err := verify.Run(ctx, o, ref)
		if ctx.Err() != nil {
			why := "stopped"
			if errors.Is(context.Cause(ctx), verify.ErrAgentsStopped) {
				why = "Stop agents ended this check"
			}
			firstErr, code = fmt.Errorf("%s; continue with kestiro verify --resume", why), vfyWorst(code, core.ExitPartial)
			break
		}
		if err := queue.done(ctx, ref); err != nil {
			return err
		}
		if err != nil {
			err = vfyErr(err)
			code = vfyWorst(code, core.CodeOf(err))
			if firstErr == nil {
				firstErr = err
			}
			app.Infof("%s: %v", ref, err)
			continue
		}
		if res.Outcome == verify.Inconclusive {
			code = vfyWorst(code, core.ExitPartial)
		}
		results = append(results, vfyOutput{Result: res, Independence: ind.take()})
	}
	if results == nil {
		results = []vfyOutput{}
	}
	if err := app.Print(results, func(w io.Writer) {
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(w)
			}
			vfyPrint(w, r.Result)
			printIndependence(w, r.Independence)
		}
	}); err != nil {
		return err
	}
	if run.upload && len(results) > 0 {
		// A stop does not lose the checks that were already finished.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		res, err := vfyUpload(uctx, app, env, results)
		cancel()
		if err != nil {
			return err
		}
		printCloudUpload(app.Err, res)
	}
	if code == core.ExitOK {
		return nil
	}
	if firstErr != nil && len(refs) == 1 && ctx.Err() == nil {
		return firstErr
	}
	msg := "some findings could not be checked"
	if firstErr != nil {
		msg = firstErr.Error()
	}
	return &core.ExitError{Code: code, Err: errors.New(msg)}
}

func vfyPrint(w io.Writer, r *verify.Result) {
	fmt.Fprintf(w, "%s  %s\n", r.ID, r.Text)
	fmt.Fprintf(w, "  %s\n", r.Title)
	how := r.Method
	if r.Sandbox != nil {
		how += fmt.Sprintf(" in a %s (run %s, %s)", r.Sandbox.Isolation, r.Sandbox.RunID, r.Sandbox.Duration)
	}
	fmt.Fprintf(w, "  How:    %s\n", how)
	if r.Sandbox != nil {
		if r.Sandbox.Note != "" {
			fmt.Fprintf(w, "          %s\n", r.Sandbox.Note)
		}
		printPackages(w, "          packages ", r.Sandbox.Packages)
	}
	fmt.Fprintf(w, "  Result: %s\n", r.Reason)
	fmt.Fprintf(w, "  Now:    %s, %s\n", findings.LabelText(r.Label), strings.ToLower(findings.StatusText(r.Status)))
	if r.Proof != "" {
		fmt.Fprintf(w, "  Proof:  %s (signing key %s)\n", r.Proof, fndShort(r.ProofKey))
	}
	if r.Models.CostUSD > 0 {
		fmt.Fprintf(w, "  Model cost: $%.4f\n", r.Models.CostUSD)
	}
}

// ---------------------------------------------------------------------------
// Sending checked findings and their proofs to Kestiro Cloud (--upload).

// vfyLocalPublicKey is the public half of this machine's evidence signing
// key (the key verify signs proofs with), or nil when there is none yet.
// Kestiro Cloud trusts proofs only from the key a linked machine
// registered, so only proofs signed with this key are sent.
func vfyLocalPublicKey() ed25519.PublicKey {
	dir, err := fndKeyDir()
	if err != nil {
		return nil
	}
	pub, err := evidence.LocalPublicKey(dir)
	if err != nil {
		return nil
	}
	return pub
}

// vfyUpload sends the findings verify checked (with their new labels) and
// the signed proofs of the confirmed ones. It is not a complete scan, so
// nothing else in Kestiro Cloud changes.
func vfyUpload(ctx context.Context, app *App, env *vfyEnv, results []vfyOutput) (*cloudclient.UploadResult, error) {
	var list []findings.Finding
	for _, r := range results {
		f, err := env.st.Get(ctx, env.project.ID, r.ID)
		if err != nil {
			return nil, vfyErr(err)
		}
		list = append(list, *f)
	}
	ce, err := openCloud(ctx, app)
	if err != nil {
		return nil, err
	}
	res, err := cloudclient.UploadScan(ctx, cloudclient.UploadOptions{Home: ce.home, Secrets: ce.secrets, EvidenceKey: vfyLocalPublicKey()}, env.project, nil, list)
	if err != nil {
		return nil, cloudErr(err)
	}
	return res, nil
}

// printCloudProofs says what Kestiro Cloud made of the signed proofs.
func printCloudProofs(w io.Writer, p *cloudclient.ProofSummary) {
	if p == nil {
		return
	}
	if p.Sent > 0 {
		fmt.Fprintf(w, "Sent %d signed proof%s: %d Confirmed in Kestiro Cloud, %d not accepted.\n", p.Sent, plural(p.Sent, "", "s"), p.Confirmed, p.NotConfirmed)
		for _, r := range p.Results {
			if r.Outcome != "confirmed" {
				name := r.DisplayID
				if name == "" {
					name = r.Fingerprint
				}
				fmt.Fprintf(w, "  %s: %s\n", name, r.Reason)
			}
		}
	}
	if p.Skipped > 0 && p.Note == "" {
		fmt.Fprintf(w, "%d finding%s confirmed on this machine had no proof signed by this machine's key, so %s Likely in Kestiro Cloud.\n",
			p.Skipped, plural(p.Skipped, "", "s"), plural(p.Skipped, "it shows as", "they show as"))
	}
	if p.Note != "" {
		fmt.Fprintln(w, p.Note)
	}
}
