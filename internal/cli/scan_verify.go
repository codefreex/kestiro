// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// scanVerifyOptions are the options of kestiro scan --verify: after a scan
// the critical and high findings are reproduced within the scan's budget.
type scanVerifyOptions struct {
	on      bool
	asked   bool // --verify was typed
	max     int
	minutes int
	sandbox string
	// progress receives every step (the console shows it).
	progress func(scanID string, p verify.AutoProgress)
}

func (o *scanVerifyOptions) addFlags(fl *pflag.FlagSet) {
	fl.BoolVar(&o.on, "verify", true, "reproduce the critical and high findings in isolation after the scan, within the budget (--verify=false to skip)")
	fl.IntVar(&o.max, "verify-max", verify.DefaultAutoFindings, "most findings to reproduce after one scan")
	fl.IntVar(&o.minutes, "verify-minutes", int(verify.DefaultAutoTime/time.Minute), "stop starting new ones after this many minutes")
	fl.StringVar(&o.sandbox, "verify-sandbox", sandbox.PreferAuto, "isolation to use: auto, microvm, gvisor or docker")
}

// begin settles the options once the flags are known. Someone who turned the
// model review off, or scans a downloaded package, did not ask for tests to
// be written and run, so then it needs an explicit --verify.
func (o *scanVerifyOptions) begin(cmd *cobra.Command, run *scanRun) error {
	o.asked = cmd.Flags().Changed("verify") && o.on
	if o.max < 1 || o.max > 200 {
		return core.Usage("--verify-max must be between 1 and 200")
	}
	if o.minutes < 1 || o.minutes > 720 {
		return core.Usage("--verify-minutes must be between 1 and 720")
	}
	if o.sandbox == sandbox.PreferBasic {
		return core.Refused("reproducing a finding needs real isolation (Docker or stronger); the basic runner only runs your own test commands")
	}
	if !o.asked && (!run.Review || run.Engines.artifact != "") {
		o.on = false
	}
	return nil
}

// scanVerifyDefaults are the settings of a scan without any --verify flag.
func scanVerifyDefaults() scanVerifyOptions {
	return scanVerifyOptions{on: true, max: verify.DefaultAutoFindings, minutes: int(verify.DefaultAutoTime / time.Minute), sandbox: sandbox.PreferAuto}
}

// uiScanVerifyRunner continues reproducing the serious findings of a stored
// scan for the console.
func uiScanVerifyRunner(app *App) func(ctx context.Context, job api.ScanVerifyJob) (*verify.AutoResult, error) {
	return func(ctx context.Context, job api.ScanVerifyJob) (*verify.AutoResult, error) {
		a := uiJobApp(app, job.ProjectRoot)
		db, err := a.DB(ctx)
		if err != nil {
			return nil, err
		}
		st := findings.New(db, findings.Options{})
		out := &scanOutcome{}
		if out.Project, err = st.Project(ctx, job.ProjectID); err != nil {
			return nil, fmt.Errorf("read the project: %w", err)
		}
		if out.Scan, err = st.Scan(ctx, job.ScanID); err != nil {
			return nil, fmt.Errorf("read the scan: %w", err)
		}
		if out.Findings, err = st.List(ctx, findings.Filter{ProjectID: job.ProjectID, ScanID: job.ScanID}); err != nil {
			return nil, fmt.Errorf("list the findings: %w", err)
		}
		o := scanVerifyDefaults()
		o.progress = job.OnVerify
		if err := o.afterScan(ctx, uiCmd(ctx, a, nil), a, out); err != nil {
			return nil, err
		}
		return out.Verify, nil
	}
}

// afterScan reproduces the scan's serious findings and refreshes their
// labels in out. What is missing (a model, Docker, budget) is a note with
// the next step, never a failed scan.
func (o *scanVerifyOptions) afterScan(ctx context.Context, cmd *cobra.Command, app *App, out *scanOutcome) error {
	if !o.on || out == nil || out.Planned || out.NoChanges || out.Project == nil || out.Scan == nil || ctx.Err() != nil {
		return nil
	}
	env, err := vfyOpenAt(ctx, app, out.Project.Root)
	if err != nil {
		return err
	}
	var model verify.Completer
	vo := verify.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, ModelName: app.Model,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: o.sandbox, DB: env.db},
		Rotate:  vfyRotateOptions(), Signer: env.signer, EvidenceDir: env.evDir, Offline: app.Offline,
		Actor: "kestiro scan", Attempts: 2, DB: env.db, Log: func(s string) { app.Infof("%s", s) },
	}
	rt := out.runtime // the scan's own budget covers these checks too
	if rt == nil {
		cfg, err := loadUserConfig(app)
		if err != nil {
			return err
		}
		if modelConfigured(app, cfg) || cfg.Model.Tasks["verify"] != "" {
			if rt, err = newModelRuntime(cmd, app, "verify"); err != nil {
				return err
			}
		}
	}
	if rt != nil {
		model, vo.Scope = rt.Router, rt.Scope
		vo.Scope.Task = "verify"
	}
	vo.Model = model
	ao := verify.AutoOptions{Options: vo, ScanID: out.Scan.ID, Findings: out.Findings, Max: o.max, MaxTime: time.Duration(o.minutes) * time.Minute}
	said := false
	ao.Progress = func(p verify.AutoProgress) {
		if o.progress != nil {
			o.progress(out.Scan.ID, p)
		} else if !said && p.Total > 0 {
			// Said before the work starts: after a power cut nobody can.
			said = true
			app.Infof("Reproducing the critical and high findings (%d). If this is interrupted, continue with kestiro scan --resume %s.", p.Total, out.Scan.ID)
		}
	}
	run, end, on, err := vfyStopWithAgents(ctx, app)
	if err != nil {
		return err
	}
	defer end()
	if on != nil {
		ao.AgentsStopped = "Stop agents is on"
	}
	res, err := verify.RunAuto(run, ao)
	if err != nil {
		return vfyErr(err)
	}
	out.Verify = res
	if res.Stopped == verify.StoppedInterrupted || res.Stopped == verify.StoppedAgents || o.asked && (res.Stopped == verify.StoppedBudget || res.Stopped == verify.StoppedErrors) {
		out.Partial = true
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	for i := range out.Findings {
		if f, err := env.st.Get(sctx, env.project.ID, out.Findings[i].UID); err == nil {
			out.Findings[i] = *f
		}
	}
	return nil
}

// scanVerifyNext is the next step for what an automatic check left.
func scanVerifyNext(r *verify.AutoResult, scanID string) string {
	again := "kestiro scan --resume " + scanID
	switch r.Stopped {
	case verify.StoppedNoModel:
		return "Connect a model with kestiro models connect, then run " + again + "."
	case verify.StoppedNoIsolation:
		return "Then continue with " + again + ". To check that this project's tests run, use kestiro verify check."
	case verify.StoppedAgents:
		return "Let agents work again with kestiro guard resume --all, then continue with " + again + "."
	case verify.StoppedBudget:
		return "Continue with " + again + " and a higher --budget."
	case verify.StoppedLimit, verify.StoppedTime, verify.StoppedInterrupted, verify.StoppedErrors:
		return "Continue with " + again + "."
	}
	return ""
}

func printScanVerify(w io.Writer, r *verify.AutoResult, scanID string) {
	if r == nil {
		return
	}
	if n := len(r.Items); n > 0 {
		fmt.Fprintf(w, "Tried to reproduce %s: %d confirmed with a signed proof", fndCount(n, "serious finding"), r.Confirmed)
		if r.CostUSD > 0 {
			fmt.Fprintf(w, ", $%.4f spent", r.CostUSD)
		}
		fmt.Fprintln(w, ".")
		for _, it := range r.Items {
			fmt.Fprintf(w, "  %-8s %s", it.ID, autoText(it))
			if it.Outcome != verify.Reproduced {
				fmt.Fprintf(w, " (%s)", it.Reason)
			}
			fmt.Fprintln(w)
		}
	}
	if len(r.Before) > 0 {
		fmt.Fprintf(w, "Checked by an earlier scan, and the code has not changed since: %s.\n", shortList(r.Before))
	}
	if len(r.Left) > 0 {
		fmt.Fprintf(w, "Not reproduced yet: %s", shortList(r.Left))
		if r.Why != "" {
			fmt.Fprintf(w, ", because %s", strings.TrimSuffix(lowerFirst(r.Why), "."))
		}
		fmt.Fprintf(w, ". %s\n", scanVerifyNext(r, scanID))
	}
	if len(r.Secrets) > 0 {
		fmt.Fprintf(w, "Leaked keys and passwords need a live check with the provider: kestiro verify %s --live\n", r.Secrets[0])
	}
}

// autoText says what an automatic check means for the finding. One that did
// not show the flaw keeps the finding open.
func autoText(it verify.AutoItem) string {
	if it.Outcome == verify.NotReproduced {
		return "Not reproduced by an automatic test; it stays " + findings.LabelShort(it.Label)
	}
	return it.Text
}

func shortList(ids []string) string {
	if len(ids) > 8 {
		return strings.Join(ids[:8], ", ") + fmt.Sprintf(" and %d more", len(ids)-8)
	}
	return strings.Join(ids, ", ")
}

func lowerFirst(s string) string {
	if len(s) > 1 && s[1] >= 'a' && s[1] <= 'z' {
		return strings.ToLower(s[:1]) + s[1:]
	}
	return s
}
