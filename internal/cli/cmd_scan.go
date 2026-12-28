// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/report"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/scan/profile"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// scanRun holds everything one scan needs (shared by scan and watch).
type scanRun struct {
	Root         string
	Kinds        []scan.Kind
	Diff         string
	Files        []string // explicit file list (watch); nil = all
	Plan         bool
	Resume       string
	RepoConfig   bool
	History      bool
	Library      bool
	HistoryDepth int
	Review       bool // allow the model review when a model is set up
	ScopeFile    string
	SuppressFile string
	ContextFile  string
	MaxFiles     int
	Profile      string        // name of a scan profile
	plan         *profile.Plan // what that profile says
	// Engines carries the options that scan_options_engines.go adds
	// (module plan, extra passes, artifacts). That file owns the type.
	Engines engineScanOptions
	// Verify reproduces the serious findings after the scan. Only the scan
	// command and the console turn it on (see scan_verify.go).
	Verify scanVerifyOptions
}

// scanOutcome is what a scan produced.
type scanOutcome struct {
	Project  *findings.Project
	Scan     *findings.Scan
	Result   *scan.Result
	Ingest   *findings.IngestResult
	Findings []findings.Finding
	Review   *scan.ReviewOutcome
	Accepted int
	Partial  bool
	Notes    []string
	// Missed are parts of the scan that could not run at all, for --fail-on.
	Missed    []string
	Planned   bool
	NoChanges bool
	// Verify is what reproducing the serious findings gave.
	Verify *verify.AutoResult
	// runtime is the model connection of the review, so later steps share
	// the scan's budget.
	runtime *modelRuntime
}

// scanAdvisories replaces the public advisory lists in tests.
var scanAdvisories deps.Source

// scanSites does the same for the lists of WordPress, Drupal and Joomla.
var scanSites deps.CMSSource

// newScanCmd builds `kestiro scan` (DET-001 to DET-011, DET-014, DET-015,
// DET-019 to DET-024; 04 §5.1).
func newScanCmd(app *App) *cobra.Command {
	var run scanRun
	var only, format, output, failOn string
	var upload, failUnconfirmed bool
	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan code, secrets, dependencies, config and AI tooling",
		Long: `Scan a project for security problems: secrets, vulnerable or malicious dependencies, risky code
(injection, unsafe execution, SSRF, path traversal, weak crypto, disabled TLS checks, JWT and CORS mistakes),
Docker, Compose, Kubernetes, Terraform and nginx settings, CI pipelines, AI features and model files,
front-end code and bundles, and WordPress or Shopify code.

The pattern checks run locally and cost nothing. If a model is set up (kestiro models connect), a model
review also reads your entry points and the flagged files, within your budget; use --plan to see the
cost first. Findings are stored so a re-scan only reports what is new.

Proof labels: Likely means two signals agree (for example an exact key format, an advisory for the exact
version, or the model review agreeing with a pattern check). Unconfirmed means one signal. A finding is only
shown as Confirmed after it was reproduced with a signed proof.

--fail-on counts the open findings that are Likely or Confirmed, and those where Kestiro followed untrusted
input all the way to the dangerous line, which needs no model. Kestiro says how many others at that severity
did not count; --fail-on-unconfirmed counts them too. Findings that somebody dismissed or accepted, or that
were not reproduced, never count. When a check could not run, for example because the advisory lists did not
answer, --fail-on ends with exit code 4 and says what is missing. Leaving the lists out with --offline is a
choice and not a failure.

After the scan Kestiro tries to reproduce the critical and high findings by itself, within the same budget.
That needs a model and Docker (or stronger isolation): your project's packages are installed and a new test
runs in isolation with the network off. Without them the scan still finishes and says what to do next. A
finding that could not be reproduced this way stays open. Use --verify=false to skip this step.

Scope, suppressions and context files are read from paths you give or from your own project settings in
~/.kestiro, never from the scanned repository unless you pass --repo-config.`,
		Example: `  kestiro scan
  kestiro scan ./services/api --only code,secrets
  kestiro scan --diff origin/main --format sarif -o kestiro.sarif --fail-on high
  kestiro scan --plan
  kestiro scan --resume scn_3f2a... --budget 10
  kestiro scan --verify=false
  kestiro scan --upload`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			root := app.Project()
			if len(args) == 1 {
				root = args[0]
			}
			abs, err := filepath.Abs(root)
			if err != nil {
				return core.Usage("cannot use the folder %s: %v", root, err)
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return core.Usage("the folder %s does not exist", root)
			}
			run.Root = abs
			if run.Profile != "" {
				pl, err := run.useProfile(ctx, cmd)
				if err != nil {
					return err
				}
				app.Infof("%s", pl.Text())
			}
			kinds, err := scan.ParseKinds(only)
			if err != nil {
				return core.Usage("--only: %v", err)
			}
			run.Kinds = kinds
			var failSev core.Severity
			if failOn != "" {
				if failSev, err = core.ParseSeverity(failOn); err != nil {
					return core.Usage("--fail-on: %v", err)
				}
			} else if failUnconfirmed {
				return core.Usage("--fail-on-unconfirmed needs --fail-on with a severity")
			}
			if !cmd.Flags().Changed("format") && app.JSON {
				format = "json"
			}
			f, err := report.ParseFormat(format)
			if err != nil {
				return core.Usage("--format: %v", err)
			}
			if f == report.CSV {
				return core.Usage("--format: scan writes md, json, sarif, html, pdf or docx; use kestiro report --format csv for spreadsheets")
			}
			run.Review = true
			if noReview, _ := cmd.Flags().GetBool("no-review"); noReview {
				run.Review = false
			}
			if err := run.Verify.begin(cmd, &run); err != nil {
				return err
			}
			if err := run.Engines.beforeScan(ctx, app, &run); err != nil {
				return err
			}
			out, err := runScan(ctx, cmd, app, run)
			if err != nil {
				return err
			}
			if err := run.Engines.afterScan(ctx, app, run, out); err != nil {
				return err
			}
			if out.Planned {
				if run.Verify.on && !app.JSON {
					app.Infof("After the scan, up to %d critical and high findings are also reproduced, within the same budget.", run.Verify.max)
				}
				return nil
			}
			if err := run.Verify.afterScan(ctx, cmd, app, out); err != nil {
				return err
			}
			if out.NoChanges {
				return app.Print(map[string]any{"changed_files": 0, "findings": 0}, func(w io.Writer) {
					fmt.Fprintf(w, "No files changed since %s, so there was nothing to scan.\n", run.Diff)
				})
			}
			// The report.
			notRun := scanNotRun(out, app.Offline)
			rep := &report.Report{Project: out.Project, Scan: out.Scan, Findings: out.Findings, NotChecked: out.Result.Open}
			if failSev != "" {
				r := findings.CheckFailOn(out.Findings, failSev, failUnconfirmed)
				r.NotRun = notRun
				rep.FailOn = &r
			}
			var buf bytes.Buffer
			if err := report.Write(&buf, f, rep); err != nil {
				return err
			}
			// --upload: a scan counts as complete only when it covered the
			// whole project (no --diff, no file list, not partial), every
			// check ran and nothing was left for the next scan, because Cloud
			// marks missing findings of the scanned kinds as fixed.
			var uploaded *cloudclient.UploadResult
			var uploadErr error
			doUpload := func() {
				if !upload {
					return
				}
				complete := run.Diff == "" && len(run.Files) == 0 && !out.Partial && len(notRun) == 0 && out.Result.Later == 0
				uploaded, uploadErr = cloudUploadScan(ctx, app, out, complete)
			}
			if output == "" || output == "-" {
				if _, err := app.Out.Write(buf.Bytes()); err != nil {
					return err
				}
				doUpload()
				if !app.JSON {
					printScanSummary(app.Err, out, run)
				}
				if uploaded != nil {
					printCloudUpload(app.Err, uploaded)
				}
			} else {
				if err := fndWriteFile(output, buf.Bytes()); err != nil {
					return err
				}
				doUpload()
				j := scanJSON(out, output, f)
				j.Upload, j.FailOn = uploaded, rep.FailOn
				if err := app.Print(j, func(w io.Writer) {
					printScanSummary(w, out, run)
					fmt.Fprintf(w, "Wrote the %s report to %s.\n", fndFormatName(f), output)
					if uploaded != nil {
						printCloudUpload(w, uploaded)
					}
				}); err != nil {
					return err
				}
			}
			if uploadErr != nil {
				return uploadErr
			}
			return scanExit(app.Err, out, rep.FailOn)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&run.Diff, "diff", "", "only scan files changed since this git ref, plus the files they import")
	fl.StringVar(&run.Profile, "profile", "", "use a named set of scan settings (see kestiro profile list); other flags still win")
	fl.StringVar(&only, "only", "", "comma-separated checks: code, secrets, deps, config, ci, ai, mcp, frontend, cms (default: all)")
	fl.StringVar(&format, "format", "md", "report format: md, json, sarif, html, pdf or docx")
	fl.StringVarP(&output, "output", "o", "", "write the report to this file instead of standard output")
	fl.StringVar(&failOn, "fail-on", "", "exit 1 if a finding at or above this severity (critical, high, medium, low) is Likely, Confirmed or reached by untrusted input")
	fl.BoolVar(&failUnconfirmed, "fail-on-unconfirmed", false, "with --fail-on, count every open finding at that severity, Unconfirmed ones too")
	fl.BoolVar(&run.Plan, "plan", false, "show the files, model review batches and cost range, then stop without spending")
	fl.StringVar(&run.Resume, "resume", "", "continue an interrupted scan; finished model review batches are not repeated")
	fl.StringVar(&run.ScopeFile, "scope", "", "file listing out-of-scope paths, checks, kinds or CWEs")
	fl.StringVar(&run.SuppressFile, "suppressions", "", "file of accepted risks, each with a reason, an approver and an expiry at most 90 days away")
	fl.BoolVar(&run.RepoConfig, "repo-config", false, "also read settings, scope and suppressions from the scanned repository's .kestiro folder")
	fl.StringVar(&run.ContextFile, "context", "", "file with extra background for the model review, such as a threat model or notes")
	fl.BoolVar(&run.Library, "library", false, "for libraries: also treat the arguments of public Java methods as untrusted (more findings, more of them false)")
	fl.BoolVar(&run.History, "history", false, "also search git history for secrets that were committed and later removed")
	fl.IntVar(&run.HistoryDepth, "history-depth", 500, "how many commits --history reads")
	fl.Bool("no-review", false, "skip the model review even when a model is set up")
	fl.IntVar(&run.MaxFiles, "review-max-files", 300, "most files the model review reads")
	fl.BoolVar(&upload, "upload", false, "also send the findings to your Kestiro Cloud organization (needs kestiro cloud login or link)")
	run.Engines.addFlags(fl)
	run.Verify.addFlags(fl)
	return cmd
}

// runScan performs a scan, stores its findings and returns them. It never
// writes the report; callers decide what to print.
func runScan(ctx context.Context, cmd *cobra.Command, app *App, run scanRun) (*scanOutcome, error) {
	out := &scanOutcome{}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	proj, _, err := config.LoadProject(home, run.Root, run.RepoConfig)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	if proj == nil {
		proj = &config.Project{}
	}
	userDir := ""
	if p, err := config.UserProjectPath(home, run.Root); err == nil {
		userDir = filepath.Dir(p)
	}
	pick := func(flag, name string) string {
		if flag != "" {
			return flag
		}
		if userDir != "" && fileExists(filepath.Join(userDir, name)) {
			return filepath.Join(userDir, name)
		}
		if run.RepoConfig && fileExists(filepath.Join(run.Root, ".kestiro", name)) {
			return filepath.Join(run.Root, ".kestiro", name)
		}
		return ""
	}
	var scope *scan.Scope
	if p := pick(run.ScopeFile, "scope.yaml"); p != "" {
		if scope, err = scan.LoadScope(p); err != nil {
			return nil, core.Usage("--scope: %v", err)
		}
	}
	var sup *scan.Suppressions
	if p := pick(run.SuppressFile, "suppressions.yaml"); p != "" {
		if sup, err = scan.LoadSuppressions(p, time.Now()); err != nil {
			return nil, core.Usage("--suppressions: %v", err)
		}
		for _, w := range sup.Warnings {
			out.Notes = append(out.Notes, "Suppressions: "+w)
		}
	}
	background := ""
	if p := pick(run.ContextFile, "context.md"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, core.Usage("--context: %v", err)
		}
		if len(b) > 32<<10 {
			b = b[:32<<10]
			out.Notes = append(out.Notes, "Only the first 32 KB of the context file were used.")
		}
		background = string(b)
	}
	scope, background = run.withProfile(scope, background)

	fsys := os.DirFS(run.Root)
	files := run.Files
	var rest []scan.File
	var changed []string
	if run.Diff != "" {
		if changed, err = scan.ChangedFiles(ctx, run.Root, run.Diff); err != nil {
			return nil, core.Usage("--diff: %v", err)
		}
		if len(changed) == 0 {
			out.NoChanges = true
			return out, nil
		}
		all, err := scan.ListFiles(ctx, fsys)
		if err != nil {
			return nil, err
		}
		files = scan.WithRelated(fsys, all, changed)
		if len(files) == 0 {
			out.NoChanges = true
			return out, nil
		}
		rest = all
	}

	opts := scan.Options{Root: run.Root, FS: fsys, Kinds: run.Kinds, Files: files, Rest: rest, Changed: changed, Library: run.Library, GitHistory: run.History, HistoryDepth: run.HistoryDepth,
		Offline: app.Offline, Scope: scope, InOrder: run.plan != nil, Progress: func(s string) { app.Debugf("%s", s) }}
	if app.Offline {
		opts.Advisories = offlineAdvisories(ctx, app)
	} else if scanAdvisories != nil {
		opts.Advisories = scanAdvisories
	}
	if scanSites != nil {
		opts.Sites = scanSites
	}
	start := time.Now()
	res, err := scan.Run(ctx, opts)
	if err != nil {
		return nil, err
	}
	out.Result = res
	out.Notes = append(out.Notes, res.Notes...)
	if res.Partial || len(res.Failed) > 0 {
		out.Partial = true
	}
	hits := res.Hits

	// The model review.
	reviewKinds := false
	for _, k := range run.Kinds {
		if k == scan.KindCode || k == scan.KindAI || k == scan.KindFrontend || k == scan.KindCMS {
			reviewKinds = true
		}
	}
	var rt *modelRuntime
	if run.Review && reviewKinds {
		cfg, err := loadUserConfig(app)
		if err != nil {
			return nil, err
		}
		if modelConfigured(app, cfg) {
			if rt, err = newModelRuntime(cmd, app, "review"); err != nil {
				return nil, err
			}
			out.runtime = rt
		} else {
			out.Notes = append(out.Notes, "No AI model is connected, so only the built-in checks ran. Connect one in Settings, Models (or run kestiro models connect with your provider's name) for a deeper review.")
		}
	}
	rcfg := scan.ReviewConfig{EntryGlobs: proj.EntryPoints, Model: app.Model, Background: background, MaxFiles: run.MaxFiles}
	var plan *scan.ReviewPlan
	if rt != nil {
		rcfg.Scope = rt.Scope
		plan = scan.PlanReview(fsys, res, hits, rcfg)
	}

	if run.Plan {
		out.Planned = true
		return out, printScanPlan(ctx, app, run.plan, res, plan, hits, rt, rcfg)
	}

	// Store: project, scan record (new or resumed).
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	name := proj.Name
	p, err := st.EnsureProject(ctx, run.Root, name)
	if err != nil {
		return nil, fndErr(err)
	}
	out.Project = p
	var sc *findings.Scan
	if run.Resume != "" {
		if sc, err = st.Scan(ctx, run.Resume); err != nil {
			return nil, core.Usage("--resume: no scan with ID %s", run.Resume)
		}
		if sc.ProjectID != p.ID {
			return nil, core.Usage("--resume: scan %s belongs to another project", run.Resume)
		}
	} else {
		kinds := make([]string, len(run.Kinds))
		for i, k := range run.Kinds {
			kinds[i] = string(k)
		}
		budgetUSD := 0.0
		if rt != nil {
			budgetUSD = rt.Ledger.Limits().PerJobUSD
		}
		if sc, err = st.StartScan(ctx, p.ID, findings.ScanStart{Commit: gitHead(ctx, run.Root), Kinds: kinds, Source: findings.SystemActor, BudgetUSD: budgetUSD}); err != nil {
			return nil, fndErr(err)
		}
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	rs := &scan.ReviewStore{DB: db}

	// The review is an AI model at work, so Stop agents ends it too. What the
	// built-in checks found is still stored.
	review, endReview, stopped := ctx, func() {}, false
	if rt != nil && plan != nil && len(plan.Batches) > 0 {
		r, end, on, err := vfyStopWithAgents(ctx, app)
		if err != nil {
			return nil, err
		}
		review, endReview, stopped = r, end, on != nil
	}
	defer endReview()
	if stopped {
		out.Partial = true
		out.Notes = append(out.Notes, scanReviewStopped("Stop agents is on, so the model review did not run.", sc.ID))
	} else if rt != nil && plan != nil && len(plan.Batches) > 0 {
		done, err := rs.Load(ctx, sc.ID)
		if err != nil {
			return nil, err
		}
		app.Infof("Model review: %s in %s.", fndCount(plan.Files, "file"), scnCount(len(plan.Batches), "batch", "batches"))
		newHits, ro, err := scan.RunReview(review, rt.Router, plan, hits, rcfg, done, func(key string, a scan.ReviewAnswer, cost float64, model string) error {
			// A paid answer is saved even if the scan is being interrupted,
			// so --resume does not pay for it again.
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			return rs.Save(sctx, sc.ID, key, a, cost, model)
		})
		out.Review = ro
		var fe *router.FailedError
		switch {
		case err != nil && ctx.Err() == nil && errors.Is(context.Cause(review), verify.ErrAgentsStopped):
			out.Partial = true
			out.Notes = append(out.Notes, scanReviewStopped("Stop agents ended the model review.", sc.ID))
		case err != nil && ctx.Err() == nil && errors.As(err, &fe):
			out.Notes = append(out.Notes, "The model review was skipped: "+err.Error())
			out.Missed = append(out.Missed, "the model review did not run")
			out.Review = nil
		case err != nil && ctx.Err() != nil:
			out.Partial = true
			out.Notes = append(out.Notes, "The scan was interrupted during the model review. Continue it with kestiro scan --resume "+sc.ID+".")
		case err != nil:
			return nil, err
		}
		if ro != nil {
			hits = append(hits, newHits...)
			out.Notes = append(out.Notes, ro.Notes...)
			if ro.Stopped != nil {
				out.Partial = true
				out.Notes = append(out.Notes, ro.Stopped.Error(), "Continue with kestiro scan --resume "+sc.ID+" and a higher --budget.")
			} else if out.Review != nil && ro.Partial() && ro.Failed > 0 {
				out.Partial = true
			}
		}
		if plan.Skipped > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("The model review read %d files; %d more entry points were not read (raise --review-max-files).", plan.Files, plan.Skipped))
		}
	}

	// After an interruption the command's context is cancelled; what was
	// found so far is still stored and the scan marked partial, so it can be
	// continued with --resume instead of being left half-recorded.
	if ctx.Err() != nil {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		ctx = sctx
		out.Partial = true
	}

	inputs := make([]findings.Input, len(hits))
	for i := range hits {
		inputs[i] = hits[i].Input()
	}
	if len(files) == 0 { // a scan of the whole project
		more, err := huntInputs(ctx, app, st, p.ID, run.Root, run.Kinds, hits)
		if err != nil {
			out.Notes = append(out.Notes, "The kept searches (kestiro hunt list) did not run: "+err.Error())
			out.Missed = append(out.Missed, "the kept searches did not run")
		}
		inputs = append(inputs, more...)
	}
	ing, err := st.Ingest(ctx, p.ID, sc.ID, inputs, findings.IngestOptions{Part: len(files) > 0})
	if err != nil {
		return nil, fndErr(err)
	}
	out.Ingest = ing
	list, err := st.List(ctx, findings.Filter{ProjectID: p.ID, ScanID: sc.ID})
	if err != nil {
		return nil, fndErr(err)
	}
	if sup != nil {
		for _, f := range list {
			s := sup.Match(&f)
			if s == nil || f.Status == core.StatusAccepted || f.Status == core.StatusFixed {
				continue
			}
			if _, err := st.UpdateStatus(ctx, p.ID, f.ID, findings.StatusChange{To: core.StatusAccepted, Reason: s.Reason, Approver: s.Approver, ExpiresAt: s.Expires, Actor: fndActor()}); err != nil {
				out.Notes = append(out.Notes, fmt.Sprintf("Could not record the accepted risk for %s: %v", f.ID, err))
				continue
			}
			out.Accepted++
		}
		if out.Accepted > 0 {
			if list, err = st.List(ctx, findings.Filter{ProjectID: p.ID, ScanID: sc.ID}); err != nil {
				return nil, fndErr(err)
			}
		}
	}
	out.Findings = list

	status := findings.ScanComplete
	cover := res.CoveragePct
	var note []string
	if out.Partial {
		status = findings.ScanPartial
		if out.Review != nil && out.Review.Batches > 0 {
			note = append(note, fmt.Sprintf("model review covered %d of %d batches", out.Review.Done+out.Review.Resumed, out.Review.Batches))
			cover = cover * float64(out.Review.Done+out.Review.Resumed+1) / float64(out.Review.Batches+1)
		}
	}
	if run.Diff != "" {
		note = append(note, "changed files since "+run.Diff)
	}
	note = append(note, deps.Project{Open: res.Open}.Notes()...)
	if res.Later > 0 {
		note = append(note, scanLater(res.Later))
	}
	if sc, err = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: status, SpentUSD: rs.Spent(ctx, sc.ID), CoveragePct: clampPct(cover), Note: strings.Join(note, "; ")}); err != nil {
		return nil, fndErr(err)
	}
	out.Scan = sc
	app.Debugf("scan finished in %s", time.Since(start).Round(time.Millisecond))
	return out, nil
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// modelConfigured reports whether any model could be used for a review.
func modelConfigured(app *App, cfg *config.Config) bool {
	m := cfg.Model
	return app.Model != "" || m.Default != "" || m.Local != "" || m.Tasks["review"] != ""
}

// scanReviewStopped is the note on a scan whose review Stop agents prevented.
func scanReviewStopped(what, scanID string) string {
	return what + " The built-in checks ran. Let agents work again with kestiro guard resume --all, then continue with kestiro scan --resume " + scanID + "."
}

func gitHead(ctx context.Context, root string) string {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	head, err := safegit.Text(cctx, root, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return head
}

func printScanPlan(ctx context.Context, app *App, prof *profile.Plan, res *scan.Result, plan *scan.ReviewPlan, hits []scan.Hit, rt *modelRuntime, rcfg scan.ReviewConfig) error {
	type planOut struct {
		Files   int              `json:"files"`
		Checks  []scan.Kind      `json:"checks"`
		Profile *profile.Plan    `json:"profile,omitempty"`
		Leads   int              `json:"pattern_findings"`
		Review  *scan.ReviewPlan `json:"model_review,omitempty"`
		Cost    any              `json:"cost,omitempty"`
		Message string           `json:"message"`
	}
	po := planOut{Files: res.Files, Checks: res.Kinds, Profile: prof, Leads: len(hits), Review: plan}
	if rt == nil {
		po.Message = "Only the local pattern checks will run. They cost nothing."
		return app.Print(po, func(w io.Writer) {
			fmt.Fprintf(w, "Files to scan: %d\nChecks: %s\nThe pattern checks found %s (not saved).\n%s\nNothing was sent.\n", res.Files, kindsText(res.Kinds), fndCount(len(hits), "possible finding"), po.Message)
		})
	}
	if plan == nil || len(plan.Batches) == 0 {
		po.Message = "No entry points or flagged files to send to the model, so the review would cost nothing."
		return app.Print(po, func(w io.Writer) {
			fmt.Fprintf(w, "Files to scan: %d\n%s\nNothing was sent.\n", res.Files, po.Message)
		})
	}
	cp, err := scan.PlanCost(ctx, rt.Router, plan, hits, rcfg)
	if err != nil {
		return err
	}
	if app.JSON {
		po.Cost = cp
		po.Message = "Nothing was sent."
		return app.Print(po, nil)
	}
	fmt.Fprintf(app.Out, "Files to scan: %d\nChecks: %s\nThe pattern checks found %s (not saved).\n", res.Files, kindsText(res.Kinds), fndCount(len(hits), "possible finding"))
	fmt.Fprintf(app.Out, "Model review: %s in %s (about %d KB of code).\n", fndCount(plan.Files, "file"), scnCount(len(plan.Batches), "batch", "batches"), plan.TotalChars/1024)
	if plan.Skipped > 0 {
		fmt.Fprintf(app.Out, "%d more entry points are left out by --review-max-files.\n", plan.Skipped)
	}
	fmt.Fprintln(app.Out)
	return printCostPlan(app, cp)
}

func kindsText(ks []scan.Kind) string {
	var s []string
	for _, k := range ks {
		s = append(s, scan.KindText(k))
	}
	return strings.Join(s, ", ")
}

func printScanSummary(w io.Writer, out *scanOutcome, run scanRun) {
	res := out.Result
	fmt.Fprintf(w, "Scanned %s in %s.\n", fndCount(res.Files, "file"), res.Duration.Round(10*time.Millisecond))
	sum := report.Summarize(out.Findings)
	if sum.Total == 0 && (len(res.Open) > 0 || res.Unchecked > 0) {
		fmt.Fprintln(w, "No findings, but not every package could be checked: see the notes.")
	} else if sum.Total == 0 {
		fmt.Fprintln(w, "No findings.")
	} else {
		var parts []string
		for _, s := range report.Severities {
			if n := sum.BySeverity[s]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(findings.SeverityWord(s))))
			}
		}
		fmt.Fprintf(w, "Found %s: %s.\n", fndCount(sum.Total, "finding"), strings.Join(parts, ", "))
		if out.Ingest != nil {
			fmt.Fprintf(w, "%d new, %d seen before", out.Ingest.Created, out.Ingest.Seen)
			if out.Ingest.Reopened > 0 {
				fmt.Fprintf(w, ", %d came back after being fixed", out.Ingest.Reopened)
			}
			fmt.Fprintln(w, ".")
		}
		fmt.Fprintf(w, "%s: %d · %s: %d", findings.LabelShort(core.LabelLikely), sum.ByLabel[core.LabelLikely], findings.LabelShort(core.LabelLead), sum.ByLabel[core.LabelLead])
		if sum.Confirmed > 0 {
			fmt.Fprintf(w, " · %s: %d", findings.LabelShort(core.LabelVerified), sum.Confirmed)
		}
		fmt.Fprintln(w)
	}
	if out.Accepted > 0 {
		fmt.Fprintf(w, "Risk accepted for %s from your suppressions file.\n", fndCount(out.Accepted, "finding"))
	}
	if res.OutOfScope > 0 {
		fmt.Fprintf(w, "Left out by your scope file: %s.\n", fndCount(res.OutOfScope, "possible finding"))
	}
	if len(res.Packages) > 0 {
		n := 0
		for _, p := range res.Packages {
			if p.Version != "" {
				n++
			}
		}
		fmt.Fprintf(w, "Checked %s for known advisories", scnCount(n, "dependency", "dependencies"))
		var missing []string
		if n := res.Unchecked - res.Later; n > 0 {
			missing = append(missing, fmt.Sprintf("%d could not be looked up", n))
		}
		if res.Later > 0 {
			missing = append(missing, fmt.Sprintf("%d left for the next scan", res.Later))
		}
		if len(missing) > 0 {
			fmt.Fprintf(w, " (%s)", strings.Join(missing, ", "))
		}
		fmt.Fprintln(w, ".")
	}
	if r := out.Review; r != nil && r.Batches > 0 {
		fmt.Fprintf(w, "Model review: %d of %d batches, %d pattern findings agreed, %d new, $%.4f spent.\n", r.Done+r.Resumed, r.Batches, r.Confirmed, r.New, r.SpentUSD)
	}
	if out.Scan != nil {
		printScanVerify(w, out.Verify, out.Scan.ID)
	}
	notes := append([]string(nil), out.Notes...)
	sort.Strings(notes)
	for _, n := range dedupeStrings(notes) {
		fmt.Fprintln(w, "Note: "+n)
	}
	if len(out.Findings) > 0 {
		fmt.Fprintln(w, "See them with kestiro findings list; try to reproduce one with kestiro verify <ID>.")
	}
	if out.Scan != nil {
		fmt.Fprintf(w, "Scan ID: %s\n", out.Scan.ID)
	}
}

func dedupeStrings(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

type scanSummaryJSON struct {
	ScanID     string                    `json:"scan_id"`
	Status     findings.ScanStatus       `json:"status"`
	Report     string                    `json:"report,omitempty"`
	Format     string                    `json:"format,omitempty"`
	Files      int                       `json:"files"`
	Findings   int                       `json:"findings"`
	New        int                       `json:"new"`
	SeenBefore int                       `json:"seen_before"`
	Accepted   int                       `json:"accepted_from_suppressions,omitempty"`
	Summary    report.Summary            `json:"summary"`
	Review     *scan.ReviewOutcome       `json:"model_review,omitempty"`
	Notes      []string                  `json:"notes,omitempty"`
	Ingest     *findings.IngestResult    `json:"ingest,omitempty"`
	Upload     *cloudclient.UploadResult `json:"upload,omitempty"`
	Verify     *verify.AutoResult        `json:"verify,omitempty"`
	FailOn     *findings.FailOn          `json:"fail_on,omitempty"`
	Coverage   float64                   `json:"coverage_pct"`
	// Open lists the files with packages that were not checked.
	Open []deps.Open `json:"dependencies_not_checked,omitempty"`
}

func scanJSON(out *scanOutcome, path string, f report.Format) scanSummaryJSON {
	j := scanSummaryJSON{Report: path, Format: string(f), Files: out.Result.Files, Findings: len(out.Findings), Accepted: out.Accepted,
		Summary: report.Summarize(out.Findings), Review: out.Review, Notes: out.Notes, Ingest: out.Ingest, Verify: out.Verify,
		Coverage: out.Result.CoveragePct, Open: out.Result.Open}
	if out.Scan != nil {
		j.ScanID, j.Status, j.Coverage = out.Scan.ID, out.Scan.Status, out.Scan.CoveragePct
	}
	if out.Ingest != nil {
		j.New, j.SeenBefore = out.Ingest.Created, out.Ingest.Seen
	}
	return j
}

// scanLater names what a scan left out because of the limit of questions in
// one scan. That is no failure, so it does not change the exit code.
func scanLater(n int) string {
	return scnCount(n, "plugin or module was", "plugins or modules were") + " left for the next scan, because one scan asks the public list only so many questions"
}

// scanNotLooked names packages whose advisory lists did not answer.
func scanNotLooked(n int) string {
	return fndCount(n, "package") + " could not be looked up in the advisory lists"
}

// scanNotRun says in plain words which checks of a scan could not run.
// Working offline is the person's choice, so what that leaves out is not named.
func scanNotRun(out *scanOutcome, offline bool) []string {
	var not []string
	if n := out.Result.Unchecked - out.Result.Later; n > 0 && !offline {
		not = append(not, scanNotLooked(n))
	}
	failed := append([]string(nil), out.Result.Failed...)
	sort.Strings(failed)
	for _, name := range failed {
		not = append(not, "the "+name+" checks stopped because of an internal error")
	}
	if !offline {
		not = append(not, out.Missed...)
	}
	return not
}

// scanExit applies the exit code rules: partial (4) wins over findings (1).
// With --fail-on a scan is also partial when a check could not run.
// What --fail-on left out is said on errw, whatever the exit code is.
func scanExit(errw io.Writer, out *scanOutcome, r *findings.FailOn) error {
	// GitHub shows such a line on the page of the run, where a green check
	// would otherwise hide it.
	inGitHub := os.Getenv("GITHUB_ACTIONS") == "true"
	say := func(s string) {
		if inGitHub {
			s = "::warning title=Kestiro::" + s
		}
		fmt.Fprintln(errw, s)
	}
	if r != nil && r.Why != "" {
		say(r.Why)
	}
	if r != nil && out.Result != nil && out.Result.Later > 0 {
		say(scanLater(out.Result.Later) + ". The notes of the scan say how to check them too.")
	}
	found := ""
	if r != nil && r.Counted > 0 {
		why := "Likely, Confirmed or reached by untrusted input"
		if r.Unconfirmed {
			why = "Unconfirmed ones included"
		}
		found = fmt.Sprintf("%s at or above %s (%s)", fndCount(r.Counted, "open finding"), strings.ToLower(findings.SeverityWord(r.Severity)), why)
	}
	var notRun []string
	if r != nil {
		notRun = r.NotRun
	} else if out.Result != nil && len(out.Result.Failed) > 0 {
		notRun = scanNotRun(out, true)
	}
	if len(notRun) > 0 {
		missing := strings.Join(notRun, ", and ")
		if inGitHub {
			fmt.Fprintf(errw, "::warning title=Kestiro::Not everything was checked: %s.\n", missing)
		}
		err := fmt.Errorf("partial result: %s. The notes of the scan say why. Run the scan again when that is solved", missing)
		if found != "" {
			err = fmt.Errorf("%w. What did run found %s", err, found)
		}
		if out.Partial && out.Scan != nil && (out.Result.Partial || len(out.Result.Failed) == 0) { // it was also interrupted
			err = fmt.Errorf("%w. Continue with kestiro scan --resume %s", err, out.Scan.ID)
		}
		return &core.ExitError{Code: core.ExitPartial, Err: err}
	}
	if out.Partial {
		id := ""
		if out.Scan != nil {
			id = out.Scan.ID
		}
		return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("partial result: the scan did not cover everything (continue with kestiro scan --resume %s)", id)}
	}
	if found == "" {
		return nil
	}
	return &core.ExitError{Code: core.ExitFindings, Err: errors.New(found)}
}

// scnCount renders a count with an irregular plural.
func scnCount(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
