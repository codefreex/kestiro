// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/web/console"
)

// uiOpenBrowser opens a URL in the default browser (tests replace it).
var uiOpenBrowser = func(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// uiInteractive reports whether kestiro ui was started from a person's own
// terminal. Only then may the console take the actions a person must take
// (approving agent calls, lifting a stop, changing policies), the same rule
// `kestiro guard resume` and `kestiro guard approvals approve` follow.
var uiInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// newUICmd builds `kestiro ui`: the local console and its API on localhost.
func newUICmd(app *App) *cobra.Command {
	var port int
	var noOpen bool
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Open the local web console",
		Long: `Serves the Kestiro console and its API on this computer only (localhost) and opens it in your browser.

The printed link carries a one-time sign-in code that works once, for 10 minutes. Anyone who has the link
before you open it can sign in, so do not share it. Stop the console with Ctrl+C.

Approving agent calls, lifting a stop, changing or signing policies, raising automation and writing
recoveries work only when kestiro ui was started from your own terminal, as with the matching CLI
commands. Started from a script or an agent, the console can show findings and stop agents, nothing more.`,
		Example: `  kestiro ui
  kestiro ui --port 7420 --no-open`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 0 || port > 65535 {
				return core.Usage("--port must be between 1 and 65535 (0 picks a free port)")
			}
			return runUI(cmd, app, port, noOpen)
		},
	}
	cmd.Flags().IntVar(&port, "port", 7420, "port on localhost (default 7420; another free port if 7420 is taken)")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "print the link but do not open a browser")
	return cmd
}

func runUI(cmd *cobra.Command, app *App, port int, noOpen bool) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	interactive := uiInteractive()
	srv, end, err := consoleServer(ctx, app, interactive)
	if err != nil {
		return err
	}
	defer end()
	defer followCloudWhileRunning(ctx, app, "console")()

	lns, addr, err := listenConsole(port)
	if err != nil {
		return err
	}
	if err := srv.SetAddr(addr); err != nil {
		for _, ln := range lns {
			ln.Close()
		}
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: nil, BaseContext: func(net.Listener) context.Context { return context.Background() }}
	serveErr := make(chan error, len(lns))
	for _, ln := range lns {
		go func() { serveErr <- hs.Serve(ln) }()
	}

	link := api.LoginURL(addr, srv.IssueLoginToken())
	if app.JSON {
		_ = json.NewEncoder(app.Out).Encode(map[string]any{"address": "http://" + addr, "url": link, "console_built": console.Built()})
	} else {
		fmt.Fprintf(app.Out, "Kestiro console: http://%s\n", addr)
		fmt.Fprintf(app.Out, "Open this link to sign in (it works once, for 10 minutes; do not share it):\n  %s\n", link)
		if !console.Built() {
			fmt.Fprintln(app.Out, "This build has no console pages yet; the link shows how to add them.")
		}
		fmt.Fprintln(app.Out, "Press Ctrl+C to stop.")
	}
	if !interactive {
		app.Infof("Started without a terminal: this console can show findings and stop agents, but it cannot approve agent calls, lift a stop, change policies or automation, or write recoveries. Run kestiro ui from your own terminal for those.")
	}
	if !noOpen {
		if err := uiOpenBrowser(link); err != nil {
			app.Infof("Could not open a browser; open the link above yourself.")
		}
	}

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve the console: %w", err)
		}
	}
	app.Infof("Stopping the console...")
	// End the event streams first, so Shutdown does not wait for them.
	srv.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		_ = hs.Close()
	}
	return nil
}

// consoleServer builds what runs behind the console: the API, scheduled jobs
// and alerts. It listens nowhere by itself.
func consoleServer(ctx context.Context, app *App, interactive bool) (*api.Server, func(), error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, nil, err
	}
	cfgPath, err := config.Path(app.ConfigPath)
	if err != nil {
		return nil, nil, err
	}
	disclosure, closeDisclosure := uiDisclosure(ctx, app)
	srv, err := api.New(ctx, api.Options{
		DB: db, Home: home, ConfigPath: cfgPath, Actor: fndActor(),
		Runners: api.Runners{Scan: uiScanRunner(app), VerifyScan: uiScanVerifyRunner(app), Verify: uiVerifyRunner(app), Fix: uiFixRunner(app), KeyReach: uiReachRunner(app),
			Deployed: uiDeployRunner(app), FixAlert: uiFixAlert(app), DeployAlert: uiDeployAlert(app),
			Upgrade: jobUpgrades(app), OpenPulls: jobOpenPulls(app)},
		Alerts:      alertOptions(app),
		Disclosure:  disclosure,
		Static:      console.FS(),
		Logf:        func(format string, a ...any) { fmt.Fprintf(app.Err, format+"\n", a...) },
		Interactive: interactive,
	})
	if err != nil {
		closeDisclosure()
		return nil, nil, err
	}
	return srv, func() { srv.Close(); closeDisclosure() }, nil
}

// uiJobApp is a copy of the shared App for one background job: the same
// database and settings, the job's project folder, and no terminal output.
func uiJobApp(app *App, root string) *App {
	a := *app
	a.ProjectDir = root
	a.JSON = true
	a.Out, a.Err = io.Discard, io.Discard
	return &a
}

// uiCmd is a stand-in command so the shared model helpers (which read the
// --budget flag) work for console jobs.
func uiCmd(ctx context.Context, a *App, budgetUSD *float64) *cobra.Command {
	c := &cobra.Command{Use: "ui-job"}
	c.Flags().Float64Var(&a.BudgetUSD, "budget", a.BudgetUSD, "")
	if budgetUSD != nil {
		_ = c.Flags().Set("budget", strconv.FormatFloat(*budgetUSD, 'f', -1, 64))
	}
	c.SetContext(ctx)
	return c
}

func uiScanRunner(app *App) func(ctx context.Context, job api.ScanJob) (*api.ScanOutcome, error) {
	return func(ctx context.Context, job api.ScanJob) (*api.ScanOutcome, error) {
		a := uiJobApp(app, job.ProjectRoot)
		kinds, err := scan.ParseKinds(strings.Join(job.Kinds, ","))
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		run := scanRun{Root: job.ProjectRoot, Kinds: kinds, Diff: job.DiffBase, Review: true, MaxFiles: 300, HistoryDepth: 500}
		if job.Profile != nil {
			run.fromPlan(*job.Profile)
			job.Verify = job.Verify && job.Profile.Prove
			if job.BudgetUSD == nil {
				job.BudgetUSD = job.Profile.BudgetUSD
			}
		}
		cmd := uiCmd(ctx, a, job.BudgetUSD)
		out, err := runScan(ctx, cmd, a, run)
		if err != nil {
			return nil, err
		}
		if job.Verify {
			again := scanVerifyDefaults()
			again.progress = job.OnVerify
			if err := again.afterScan(ctx, cmd, a, out); err != nil {
				// The scan itself is complete and stored. The saved state says
				// that reproducing stopped, and the console offers to continue.
				a.Infof("Reproducing the findings stopped: %v", err)
			}
		}
		res := &api.ScanOutcome{Partial: out.Partial, Notes: out.Notes}
		if out.Scan != nil {
			res.ScanID = out.Scan.ID
		}
		return res, nil
	}
}

func uiVerifyRunner(app *App) func(ctx context.Context, root, ref string) (*verify.Result, error) {
	return func(ctx context.Context, root, ref string) (*verify.Result, error) {
		a := uiJobApp(app, root)
		env, err := vfyOpen(ctx, a)
		if err != nil {
			return nil, err
		}
		var model verify.Completer
		o := verify.Options{
			Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, ModelName: a.Model,
			Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
			Rotate:  vfyRotateOptions(), Signer: env.signer, EvidenceDir: env.evDir, Offline: a.Offline,
			Actor: fndActor(), Attempts: 2, Log: func(string) {},
		}
		if rt, err := newModelRuntime(uiCmd(ctx, a, nil), a, "verify"); err == nil {
			model = rt.Router
			o.Scope = rt.Scope
		}
		o.Model = model
		run, end, on, err := vfyStopWithAgents(ctx, a)
		if err != nil {
			return nil, err
		}
		defer end()
		if on != nil {
			return nil, vfyAgentsStopped(on, "the check")
		}
		res, err := verify.Run(run, o, ref)
		if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
			return nil, core.Refused("Stop agents ended this check. Let agents work again, then verify the finding again")
		}
		if err != nil {
			return nil, vfyErr(err)
		}
		return res, nil
	}
}

// uiFixRunner makes a fix on a local branch. Opening the pull request is a
// separate step.
func uiFixRunner(app *App) func(ctx context.Context, root, ref string, candidates int, budgetUSD *float64) (*fix.Result, error) {
	return func(ctx context.Context, root, ref string, candidates int, budgetUSD *float64) (*fix.Result, error) {
		a := uiJobApp(app, root)
		env, err := vfyOpen(ctx, a)
		if err != nil {
			return nil, err
		}
		home, err := store.Home()
		if err != nil {
			return nil, err
		}
		pc, _, err := config.LoadProject(home, env.project.Root, false)
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		if pc == nil {
			pc = &config.Project{}
		}
		f, err := env.st.Get(ctx, env.project.ID, ref)
		if err != nil {
			return nil, vfyErr(err)
		}
		testCmd, buildCmd := fixCommands(env.project.Root, f.Location.File, "", "", pc)
		rt, err := newModelRuntime(uiCmd(ctx, a, budgetUSD), a, "fix")
		if err != nil {
			return nil, err
		}
		o := fix.Options{
			Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, Models: rt.Router, FixModel: a.Model,
			Scope: rt.Scope, Candidates: candidates, TestCmd: testCmd, BuildCmd: buildCmd,
			Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
			Offline: a.Offline, DefaultBranch: env.project.DefaultBranch, ProtectedBranches: pc.ProtectedBranches,
			Remote: "origin", NoPR: true, Draft: true, Signer: env.signer, EvidenceDir: env.evDir,
			Actor: fndActor(), Log: func(string) {},
			Registry: &fix.Registry{}, Advisories: fixAdvisories(a),
		}
		run, end, on, err := vfyStopWithAgents(ctx, a)
		if err != nil {
			return nil, err
		}
		defer end()
		if on != nil {
			return nil, vfyAgentsStopped(on, "the fix")
		}
		res, err := fix.Run(run, o, ref)
		if err != nil && errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
			return nil, core.Refused("Stop agents ended this fix. What was done so far is saved. Let agents work again, then start the fix again")
		}
		if err != nil {
			return res, vfyErr(err)
		}
		return res, nil
	}
}
