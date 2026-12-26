// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// addFixCommands adds what happens to a fix after it was made.
func addFixCommands(app *App, fixCmd *cobra.Command) {
	fixCmd.AddCommand(newFixListCmd(app), newFixShowCmd(app), newFixOpenCmd(app), newFixSyncCmd(app), newFixUndoCmd(app),
		newFixRulesCmd(app), newFixUpgradesCmd(app), newFixDeployedCmd(app))
}

type fixEnv struct {
	*vfyEnv
	svc *deliver.Service
}

func openFixes(ctx context.Context, app *App) (*fixEnv, error) {
	env, err := vfyOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	svc, err := fixService(ctx, app, env.db, env.st, false)
	if err != nil {
		return nil, err
	}
	return &fixEnv{env, svc}, nil
}

// find returns the newest fix for a finding or with this id.
func (e *fixEnv) find(ctx context.Context, ref string, except ...deliver.Status) (*deliver.Record, error) {
	r, err := e.svc.Find(ctx, e.project.ID, ref, except...)
	if errors.Is(err, deliver.ErrNotFound) {
		return nil, core.Usage("there is no fix for %s yet. Make one with kestiro fix %s", ref, ref)
	}
	return r, vfyErr(err)
}

// fixShown is a fix with its history.
type fixShown struct {
	*deliver.Record
	StatusText string          `json:"status_text"`
	History    []deliver.Event `json:"history,omitempty"`
}

func (e *fixEnv) print(ctx context.Context, app *App, r *deliver.Record) error {
	hist, err := e.svc.History(ctx, r.ID)
	if err != nil {
		return err
	}
	return app.Print(fixShown{r, r.Status.Label(), hist}, func(w io.Writer) { fixPrintRecord(w, r, hist) })
}

var fixStatuses = []deliver.Status{deliver.StatusMaking, deliver.StatusTesting, deliver.StatusReady, deliver.StatusWaiting, deliver.StatusOpened,
	deliver.StatusMerged, deliver.StatusClosed, deliver.StatusUndone, deliver.StatusFailed, deliver.StatusStopped}

func newFixListCmd(app *App) *cobra.Command {
	var status []string
	var everywhere bool
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "Show the fixes of this project and their pull requests",
		Example: `  kestiro fix list
  kestiro fix list --status pr_opened`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			fl := deliver.Filter{Limit: limit}
			for _, s := range status {
				ok := false
				for _, k := range fixStatuses {
					ok = ok || string(k) == s
				}
				if !ok {
					return core.Usage("%q is not a state of a fix; use one of %s", s, fixStatusNames())
				}
				fl.Statuses = append(fl.Statuses, deliver.Status(s))
			}
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			if !everywhere {
				fl.ProjectID = env.project.ID
			}
			if err := env.svc.Interrupted(ctx); err != nil {
				return err
			}
			list, err := env.svc.List(ctx, fl)
			if err != nil {
				return err
			}
			if list == nil {
				list = []*deliver.Record{}
			}
			return app.Print(list, func(w io.Writer) { fixPrintList(w, list) })
		},
	}
	cmd.Flags().StringSliceVar(&status, "status", nil, "only fixes in these states ("+fixStatusNames()+")")
	cmd.Flags().BoolVar(&everywhere, "all-projects", false, "fixes of every project on this computer")
	cmd.Flags().IntVar(&limit, "limit", 50, "the most fixes to show")
	return cmd
}

func fixStatusNames() string {
	var l []string
	for _, s := range fixStatuses {
		l = append(l, string(s))
	}
	return strings.Join(l, ", ")
}

func newFixShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <finding or fix>",
		Short: "Show a fix: its steps, tests, pull request and what happened after the deploy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := openFixes(cmd.Context(), app)
			if err != nil {
				return err
			}
			r, err := env.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return env.print(cmd.Context(), app, r)
		},
	}
}

func newFixOpenCmd(app *App) *cobra.Command {
	var ready bool
	cmd := &cobra.Command{
		Use:   "open <finding or fix>",
		Short: "Open the pull request of a fix that is on a local branch",
		Long: `Publishes the fix on a new branch and opens a draft pull request with the evidence. Kestiro asks first,
and says which repository and which account it uses. It never writes to your default branch or a protected one.`,
		Example: `  kestiro fix KST-12 --no-pr
  kestiro fix open KST-12`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			r, err := env.find(ctx, args[0], deliver.StatusFailed, deliver.StatusStopped, deliver.StatusUndone, deliver.StatusClosed)
			if err != nil {
				return err
			}
			p, err := env.svc.Preview(ctx, r.ID)
			if err != nil {
				return err
			}
			if p.Problem == "" {
				kind := "a draft " + p.Request
				if ready {
					kind = "a " + p.Request
				}
				if !rcvConfirm(cmd, app, fmt.Sprintf("Push branch %s to %s on %s and open %s into %s, with the account from %s?", p.Branch, p.Repo, p.HostName, kind, p.Onto, p.Account)) {
					return core.Refused("nothing was opened")
				}
			}
			// OpenPull checks everything again and says what is wrong.
			if r, err = env.svc.OpenPull(ctx, r.ID, fndActor(), !ready); err != nil {
				return vfyErr(err)
			}
			return env.print(ctx, app, r)
		},
	}
	cmd.Flags().BoolVar(&ready, "ready", false, "open it ready for review instead of as a draft")
	return cmd
}

func newFixUndoCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "undo <finding or fix>",
		Short: "Take a fix back: close its pull request, or open one that reverts it",
		Long: `Takes a fix back, whatever happened to it so far. A fix on a local branch loses the branch. An open pull
request is closed. A merged fix gets a new pull request that puts only the fixed lines back; you merge it
yourself. The finding is open again afterwards.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			r, err := env.find(ctx, args[0], deliver.StatusFailed, deliver.StatusStopped, deliver.StatusClosed)
			if err != nil {
				return err
			}
			if r.Pull != nil {
				if r, err = env.svc.Refresh(ctx, r.ID); err != nil {
					return vfyErr(err)
				}
			}
			ask := map[deliver.Status]string{
				deliver.StatusReady:   "Delete the local branch with the fix for " + r.FindingID + "?",
				deliver.StatusWaiting: "Delete the local branch with the fix for " + r.FindingID + " and stop asking for approval?",
				deliver.StatusOpened:  "Close the open request of the fix for " + r.FindingID + "?",
				deliver.StatusMerged:  "Open a request that reverts the merged fix for " + r.FindingID + "?",
			}[r.Status]
			if ask != "" && !rcvConfirm(cmd, app, ask) {
				return core.Refused("nothing was undone")
			}
			if r, err = env.svc.Undo(ctx, r.ID, fndActor()); err != nil {
				return vfyErr(err)
			}
			return env.print(ctx, app, r)
		},
	}
}

func newFixSyncCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Follow open pull requests: read their state, and merge what your rules allow",
		Long: `Reads the state and the checks of every open pull request that Kestiro made for this project, continues what
was approved in the meantime, and merges a fix when every one of your rules is met. Merging is off until you
turn it on (kestiro fix rules). The console does the same every minute while it is open.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			seen, problems := env.svc.Sweep(ctx, env.project.ID)
			out := struct {
				Fixes    []*deliver.Record `json:"fixes"`
				Problems []string          `json:"problems,omitempty"`
			}{Fixes: seen}
			if out.Fixes == nil {
				out.Fixes = []*deliver.Record{}
			}
			for _, p := range problems {
				out.Problems = append(out.Problems, p.Error())
			}
			if err := app.Print(out, func(w io.Writer) {
				if len(seen) == 0 && len(problems) == 0 {
					fmt.Fprintln(w, "No pull request of Kestiro is open for this project.")
				}
				for i, r := range seen {
					if i > 0 {
						fmt.Fprintln(w)
					}
					fixPrintRecord(w, r, nil)
				}
				for _, p := range out.Problems {
					fmt.Fprintf(w, "Problem: %s\n", p)
				}
			}); err != nil {
				return err
			}
			if len(problems) > 0 {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some pull requests could not be followed")}
			}
			return nil
		},
	}
}

func newFixRulesCmd(app *App) *cobra.Command {
	var autoMerge string
	var p deliver.Policy
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Show or change what Kestiro may do with fixes by itself",
		Long: `Without flags it shows the rules of this project. Automatic merging is off until you turn it on, and then a
fix is merged only when every rule is met: a test showed that it works, every check on the code host is green, a
second model gave it at least the score you ask for, the branch is unchanged, and the automation level of the
environment allows it.

In staging and production only package upgrades that change the last number of a version are ever merged, and in
production only with --allow-production. The rules are kept on this computer. Kestiro never reads them from the
repository. A change that allows more needs your own terminal; with --two-person another person has to approve it.`,
		Example: `  kestiro fix rules
  kestiro fix rules --auto-merge on --environment staging --kinds patch_upgrades
  kestiro fix rules --auto-merge off`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			cur, err := env.svc.Policy(ctx, env.project.ID)
			if err != nil {
				return err
			}
			next, changed := cur.Policy, false
			f := cmd.Flags()
			set := func(name string, do func()) {
				if f.Changed(name) {
					changed = true
					do()
				}
			}
			switch autoMerge {
			case "", "on", "off":
			default:
				return core.Usage("--auto-merge is on or off")
			}
			set("auto-merge", func() { next.AutoMerge = autoMerge == "on" })
			set("environment", func() { next.Environment = p.Environment })
			set("allow-production", func() { next.Production = p.Production })
			set("kinds", func() { next.Kinds = p.Kinds })
			set("min-review", func() { next.MinReview = p.MinReview })
			set("two-person", func() { next.TwoPerson = p.TwoPerson })
			set("max-open", func() { next.MaxOpen = p.MaxOpen })
			if changed {
				if more := deliver.AllowsMore(cur.Policy, next); len(more) > 0 {
					if !grdInteractive() {
						return core.Refused("this change lets Kestiro do more by itself (%s), so it needs your own terminal; agents cannot allow themselves more", strings.Join(more, "; "))
					}
					if !rcvConfirm(cmd, app, "This lets Kestiro do more by itself: "+strings.Join(more, "; ")+". Change the rules?") {
						return core.Refused("the rules were not changed")
					}
				}
				if cur, err = env.svc.SetPolicy(ctx, env.project.ID, next, fndActor()); err != nil {
					return vfyErr(err)
				}
			}
			hist, err := env.svc.PolicyHistory(ctx, env.project.ID)
			if err != nil {
				return err
			}
			out := struct {
				*deliver.StoredPolicy
				History []deliver.Event `json:"history,omitempty"`
			}{cur, hist}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s.\n", env.project.Name, cur.Policy)
				if cur.Pending != nil {
					fmt.Fprintf(w, "Waiting for a second person to approve (%s): %s.\n", cur.Pending.ApprovalID, cur.Pending.Policy)
				}
				for _, e := range hist[max(0, len(hist)-5):] {
					fmt.Fprintf(w, "  %s  %s: %s\n", e.At.Local().Format("2 Jan 15:04"), e.Actor, e.Text)
				}
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&autoMerge, "auto-merge", "", "merge fixes that meet every rule: on or off")
	fl.StringVar(&p.Environment, "environment", "", "where the main branch is deployed to: lab, staging or production")
	fl.BoolVar(&p.Production, "allow-production", false, "allow it when that is production")
	fl.StringSliceVar(&p.Kinds, "kinds", nil, "what may be merged: "+strings.Join(deliver.MergeKinds, ", "))
	fl.Float64Var(&p.MinReview, "min-review", 0, fmt.Sprintf("lowest review score, from %.1f to 1", deliver.MinReviewFloor))
	fl.BoolVar(&p.TwoPerson, "two-person", false, "another person approves changes that allow more")
	fl.IntVar(&p.MaxOpen, "max-open", 0, "most pull requests Kestiro may have open by itself")
	return cmd
}

// fixProtected are the branches the person named as protected in the settings.
func fixProtected(root string) []string {
	home, err := store.Home()
	if err != nil {
		return nil
	}
	pc, _, err := config.LoadProject(home, root, false)
	if err != nil || pc == nil {
		return nil
	}
	return pc.ProtectedBranches
}

// fixUpgrades proposes safe versions of vulnerable packages, as far as the
// automation level allows. ids are the findings to look at; nil means all.
func fixUpgrades(ctx context.Context, app *App, st *findings.Store, p *findings.Project, ids []string, origin string, atMost int) ([]deliver.UpgradeOutcome, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	svc, err := fixService(ctx, app, db, st, false)
	if err != nil {
		return nil, err
	}
	return svc.Upgrades(ctx, deliver.UpgradeRun{ProjectID: p.ID, Findings: ids, Origin: origin, AtMost: atMost, Protected: fixProtected(p.Root), Make: fixUpgradeMaker(app),
		Log: func(s string) { app.Infof("%s", s) }})
}

// fixAfterWatch proposes safe versions of the packages that a watcher just
// found to be vulnerable. A problem there never ends the watch.
func fixAfterWatch(ctx context.Context, app *App, st *findings.Store, p *findings.Project, ids []string, origin string) []deliver.UpgradeOutcome {
	seen := map[string]bool{}
	var open []string
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			open = append(open, id)
		}
	}
	if len(open) == 0 {
		return nil
	}
	list, err := fixUpgrades(ctx, app, st, p, open, origin, 0)
	if err != nil && ctx.Err() == nil {
		app.Infof("Warning: safe versions could not be proposed: %v", err)
	}
	return list
}

// fixPrintWatched prints what a watcher did about vulnerable packages. What
// was settled in an earlier round is left out.
func fixPrintWatched(w io.Writer, list []deliver.UpgradeOutcome) {
	var now []deliver.UpgradeOutcome
	for _, u := range list {
		if u.Action != deliver.UpgradeSkipped {
			now = append(now, u)
		}
	}
	if len(now) > 0 {
		fmt.Fprintln(w, "Upgrades:")
		fixPrintUpgrades(w, now)
	}
}

// fixUpgradeMaker writes and tests one upgrade. Tests replace it.
var fixUpgradeMaker = func(app *App) func(ctx context.Context, root, ref string) (*fix.Result, error) {
	run := uiFixRunner(app)
	return func(ctx context.Context, root, ref string) (*fix.Result, error) { return run(ctx, root, ref, 1, nil) }
}

func fixPrintUpgrades(w io.Writer, list []deliver.UpgradeOutcome) {
	if len(list) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING\tPACKAGE\tTO\tRESULT")
	for _, u := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.FindingID, u.Package, orDash(u.To), u.Text)
	}
	tw.Flush()
}

func newFixUpgradesCmd(app *App) *cobra.Command {
	var atMost int
	cmd := &cobra.Command{
		Use:   "upgrades [finding]...",
		Short: "Propose safe versions of vulnerable packages, as far as your automation level allows",
		Long: `Looks at the open findings about packages and prepares the smallest version without a known flaw: it reads
the release notes, changes the manifest and the lock file, and runs your tests in isolation.

What happens then depends on the automation level of the environment that your main branch goes to (Settings in
the console, or kestiro fix rules --environment). Suggest shows what to do. Ask first prepares the upgrade and
waits for an approval. Act and tell me opens a draft pull request. The package and advisory watchers do the same
when a new flaw is published.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			var ids []string
			for _, a := range args {
				f, err := env.st.Get(ctx, env.project.ID, a)
				if err != nil {
					return vfyErr(err)
				}
				ids = append(ids, f.ID)
			}
			list, err := fixUpgrades(ctx, app, env.st, env.project, ids, deliver.OriginJob, atMost)
			if err != nil && len(list) == 0 {
				return vfyErr(err)
			}
			if list == nil {
				list = []deliver.UpgradeOutcome{}
			}
			if perr := app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No open finding is about a package.")
				}
				fixPrintUpgrades(w, list)
			}); perr != nil {
				return perr
			}
			if err != nil {
				return vfyErr(err)
			}
			for _, u := range list {
				if u.Action == deliver.UpgradeFailed {
					return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some upgrades did not work out")}
				}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&atMost, "at-most", 5, "the most upgrades to prepare in one run")
	return cmd
}

func newFixDeployedCmd(app *App) *cobra.Command {
	var o deliver.DeployRun
	var imports, isolation string
	cmd := &cobra.Command{
		Use:   "deployed [finding]...",
		Short: "After a deploy: run the proofs again on the deployed system",
		Long: `Run this after every deploy, from your terminal or your pipeline. Kestiro runs the check that showed each
flaw again, on the system or the version you just deployed, and marks the finding Fixed in production only when
the check ran and did not show the flaw. When the flaw is still there, the finding is open again.

Findings from live tests are checked on the running system. It must be registered and proven to be yours
(kestiro assets add, kestiro assets verify), and only harmless requests are sent to production. Findings in code,
packages and settings are checked in the deployed commit, in isolation.

Without findings it checks every finding with a merged fix, and every flaw that was seen on this target.
It exits with 1 when a flaw is still there and with 4 when something could not be checked.`,
		Example: `  kestiro fix deployed --target https://staging.example.com --env staging --commit "$GITHUB_SHA"
  kestiro fix deployed --commit HEAD KST-12
  kestiro fix deployed --target https://www.example.com --env production --i-own-this-production-system \
    --commit "$CI_COMMIT_SHA" --findings kestiro-findings.json`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if o.Target == "" && o.Commit == "" {
				return core.Usage("say what was deployed: --target <address>, --commit <commit>, or both")
			}
			if imports != "" {
				if err := fixImport(ctx, app, imports); err != nil {
					return err
				}
			}
			env, err := openFixes(ctx, app)
			if err != nil {
				return err
			}
			run, end, on, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer end()
			if on != nil {
				return vfyAgentsStopped(on, "kestiro fix deployed")
			}
			if err := fixDeployRun(ctx, app, env.vfyEnv, isolation, &o); err != nil {
				return err
			}
			o.Findings, o.By = args, fndActor()
			list, err := env.svc.Deployed(run, o)
			if err != nil && errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
				err = core.Refused("Stop agents ended these checks. What was found so far is saved")
			}
			if err != nil && len(list) == 0 {
				return vfyErr(err)
			}
			if list == nil {
				list = []*deliver.DeployCheck{}
			}
			if perr := app.Print(list, func(w io.Writer) { fixPrintDeploys(w, list) }); perr != nil {
				return perr
			}
			if err != nil {
				return vfyErr(err)
			}
			still, unknown := 0, 0
			for _, c := range list {
				switch c.State {
				case deliver.DeployStill:
					still++
				case deliver.DeployUnknown:
					unknown++
				}
			}
			switch {
			case still > 0:
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("still there after the deploy: %d of %d %s", still, len(list), plural(len(list), "flaw", "flaws"))}
			case unknown > 0:
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("could not be checked: %d of %d %s", unknown, len(list), plural(len(list), "finding", "findings"))}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.Target, "target", "", "address of the deployed system; it must be registered and verified")
	f.StringVar(&o.Env, "env", "", "environment of the target: lab, staging or production")
	f.BoolVar(&o.OwnProduction, "i-own-this-production-system", false, "confirm you own the production system (harmless checks only)")
	f.StringVar(&o.Commit, "commit", "", "the commit that was deployed")
	f.StringVar(&imports, "findings", "", "read findings from a file made with kestiro findings export first (for a pipeline)")
	f.IntVar(&o.AtMost, "at-most", 50, "the most findings to check")
	isolationFlag(f, &isolation, sandbox.PreferAuto, "isolation to use for tests: auto, microvm, gvisor or docker")
	return cmd
}

// fixDeployRun fills in what this computer has for checks after a deploy.
func fixDeployRun(ctx context.Context, app *App, env *vfyEnv, isolation string, o *deliver.DeployRun) error {
	reg, err := openAssetRegistry(ctx, app)
	if err != nil {
		return err
	}
	o.ProjectID, o.Root, o.Assets, o.Signer, o.EvidenceDir, o.Offline = env.project.ID, env.project.Root, reg, env.signer, env.evDir, app.Offline
	o.Sandbox = &verify.Sandbox{Runners: vfySandboxRunners(), Preference: isolation, DB: env.db}
	o.Log = func(s string) { app.Infof("%s", s) }
	return nil
}

// fixImport reads the findings of another computer, so that a pipeline can
// check them.
func fixImport(ctx context.Context, app *App, file string) error {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return err
	}
	p, err := fndProject(ctx, app, st, true)
	if err != nil {
		return fndErr(err)
	}
	f, err := os.Open(file)
	if err != nil {
		return core.Usage("read the findings: %v", err)
	}
	defer f.Close()
	if _, err := st.Import(ctx, p.ID, f, "kestiro", fndActor()); err != nil {
		return fndErr(err)
	}
	return nil
}

func fixPrintDeploys(w io.Writer, list []*deliver.DeployCheck) {
	if len(list) == 0 {
		fmt.Fprintln(w, "Nothing to check: no fix is merged, and no flaw was seen on this system.")
		return
	}
	for _, c := range list {
		fmt.Fprintf(w, "%s  %s\n  %s\n  %s\n", c.FindingID, c.Label, c.FindingTitle, c.Detail)
		if c.Reopened {
			fmt.Fprintln(w, "  The finding is open again.")
		}
		if c.Proof != "" {
			fmt.Fprintf(w, "  Proof: %s\n", c.Proof)
		}
	}
}

// uiDeployRunner runs the same checks for the console.
func uiDeployRunner(app *App) func(ctx context.Context, svc *deliver.Service, o deliver.DeployRun) ([]*deliver.DeployCheck, error) {
	return func(ctx context.Context, svc *deliver.Service, o deliver.DeployRun) ([]*deliver.DeployCheck, error) {
		a := uiJobApp(app, o.Root)
		env, err := vfyOpen(ctx, a)
		if err != nil {
			return nil, err
		}
		run, end, on, err := vfyStopWithAgents(ctx, a)
		if err != nil {
			return nil, err
		}
		defer end()
		if on != nil {
			return nil, vfyAgentsStopped(on, "the check")
		}
		if err := fixDeployRun(ctx, a, env, sandbox.PreferAuto, &o); err != nil {
			return nil, err
		}
		list, err := svc.Deployed(run, o)
		if err != nil && errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
			return list, core.Refused("Stop agents ended these checks. What was found so far is saved")
		}
		return list, vfyErr(err)
	}
}

// uiFixAlert and uiDeployAlert write to the team's channel for the console.
func uiFixAlert(app *App) func(context.Context, *deliver.Record, deliver.Event) {
	return func(ctx context.Context, r *deliver.Record, e deliver.Event) { fixTell(ctx, app, r, e) }
}

func uiDeployAlert(app *App) func(context.Context, *deliver.DeployCheck) {
	return func(ctx context.Context, c *deliver.DeployCheck) { fixChecked(ctx, app, c) }
}
