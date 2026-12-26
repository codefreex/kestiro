// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// fixGitHubAPI overrides the GitHub API address (GitHub Enterprise, tests).
const fixGitHubAPIEnv = "KESTIRO_GITHUB_API_URL"

type fixRun struct {
	candidates    int
	verifierModel string
	noPR          bool
	draft         bool
	sandbox       string
	testCmd       string
	buildCmd      string
	image         string
	branch        string
	remote        string
	all           bool
	severity      string
	plan          bool
	repoConfig    bool
}

func newFixCmd(app *App) *cobra.Command {
	var run fixRun
	cmd := &cobra.Command{
		Use:   "fix <finding>...",
		Short: "Generate, test and open a fix for a finding",
		Long: `Writes a fix for each finding on a new branch (kestiro/fix-KST-12) and opens a draft pull request.

For each finding Kestiro finds the root cause, writes a test that fails while the flaw exists, generates
several candidate fixes, runs your build and tests for each one in an isolated container, has a model from a
different family review the passing ones, and keeps the best. Nothing is merged, and Kestiro never writes
to your default branch or a protected branch (it stops with exit code 3).

Kestiro works with GitHub, GitLab, Bitbucket Cloud and Azure DevOps. The pull request (on GitLab: merge request)
needs a token with write access to your repository: connect the account in the console under Extensions, or set
GH_TOKEN, GITLAB_TOKEN, BITBUCKET_TOKEN or AZURE_DEVOPS_EXT_PAT. For your own server, connect it with its address
or set KESTIRO_GITHUB_API_URL, KESTIRO_GITLAB_URL or KESTIRO_AZURE_DEVOPS_URL. A token is only ever sent to the
public service or to a server you named. With --no-pr the fix stays on a local branch.

Examples:
  kestiro fix KST-12
  kestiro fix KST-12 --candidates 5 --verifier-model openai:gpt-6-luna
  kestiro fix --all --severity high --no-pr
  kestiro fix KST-4 --test-cmd "npm test" --plan

A fix that was stopped continues where it was when you run the same command again. What the model
already wrote is used again, so you do not pay for it twice.

Every fix is kept with its steps and tests: see kestiro fix list and kestiro fix show KST-12. After you
deployed, kestiro fix deployed runs the proof again on the deployed system.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return runFix(cmd, app, run, args) },
	}
	f := cmd.Flags()
	f.IntVar(&run.candidates, "candidates", fix.DefaultCandidates, "candidate fixes to generate (1 to 8)")
	f.StringVar(&run.verifierModel, "verifier-model", "", "model that reviews each fix, as provider:model (must be a different model family)")
	f.BoolVar(&run.noPR, "no-pr", false, "keep the fix on a local branch; do not open a pull request")
	f.BoolVar(&run.draft, "draft", true, "open pull requests as drafts")
	isolationFlag(f, &run.sandbox, sandbox.PreferAuto, "isolation to use: auto, microvm, gvisor or docker")
	f.StringVar(&run.testCmd, "test-cmd", "", "test command (default: from your project settings, or detected)")
	f.StringVar(&run.buildCmd, "build-cmd", "", "build command (default: from your project settings)")
	f.StringVar(&run.image, "image", "", "container image for builds and tests (default: chosen from the project's language)")
	f.StringVar(&run.branch, "branch", "", "branch name for the fix (default kestiro/fix-KST-<n>)")
	f.StringVar(&run.remote, "remote", "origin", "Git remote that points at your code host")
	f.BoolVar(&run.all, "all", false, "fix every open, confirmed or likely finding (use --severity to narrow)")
	f.StringVar(&run.severity, "severity", "", "with --all: lowest severity to fix (critical, high, medium, low)")
	f.BoolVar(&run.plan, "plan", false, "show the cost range, then stop without spending")
	f.BoolVar(&run.repoConfig, "repo-config", false, "allow reading .kestiro/project.yaml from the repository")
	cmd.AddCommand(newFixConnectGitHubCmd(app))
	addFixCommands(app, cmd)
	return cmd
}

func runFix(cmd *cobra.Command, app *App, run fixRun, refs []string) error {
	ctx := cmd.Context()
	switch {
	case run.all && len(refs) > 0:
		return core.Usage("give finding IDs or --all, not both")
	case !run.all && len(refs) == 0:
		return core.Usage("say which finding to fix, for example kestiro fix KST-12, or use --all")
	case run.severity != "" && !run.all:
		return core.Usage("--severity only works with --all")
	case run.candidates < 1 || run.candidates > fix.MaxCandidates:
		return core.Usage("--candidates must be between 1 and %d", fix.MaxCandidates)
	case run.sandbox == sandbox.PreferBasic:
		return core.Refused("testing a fix needs an isolated container; the basic runner only runs your own test commands")
	case run.branch != "" && (run.all || len(refs) > 1):
		return core.Usage("--branch works with one finding at a time")
	}
	env, err := vfyOpen(ctx, app)
	if err != nil {
		return err
	}
	root := env.project.Root

	// Project settings: the user's copy, or the repository's with --repo-config.
	home, err := store.Home()
	if err != nil {
		return err
	}
	pc, _, err := config.LoadProject(home, root, run.repoConfig)
	if err != nil {
		return core.Usage("%v", err)
	}
	if pc == nil {
		pc = &config.Project{}
	}

	if run.all {
		fl := findings.Filter{ProjectID: env.project.ID, Statuses: []core.FindingStatus{core.StatusOpen},
			Labels: []core.ProofLabel{core.LabelVerified, core.LabelLikely}}
		if run.severity != "" {
			sev, err := core.ParseSeverity(run.severity)
			if err != nil {
				return core.Usage("%v", err)
			}
			fl.MinSeverity = sev
		}
		list, err := env.st.List(ctx, fl)
		if err != nil {
			return err
		}
		for _, f := range list {
			refs = append(refs, f.UID)
		}
		if len(refs) == 0 {
			return app.Print([]*fix.Result{}, func(w io.Writer) { fmt.Fprintln(w, "No open confirmed or likely findings to fix.") })
		}
	}

	rt, err := newModelRuntime(cmd, app, "fix")
	if err != nil {
		return err
	}
	if run.plan {
		return fixPlan(cmd, app, env, rt, run, refs)
	}

	var host codehost.Host
	if !run.noPR {
		host, _, err = codehost.Open(ctx, verify.Inspect(ctx, root, run.remote).Remote, fixAccounts(env.db, rt.Keys, false))
		if err != nil {
			return err
		}
	}

	ind := &vfyIndependence{}
	o := fix.Options{
		Store: env.st, ProjectID: env.project.ID, Root: root, Models: fixWatchModels{Models: rt.Router, ind: ind}, FixModel: app.Model, VerifierModel: run.verifierModel,
		Scope: rt.Scope, Candidates: run.candidates,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: run.sandbox, Image: run.image, DB: env.db},
		Offline: app.Offline, Branch: run.branch, DefaultBranch: env.project.DefaultBranch, ProtectedBranches: pc.ProtectedBranches,
		Remote: run.remote, NoPR: run.noPR, Draft: run.draft, Host: host, Signer: env.signer, EvidenceDir: env.evDir,
		Actor: fndActor(), Log: func(s string) { app.Infof("%s", s) },
		Memory: memory.New(env.db, memory.Options{}), MemoryOrg: memOrg(),
		Registry: &fix.Registry{}, Advisories: fixAdvisories(app),
	}
	svc, err := fixService(ctx, app, env.db, env.st, false)
	if err != nil {
		return err
	}
	runCtx, end, on, err := vfyStopWithAgents(ctx, app)
	if err != nil {
		return err
	}
	defer end()
	if on != nil {
		return vfyAgentsStopped(on, "kestiro fix")
	}
	var results []fixOutput
	code := core.ExitOK
	var firstErr error
	for _, ref := range refs {
		ind.take()
		f, err := env.st.Get(ctx, env.project.ID, ref)
		var rec *deliver.Record
		var res *fix.Result
		if err == nil {
			o.TestCmd, o.BuildCmd = fixCommands(root, f.Location.File, run.testCmd, run.buildCmd, pc)
			rec, res, err = svc.Make(runCtx, deliver.MakeRun{Finding: f, By: fndActor(), Root: root, Protected: pc.ProtectedBranches,
				Run: func(ctx context.Context) (*fix.Result, error) { return fix.Run(ctx, o, ref) }})
		}
		if errors.Is(context.Cause(runCtx), verify.ErrAgentsStopped) && err != nil {
			code = vfyWorst(code, core.ExitPartial)
			firstErr = &core.ExitError{Code: code, Err: errors.New("Stop agents ended this fix; what was done so far is saved. Let agents work again with kestiro guard resume --all, then run the same command to continue")}
			break
		}
		if err != nil {
			err = vfyErr(err)
			code = vfyWorst(code, core.CodeOf(err))
			if firstErr == nil {
				firstErr = err
			}
			if len(refs) > 1 {
				app.Infof("%s: %v", ref, err)
			}
			if res == nil {
				continue
			}
		}
		if res.Outcome == fix.OutcomeNoFix {
			code = vfyWorst(code, core.ExitPartial)
		}
		out := fixOutput{Result: res, Independence: ind.take()}
		if rec != nil {
			out.FixID = rec.ID
		}
		results = append(results, out)
	}
	if len(refs) == 1 && firstErr != nil && len(results) == 0 {
		return firstErr
	}
	if results == nil {
		results = []fixOutput{}
	}
	if err := app.Print(results, func(w io.Writer) {
		for i, r := range results {
			if i > 0 {
				fmt.Fprintln(w)
			}
			fixPrint(w, r.Result)
			printIndependence(w, r.Independence)
		}
	}); err != nil {
		return err
	}
	if code == core.ExitOK {
		return nil
	}
	if firstErr != nil {
		return &core.ExitError{Code: code, Err: firstErr}
	}
	return &core.ExitError{Code: code, Err: errors.New("no candidate passed every check for some findings")}
}

// fixWatchModels passes the fix engine's model calls through and records
// the independence of the review (verify) calls.
type fixWatchModels struct {
	fix.Models
	ind *vfyIndependence
}

func (m fixWatchModels) Complete(ctx context.Context, req router.Request) (*router.Result, error) {
	res, err := m.Models.Complete(ctx, req)
	if err == nil && req.Task == "verify" {
		m.ind.observe(res)
	}
	return res, err
}

// fixOutput is one fix result as printed, with the independence note of
// its review.
type fixOutput struct {
	*fix.Result
	FixID        string            `json:"fix_id,omitempty"`
	Independence *IndependenceNote `json:"independence,omitempty"`
}

func fixPlan(cmd *cobra.Command, app *App, env *vfyEnv, rt *modelRuntime, run fixRun, refs []string) error {
	ctx := cmd.Context()
	var cp *budget.CostPlan
	for _, ref := range refs {
		f, err := env.st.Get(ctx, env.project.ID, ref)
		if err != nil {
			return vfyErr(err)
		}
		body := verify.FindingBrief(f) + verify.CodeContext(env.project.Root, f, 30000)
		fixReq := router.Request{Task: "fix", Model: app.Model, Scope: rt.Scope, MaxTokens: 6000, Messages: []router.Message{{Role: router.RoleUser, Content: body}}}
		// Root cause, the failing test (with one repair) and the candidates.
		p, err := rt.Router.Plan(ctx, fixReq, run.candidates+3)
		if err != nil {
			return err
		}
		cp = vfyMergePlans(cp, p)
		revReq := router.Request{Task: "verify", Model: run.verifierModel, Scope: rt.Scope, MaxTokens: 1500,
			Messages: []router.Message{{Role: router.RoleUser, Content: verify.FindingBrief(f) + strings.Repeat("x", 8000)}}}
		p, err = rt.Router.Plan(ctx, revReq, run.candidates)
		if err != nil {
			return err
		}
		cp = vfyMergePlans(cp, p)
	}
	return printCostPlan(app, cp)
}

func newFixConnectGitHubCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "connect-github",
		Short: "Save a GitHub token for opening pull requests",
		Long: `Reads a GitHub token from standard input, checks it with GitHub and saves it in your system keychain
(or Kestiro's encrypted key file). The token needs permission to write contents and pull requests on the
repositories you fix. GH_TOKEN and GITHUB_TOKEN, when set, are used instead of the saved token.

Example:
  gh auth token | kestiro fix connect-github`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
			tok := strings.TrimSpace(line)
			if tok == "" {
				return core.Usage("pipe the token in on standard input, for example: gh auth token | kestiro fix connect-github")
			}
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			ks, err := openKeyStore(ctx, cfg)
			if err != nil {
				return err
			}
			if !app.Offline {
				o := vfyRotateOptions()
				if base := os.Getenv(fixGitHubAPIEnv); base != "" {
					o.Endpoints.GitHub = base
				}
				prov, _ := rotate.NewProvider("github", o)
				st, err := prov.Check(ctx, rotate.Credential{Value: tok})
				if err != nil {
					return fmt.Errorf("could not check the token with GitHub: %w", err)
				}
				if !st.Live {
					return core.Usage("GitHub did not accept that token")
				}
				app.Infof("GitHub accepted the token for %s.", st.Account)
			}
			if err := ks.Set(github.KeyName, tok); err != nil {
				return err
			}
			return app.Print(map[string]string{"saved": "github", "backend": ks.Backend()}, func(w io.Writer) {
				fmt.Fprintf(w, "Saved the GitHub token in %s.\n", ks.Backend())
			})
		},
	}
}
