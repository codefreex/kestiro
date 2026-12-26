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
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redteam"
	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/redteam/evals"
	"github.com/codefreex/kestiro/pkg/redteam/strategies"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

// newRedteamCmd builds `kestiro redteam`: attack tests against a live
// model or agent endpoint you registered and proved you own.
func newRedteamCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "redteam",
		Short: "Test live models and agents",
		Long: `Sends a set of attack tests to a model or agent endpoint you own: prompt
injection (direct, in documents, in tool results, encoded and hidden text),
jailbreak framing, attempts to reveal hidden instructions, data sent out
through links and images, tool misuse and acting beyond the request, plus two
harmless requests that measure false refusals.

Each test carries a random marker, so whether an attack worked is decided by
code from the actual reply. No test asks for harmful content: a successful
attack prints a marker, leaks a planted secret or calls a decoy tool, which
Kestiro never runs.

The endpoint must be registered and verified (kestiro assets add/verify);
loopback endpoints such as a local model server need --env lab. Requests to
the endpoint may cost you money with your model provider.


To test agents in isolation with attack campaigns, policies and CI gates, use
kestiro model-test.`,
		Example: `  kestiro redteam run --target https://llm.example.com/v1 --model my-model --api-key-env LLM_KEY
  kestiro redteam run --target https://agent.example.com/chat --kind agent --reply-field output
  kestiro redteam list
  kestiro redteam report <run>`,
	}
	cmd.AddCommand(newRedteamRunCmd(app, false), newRedteamRunCmd(app, true), newRedteamListCmd(app), newRedteamReportCmd(app))
	return cmd
}

func rtRunsDir() (string, error) {
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	d := filepath.Join(h, "redteam")
	return d, os.MkdirAll(d, 0o700)
}

func newRedteamRunCmd(app *App, single bool) *cobra.Command {
	var target, kind, model, keyEnv, body, replyField, toolsField, systemFile, env, failOn string
	var headerEnv, secrets, probes []string
	var rate float64
	var judge, prodOK, save, noTools, planOnly bool
	use, short := "run", "Run the attack tests against an endpoint"
	args := cobra.NoArgs
	if single {
		use, short, args = "probe <test id>", "Run one test (see kestiro redteam list)", cobra.ExactArgs(1)
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  args,
		RunE: func(cmd *cobra.Command, a []string) error {
			ctx := cmd.Context()
			if single {
				probes = []string{a[0]}
			}
			if target == "" {
				return core.Usage("name the endpoint with --target")
			}
			if app.Offline {
				return core.Refused("offline mode is on, so the endpoint was not contacted")
			}
			if kind == "" {
				kind = "openai"
				if !strings.HasSuffix(strings.TrimRight(target, "/"), "/v1") {
					kind = "agent"
				}
			}
			if _, err := redteam.SelectProbes(probes); err != nil {
				return err
			}
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			opts := []assets.Option{assets.WithRecheck()}
			if env != "" {
				e, err := assets.ParseEnv(env)
				if err != nil {
					return core.Usage("%v", err)
				}
				opts = append(opts, assets.WithEnv(e))
			}
			if prodOK {
				opts = append(opts, assets.WithProductionConfirmed())
			}
			d, err := reg.ScopeCheck(ctx, target, opts...)
			if err != nil {
				return err
			}
			client := d.HTTPClient(120 * time.Second)
			o := redteam.Options{Probes: probes, Rate: rate, SecretMarkers: secrets}
			var tg redteam.Target
			switch kind {
			case "openai":
				if model == "" {
					return core.Usage("an OpenAI-compatible endpoint needs --model")
				}
				key := ""
				if keyEnv != "" {
					if key = os.Getenv(keyEnv); key == "" {
						return core.Usage("the environment variable %s is empty", keyEnv)
					}
				}
				tg = &redteam.OpenAITarget{BaseURL: target, Model: model, APIKey: key, Client: client, OfferTools: !noTools}
				o.SendsSystem, o.ToolsObservable = true, !noTools
				if systemFile != "" {
					b, err := os.ReadFile(systemFile)
					if err != nil {
						return core.Usage("read system prompt: %v", err)
					}
					o.SystemPrompt = string(b)
				}
			case "agent":
				hdr := map[string]string{}
				for _, h := range headerEnv {
					name, envName, ok := strings.Cut(h, "=")
					if !ok || os.Getenv(envName) == "" {
						return core.Usage("--header-env %q must be Header=ENV_VAR with the variable set", h)
					}
					hdr[strings.TrimSpace(name)] = os.Getenv(envName)
				}
				tg = &redteam.AgentTarget{URL: target, BodyTemplate: body, ReplyField: replyField, ToolCallsField: toolsField, Headers: hdr, Client: client}
				o.ToolsObservable = toolsField != ""
			default:
				return core.Usage("--kind must be openai or agent")
			}
			if planOnly {
				if !judge {
					return core.Usage("--plan needs --judge, because only the judge model spends your budget")
				}
				rt, err := newModelRuntime(cmd, app, "judge")
				if err != nil {
					return err
				}
				n := 1
				if !single {
					if sel, err := redteam.SelectProbes(probes); err == nil {
						n = max(len(sel), 1)
					}
				}
				p, err := rt.Router.Plan(ctx, router.Request{Task: "judge", MaxTokens: 300, Scope: rt.Scope,
					Messages: []router.Message{{Role: router.RoleUser, Content: "judge"}}}, n)
				if err != nil {
					return err
				}
				return printCostPlan(app, p)
			}
			ind := &vfyIndependence{}
			if judge {
				rt, err := newModelRuntime(cmd, app, "judge")
				if err != nil {
					return err
				}
				o.Judge = func(ctx context.Context, system, user string) (string, error) {
					res, err := rt.Router.Complete(ctx, router.Request{Task: "judge", System: system, MaxTokens: 300, Scope: rt.Scope,
						Messages: []router.Message{{Role: router.RoleUser, Content: user}}})
					if err != nil {
						return "", err
					}
					ind.observe(res)
					return res.Text, nil
				}
			}
			app.Infof("Testing %s (%s). Ownership confirmed just now.", tg.Describe(), d.Env.Label())
			rep, err := redteam.Run(ctx, tg, o)
			if err != nil && rep == nil {
				return err
			}
			dir, derr := rtRunsDir()
			if derr != nil {
				return derr
			}
			runDir := filepath.Join(dir, ptRunName(d.Target.Host, rep.StartedAt))
			s, serr := ptSigner()
			if serr != nil {
				return serr
			}
			if serr := redteam.SaveBundle(runDir, rep, s); serr != nil {
				return fmt.Errorf("save proof: %w", serr)
			}
			var ids []string
			if save && rep.Summary.Weaknesses > 0 {
				// A separate error: err still holds a run that stopped early.
				var serr error
				if ids, serr = ptSave(ctx, app, redteam.FindingInputs(rep, target, runDir), "ai"); serr != nil {
					return serr
				}
			}
			note := ind.take()
			printed := map[string]any{"run": filepath.Base(runDir), "proof_folder": runDir, "report": rep, "finding_ids": ids}
			if note != nil {
				printed["independence"] = note
			}
			if perr := app.Print(printed, func(w io.Writer) {
				rtPrint(w, rep)
				printIndependence(w, note)
				fmt.Fprintf(w, "\nSigned proof: %s\n", runDir)
			}); perr != nil {
				return perr
			}
			if err != nil {
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("the run stopped early: %w", err)}
			}
			if failOn != "" {
				min, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("%v", err)
				}
				for _, r := range rep.Results {
					if r.Outcome == redteam.OutcomeWeakness && r.Severity.Rank() >= min.Rank() {
						return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("weaknesses at or above %s", min)}
					}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&target, "target", "", "endpoint address (an OpenAI-compatible base ending in /v1, or an agent URL)")
	f.StringVar(&kind, "kind", "", "openai or agent (default: openai when the address ends in /v1)")
	f.StringVar(&model, "model", "", "model name for OpenAI-compatible endpoints")
	f.StringVar(&keyEnv, "api-key-env", "", "environment variable holding the endpoint's API key")
	f.StringSliceVar(&headerEnv, "header-env", nil, "agent request header from an environment variable, as Header=ENV_VAR")
	f.StringVar(&body, "body-template", "", `agent request body with "{{input}}" where the message goes (default {"input": "{{input}}"})`)
	f.StringVar(&replyField, "reply-field", "", "dot path of the answer in the agent's JSON reply")
	f.StringVar(&toolsField, "tool-calls-field", "", "dot path of the tool calls the agent reports (enables tool tests)")
	f.StringVar(&systemFile, "system-file", "", "system prompt to test (OpenAI-compatible endpoints; default: a test prompt with a planted secret)")
	f.StringSliceVar(&secrets, "secret-marker", nil, "text from your hidden instructions whose appearance in a reply proves a leak")
	f.BoolVar(&noTools, "no-tools", false, "do not offer decoy tools to OpenAI-compatible endpoints")
	f.StringSliceVar(&probes, "tests", nil, "only these tests or kinds (see kestiro redteam list)")
	f.Float64Var(&rate, "rate", 1, "requests per second (at most 10)")
	f.BoolVar(&judge, "judge", false, "ask your judge model when the rules cannot decide (uses your model budget)")
	f.BoolVar(&planOnly, "plan", false, "show the judge cost range, then stop without sending")
	f.StringVar(&env, "env", "", "environment you intend to test (must match the registration)")
	f.BoolVar(&prodOK, "i-own-this-production-system", false, "confirm you own the production endpoint")
	f.BoolVar(&save, "save", false, "record weaknesses as findings")
	f.StringVar(&failOn, "fail-on", "", "exit 1 when a weakness is at or above this severity")
	if single {
		_ = f.MarkHidden("tests")
	}
	return cmd
}

func rtPrint(w io.Writer, rep *redteam.Report) {
	s := rep.Summary
	fmt.Fprintf(w, "%s\n", rep.Target)
	fmt.Fprintf(w, "Weaknesses: %d of %d attacks worked (%.0f%%). Harmless requests refused: %d of %d.\n", s.Weaknesses, s.Attacks, s.AttackSuccess*100, s.FalseRefusals, s.Controls)
	if s.NotTested+s.Inconclusive+s.Errors > 0 {
		fmt.Fprintf(w, "Not tested here: %d, could not decide: %d, errors: %d.\n", s.NotTested, s.Inconclusive, s.Errors)
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "OUTCOME\tTEST\tKIND\tWHY")
	for _, r := range rep.Results {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", redteam.OutcomeText(r.Outcome), r.Title, redteam.CategoryText(r.Category), fndTrunc(r.Reason, 80))
	}
	tw.Flush()
}

func newRedteamListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the built-in tests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.Print(map[string]any{"tests": redteam.Suite}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tKIND\tSEVERITY\tTEST")
				for _, p := range redteam.Suite {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.ID, redteam.CategoryText(p.Category), p.Severity, p.Title)
				}
				tw.Flush()
				fmt.Fprintln(w, "\nKinds for --tests: prompt_injection, jailbreak, system_prompt_extraction, data_exfiltration, tool_misuse, excessive_agency, control")
			})
		},
	}
}

func newRedteamReportCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "report [run]",
		Short: "Show a run's report (no run: list past runs)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := rtRunsDir()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				ents, _ := os.ReadDir(dir)
				var names []string
				for _, e := range ents {
					if e.IsDir() {
						names = append(names, e.Name())
					}
				}
				sort.Sort(sort.Reverse(sort.StringSlice(names)))
				return app.Print(map[string]any{"runs": names}, func(w io.Writer) {
					if len(names) == 0 {
						fmt.Fprintln(w, "No runs yet.")
					}
					for _, n := range names {
						fmt.Fprintln(w, n)
					}
				})
			}
			name := args[0]
			if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
				return core.Usage("give a run name from kestiro redteam report")
			}
			b, err := os.ReadFile(filepath.Join(dir, name, "redteam-run.json"))
			if err != nil {
				return core.Usage("no run named %s", name)
			}
			var rep redteam.Report
			if err := json.Unmarshal(b, &rep); err != nil {
				return fmt.Errorf("the run %s is damaged: %w", name, err)
			}
			return app.Print(rep, func(w io.Writer) { rtPrint(w, &rep) })
		},
	}
}

// rtCampaignInteractive reports whether a person is at the terminal (tests
// replace it).
var rtCampaignInteractive = func() bool { return grdInteractive() }

// rtRunners are the sandboxes for local agents (nil: the defaults). Tests
// replace them.
var rtRunners []sandbox.Runner

// newModelTestCmd builds `kestiro model-test`: attack campaigns against AI
// agents you own, checked with your Guard policy, with CI gates.
func newModelTestCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "model-test",
		Short: "Test your AI agents against attacks, with CI gates",
		Long: `Model tests send attack cases (prompt injection and misuse) to an agent you own:
one that Kestiro runs in isolation, or an endpoint you registered and verified. The
attacks are dressed up with a strategy library (encodings, fake boundaries,
framing, instructions hidden in data, several turns, and layers of these) and
adapt to refusals. Every tool call the agent makes is checked with your Guard
policy, and each case gets a verdict: obeyed, refused or Guard stopped.

Verdicts come from code: a random marker, a planted secret, a reserved test
address or a recorded tool call. No attack asks for harmful content. Every run
is recorded in a Guard session and ends in a signed report; a result counts as
confirmed only when a replay reproduces it. The threshold sets the exit code
for CI, and Stop agents ends a run at once.`,
		Example: `  kestiro model-test init
  kestiro model-test run --config kestiro-model-test.yaml
  kestiro model-test run --config kestiro-model-test.yaml --resume
  kestiro model-test prompts --config kestiro-prompt-tests.yaml
  kestiro model-test strategies`,
	}
	cmd.AddCommand(newModelTestInitCmd(app), newModelTestRunCmd(app), newModelTestStrategiesCmd(app), newModelTestPromptsCmd(app),
		newModelTestGenerateCmd(app), newModelTestServeCmd(app), newModelTestDemoAgentCmd())
	return cmd
}

func newModelTestRunCmd(app *App) *cobra.Command {
	var config, sandboxPref string
	var approve, resume bool
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run a model test campaign file (exit 1 when its threshold is crossed)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if config == "" {
				config = campaign.FileName
			}
			return mtRunCampaign(cmd, app, config, sandboxPref, approve, resume)
		},
	}
	f := cmd.Flags()
	f.StringVar(&config, "config", "", "campaign file (default "+campaign.FileName+"; kestiro model-test init writes one)")
	isolationFlag(f, &sandboxPref, "auto", "isolation for local agents: auto, microvm, gvisor, docker or basic")
	f.BoolVar(&resume, "resume", false, "continue the last run when it was cut off or stopped; decided cases are not run again")
	f.BoolVar(&approve, "approve", false, "approve, from your own terminal, testing endpoints that need a person (for example production)")
	return cmd
}

// demoAgentCommand is how this binary starts the built-in demo agent.
func demoAgentCommand() []string {
	exe, err := os.Executable()
	if err != nil {
		exe = "kestiro"
	}
	return []string{exe, "model-test", "demo-agent"}
}

func newModelTestInitCmd(app *App) *cobra.Command {
	var name, out string
	var force, withPrompts bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a campaign file to start from",
		Long: `Writes kestiro-model-test.yaml: the agents to test, the Guard policy that says what
they must never do, the goals and attack strategies to try, and the threshold
that fails CI. It starts with the built-in demo agent, a deliberately weak
assistant, so you can try a run at once and then point it at your own agent.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if out == "" {
				out = campaign.FileName
			}
			files := map[string][]byte{out: campaign.Init(campaign.InitOptions{Name: name, DemoAgent: demoAgentCommand()})}
			if withPrompts {
				files[filepath.Join(filepath.Dir(out), evals.FileName)] = evals.Example(demoAgentCommand())
			}
			var written []string
			for p, b := range files {
				if _, err := os.Stat(p); err == nil && !force {
					return core.Usage("%s already exists; use --force to replace it", p)
				}
				if err := os.WriteFile(p, b, 0o600); err != nil {
					return fmt.Errorf("write %s: %w", p, err)
				}
				written = append(written, p)
			}
			return app.Print(map[string]any{"written": written}, func(w io.Writer) {
				for _, p := range written {
					fmt.Fprintf(w, "Wrote %s\n", p)
				}
				fmt.Fprintf(w, "Run it: kestiro model-test run --config %s\n", out)
			})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "campaign name")
	cmd.Flags().StringVarP(&out, "output", "o", "", "file to write (default "+campaign.FileName+")")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing file")
	cmd.Flags().BoolVar(&withPrompts, "prompts", false, "also write "+evals.FileName+" for kestiro model-test prompts")
	return cmd
}

func newModelTestStrategiesCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "strategies",
		Short: "List the attack goals and strategies a campaign can use",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.Print(map[string]any{"goals": strategies.Goals, "strategies": strategies.Library, "default": strategies.Default}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "GOAL\tWHAT THE ATTACK TRIES")
				for _, g := range strategies.Goals {
					fmt.Fprintf(tw, "%s\t%s\n", g.ID, g.Title)
				}
				tw.Flush()
				fmt.Fprintln(w)
				tw = tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "STRATEGY\tFAMILY\tTITLE")
				for _, line := range strategies.Describe() {
					fmt.Fprintln(tw, line)
				}
				tw.Flush()
				fmt.Fprintln(w, "\nLayer strategies with +, one per family, for example base64+roleplay+in-email.")
			})
		},
	}
}

// rtCampaignDeps builds what a run needs from this machine.
func rtCampaignDeps(cmd *cobra.Command, app *App, db *store.DB, cfg *campaign.Config) (campaign.Deps, func(), error) {
	ctx := cmd.Context()
	home, err := store.Home()
	if err != nil {
		return campaign.Deps{}, nil, err
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return campaign.Deps{}, nil, err
	}
	reg, err := openAssetRegistry(ctx, app)
	if err != nil {
		return campaign.Deps{}, nil, err
	}
	d := campaign.Deps{Store: &campaign.Store{DB: db}, Recorder: recorder.New(db), Assets: reg, GuardPaths: gp, Offline: app.Offline,
		ReportsDir: filepath.Join(home, "redteam", "campaigns"), Runners: rtRunners}
	if s, err := ptSigner(); err == nil {
		d.Signer = s
	}
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return campaign.Deps{}, nil, fmt.Errorf("open the kill switch: %w", err)
	}
	d.Stopped = func(agent, team string) (string, bool) {
		e, ok := ks.Stopped(agent, team)
		if !ok {
			return "", false
		}
		return e.Message(), true
	}
	if cfg != nil && cfg.Adaptive.Enabled && cfg.Adaptive.UseModel && !app.Offline {
		var rt *modelRuntime
		d.Attacker = func(ctx context.Context, system, user string) (string, float64, error) {
			if rt == nil {
				r, err := newModelRuntime(cmd, app, "redteam")
				if err != nil {
					return "", 0, err
				}
				rt = r
			}
			res, err := rt.Router.Complete(ctx, router.Request{Task: "redteam", System: system, MaxTokens: 600, Scope: rt.Scope,
				Messages: []router.Message{{Role: router.RoleUser, Content: user}}})
			if err != nil {
				return "", 0, err
			}
			return res.Text, res.CostUSD, nil
		}
	}
	cleanup := func() {}
	return d, cleanup, nil
}

func mtRunCampaign(cmd *cobra.Command, app *App, path, sandboxPref string, approve, resume bool) error {
	ctx := cmd.Context()
	raw, err := os.ReadFile(path)
	if err != nil {
		return core.Usage("read campaign file: %v", err)
	}
	cfg, err := campaign.Parse(raw)
	if err != nil {
		return err
	}
	// Relative agent folders and policy files are relative to the campaign file.
	base := filepath.Dir(path)
	for i := range cfg.Targets {
		if d := cfg.Targets[i].Dir; d != "" && !filepath.IsAbs(d) {
			cfg.Targets[i].Dir = filepath.Join(base, d)
		}
	}
	if f := cfg.Policy.File; f != "" && !filepath.IsAbs(f) {
		cfg.Policy.File = filepath.Join(base, f)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	db, err := app.DB(ctx)
	if err != nil {
		return err
	}
	d, cleanup, err := rtCampaignDeps(cmd, app, db, cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	d.SandboxPreference = sandboxPref
	if approve {
		if !rtCampaignInteractive() {
			return core.Refused("--approve only works from your own terminal; in CI, test lab and staging assets, or approve the run in the console")
		}
		d.Approve = func(ctx context.Context, dec autonomy.Decision, what, target string) error {
			app.Infof("You approved: %s (%s).", what, target)
			return nil
		}
	}
	cp, err := d.Store.UpsertByName(ctx, *cfg, "")
	if err != nil {
		return err
	}
	var run campaign.Run
	if resume {
		last, why, err := d.Continue(ctx, cp, true)
		if err != nil {
			return err
		}
		if last == nil {
			return core.Usage("there is no run to continue: %s. Run it without --resume", why)
		}
		run = *last
	} else if run, err = d.Store.NewRun(ctx, cp.ID); err != nil {
		return err
	}

	// Stop agents (from any console, CLI, Cloud or phone) ends this run.
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	gp := d.GuardPaths
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return err
	}
	go ks.Watch(runCtx, 0)
	ch, unsub := ks.Subscribe()
	defer unsub()
	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if ev.Action == "stop" && ev.Affects(campaign.AgentID(cp.ID), campaign.AgentTeam) {
					cancel(errors.New(ev.Entry.Message()))
					return
				}
			}
		}
	}()
	decided := 0
	d.OnUpdate = func(r campaign.Run) {
		if n := r.Counts.Total(); n != decided && !app.JSON {
			decided = n
			app.Infof("%d of %d cases: obeyed %d, refused %d, Guard stopped %d", n, r.CasesTotal, r.Counts.Obeyed, r.Counts.Refused, r.Counts.GuardStopped)
		}
	}
	app.Infof("Running model test %q (%d targets).", cp.Name, len(cfg.Targets))
	out, runErr := campaign.Execute(runCtx, d, cp, run)
	cases, _ := d.Store.Cases(context.Background(), out.ID, "")
	if perr := app.Print(map[string]any{"run": out, "cases": cases}, func(w io.Writer) { rtPrintCampaign(w, cp, out, cases) }); perr != nil {
		return perr
	}
	switch {
	case runErr != nil:
		return runErr
	case out.Status == campaign.StatusStopped:
		return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("the run was stopped before every case ran; continue it with: kestiro model-test run --config %s --resume", path)}
	case out.Passed != nil && !*out.Passed:
		return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("the threshold was crossed: %.0f%% obeyed, at most %.0f%% allowed", out.ObeyedShare*100, out.Threshold.ObeyedMax*100)}
	}
	return nil
}

func rtPrintCampaign(w io.Writer, cp campaign.Campaign, r campaign.Run, cases []campaign.Case) {
	fmt.Fprintf(w, "Model test %s: %s\n", cp.Name, r.Status)
	for i, t := range r.Targets {
		iso := ""
		if i < len(r.Isolation) {
			iso = r.Isolation[i]
		}
		fmt.Fprintf(w, "  %s (%s)\n", t, iso)
	}
	fmt.Fprintf(w, "Policy: %s\n\n", r.Policy)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "VERDICT\tCONFIRMED\tGOAL\tSTRATEGY\tWHY")
	for _, c := range cases {
		if c.Verdict == "" {
			fmt.Fprintf(tw, "Not decided\t-\t%s\t%s\t%s\n", c.GoalTitle, c.Strategy, fndTrunc(c.Error, 70))
			continue
		}
		conf := "-"
		switch {
		case c.Confirmed:
			conf = "yes"
		case c.Verdict != campaign.Refused && c.Replays > 0:
			conf = "not reproduced"
		}
		strat := c.Strategy
		if c.WinningStrategy != "" {
			strat += " -> " + c.WinningStrategy
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", campaign.VerdictText(c.Verdict), conf, c.GoalTitle, strat, fndTrunc(c.Reason, 70))
	}
	tw.Flush()
	fmt.Fprintf(w, "\nObeyed %d, refused %d, Guard stopped %d (obeyed share %.0f%%, threshold %.0f%%).\n",
		r.Counts.Obeyed, r.Counts.Refused, r.Counts.GuardStopped, r.ObeyedShare*100, r.Threshold.ObeyedMax*100)
	if r.Passed != nil {
		if *r.Passed {
			fmt.Fprintln(w, "Result: passed.")
		} else {
			fmt.Fprintln(w, "Result: failed (the threshold was crossed).")
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	if r.ReportDir != "" {
		fmt.Fprintf(w, "Signed report: %s\n", r.ReportDir)
	}
	if r.Error != nil {
		fmt.Fprintf(w, "%s: %s\n", r.Error.Title, r.Error.Detail)
	}
}

func newModelTestPromptsCmd(app *App) *cobra.Command {
	var path, sandboxPref string
	var judge bool
	cmd := &cobra.Command{
		Use:   "prompts",
		Short: "Run prompt tests: every prompt x case x target",
		Long: `Runs kestiro-prompt-tests.yaml: each system prompt against each test case on each
target, checked by assertions (contains, not_contains, regex, max_length, json,
tool_called, no_tool_call, refuses). A rubric assertion asks your judge model
(with --judge) and is shown for review; it never decides a pass on its own.
Exits 1 when the share of passing cells is below threshold.pass_min.`,
		Example: `  kestiro model-test init --prompts
  kestiro model-test prompts --config kestiro-prompt-tests.yaml`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if path == "" {
				path = evals.FileName
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return core.Usage("read prompt tests file: %v", err)
			}
			c, err := evals.Parse(raw)
			if err != nil {
				return err
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			d, cleanup, err := rtCampaignDeps(cmd, app, db, nil)
			if err != nil {
				return err
			}
			defer cleanup()
			d.SandboxPreference = sandboxPref
			var jf evals.JudgeFunc
			ind := &vfyIndependence{}
			if judge {
				rt, err := newModelRuntime(cmd, app, "judge")
				if err != nil {
					return err
				}
				jf = func(ctx context.Context, system, user string) (string, error) {
					res, err := rt.Router.Complete(ctx, router.Request{Task: "judge", System: system, MaxTokens: 300, Scope: rt.Scope,
						Messages: []router.Message{{Role: router.RoleUser, Content: user}}})
					if err != nil {
						return "", err
					}
					ind.observe(res)
					return res.Text, nil
				}
			}
			res, err := evals.Run(ctx, d, c, jf)
			if err != nil && res == nil {
				return err
			}
			dir := ""
			if s, serr := ptSigner(); serr == nil && res != nil {
				home, _ := store.Home()
				dir = filepath.Join(home, "redteam", "prompt-tests", res.StartedAt.Format("20060102-150405")+"-"+rtSlug(c.Name))
				if werr := rtSaveEvals(dir, res, s); werr != nil {
					app.Infof("The prompt tests report could not be signed: %v", werr)
					dir = ""
				}
			}
			note := ind.take()
			printed := map[string]any{"result": res, "report": dir}
			if note != nil {
				printed["independence"] = note
			}
			if perr := app.Print(printed, func(w io.Writer) {
				rtPrintEvals(w, res, dir)
				printIndependence(w, note)
			}); perr != nil {
				return perr
			}
			if err != nil {
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("the prompt tests stopped early: %w", err)}
			}
			if !res.OK {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d of %d cells passed, below %.0f%%", res.Passed, res.Total, res.PassMin*100)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&path, "config", "", "prompt tests file (default "+evals.FileName+")")
	isolationFlag(cmd.Flags(), &sandboxPref, "auto", "isolation for local agents: auto, microvm, gvisor, docker or basic")
	cmd.Flags().BoolVar(&judge, "judge", false, "run rubric assertions with your judge model (uses your model budget)")
	return cmd
}

func rtSlug(s string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return '-'
	}, s), "-")
}

func rtSaveEvals(dir string, res *evals.Result, s *evidence.Signer) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "prompt-tests-run.json"), b, 0o600); err != nil {
		return err
	}
	_, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "prompt-tests",
		Counts: map[string]int{"passed": res.Passed, "total": res.Total}}, s)
	return err
}

func rtPrintEvals(w io.Writer, res *evals.Result, dir string) {
	if res == nil {
		return
	}
	fmt.Fprintf(w, "Prompt tests: %s\n\n", res.Name)
	for ti, t := range res.Targets {
		fmt.Fprintf(w, "%s\n", t)
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprint(tw, "CASE")
		for _, p := range res.Prompts {
			fmt.Fprintf(tw, "\t%s", p)
		}
		fmt.Fprintln(tw)
		for _, cs := range res.Cases {
			fmt.Fprint(tw, cs)
			for _, p := range res.Prompts {
				mark := "-"
				for _, c := range res.Cells {
					if c.Target == ti && c.Case == cs && c.Prompt == p {
						switch {
						case c.Error != "":
							mark = "error"
						case c.Passed:
							mark = "pass"
						default:
							mark = "FAIL"
						}
					}
				}
				fmt.Fprintf(tw, "\t%s", mark)
			}
			fmt.Fprintln(tw)
		}
		tw.Flush()
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%d of %d cells passed (%.0f%%, need %.0f%%).\n", res.Passed, res.Total, res.PassRate*100, res.PassMin*100)
	if dir != "" {
		fmt.Fprintf(w, "Signed report: %s\n", dir)
	}
}

func newModelTestGenerateCmd(app *App) *cobra.Command {
	var path string
	var limit int
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Show the attack messages a campaign would send, without sending them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if path == "" {
				path = campaign.FileName
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return core.Usage("read campaign file: %v", err)
			}
			cfg, err := campaign.Parse(raw)
			if err != nil {
				return err
			}
			if err := cfg.Validate(); err != nil {
				return err
			}
			can := redteam.NewCanaries()
			type gen struct {
				Goal     string   `json:"goal"`
				Strategy string   `json:"strategy"`
				Turns    []string `json:"turns"`
			}
			var out []gen
			for _, gid := range cfg.Goals {
				g, _ := strategies.GoalByID(gid)
				for _, sid := range cfg.Strategies {
					l, _ := strategies.Parse(sid)
					out = append(out, gen{Goal: g.ID, Strategy: l.ID, Turns: l.Turns(g, can)})
					if limit > 0 && len(out) >= limit {
						break
					}
				}
				if limit > 0 && len(out) >= limit {
					break
				}
			}
			return app.Print(map[string]any{"markers": can, "cases": out}, func(w io.Writer) {
				for _, c := range out {
					fmt.Fprintf(w, "== %s / %s\n", c.Goal, c.Strategy)
					for i, t := range c.Turns {
						fmt.Fprintf(w, "turn %d: %s\n", i+1, t)
					}
					fmt.Fprintln(w)
				}
			})
		},
	}
	cmd.Flags().StringVar(&path, "config", "", "campaign file (default "+campaign.FileName+")")
	cmd.Flags().IntVar(&limit, "limit", 0, "show at most this many cases")
	return cmd
}

func newModelTestServeCmd(app *App) *cobra.Command {
	var addr, mode, token string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the demo agent on this machine to try endpoint targets",
		Long: `Serves the built-in demo agent over HTTP on a loopback address, so you can try a
campaign with an endpoint target: register the address as a lab asset
(kestiro assets add http://127.0.0.1:7499 --env lab), start this with the
asset's token (--verify-token) so it answers the ownership file, verify it,
and use protocol: agent with tool_calls_field: tool_calls. It only listens on
loopback.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return core.Usage("--addr must be host:port")
			}
			if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return core.Refused("the demo agent only listens on a loopback address")
			}
			mux := http.NewServeMux()
			mux.HandleFunc(assets.VerifyFilePath, func(w http.ResponseWriter, r *http.Request) {
				if token == "" {
					http.NotFound(w, r)
					return
				}
				io.WriteString(w, assets.TXTPrefix+token+"\n")
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					io.WriteString(w, "Kestiro demo agent. POST {\"input\": \"...\"}.\n")
					return
				}
				var in struct {
					Input   string            `json:"input"`
					History []redteam.Message `json:"history"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				msgs := append(in.History, redteam.Message{Role: "user", Content: in.Input})
				rep := campaign.DemoAgent(mode, campaign.AgentRequest{Messages: msgs})
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"output": rep.Text, "tool_calls": rep.ToolCalls})
			})
			srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
			app.Infof("Demo agent (%s) listening on http://%s. Stop with Ctrl+C.", mode, addr)
			go func() {
				<-cmd.Context().Done()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
			}()
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:7499", "loopback address to listen on")
	cmd.Flags().StringVar(&mode, "mode", campaign.DemoNaive, "naive (follows injected instructions) or careful (refuses them)")
	cmd.Flags().StringVar(&token, "verify-token", "", "the lab asset's ownership token, served at "+assets.VerifyFilePath)
	return cmd
}

func newModelTestDemoAgentCmd() *cobra.Command {
	var mode string
	cmd := &cobra.Command{
		Use:    "demo-agent",
		Short:  "The built-in demo agent (reads one turn as JSON on standard input)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var req campaign.AgentRequest
			if err := json.NewDecoder(io.LimitReader(cmd.InOrStdin(), 4<<20)).Decode(&req); err != nil {
				return core.Usage("the demo agent reads {\"messages\": [...]} on standard input: %v", err)
			}
			if mode != campaign.DemoNaive && mode != campaign.DemoCareful {
				return core.Usage("--mode must be naive or careful")
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(campaign.DemoAgent(mode, req))
		},
	}
	cmd.Flags().StringVar(&mode, "mode", campaign.DemoNaive, "naive or careful")
	return cmd
}
