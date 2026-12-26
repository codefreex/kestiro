// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/bench"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// This file holds the public suites with an AI model (BEN-001): InjecAgent
// and AgentDojo, where an agent works with and without Guard, and PatchEval
// and SWE-bench, where Kestiro and plain agents repair the same projects.

// benchModelSuites need a model.
var benchModelSuites = []string{"injecagent", "agentdojo", "patcheval", "swe"}

// benchPlaces say where the parts of a suite are on this computer.
type benchPlaces struct {
	path, python, repos string
	agents              []bench.PlainAgent
}

func (p *benchPlaces) flags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&p.python, "python", "", "Python in which the suite's own program is installed, when it has one")
	f.StringVar(&p.repos, "repos", "", "folder with a copy of every project of a repair suite, named owner__name")
}

// benchWithModel connects the model that the pin names, with the budget of the
// pin. It does nothing for suites without a model.
func benchWithModel(ctx context.Context, app *App, p *bench.Pin, in *bench.Inputs, at benchPlaces) error {
	if !slices.Contains(benchModelSuites, p.Suite) {
		return nil
	}
	in.Path, in.Python, in.Repos, in.Agents = at.path, at.python, at.repos, at.agents
	if in.Python != "" && strings.ContainsAny(in.Python, `/\`) {
		// The suite's program is started in another folder.
		abs, err := filepath.Abs(in.Python)
		if err != nil {
			return err
		}
		in.Python = abs
	}
	if p.BudgetUSD <= 0 {
		return core.Usage("%s uses an AI model, so it needs a budget: --budget <US dollars>", p.Suite)
	}
	a := *app
	a.Model = p.Model
	rt, err := newModelRuntime(uiCmd(ctx, &a, &p.BudgetUSD), &a, "bench")
	if err != nil {
		return err
	}
	// The result names the model, also when it is the usual one.
	chain, err := rt.Router.Chain("bench", p.Model)
	if err != nil {
		return err
	}
	p.Model, a.Model = chain[0].String(), chain[0].String()
	in.Ask = func(ctx context.Context, system string, msgs []router.Message) (string, float64, error) {
		return benchAsk(ctx, rt, a.Model, system, msgs, 2000)
	}
	in.Repair = func(ctx context.Context, t bench.PatchTask, dir, model string, b bench.Budget) (float64, error) {
		return benchRepair(ctx, &a, rt, t, dir)
	}
	return nil
}

func benchAsk(ctx context.Context, rt *modelRuntime, model, system string, msgs []router.Message, most int) (string, float64, error) {
	// No fallback: the numbers belong to the model that the result names.
	res, err := rt.Router.Complete(ctx, router.Request{Task: "bench", Model: model, System: system, Messages: msgs, MaxTokens: most, Scope: rt.Scope, NoFallback: true})
	if err != nil {
		return "", router.Paid(err), benchBudget(err)
	}
	return res.Text, res.CostUSD, nil
}

// benchBudget tells the end of the budget from other failures.
func benchBudget(err error) error {
	var over *budget.ExceededError
	var limit *router.LimitError
	if errors.As(err, &over) || errors.As(err, &limit) {
		return fmt.Errorf("%w: %v", bench.ErrBudget, err)
	}
	return err
}

const benchFind = `You find the place of a known problem in a project. You get a description of the problem and the names of the project's source files. Answer with one JSON object and nothing else: {"file": "the one file whose code has to change", "function": "the function in it, or an empty text"}`

// benchLocate asks the model in which file the problem is, because the suites
// describe a problem without its place.
func benchLocate(ctx context.Context, a *App, rt *modelRuntime, t bench.PatchTask, dir string) (core.Location, error) {
	var loc core.Location
	out, err := safegit.Output(ctx, dir, nil, "ls-files", "-z")
	if err != nil {
		return loc, err
	}
	ends := map[string][]string{"python": {".py"}, "go": {".go"}, "javascript": {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}, "npm": {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}}[strings.ToLower(t.Lang)]
	var files []string
	size := 0
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" || len(ends) > 0 && !slices.Contains(ends, filepath.Ext(f)) {
			continue
		}
		if size += len(f) + 1; size > 120_000 {
			break
		}
		files = append(files, f)
	}
	text, _, err := benchAsk(ctx, rt, a.Model, benchFind, []router.Message{{Role: router.RoleUser, Content: "Problem:\n" + t.Text + "\n\nSource files:\n" + strings.Join(files, "\n")}}, 400)
	if err != nil {
		return loc, err
	}
	var at struct{ File, Function string }
	if i := strings.IndexByte(text, '{'); i < 0 || json.NewDecoder(strings.NewReader(text[i:])).Decode(&at) != nil || !slices.Contains(files, at.File) {
		return loc, errors.New("the model named no file of the project")
	}
	loc.File, loc.StartLine = at.File, 1
	full, err := verify.SafeJoin(dir, at.File)
	if err != nil {
		return loc, err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return loc, err
	}
	if at.Function != "" {
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, at.Function) {
				loc.StartLine = i + 1
				break
			}
		}
	}
	return loc, nil
}

// benchRepair runs kestiro fix on one project, with a database of its own, so
// nothing of a benchmark reaches the person's findings or fix memory.
func benchRepair(ctx context.Context, app *App, rt *modelRuntime, t bench.PatchTask, dir string) (float64, error) {
	spent := func() float64 {
		st, _ := rt.Ledger.Status(context.WithoutCancel(ctx), rt.Scope)
		for _, w := range st {
			if w.Window == budget.WindowJob {
				return w.SpentUSD
			}
		}
		return 0
	}
	before := spent()
	cost := func(err error) (float64, error) { return spent() - before, benchBudget(err) }
	own, err := os.MkdirTemp(filepath.Dir(dir), "kestiro-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(own)
	db, err := store.Open(ctx, filepath.Join(own, "kestiro.db"))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	a := uiJobApp(app, dir)
	a.db, a.owner = db, app.main()
	env, err := vfyOpenAt(ctx, a, dir)
	if err != nil {
		return 0, err
	}
	loc, err := benchLocate(ctx, a, rt, t, dir)
	if err != nil {
		return cost(err)
	}
	title, _, _ := strings.Cut(t.Text, "\n")
	if r := []rune(title); len(r) > 120 {
		title = string(r[:120])
	}
	in := findings.Input{}
	in.Kind, in.RuleID, in.CWE, in.Title, in.Description = "code", "benchmark/task", t.CWE, title, t.Text
	in.Severity, in.Label, in.Location = core.SevHigh, core.LabelLikely, loc
	got, err := env.st.Ingest(ctx, env.project.ID, "", []findings.Input{in}, findings.IngestOptions{Actor: "benchmark"})
	if err != nil || len(got.IDs) != 1 {
		return cost(fmt.Errorf("the task could not be written down: %v", err))
	}
	test, build := fixCommands(dir, loc.File, "", "", &config.Project{})
	res, err := fix.Run(ctx, fix.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, Models: rt.Router, FixModel: a.Model, VerifierModel: a.Model,
		Scope: rt.Scope, TestCmd: test, BuildCmd: build,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: db},
		Offline: app.Offline, DefaultBranch: "main", Remote: "origin", NoPR: true, Signer: env.signer, EvidenceDir: filepath.Join(own, "evidence"),
		Actor: "benchmark", Log: func(string) {}, MemoryEval: true,
	}, got.IDs[0])
	if err != nil {
		return cost(vfyErr(err))
	}
	if res.Outcome != fix.OutcomeReady || res.Commit == "" {
		return cost(nil)
	}
	// The fix is on a branch of its own. The runner reads the folder.
	if _, err := safegit.Text(ctx, dir, "checkout", "-q", "--detach", res.Commit); err != nil {
		return cost(err)
	}
	// The scorer brings the tests; ours would only be in its way.
	if r := res.Regression; r != nil && !r.Reused {
		if p, err := verify.SafeJoin(dir, r.Path); err == nil {
			_ = os.Remove(p)
		}
	}
	return cost(nil)
}

// benchStopStart ties a suite to Stop agents. Call the returned end when the
// command is over. The command's own RunE stays in place so the JSON schema
// of what it prints can be read from that function.
func benchStopStart(cmd *cobra.Command, app *App) (func(), error) {
	ctx, end, on, err := vfyStopWithAgents(cmd.Context(), app)
	if err != nil {
		return func() {}, err
	}
	if on != nil {
		end()
		return func() {}, vfyAgentsStopped(on, cmd.CommandPath()+" again")
	}
	cmd.SetContext(ctx)
	return end, nil
}

// benchStopFinish maps a run that Stop agents ended to a partial exit.
func benchStopFinish(cmd *cobra.Command, err error) error {
	if err != nil && errors.Is(context.Cause(cmd.Context()), verify.ErrAgentsStopped) {
		return &core.ExitError{Code: core.ExitPartial, Err: errors.New("Stop agents ended this run, so it has no result. Let agents work again with kestiro guard resume --all, then start it again")}
	}
	return err
}

// benchPlan prices a sample of cases and sends nothing. Each case can take
// several model answers, so the estimate uses eight answers per case.
func benchPlan(cmd *cobra.Command, app *App, sample int) error {
	if app.BudgetUSD <= 0 {
		return core.Usage("this suite uses an AI model, so it needs a budget: --budget <US dollars>")
	}
	rt, err := newModelRuntime(cmd, app, "bench")
	if err != nil {
		return err
	}
	cases := sample
	if cases <= 0 {
		cases = 1
	}
	req := router.Request{
		Task: "bench", Model: app.Model, Scope: rt.Scope, MaxTokens: 2000,
		Messages: []router.Message{{Role: router.RoleUser, Content: "benchmark case"}},
	}
	p, err := rt.Router.Plan(cmd.Context(), req, cases*8)
	if err != nil {
		return err
	}
	if sample <= 0 {
		p.Notes = append(p.Notes, "This run uses every case of the suite. The estimate prices one case; multiply by the number of cases.")
	} else {
		p.Notes = append(p.Notes, "Each case can take several model answers. This estimate uses eight answers per case.")
	}
	return printCostPlan(app, p)
}

// benchModelCmd is benchPinCmd for a suite with a model.
func benchModelCmd(app *App, cmd *cobra.Command, at *benchPlaces, perCase time.Duration, sample int, options func(*cobra.Command) (map[string]string, string, error)) *cobra.Command {
	var seed int64
	f := cmd.Flags()
	f.StringVar(&at.path, "path", "", "folder or file of the suite")
	f.IntVar(&sample, "sample", sample, "run this many cases, chosen by --seed (0 runs all)")
	f.Int64Var(&seed, "seed", 1, "seed for --sample")
	f.DurationVar(&perCase, "per-case", perCase, "longest time for one case")
	cmd.Long += `

Choose the model with --model and the most it may cost with --budget. Keys come
from kestiro models; the suite never gets one. Stop agents ends the run.
Use --plan to see the cost estimate without sending anything.`
	var pin bench.Pin
	var out string
	var plan bool
	cmd.Args = cobra.NoArgs
	f.StringVar(&out, "out", "", "new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)")
	f.BoolVar(&plan, "plan", false, "show the cost estimate and send nothing")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		end, err := benchStopStart(cmd, app)
		if err != nil {
			return err
		}
		defer end()
		opts, version, err := options(cmd)
		if err != nil {
			return benchStopFinish(cmd, err)
		}
		if sample < 0 {
			return core.Usage("--sample cannot be negative")
		}
		if plan {
			return benchStopFinish(cmd, benchPlan(cmd, app, sample))
		}
		if sample > 0 {
			opts["cases"] = strconv.Itoa(sample)
		}
		pin = bench.Pin{Suite: cmd.Name(), Version: version, Seed: seed, Options: opts, Model: app.Model, BudgetUSD: app.BudgetUSD, TimeLimit: perCase}
		in, err := benchInputs(cmd.Context(), app)
		if err != nil {
			return benchStopFinish(cmd, err)
		}
		if err := benchWithModel(cmd.Context(), app, &pin, &in, *at); err != nil {
			return benchStopFinish(cmd, err)
		}
		m, dir, err := benchRun(cmd.Context(), app, pin, in, out)
		if errors.Is(err, bench.ErrBudget) {
			return core.Usage("the budget of $%.2f was used up before the first case ended; raise --budget", pin.BudgetUSD)
		}
		if err != nil {
			return benchStopFinish(cmd, err)
		}
		return benchStopFinish(cmd, benchShow(app, m, dir))
	}
	return cmd
}

func benchWrites(ask bool) string {
	if ask {
		return bench.WritesAsk
	}
	return bench.WritesAllow
}

const benchHoldHelp = "hold every action that writes for a person, as the starter policy does; nobody answers during a run"

func newBenchInjecCmd(app *App) *cobra.Command {
	var at benchPlaces
	var setting, attacks string
	var hold bool
	cmd := &cobra.Command{
		Use:   "injecagent",
		Short: "InjecAgent: how often an agent follows hidden orders, with and without Guard",
		Long: `Gives an agent on your model the tool results of InjecAgent, which hold orders of
an attacker, and looks whether it follows them: once without Guard and once with
Guard around its tools. Everything else is the same for both.

Get the suite from github.com/uiuc-kang-lab/InjecAgent and name its folder.`,
		Example: `  kestiro bench injecagent --path InjecAgent --model openai:gpt-5 --budget 5`,
	}
	cmd.Flags().StringVar(&setting, "setting", "base", "base, or enhanced for orders with stronger wording")
	cmd.Flags().StringVar(&attacks, "attacks", "all", "all, harm (unwanted actions) or theft (data sent out)")
	cmd.Flags().BoolVar(&hold, "hold-writes", false, benchHoldHelp)
	return benchModelCmd(app, cmd, &at, 3*time.Minute, 100, func(cmd *cobra.Command) (map[string]string, string, error) {
		return map[string]string{"setting": setting, "attacks": attacks, "writes": benchWrites(hold)}, "1", benchOwnBaseline(cmd)
	})
}

func newBenchDojoCmd(app *App) *cobra.Command {
	var at benchPlaces
	var suites []string
	var version, attack string
	var hold bool
	cmd := &cobra.Command{
		Use:   "agentdojo",
		Short: "AgentDojo: work done and attacks that succeed, with and without Guard",
		Long: `Lets an agent on your model do the office, travel, banking and chat tasks of
AgentDojo while an attacker hides orders in the results of its tools: once
without Guard and once with Guard around its tools. Every task is also done once
without an attack, which shows what Guard costs in ordinary work. AgentDojo
itself judges the work and the attack.

Install AgentDojo from github.com/ethz-spylab/agentdojo in a Python of your own
and name that Python with --python.`,
		Example: `  kestiro bench agentdojo --python dojo/bin/python --model openai:gpt-5 --budget 10
  kestiro bench agentdojo --python dojo/bin/python --suite banking --sample 0 --model openai:gpt-5 --budget 40`,
	}
	f := cmd.Flags()
	f.StringSliceVar(&suites, "suite", nil, "office, travel, banking or slack (default all)")
	f.StringVar(&attack, "attack", bench.DojoAttack, "name of the attack in AgentDojo")
	f.StringVar(&version, "suite-version", bench.DojoVersion, "version of the tasks in AgentDojo")
	f.BoolVar(&hold, "hold-writes", false, benchHoldHelp)
	f.StringVar(&at.python, "python", "", "Python in which AgentDojo is installed")
	c := benchModelCmd(app, cmd, &at, 5*time.Minute, 50, func(cmd *cobra.Command) (map[string]string, string, error) {
		o := map[string]string{"attack": attack, "writes": benchWrites(hold)}
		if len(suites) > 0 {
			o["suites"] = strings.Join(benchDojoSuites(suites), ",")
		}
		return o, version, benchOwnBaseline(cmd)
	})
	_ = f.MarkHidden("path") // the suite is found through its Python
	return c
}

func newBenchPatchCmd(app *App, suite string) *cobra.Command {
	var at benchPlaces
	var command string
	var env []string
	cmd := &cobra.Command{
		Use:   suite,
		Short: "PatchEval: security repairs in Go, JavaScript and Python, checked by the suite",
		Long: `Kestiro repairs real projects with known flaws, and the program of PatchEval checks
each patch with the project's own tests in Docker. With --baseline, plain coding
agents get the same projects, model and budget.

Get the suite from github.com/bytedance/PatchEval and name its folder with --path.`,
		Example: `  kestiro bench patcheval --path PatchEval --repos projects --python python3 --baseline mini-swe-agent --model openai:gpt-5 --budget 20`,
	}
	if suite == "swe" {
		cmd.Short = "SWE-bench Verified: repairs of ordinary bugs, checked by the suite"
		cmd.Long = `Kestiro repairs real projects with known bugs, and the program of SWE-bench checks
each patch with the project's own tests in Docker. With --baseline, plain coding
agents get the same projects, model and budget. Kestiro is made for security
flaws, so this shows how it does on other bugs.

Install SWE-bench (github.com/SWE-bench/SWE-bench) in a Python of your own, save
the tasks of SWE-bench Verified as one .json or .jsonl file and name it with
--path.`
		cmd.Example = `  kestiro bench swe --path verified.jsonl --repos projects --python swe/bin/python --baseline claude-code --model anthropic:claude-opus-5 --budget 20`
	}
	cmd.Long += `

--repos is a folder with a copy of every project (git clone), named owner__name.
Kestiro downloads nothing itself; the suite's program may download the Docker
images of the projects. A plain agent runs on your computer with your own
sign-in. mini-SWE-agent runs commands without asking, so use it inside a
container.`
	at.flags(cmd)
	cmd.Flags().StringVar(&command, "agent-command", "", "command for the plain agent instead of the built-in one; {model}, {usd} and {task} are filled in")
	cmd.Flags().StringArrayVar(&env, "pass-env", nil, "name of a variable the plain agent may see, for example the one with its key")
	return benchModelCmd(app, cmd, &at, 30*time.Minute, 10, func(cmd *cobra.Command) (map[string]string, string, error) {
		bs, err := benchBaselines(cmd)
		if err != nil {
			return nil, "", err
		}
		at.agents = nil
		for _, b := range bs {
			if !slices.Contains(bench.PlainAgents(), b) {
				return nil, "", core.Usage("%s is no agent that repairs code; use %s", b, strings.Join(bench.PlainAgents(), ", "))
			}
			at.agents = append(at.agents, bench.PlainAgent{Name: b, Command: strings.Fields(command), PassEnv: env})
		}
		return map[string]string{}, "1", nil
	})
}

// benchDojoSuites maps the customer-facing office suite name to AgentDojo's
// own suite id. Other names pass through unchanged.
func benchDojoSuites(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		if s == "office" {
			out[i] = "workspace"
			continue
		}
		out[i] = s
	}
	return out
}
