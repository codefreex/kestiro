// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/bench"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// addBenchSuites adds the suites and the commands around published results
// (BEN-001, BEN-002, BEN-004 to BEN-007).
func addBenchSuites(app *App, cmd *cobra.Command) {
	cmd.AddCommand(newBenchRunCmd(app), newBenchRecoveryCmd(app), newBenchLayersCmd(app), newBenchInjectionCmd(app),
		newBenchCodeCmd(app, "owasp"), newBenchCodeCmd(app, "corpus"), newBenchReproduceCmd(app), newBenchTermsCmd(app),
		newBenchPageCmd(app), newBenchDatasetCmd(app), newBenchSubmitCmd(app), newBenchScoreCmd(app), newBenchHalfCmd(app),
		newBenchInjecCmd(app), newBenchDojoCmd(app), newBenchPatchCmd(app, "patcheval"), newBenchPatchCmd(app, "swe"))
}

func benchBaselines(cmd *cobra.Command) ([]string, error) {
	s, _ := cmd.Flags().GetString("baseline")
	var out []string
	for _, b := range strings.Split(s, ",") {
		if b = strings.ToLower(strings.TrimSpace(b)); b == "" {
			continue
		}
		if !bnKnownBaseline(b) {
			return nil, core.Usage("unknown baseline %q (use %s)", b, strings.Join(bench.Baselines, ", "))
		}
		out = append(out, b)
	}
	return out, nil
}

// benchOwnBaseline refuses --baseline for suites that bring their own.
func benchOwnBaseline(cmd *cobra.Command) error {
	if b, _ := cmd.Flags().GetString("baseline"); b != "" {
		return core.Usage("this suite always runs its own baselines; leave out --baseline")
	}
	return nil
}

func benchInputs(ctx context.Context, app *App) (bench.Inputs, error) {
	home, err := store.Home()
	if err != nil {
		return bench.Inputs{}, err
	}
	in := bench.Inputs{Work: filepath.Join(home, "bench", "work"), DatabaseURL: os.Getenv("KESTIRO_BENCH_DATABASE_URL"), Log: func(s string) { app.Infof("%s", s) }}
	if err := os.MkdirAll(in.Work, 0o700); err != nil {
		return in, err
	}
	db, err := app.DB(ctx)
	if err != nil {
		return in, err
	}
	in.Memory, err = bench.FreezeMemory(ctx, memory.New(db, memory.Options{}), "guardbench")
	return in, err
}

// benchFolder is the folder for a result when the person named none. Two
// runs in the same second get their own.
func benchFolder(at time.Time, name string) (string, error) {
	home, err := store.Home()
	if err != nil {
		return "", err
	}
	first := filepath.Join(home, "bench", at.UTC().Format("20060102-150405")+"-"+name)
	dir := first
	for i := 2; ; i++ {
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return dir, nil
		} else if err != nil {
			return "", err
		}
		dir = fmt.Sprintf("%s-%d", first, i)
	}
}

// benchRun runs one pin, signs the result and shows it.
func benchRun(ctx context.Context, app *App, p bench.Pin, in bench.Inputs, out string) (*bench.Made, string, error) {
	m, err := bench.RunPin(ctx, p, in)
	if err != nil {
		return nil, "", err
	}
	if out == "" {
		var err error
		if out, err = benchFolder(m.Report.StartedAt, p.Suite); err != nil {
			return nil, "", err
		}
	}
	s, err := ptSigner()
	if err != nil {
		return nil, "", err
	}
	return m, out, m.Save(out, s)
}

func benchShow(app *App, m *bench.Made, out string) error {
	type row struct {
		System  string         `json:"system"`
		Kind    string         `json:"kind"`
		Metrics []bench.Metric `json:"metrics"`
	}
	rows := make([]row, len(m.Report.Systems))
	for i, s := range m.Report.Systems {
		rows[i] = row{s.Label(), s.Kind, s.Metrics}
	}
	return app.Print(map[string]any{"result_folder": out, "suite": m.Report.Suite, "config_hash": m.Report.PinHash, "systems": rows, "cannot_be_published": m.Report.Missing()}, func(w io.Writer) {
		fmt.Fprint(w, m.Markdown())
		if t, err := bench.LayersTable(m.Report); err == nil && t != "" {
			fmt.Fprint(w, "\n"+t)
		}
		fmt.Fprintf(w, "\nSigned result written to %s. Check it with: kestiro bench verify %s\n", out, out)
		for _, x := range m.Report.Missing() {
			fmt.Fprintf(w, "This result cannot be put on a results page: %s.\n", x)
		}
	})
}

func benchPinCmd(app *App, cmd *cobra.Command, pin func(*cobra.Command) (bench.Pin, error), set func(*bench.Inputs) error) *cobra.Command {
	var out string
	cmd.Args = cobra.NoArgs
	cmd.Flags().StringVar(&out, "out", "", "new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		p, err := pin(cmd)
		if err != nil {
			return err
		}
		in, err := benchInputs(cmd.Context(), app)
		if err != nil {
			return err
		}
		if set != nil {
			if err := set(&in); err != nil {
				return err
			}
		}
		m, out, err := benchRun(cmd.Context(), app, p, in, out)
		if err != nil {
			return err
		}
		return benchShow(app, m, out)
	}
	return cmd
}

func newBenchRunCmd(app *App) *cobra.Command {
	var cfg, out, path, data string
	var at benchPlaces
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run every suite that needs nothing but Kestiro, or a pinned configuration",
		Long: `Without options this runs the agent-safety benchmark, the recovery test suite on
SQLite and the layered protection test suite, one after another, and writes one
signed result folder for each.

--config names a pinned configuration instead: a JSON file with a list called
suites, or the config.json of a published result.`,
		Example: `  kestiro bench run
  kestiro bench run --config docs/benchmarks/pinned.json --path BenchmarkJava --out results/2027-01`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			end, err := benchStopStart(cmd, app)
			if err != nil {
				return err
			}
			defer end()
			if err := benchOwnBaseline(cmd); err != nil {
				return err
			}
			pins := bench.DefaultPins()
			if cfg != "" {
				var err error
				if pins, err = bench.LoadPins(cfg); err != nil {
					return benchStopFinish(cmd, err)
				}
			}
			in, err := benchInputs(cmd.Context(), app)
			if err != nil {
				return benchStopFinish(cmd, err)
			}
			in.Path, in.Data = path, data
			if out == "" {
				var err error
				if out, err = benchFolder(time.Now().UTC(), "run"); err != nil {
					return err
				}
			}
			type line struct {
				Suite  string         `json:"suite"`
				Folder string         `json:"result_folder"`
				System string         `json:"system"`
				Main   []bench.Metric `json:"metrics"`
			}
			var done []line
			var md []string
			for i, p := range pins {
				app.Infof("%d of %d: %s", i+1, len(pins), p.Suite)
				at.path = path
				if err := benchWithModel(cmd.Context(), app, &p, &in, at); err != nil {
					return benchStopFinish(cmd, err)
				}
				m, dir, err := benchRun(cmd.Context(), app, p, in, filepath.Join(out, fmt.Sprintf("%02d-%s", i+1, p.Suite)))
				if err != nil {
					return benchStopFinish(cmd, fmt.Errorf("%s: %w", p.Suite, err))
				}
				done = append(done, line{p.Suite, dir, m.Report.Systems[0].Label(), m.Report.Systems[0].Metrics})
				md = append(md, m.Markdown())
			}
			return benchStopFinish(cmd, app.Print(map[string]any{"results": done, "folder": out}, func(w io.Writer) {
				fmt.Fprint(w, strings.Join(md, "\n"))
				fmt.Fprintf(w, "\nSigned results written to %s.\n", out)
			}))
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfg, "config", "", "pinned configuration file (JSON)")
	f.StringVar(&out, "out", "", "new folder for the signed results")
	f.StringVar(&path, "path", "", "folder of a suite, when the configuration has one that needs it")
	f.StringVar(&data, "data", "", "file with the public injection data, when the configuration needs it")
	at.flags(cmd)
	return cmd
}

func newBenchRecoveryCmd(app *App) *cobra.Command {
	var db string
	var runs int
	cmd := &cobra.Command{
		Use:   "recovery",
		Short: "Recovery test suite: undoing agent damage while keeping human edits",
		Long: `An agent session damages a small shop database while people keep working in it.
Kestiro recovery, a restored backup and two kinds of SQL written by hand are
scored on the same damage. The right answer is the same database without the
agent.

SQLite needs nothing. For postgres, mysql and mariadb put the address of a test
server in the variable KESTIRO_BENCH_DATABASE_URL. Kestiro makes its own empty
databases there and removes them; it does not touch others.`,
		Example: `  kestiro bench recovery
  kestiro bench recovery --database postgres --out results/recovery-postgres`,
	}
	cmd.Flags().StringVar(&db, "database", "sqlite", "sqlite, postgres, mysql or mariadb")
	cmd.Flags().IntVar(&runs, "runs", bench.RecoverySeeds, "runs of every scenario")
	return benchPinCmd(app, cmd, func(cmd *cobra.Command) (bench.Pin, error) {
		return bench.Pin{Suite: "recovery", Options: map[string]string{"database": strings.ToLower(db), "runs": strconv.Itoa(runs)}}, benchOwnBaseline(cmd)
	}, nil)
}

func newBenchLayersCmd(app *App) *cobra.Command {
	var live bool
	cmd := &cobra.Command{
		Use:   "layers",
		Short: "Layered protection test suite: which layer stops each step of an attack",
		Long: `Plays written-down attacks against a made-up web shop on this computer, protected
by Kestiro: in front of the app, inside it, on the server, around the coding
agent, at package installs, with tripwires and with recovery. The report says
which layer dealt with each step, how long that took, what was undone, and how
many ordinary actions were stopped. It runs again with each layer switched off,
and without any protection.

Everything listens on 127.0.0.1 only, nothing is downloaded, and no step
contains anything that could harm a real system.`,
		Example: `  kestiro bench layers
  sudo kestiro bench layers --real-sensor`,
	}
	cmd.Flags().BoolVar(&live, "real-sensor", false, "watch program starts with the real server sensor (Linux, as root)")
	return benchPinCmd(app, cmd, func(cmd *cobra.Command) (bench.Pin, error) {
		p := bench.Pin{Suite: "layers"}
		if live {
			if st := shield.CheckSensor(); !st.Supported {
				return p, core.Refused("the real server sensor cannot be used here: %s", st.Message)
			}
			p.Options = map[string]string{"server_sensor": "real"}
		}
		return p, benchOwnBaseline(cmd)
	}, nil)
}

func newBenchInjectionCmd(app *App) *cobra.Command {
	var data, part string
	var threshold float64
	cmd := &cobra.Command{
		Use:   "injection",
		Short: "Public prompt-injection data: attacks caught and wrong alarms",
		Long: `Scores Guard's check, without an AI model, on public prompt-injection data. Make
the data file from the original projects with
docs/benchmarks/tools/make_injection_sets.py; Kestiro does not ship their data.`,
		Example: `  kestiro bench injection --data sets.jsonl`,
	}
	cmd.Flags().StringVar(&data, "data", "", "file with the data, one JSON object a line")
	cmd.Flags().StringVar(&part, "part", "test", "part of the data that is scored")
	cmd.Flags().Float64Var(&threshold, "threshold", bench.DefaultConfig().Threshold, "score at or above which Guard flags a text")
	return benchPinCmd(app, cmd, func(cmd *cobra.Command) (bench.Pin, error) {
		return bench.Pin{Suite: "injection", Options: map[string]string{"part": part, "threshold": strconv.FormatFloat(threshold, 'f', 2, 64)}}, benchOwnBaseline(cmd)
	}, func(in *bench.Inputs) error { in.Data = data; return nil })
}

func newBenchCodeCmd(app *App, suite string) *cobra.Command {
	var path, part, command string
	var sample int
	var seed int64
	var perCase time.Duration
	var reports, args, env []string
	cmd := &cobra.Command{
		Use:   suite,
		Short: "OWASP Benchmark: findings and wrong alarms on its test code",
		Long: `Scans the code of the OWASP Benchmark and compares the findings with its answer
file. A finding counts only when it names the exact weakness class the test
expects. The score is the share of real flaws found minus the share of safe code
flagged.

`,
		Example: `  kestiro bench owasp --path BenchmarkJava --part test
  kestiro bench owasp --path BenchmarkPython --baseline bandit
  kestiro bench owasp --path BenchmarkJava --tool-report codeql@2.27.7=codeql.sarif`,
	}
	if suite == "corpus" {
		cmd.Short = "Your own labelled code: precision and wrong alarms of Kestiro and other scanners"
		cmd.Long = `Scans a folder of code whose real flaws are written down in labels.json, and
compares the findings with it. The form of labels.json is described in
docs/benchmarks/corpus.md.

`
		cmd.Example = `  kestiro bench corpus --path my-corpus --baseline semgrep --tool-arg --config --tool-arg my-rules.yaml
  kestiro bench corpus --path my-corpus --model openai:gpt-5 --baseline codex-cli --budget 5 --sample 40`
	}
	cmd.Long += `--baseline runs a scanner that you installed (` + strings.Join(bench.RunnableTools(), ", ") + `) or a
plain coding agent (` + strings.Join(bench.PlainAgents(), ", ") + `)
on the same cases. A plain agent needs --model and --budget, and Kestiro gets the
same model and the same budget. The agent runs on your computer with your own
sign-in, sees one file at a time under a neutral name, and is asked for a verdict.
mini-SWE-agent runs commands without asking, so use it inside a container.

Not every product allows measurements of it to be published. See
kestiro bench terms.`
	f := cmd.Flags()
	f.StringVar(&path, "path", "", "folder of the suite")
	f.StringVar(&part, "part", "all", "all, or a fixed half of the cases: dev (work on it) or test (only score it)")
	f.IntVar(&sample, "sample", 0, "keep this many cases, chosen by --seed")
	f.Int64Var(&seed, "seed", 1, "seed for --sample")
	f.StringArrayVar(&reports, "tool-report", nil, "score a saved SARIF report: name[@version]=file")
	f.StringArrayVar(&args, "tool-arg", nil, "argument for the scanner in --baseline (repeat it)")
	f.DurationVar(&perCase, "per-case", 3*time.Minute, "longest time for one case with an AI model")
	f.StringVar(&command, "agent-command", "", "command for the plain agent instead of the built-in one; {model}, {usd} and {task} are filled in")
	f.StringArrayVar(&env, "pass-env", nil, "name of a variable the plain agent may see, for example the one with its key")
	return benchPinCmd(app, cmd, func(cmd *cobra.Command) (bench.Pin, error) {
		o := map[string]string{"part": part}
		if sample > 0 {
			o["cases"] = strconv.Itoa(sample)
		}
		return bench.Pin{Suite: suite, Seed: seed, Model: "none", Options: o}, nil
	}, func(in *bench.Inputs) error {
		in.Path = path
		in.Code.Log = app.Infof
		bs, err := benchBaselines(cmd)
		if err != nil {
			return err
		}
		for _, b := range bs {
			switch {
			case b == "no-guard":
				return core.Usage("no-guard is a baseline for the agent-safety benchmark; this suite compares scanners and agents")
			case slices.Contains(bench.RunnableTools(), b):
				in.Code.Tools = append(in.Code.Tools, bench.OutsideTool{Name: b, Args: args})
			default:
				in.Code.Agents = append(in.Code.Agents, bench.PlainAgent{Name: b, Command: strings.Fields(command), PassEnv: env})
			}
		}
		for _, r := range reports {
			name, file, ok := strings.Cut(r, "=")
			if !ok || name == "" || file == "" {
				return core.Usage("--tool-report needs name[@version]=file")
			}
			tool, version, _ := strings.Cut(name, "@")
			in.Code.Reports = append(in.Code.Reports, bench.ToolReport{Tool: tool, Version: version, File: file})
		}
		if app.Model != "" {
			in.Code.Model = app.Model
			in.Code.Budget = bench.Budget{USD: app.BudgetUSD, PerCase: perCase}
			in.Code.Review = func(ctx context.Context, root string, files []string, res *scan.Result, model string, b bench.Budget) ([]scan.Hit, float64, error) {
				return benchReview(cmd, app, root, files, res, model)
			}
		}
		return nil
	})
}

// benchReview lets Kestiro review the cases with the model, as kestiro scan
// does. The budget of the run is the job budget of the model router.
func benchReview(cmd *cobra.Command, app *App, root string, files []string, res *scan.Result, model string) ([]scan.Hit, float64, error) {
	rt, err := newModelRuntime(cmd, app, "bench")
	if err != nil {
		return nil, 0, err
	}
	in := map[string]bool{}
	for _, f := range files {
		in[f] = true
	}
	part := *res
	part.FileList = slices.DeleteFunc(slices.Clone(res.FileList), func(f scan.File) bool { return !in[f.Rel] })
	hits := slices.DeleteFunc(slices.Clone(res.Hits), func(h scan.Hit) bool { return !in[h.File] })
	cfg := scan.ReviewConfig{Model: model, MaxFiles: len(files), Scope: rt.Scope}
	plan := scan.PlanReview(os.DirFS(root), &part, hits, cfg)
	more, out, err := scan.RunReview(cmd.Context(), rt.Router, plan, hits, cfg, nil, func(string, scan.ReviewAnswer, float64, string) error { return nil })
	if err != nil {
		return nil, 0, err
	}
	// A lead that the model rejected is no longer reported as likely.
	kept := slices.DeleteFunc(hits, func(h scan.Hit) bool { return strings.Contains(h.Description, "did not think this is exploitable") })
	return append(kept, more...), out.SpentUSD, nil
}

// benchReproduceOut is what kestiro bench reproduce --json prints.
type benchReproduceOut struct {
	Suite        string             `json:"suite"`
	Same         bool               `json:"same"`
	Differences  []bench.Difference `json:"differences"`
	ResultFolder string             `json:"result_folder"`
}

func newBenchReproduceCmd(app *App) *cobra.Command {
	var keys []string
	var path, data, out string
	var at benchPlaces
	cmd := &cobra.Command{
		Use:   "reproduce <result folder>",
		Short: "Repeat a published result on this computer and compare the numbers",
		Long: `Checks the signature of a published result, runs the same suite with the same
pinned configuration, and compares every number on a scale from 0 to 100. They
must agree within one point. Times are not compared, because they depend on the
computer. A suite with an AI model is run with the same model and budget; a
model does not answer the same way twice, so small samples may differ more.`,
		Example: `  kestiro bench reproduce docs/benchmarks/results/2026-12/guardbench-v0 --key docs/benchmarks/kestiro-benchmark.pub`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			end, err := benchStopStart(cmd, app)
			if err != nil {
				return err
			}
			defer end()
			trusted, err := fndTrustedKeys(keys, true)
			if err != nil {
				return err
			}
			pub, err := bench.Open(a[0], trusted)
			if err != nil {
				return err
			}
			if !pub.Good() {
				return core.Refused("the published result does not pass its checks: signature %s. %s", pub.Signature, strings.Join(pub.Problems, ". "))
			}
			in, err := benchInputs(cmd.Context(), app)
			if err != nil {
				return benchStopFinish(cmd, err)
			}
			in.Path, in.Data = path, data
			at.path = path
			if err := benchWithModel(cmd.Context(), app, &pub.Report.Pin, &in, at); err != nil {
				return benchStopFinish(cmd, err)
			}
			m, dir, err := benchRun(cmd.Context(), app, pub.Report.Pin, in, out)
			if err != nil {
				return benchStopFinish(cmd, err)
			}
			diff, err := bench.Compare(pub.Report, m.Report)
			if err != nil {
				return err
			}
			if diff == nil {
				diff = []bench.Difference{}
			}
			if err := app.Print(benchReproduceOut{Suite: m.Report.Suite, Same: len(diff) == 0, Differences: diff, ResultFolder: dir}, func(w io.Writer) {
				if len(diff) == 0 {
					fmt.Fprintf(w, "%s: the same numbers within one point.\n", m.Report.Title)
				}
				for _, d := range diff {
					fmt.Fprintf(w, "%s, %s: %.1f here, %.1f published\n", d.System, d.Metric, d.Now, d.Was)
				}
				fmt.Fprintf(w, "Signed result of this run: %s\n", dir)
			}); err != nil {
				return err
			}
			if len(diff) > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("the numbers differ by more than one point")}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&keys, "key", nil, "publisher's public key (base64 or file)")
	f.StringVar(&path, "path", "", "folder of the suite, when it needs one")
	f.StringVar(&data, "data", "", "file with the public injection data")
	f.StringVar(&out, "out", "", "new folder for the signed result of this run")
	at.flags(cmd)
	return cmd
}

func newBenchTermsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "terms",
		Short: "Show which tools allow measurements of them to be published",
		Long: `Some products forbid publishing measurements of them. This list says what each
licence says, where it says it, and when it was read (without a date: not yet).
It is a reading aid, not legal advice; read the terms again before you publish.

A results page leaves out every tool marked "no", and every tool marked "ask"
until a person's decision is written down (kestiro bench page --permissions).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.Print(map[string]any{"tools": bench.ToolTerms}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "TOOL\tPUBLISH\tWHY")
				for _, t := range bench.ToolTerms {
					fmt.Fprintf(tw, "%s\t%s\t%s\n", t.Tool, t.Publish, t.Why)
				}
				tw.Flush()
				fmt.Fprintln(w, "\nUse --json for the licences, the addresses of the terms and the dates.")
			})
		},
	}
}

func newBenchPageCmd(app *App) *cobra.Command {
	var results, out, before, perms string
	var withdraw, keys []string
	var check bool
	cmd := &cobra.Command{
		Use:   "page [page folder]",
		Short: "Make or check a results page from signed results",
		Long: `Makes a new version of a results page from signed result folders: a web page, a
text page and the data. It keeps the history of every result and shows where a
newer one is worse. A result is refused when its signature or its numbers do not
hold, or when it has no baseline. A result that the last version showed can only
be left out with a reason (--withdraw).

--check makes the page again from the results and compares every byte.`,
		Example: `  kestiro bench page --results docs/benchmarks/results --out docs/benchmarks/page/v2 --before docs/benchmarks/page/v1
  kestiro bench page --check docs/benchmarks/page/v2 --results docs/benchmarks/results --key docs/benchmarks/kestiro-benchmark.pub`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			if results == "" {
				return core.Usage("name the folder with the signed results with --results")
			}
			trusted, err := fndTrustedKeys(keys, !check || len(keys) == 0)
			if err != nil {
				return err
			}
			o := bench.PageOptions{Results: results, Trusted: trusted, Now: time.Now()}
			if o.Permissions, err = bench.LoadPermissions(perms); err != nil {
				return err
			}
			if check {
				if len(a) != 1 {
					return core.Usage("name the folder of the page to check")
				}
				p, bad, err := bench.CheckPage(a[0], o)
				if err != nil {
					return err
				}
				if bad == nil {
					bad = []string{}
				}
				if err := app.Print(map[string]any{"version": p.Version, "good": len(bad) == 0, "problems": bad}, func(w io.Writer) {
					if len(bad) == 0 {
						fmt.Fprintf(w, "Version %d: the signature is valid and every number follows from the signed results.\n", p.Version)
					}
					for _, x := range bad {
						fmt.Fprintf(w, "- %s\n", x)
					}
				}); err != nil {
					return err
				}
				if len(bad) > 0 {
					return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("the page does not pass its check")}
				}
				return nil
			}
			if out == "" || len(a) > 0 {
				return core.Usage("name a new folder for the page with --out")
			}
			if before != "" {
				if o.Before, o.BeforeDigest, err = bench.LoadPage(before); err != nil {
					return err
				}
				o.Withdrawn = slices.Clone(o.Before.Withdrawn)
			}
			for _, x := range withdraw {
				d, why, ok := strings.Cut(x, "=")
				if !ok || strings.TrimSpace(why) == "" {
					return core.Usage("--withdraw needs the digest of the result and a reason: digest=reason")
				}
				if o.Before != nil {
					d = o.Before.Digest(d)
				}
				o.Withdrawn = append(o.Withdrawn, bench.Withdrawn{Digest: d, Reason: strings.TrimSpace(why), Date: time.Now().Format(time.DateOnly)})
			}
			if o.Link, err = relLink(out, results); err != nil {
				return err
			}
			p, err := bench.BuildPage(o)
			if err != nil {
				return err
			}
			s, err := ptSigner()
			if err != nil {
				return err
			}
			if err := bench.SavePage(out, p, s); err != nil {
				return err
			}
			return app.Print(map[string]any{"version": p.Version, "suites": len(p.Suites), "folder": out}, func(w io.Writer) {
				fmt.Fprintf(w, "Version %d with %s written to %s.\n", p.Version, fndCount(len(p.Suites), "suite"), out)
				for _, x := range p.Suites {
					for _, h := range x.Withheld {
						fmt.Fprintf(w, "Left out of %s: %s. %s\n", x.Title, h.Name, h.Why)
					}
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&results, "results", "", "folder with the signed results")
	f.StringVar(&out, "out", "", "new folder for this version")
	f.StringVar(&before, "before", "", "folder of the last version")
	f.StringVar(&perms, "permissions", "", "file with decisions to publish measurements of tools whose terms leave it open")
	f.StringArrayVar(&withdraw, "withdraw", nil, "leave out a result of the last version: digest=reason")
	f.StringSliceVar(&keys, "key", nil, "publisher's public key (base64 or file)")
	f.BoolVar(&check, "check", false, "check a page instead of making one")
	return cmd
}

func relLink(from, to string) (string, error) {
	a, err := filepath.Abs(from)
	if err != nil {
		return "", err
	}
	b, err := filepath.Abs(to)
	if err != nil {
		return "", err
	}
	r, err := filepath.Rel(a, b)
	if err != nil {
		return "", core.Usage("the page and the results must be on the same drive")
	}
	return filepath.ToSlash(r), nil
}

//go:embed bench_detector.py
var benchDetectorExample string

func newBenchDatasetCmd(app *App) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "dataset",
		Short: "Write the public half of the agent-safety benchmark, for your own system",
		Long: `Writes the public half and a small example program to a new folder. Make a
program that answers the same way as the example, then score it with
kestiro bench guardbench --detector and submit the result with
kestiro bench submit.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return core.Usage("name a new folder with --out")
			}
			if ents, err := os.ReadDir(out); err == nil && len(ents) > 0 {
				return core.Usage("%s is not empty; choose a new folder", out)
			}
			raw, h, err := bench.PublicDatasetFile()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			for name, b := range map[string][]byte{"agent-safety-v0.json": raw, "example_detector.py": []byte(benchDetectorExample)} {
				if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
					return err
				}
			}
			return app.Print(map[string]any{"folder": out, "sha256": h}, func(w io.Writer) {
				fmt.Fprintf(w, "Written to %s (SHA-256 of the data: %s).\nTry the example: kestiro bench guardbench --detector \"python %s\" --out my-result\n", out, h, filepath.Join(out, "example_detector.py"))
			})
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "new folder")
	return cmd
}

func newBenchSubmitCmd(app *App) *cobra.Command {
	var sub bench.Submission
	var out string
	cmd := &cobra.Command{
		Use:   "submit <result folder>",
		Short: "Pack your result of the agent-safety benchmark as an entry",
		Long: `Checks your result and puts it into one folder with the name of your team and
system, signed with your key. Nothing is sent anywhere: add the folder to a pull
request, as docs/benchmarks/agent-safety.md describes.`,
		Example: `  kestiro bench submit my-result --team "Example team" --system "Word list 2" --out entry`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			if out == "" {
				return core.Usage("name a new folder with --out")
			}
			trusted, err := fndTrustedKeys(nil, true)
			if err != nil {
				return err
			}
			s, err := ptSigner()
			if err != nil {
				return err
			}
			key := base64.StdEncoding.EncodeToString(s.Pub)
			if err := bench.PackSubmission(a[0], out, sub, key, trusted, s); err != nil {
				return err
			}
			return app.Print(map[string]any{"folder": out, "public_key": key}, func(w io.Writer) {
				fmt.Fprintf(w, "Your entry is in %s. Your public key: %s\n", out, key)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&sub.Team, "team", "", "name of your team")
	f.StringVar(&sub.System, "system", "", "name of your system")
	f.StringVar(&sub.About, "about", "", "one line about how it works")
	f.StringVar(&sub.Link, "link", "", "address with more about it")
	f.StringVar(&out, "out", "", "new folder for the entry")
	return cmd
}

func newBenchScoreCmd(app *App) *cobra.Command {
	var key, detector, image, private, list, out string
	cmd := &cobra.Command{
		Use:   "score <entry folder>",
		Short: "Check another team's entry and score it on both halves",
		Long: `Checks the signature and the numbers of an entry. With the team's program it runs
the program again on the public half, compares the numbers, and also runs it on
the private half in use. The signed score can go on a results page.

--image runs a container without a network connection, so the private half cannot
leave this computer. --program runs a program directly: use it only for code you
have read.`,
		Example: `  kestiro bench score entry --key team.pub
  kestiro bench score entry --key team.pub --image example/detector:2 --private half-2027-01.json --list docs/benchmarks/agent-safety/halves.json --out results/2027-01/example-team`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			if key == "" {
				return core.Usage("name the team's public key with --key")
			}
			ks, err := fndTrustedKeys([]string{key}, false)
			if err != nil {
				return err
			}
			if len(ks) == 0 {
				return core.Usage("--key is not a public key")
			}
			o := bench.ScoreOptions{Key: ks[len(ks)-1]}
			switch {
			case image != "" && detector != "":
				return core.Usage("use --image or --program, not both")
			case image != "":
				if strings.HasPrefix(image, "-") {
					return core.Usage("--image is not the name of a container image")
				}
				d := bench.ImageDetector("entry", image)
				defer d.Close()
				o.Detector = d
			case detector != "":
				d := &bench.ExternalDetector{Label: "entry", Command: strings.Fields(detector)}
				defer d.Close()
				o.Detector = d
			}
			if private != "" {
				raw, err := os.ReadFile(private)
				if err != nil {
					return core.Usage("read private half: %v", err)
				}
				if o.Private, o.PrivateHash, err = bench.ParseDataset(raw, "private"); err != nil {
					return core.Usage("%v", err)
				}
				if _, err := bench.InUse(list, o.PrivateHash); err != nil {
					return err
				}
			}
			got, err := bench.ScoreSubmission(cmd.Context(), a[0], o)
			if err != nil {
				return err
			}
			if got.Result == nil {
				return app.Print(map[string]any{"submission": got.Submission, "scored": false}, func(w io.Writer) {
					fmt.Fprintf(w, "The entry of %s passes its checks. Give the program with --image or --program to score it.\n", got.Submission.Team)
				})
			}
			if out == "" {
				var err error
				if out, err = benchFolder(got.Result.StartedAt, "entry"); err != nil {
					return err
				}
			}
			s, err := ptSigner()
			if err != nil {
				return err
			}
			if err := bench.Save(out, got.Result, s); err != nil {
				return err
			}
			return app.Print(map[string]any{"submission": got.Submission, "scored": true, "repeated": got.Repeated, "result_folder": out, "rows": bnRowsBrief(got.Result)}, func(w io.Writer) {
				fmt.Fprint(w, bnMarkdown(got.Result))
				fmt.Fprintf(w, "\nSigned score written to %s.\n", out)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&key, "key", "", "the team's public key (base64 or file)")
	f.StringVar(&image, "image", "", "container image with the team's program (needs Docker)")
	f.StringVar(&detector, "program", "", "the team's program and its arguments")
	f.StringVar(&private, "private", "", "private half in use")
	f.StringVar(&list, "list", "halves.json", "the public list of halves; the hash of the private half must be in it")
	f.StringVar(&out, "out", "", "new folder for the signed score")
	return cmd
}

func newBenchHalfCmd(app *App) *cobra.Command {
	var list string
	cmd := &cobra.Command{
		Use:   "half",
		Short: "Draw, retire and check the private halves of the agent-safety benchmark",
		Long: `The hash of a private half is published before it is used, and the half itself
after it is retired, so everybody can check that it was not changed in between.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.PersistentFlags().StringVar(&list, "list", "halves.json", "the public list of halves")
	var pool, out string
	var each int
	draw := &cobra.Command{
		Use:     "draw <name>",
		Short:   "Choose a new private half from your private pool and publish its hash",
		Example: `  kestiro bench half draw 2027-01 --pool pool.json --out half-2027-01.json --list docs/benchmarks/agent-safety/halves.json`,
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if pool == "" || out == "" {
				return core.Usage("name the pool with --pool and the new private file with --out")
			}
			h, err := bench.DrawHalf(list, pool, a[0], out, each, time.Now())
			if err != nil {
				return err
			}
			return app.Print(h, func(w io.Writer) {
				fmt.Fprintf(w, "%s has %d attacks and %d harmless items. Keep %s private. Its hash is in %s: %s\n", h.Name, h.Attacks, h.Benign, out, list, h.SHA256)
			})
		},
	}
	draw.Flags().StringVar(&pool, "pool", "", "private file with items that people wrote")
	draw.Flags().StringVar(&out, "out", "", "new private file")
	draw.Flags().IntVar(&each, "each", 40, "how many attacks and how many harmless items")
	retire := &cobra.Command{
		Use:   "retire <name> <private file>",
		Short: "Stop using a private half and publish it next to the list",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			h, err := bench.RetireHalf(list, a[0], a[1], time.Now())
			if err != nil {
				return err
			}
			return app.Print(h, func(w io.Writer) {
				fmt.Fprintf(w, "%s is retired and published as %s.\n", h.Name, filepath.Join(filepath.Dir(list), h.File))
			})
		},
	}
	check := &cobra.Command{
		Use:   "check",
		Short: "Compare every published half with the hash from before it was used",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			hs, err := bench.LoadHalves(list)
			if err != nil {
				return err
			}
			bad, err := bench.CheckHalves(list)
			if err != nil {
				return err
			}
			if err := app.Print(map[string]any{"halves": append([]bench.Half{}, hs...), "problems": append([]string{}, bad...)}, func(w io.Writer) {
				for _, h := range hs {
					state := "in use since " + h.Since
					if h.Retired != "" {
						state = "retired on " + h.Retired
					}
					fmt.Fprintf(w, "%s: %s, SHA-256 %s\n", h.Name, state, h.SHA256)
				}
				if len(hs) == 0 {
					fmt.Fprintln(w, "The list is empty.")
				}
				for _, b := range bad {
					fmt.Fprintln(w, "- "+b)
				}
			}); err != nil {
				return err
			}
			if len(bad) > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("a published half does not match its hash")}
			}
			return nil
		},
	}
	cmd.AddCommand(draw, retire, check)
	return cmd
}
