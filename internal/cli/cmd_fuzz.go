// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/toolchain"
	"github.com/codefreex/kestiro/pkg/verify"
)

// newFuzzCmd builds `kestiro fuzz`.
func newFuzzCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fuzz",
		Short: "Fuzz parsers in isolation and prove the crashes it finds",
		Long: `Finds fuzz targets in the project, runs them in an isolated container for a set time, and replays every
crash three times in fresh ones. Targets are Go fuzz tests, C and C++ libFuzzer harnesses, Rust
fuzz_target!, C# FuzzOneInput, and harness files for PHP, Ruby, Python, JavaScript and TypeScript.

A crash that replays three times out of three in the same place gets a signed proof and its finding
is Confirmed. A crash that does not replay every time stays Unconfirmed and is marked not reproduced.
Fuzz targets never run directly on your computer: they need Docker, gVisor or a Firecracker virtual
machine.`,
	}
	cmd.AddCommand(newFuzzPlanCmd(app), newFuzzRunCmd(app), newFuzzCrashesCmd(app), newFuzzKernelCmd(app))
	return cmd
}

type fuzzPlanOut struct {
	Targets     []fuzz.Target     `json:"targets"`
	Suggestions []fuzz.Suggestion `json:"suggestions"`
}

func newFuzzPlanCmd(app *App) *cobra.Command {
	var show bool
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "List the fuzz targets, and parsers that have none yet with a starting harness",
		Long: `Lists the fuzz targets already in the project, then functions that read raw input (Parse..., Decode...,
parse_...) and have no fuzz target yet, each with a starting harness you can review and save. It reads
Go, C, C++, Rust, C#, PHP, Ruby, Python, JavaScript and TypeScript. Nothing is written to the project.`,
		Example: "  kestiro fuzz plan\n  kestiro fuzz plan --show-harness",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			root := app.Project()
			ts, err := fuzz.Discover(root)
			if err != nil {
				return err
			}
			sug, err := fuzz.Suggest(root)
			if err != nil {
				return err
			}
			out := fuzzPlanOut{Targets: ts, Suggestions: sug}
			if out.Targets == nil {
				out.Targets = []fuzz.Target{}
			}
			if out.Suggestions == nil {
				out.Suggestions = []fuzz.Suggestion{}
			}
			return app.Print(out, func(w io.Writer) {
				if len(ts) == 0 {
					fmt.Fprintln(w, "No fuzz targets yet.")
				} else {
					fmt.Fprintf(w, "Fuzz targets (%d):\n", len(ts))
					for _, t := range ts {
						fmt.Fprintf(w, "  %-12s %s\n", t.Engine, t.ID())
					}
					fmt.Fprintf(w, "Run one with kestiro fuzz run %s\n", ts[0].ID())
				}
				if len(sug) > 0 {
					fmt.Fprintf(w, "\nFunctions that read raw input and have no fuzz target (%d):\n", len(sug))
					for _, s := range sug {
						fmt.Fprintf(w, "  %s:%d %s, save a harness as %s\n", s.Path, s.Line, s.Function, s.SaveAs)
						if show {
							fmt.Fprintln(w, indent(s.Harness, "      "))
						}
					}
					if !show {
						fmt.Fprintln(w, "See the starting harnesses with --show-harness.")
					}
				}
			})
		},
	}
	cmd.Flags().BoolVar(&show, "show-harness", false, "print a starting harness for each suggestion")
	return cmd
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = pre + lines[i]
	}
	return strings.Join(lines, "\n")
}

// fuzzEnv opens what a fuzz run records into: the finding store trusting
// the local signing key, the project (created when new) and the fuzz runs.
type fuzzEnv struct {
	db      *store.DB
	st      *findings.Store
	project *findings.Project
	signer  *evidence.Signer
	evDir   string
	runs    *fuzz.Store
}

func openFuzzEnv(ctx context.Context, app *App, root string) (*fuzzEnv, error) {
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
	p, err := st.EnsureProject(ctx, root, "")
	if err != nil {
		return nil, fndErr(err)
	}
	return &fuzzEnv{db: db, st: st, project: p, signer: signer, evDir: filepath.Join(home, "evidence"), runs: fuzz.NewStore(db)}, nil
}

func newFuzzRunCmd(app *App) *cobra.Command {
	var engine, seeds, image, build, pref, resume string
	var offline bool
	var dur time.Duration
	cmd := &cobra.Command{
		Use:   "run [target]",
		Short: "Fuzz one target in isolation, then replay and prove each crash",
		Long: `Fuzzes a target for --time (10 minutes by default; 10 seconds to 24 hours) inside an isolated container
with no network, then replays each distinct crash three times in fresh ones.

The target is a Go fuzz test (path:FuzzName, or just FuzzName) or a harness file as kestiro fuzz plan
lists it. It runs in the official image of the language, in the version the project asks for; C and C++
targets are built with clang (libFuzzer) or afl-clang-fast (AFL++) in the image aflplusplus/aflplusplus.
A guided fuzzer that comes with Kestiro runs the Rust, C#, PHP, Ruby, Python and JavaScript targets, so
nothing has to be added to the project.

The packages the project depends on are installed first, in a step of their own that reaches only the
package registries, and kept for the next run. The fuzzing itself has no network.

A run is saved every 15 seconds to 10 minutes, depending on its length. If it is stopped or the computer
restarts, continue it with --resume and its run ID: it keeps the inputs saved so far and spends only
the time that was left.

Every crash is saved as a finding. Three replays out of three in the same place write a signed proof
and confirm it; anything less leaves it unconfirmed and marked not reproduced.`,
		Example: `  kestiro fuzz run FuzzParseHeader --time 5m
  kestiro fuzz run parsers/fuzz_record.c --engine aflplusplus --time 30m --seeds corpus/records
  kestiro fuzz run --resume fzr_0a1b2c`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			root, err := filepath.Abs(app.Project())
			if err != nil {
				return err
			}
			if resume == "" && len(args) == 0 {
				return core.Usage("name a fuzz target (kestiro fuzz plan lists them), or continue a run with --resume <run-id>")
			}
			if resume != "" {
				if len(args) > 0 {
					return core.Usage("--resume continues a run with its own target, so leave the target out")
				}
				for _, n := range []string{"engine", "time", "seeds", "image", "build"} {
					if cmd.Flags().Changed(n) {
						return core.Usage("--resume continues with the choices the run was started with, so leave --%s out", n)
					}
				}
			}
			e, err := fuzz.ParseEngine(engine)
			if err != nil {
				return core.Usage("--engine: %v", err)
			}
			var rec *fuzz.Record
			env, err := (*fuzzEnv)(nil), error(nil)
			if resume != "" {
				if env, err = openFuzzEnv(ctx, app, root); err != nil {
					return err
				}
				if rec, err = env.runs.Get(ctx, resume); errors.Is(err, fuzz.ErrNotFound) || (err == nil && rec.ProjectID != env.project.ID) {
					return core.Usage("there is no fuzz run %s in this project; kestiro fuzz crashes lists them", resume)
				} else if err != nil {
					return err
				}
				if rec.Going() {
					return core.Refused("fuzz run %s is still going, or was cut off less than a minute ago; try again in a minute", rec.ID)
				}
				if !rec.CanContinue {
					return core.Usage("fuzz run %s is %s, so there is nothing to continue", rec.ID, rec.Status)
				}
				if isolationGiven(cmd.Flags()) {
					rec.Settings.Sandbox = pref
				}
			} else {
				target, err := fuzz.FindTarget(root, args[0])
				if err != nil {
					return core.Usage("%v", err)
				}
				if dur < fuzz.MinDuration || dur > fuzz.MaxDuration {
					return core.Usage("--time must be between 10s and 24h")
				}
				if err := fuzz.Validate(&fuzz.Spec{Root: root, Target: target, Engine: e, Duration: dur, Seeds: seeds}); err != nil {
					return err
				}
				if env, err = openFuzzEnv(ctx, app, root); err != nil {
					return err
				}
				rec = &fuzz.Record{ID: core.NewID("fzr"), ProjectID: env.project.ID, Target: target.ID(), Engine: e, Status: fuzz.StatusRunning,
					Duration: dur.String(), CreatedAt: time.Now().UTC(),
					Settings: &fuzz.Settings{DurationS: int(dur.Seconds()), Seeds: seeds, Image: image, Build: build, Sandbox: pref}}
				if err := env.runs.Put(ctx, rec); err != nil {
					return err
				}
			}
			again := "kestiro fuzz run --resume " + rec.ID
			run, end, on, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer end()
			if on != nil {
				return vfyAgentsStopped(on, again)
			}
			if err := env.runs.Claim(ctx, rec.ID); err != nil {
				return err
			}
			app.Infof("Run %s; if it is cut off, continue it with %s", rec.ID, again)
			err = fuzz.Do(run, fuzz.JobOptions{Runs: env.runs, Record: rec, Root: root,
				Runner: &fuzz.Runner{Sandboxes: fuzzSandboxes(), Packages: fuzzPackages(app, offline), Log: func(s string) { app.Infof("%s", s) },
					EndsNow: func(cause error) bool { return errors.Is(cause, verify.ErrAgentsStopped) }},
				Prove: func(ctx context.Context, res *fuzz.Result) error {
					return fuzz.Prove(ctx, fuzz.ProveOptions{Store: env.st, ProjectID: env.project.ID, Signer: env.signer, EvidenceDir: env.evDir, Actor: fndActor()}, root, res)
				}})
			if err != nil {
				return err
			}
			if err := app.Print(rec, func(w io.Writer) { printFuzzRun(w, rec) }); err != nil {
				return err
			}
			if rec.CanContinue {
				why := "the fuzz run was stopped early"
				if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
					why = "Stop agents ended the fuzz run"
					again = "kestiro guard resume --all, then " + again
				}
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("%s; continue with %s", why, again)}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&engine, "engine", "auto", "fuzzing engine: "+fuzz.EngineNames())
	f.DurationVar(&dur, "time", fuzz.DefaultDuration, "how long to fuzz (10s to 24h)")
	f.StringVar(&seeds, "seeds", "", "folder of starting inputs, inside the project")
	f.StringVar(&image, "image", "", "container image to use instead of the default for the engine")
	f.StringVar(&build, "build", "", "C/C++ only: your own build command; it must write .kestiro-fuzz/bin/target")
	isolationFlag(f, &pref, sandbox.PreferAuto, "isolation to use: auto, microvm, gvisor or docker")
	f.StringVar(&resume, "resume", "", "continue a stopped or interrupted run by its ID")
	f.BoolVar(&offline, "offline", false, "use only packages that are installed already; never download")
	return cmd
}

// fuzzSandboxes are the sandboxes fuzz runs use (a variable for tests).
var fuzzSandboxes = sandbox.DefaultRunners

// fuzzPackages installs a project's packages with the settings of kestiro
// verify settings.
func fuzzPackages(app *App, offline bool) fuzz.PackagesFunc {
	sb := &verify.Sandbox{Log: func(m string) { app.Infof("%s", m) }}
	return func(ctx context.Context, r sandbox.Runner, root, file string) (*sandbox.Prepared, map[string]string, []string, error) {
		return sb.PackagesFor(ctx, r, root, file, offline)
	}
}

func printFuzzRun(w io.Writer, rec *fuzz.Record) {
	res := rec.Result
	if res == nil {
		fmt.Fprintf(w, "Fuzz run %s: %s\n", rec.ID, rec.Status)
		return
	}
	fmt.Fprintf(w, "Fuzzed %s with %s in isolation (%s, %s)", res.Target.ID(), res.Engine, res.Runner, res.Isolation)
	if res.Execs > 0 {
		fmt.Fprintf(w, ": %d runs", res.Execs)
	}
	if res.Edges > 0 {
		fmt.Fprintf(w, ", %d code edges covered", res.Edges)
	}
	fmt.Fprintln(w, ".")
	if len(res.Crashes) == 0 {
		fmt.Fprintln(w, "No crashes found.")
	}
	for _, c := range res.Crashes {
		label := findings.LabelShort(c.Label)
		fmt.Fprintf(w, "\n%s  %s\n  replayed %d of %d in fresh isolated runs; %s", c.FindingID, c.Title, c.ReplaysPassed, c.ReplaysTotal, label)
		if c.NotReproduced {
			fmt.Fprint(w, " (not reproduced)")
		}
		fmt.Fprintln(w)
		if c.Evidence != "" {
			fmt.Fprintf(w, "  signed proof: %s\n", c.Evidence)
		}
	}
	for _, n := range res.Notes {
		fmt.Fprintln(w, "Note: "+n)
	}
	fmt.Fprintf(w, "Run ID: %s\n", rec.ID)
}

func newFuzzCrashesCmd(app *App) *cobra.Command {
	var toCorpus bool
	cmd := &cobra.Command{
		Use:   "crashes [run-id]",
		Short: "List fuzz runs and their crashes, or copy crash inputs into the project's test corpus",
		Long: `Without an ID, lists the fuzz runs of this project, newest first. With a run ID, shows its crashes.
--to-corpus copies that run's crash inputs into the project so they become regression tests: Go inputs
go to testdata/fuzz/<FuzzName>/ next to the fuzz test, C and C++ inputs to a corpus folder next to the
harness.`,
		Example: "  kestiro fuzz crashes\n  kestiro fuzz crashes fzr_0a1b2c --to-corpus",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			root, err := filepath.Abs(app.Project())
			if err != nil {
				return err
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			runs := fuzz.NewStore(db)
			if len(args) == 0 {
				if toCorpus {
					return core.Usage("--to-corpus needs a run ID")
				}
				st, err := fndOpen(ctx, app)
				if err != nil {
					return err
				}
				pid := ""
				if p, err := st.ProjectByRoot(ctx, root); err == nil {
					pid = p.ID
				}
				list, err := runs.List(ctx, pid)
				if err != nil {
					return err
				}
				return app.Print(list, func(w io.Writer) {
					if len(list) == 0 {
						fmt.Fprintln(w, "No fuzz runs yet. Start one with kestiro fuzz run <target>.")
						return
					}
					for _, r := range list {
						n := 0
						if r.Result != nil {
							n = len(r.Result.Crashes)
						}
						fmt.Fprintf(w, "%s  %s  %-9s %s  %s\n", r.ID, r.CreatedAt.Local().Format("2 Jan 15:04"), r.Status, r.Target, fmt.Sprintf("%d %s", n, plural(n, "crash", "crashes")))
						if r.CanContinue {
							fmt.Fprintf(w, "    continue with kestiro fuzz run --resume %s\n", r.ID)
						}
					}
				})
			}
			rec, err := runs.Get(ctx, args[0])
			if err != nil {
				return core.Usage("no fuzz run %s", args[0])
			}
			var written []string
			if toCorpus && rec.Result != nil {
				if written, err = copyToCorpus(root, rec.Result); err != nil {
					return err
				}
			}
			return app.Print(map[string]any{"run": rec, "written": written}, func(w io.Writer) {
				printFuzzRun(w, rec)
				for _, p := range written {
					fmt.Fprintln(w, "Saved crash input: "+p)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&toCorpus, "to-corpus", false, "copy the run's crash inputs into the project as regression inputs")
	return cmd
}

// copyToCorpus writes crash inputs next to their target.
func copyToCorpus(root string, res *fuzz.Result) ([]string, error) {
	var out []string
	for _, c := range res.Crashes {
		if len(c.Input) == 0 {
			continue
		}
		var dir string
		if res.Target.Engine == fuzz.EngineGo {
			dir = filepath.Join(root, filepath.FromSlash(res.Target.Dir), "testdata", "fuzz", res.Target.Name)
		} else {
			dir = filepath.Join(root, filepath.FromSlash(res.Target.Dir), "corpus")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return out, err
		}
		p := filepath.Join(dir, "kestiro-"+c.Signature)
		if err := os.WriteFile(p, c.Input, 0o644); err != nil {
			return out, err
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))
	}
	return out, nil
}

func newFuzzKernelCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "kernel",
		Short: "Kernel fuzzing with syzkaller in a lab, or import kernel crash reports",
		Long: `Kernel fuzzing crashes the machines it runs on, so it runs only in a lab: --environment lab is
required, the syzkaller configuration must use QEMU virtual machines and its dashboard must listen on
127.0.0.1. syzkaller and QEMU are programs you install; Kestiro starts syz-manager as a separate process.

Crashes become unconfirmed findings: reproduce them with syzkaller's syz-repro before trusting them.`,
	}
	var cfg, envName string
	var dur time.Duration
	run := &cobra.Command{
		Use:     "run",
		Short:   "Run syz-manager in a lab for a set time and save the crashes it finds",
		Example: "  kestiro fuzz kernel run --config lab/syz.cfg --environment lab --time 2h",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfg == "" {
				return core.Usage("--config is required (your syzkaller manager configuration)")
			}
			cs, err := fuzz.RunKernel(cmd.Context(), fuzz.KernelSpec{Config: cfg, Environment: envName, Duration: dur, Env: toolchain.SystemEnv()})
			if err != nil {
				return err
			}
			return saveKernel(cmd.Context(), app, cs)
		},
	}
	run.Flags().StringVar(&cfg, "config", "", "syzkaller manager configuration file")
	run.Flags().StringVar(&envName, "environment", "", "must be lab")
	run.Flags().DurationVar(&dur, "time", time.Hour, "how long to fuzz (at most 24h)")
	imp := &cobra.Command{
		Use:     "import <report>...",
		Short:   "Save KASAN or syzbot crash reports as unconfirmed findings",
		Example: "  kestiro fuzz kernel import reports/kasan-*.txt\n  kestiro fuzz kernel import syz-workdir/crashes",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := fuzz.ParseKernelReports(args)
			if err != nil {
				return err
			}
			return saveKernel(cmd.Context(), app, cs)
		},
	}
	cmd.AddCommand(run, imp)
	return cmd
}

func saveKernel(ctx context.Context, app *App, cs []fuzz.KernelCrash) error {
	root, err := filepath.Abs(app.Project())
	if err != nil {
		return err
	}
	type out struct {
		Crashes int      `json:"crashes"`
		Created int      `json:"new"`
		IDs     []string `json:"ids"`
	}
	o := out{Crashes: len(cs), IDs: []string{}}
	if len(cs) > 0 {
		st, err := fndOpen(ctx, app)
		if err != nil {
			return err
		}
		p, err := st.EnsureProject(ctx, root, "")
		if err != nil {
			return fndErr(err)
		}
		sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro fuzz kernel"})
		if err != nil {
			return fndErr(err)
		}
		ing, err := st.Ingest(ctx, p.ID, sc.ID, fuzz.KernelInputs(root, cs), findings.IngestOptions{Actor: fndActor()})
		if err != nil {
			return fndErr(err)
		}
		_, _ = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "kernel crashes"})
		o.Created = ing.Created
		for _, id := range ing.IDs {
			if id != "" {
				o.IDs = append(o.IDs, id)
			}
		}
	}
	return app.Print(o, func(w io.Writer) {
		if len(cs) == 0 {
			fmt.Fprintln(w, "No kernel crashes found.")
			return
		}
		for _, c := range cs {
			fmt.Fprintf(w, "%-7s %s\n", findings.SeverityWord(c.Report.Severity), c.Title)
		}
		fmt.Fprintf(w, "Saved %s (%d new) as unconfirmed. Reproduce them with syz-repro in the lab.\n", fmt.Sprintf("%d %s", len(cs), plural(len(cs), "crash", "crashes")), o.Created)
	})
}
