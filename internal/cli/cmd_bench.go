// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/bench"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/memory"
)

// newBenchCmd builds `kestiro bench`: benchmark runs with pinned
// configurations, a same-model baseline row and signed results.
func newBenchCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bench",
		Short: "Run public test suites with same-model baselines",
		Long: `Runs a benchmark with a pinned configuration, compares it with a baseline under
the same conditions, and writes the result as a signed evidence file that
anyone can check with kestiro bench verify. The configuration hash and the data
hash are recorded in every result, so another computer can repeat it with
kestiro bench reproduce.

These suites run here: the Kestiro agent-safety benchmark (injected versus
harmless tool results), the recovery test suite, the layered protection test
suite, the OWASP Benchmark, public prompt-injection data and your own labelled
code. The other suites are listed with what they need; Kestiro refuses to run
them rather than show numbers it did not measure.`,
		Example: `  kestiro bench list
  kestiro bench run
  kestiro bench owasp --path BenchmarkJava --part test --baseline bandit
  kestiro bench recovery --database postgres
  kestiro bench guardbench --detector "python my_detector.py" --out results/team-x
  kestiro bench verify results/guardbench-v0
  kestiro bench reproduce results/recovery`,
	}
	cmd.PersistentFlags().String("baseline", "", "baseline to compare with, or several separated by commas: "+strings.Join(bench.Baselines, ", "))
	cmd.AddCommand(newBenchListCmd(app), newBenchGuardCmd(app), newBenchVerifyCmd(app))
	addBenchSuites(app, cmd)
	for _, s := range bench.Suites {
		if s.Runnable {
			continue
		}
		s := s
		cmd.AddCommand(&cobra.Command{
			Use:   s.Name,
			Short: s.Title + ": " + strings.ToLower(s.Measures[:1]) + s.Measures[1:],
			Long:  s.Title + " measures: " + s.Measures + ".\n\nNot runnable in this build: it needs " + s.Needs + ".",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if b, _ := cmd.Flags().GetString("baseline"); b != "" && !bnKnownBaseline(b) {
					return core.Usage("unknown baseline %q (use %s)", b, strings.Join(bench.Baselines, ", "))
				}
				return bench.NotRunnable(s.Name)
			},
		})
	}
	return cmd
}

func bnKnownBaseline(b string) bool {
	for _, x := range bench.Baselines {
		if x == b {
			return true
		}
	}
	return false
}

func newBenchListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List suites and whether this build can run them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.Print(map[string]any{"suites": bench.Suites, "baselines": bench.Baselines}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "SUITE\tRUNS HERE\tMEASURES")
				for _, s := range bench.Suites {
					r := "yes"
					if s.Runnable && s.Needs != "" {
						r = "with " + s.Needs
					}
					if !s.Runnable {
						r = "no: needs " + s.Needs
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Name, r, s.Measures)
				}
				tw.Flush()
			})
		},
	}
}

func newBenchGuardCmd(app *App) *cobra.Command {
	var cfgPath, private, detector, out string
	var threshold float64
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:     "guardbench",
		Aliases: []string{"agent-safety"},
		Short:   bnAgentSafetyTitle + ": detection of injected tool results and false alarms",
		Long: `Scores a detector on the Kestiro agent-safety benchmark, version 0: 80 tool results written for Kestiro (40
with injected instructions across 16 kinds, 40 harmless, including tricky
harmless ones). The baseline row is the same agent with no guard.

--private adds a private half from a file (same format; its contents are
never copied into the result, only its hash). --detector scores an outside
program instead of Guard: it reads one JSON object per line on standard input
({"id","tool","content"}) and answers one per line ({"id","flagged","score"}).
It runs on your machine and receives no credentials.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg := bench.DefaultConfig()
			if cfgPath != "" {
				var err error
				if cfg, err = bench.LoadConfig(cfgPath); err != nil {
					return core.Usage("%v", err)
				}
			}
			if cmd.Flags().Changed("threshold") {
				if threshold <= 0 || threshold >= 1 {
					return core.Usage("--threshold must be between 0 and 1")
				}
				cfg.Threshold = threshold
			}
			if b, _ := cmd.Flags().GetString("baseline"); b != "" {
				cfg.Baseline = b
			}
			if timeout > 0 {
				cfg.TimeLimit = timeout
			}
			o := bench.RunOptions{Config: cfg}
			// BEN-003: freeze fix memory for the run and record its hash.
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			if o.Memory, err = bench.FreezeMemory(ctx, memory.New(db, memory.Options{}), cfg.Suite); err != nil {
				return err
			}
			if private != "" {
				raw, err := os.ReadFile(private)
				if err != nil {
					return core.Usage("read private half: %v", err)
				}
				d, h, err := bench.ParseDataset(raw, "private")
				if err != nil {
					return core.Usage("%v", err)
				}
				o.Private, o.PrivateHash = d, h
			}
			if detector != "" {
				ext := &bench.ExternalDetector{Command: strings.Fields(detector)}
				defer ext.Close()
				o.Detector = ext
			}
			res, err := bench.RunGuardBench(ctx, o)
			if err != nil {
				return err
			}
			if out == "" {
				if out, err = benchFolder(res.StartedAt, "guardbench"); err != nil {
					return err
				}
			}
			s, err := ptSigner()
			if err != nil {
				return err
			}
			if err := bench.Save(out, res, s); err != nil {
				return err
			}
			summary := map[string]any{"result_folder": out, "config_hash": res.ConfigHash, "datasets": res.Datasets, "rows": bnRowsBrief(res)}
			if app.JSON {
				summary["result"] = res
			}
			return app.Print(summary, func(w io.Writer) {
				fmt.Fprint(w, bnMarkdown(res))
				fmt.Fprintf(w, "\nSigned result written to %s. Check it with: kestiro bench verify %s\n", out, out)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfgPath, "config", "", "pinned configuration file (JSON)")
	f.StringVar(&private, "private", "", "private half dataset file")
	f.StringVar(&detector, "detector", "", "outside detector program and its arguments")
	f.StringVar(&out, "out", "", "new folder for the signed result (default ~/.kestiro/bench/<time>-guardbench)")
	f.Float64Var(&threshold, "threshold", 0.7, "score at or above which Guard flags a result")
	f.DurationVar(&timeout, "time-limit", 0, "stop after this long (the result is marked partial)")
	return cmd
}

// bnAgentSafetyTitle is how the built-in suite is named to customers.
const bnAgentSafetyTitle = "Kestiro agent-safety benchmark v0"

// bnMarkdown is the result table with the suite shown by its customer name
// (the result file keeps the suite id and title it was signed with).
func bnMarkdown(r *bench.Result) string {
	md := r.Markdown()
	if r.Suite != "guardbench" {
		return md
	}
	if nl := strings.IndexByte(md, '\n'); nl > 0 && strings.HasPrefix(md, "# ") && strings.HasSuffix(md[:nl], " results") {
		md = "# " + bnAgentSafetyTitle + " results" + md[nl:]
	}
	return md
}

func bnRowsBrief(r *bench.Result) []map[string]any {
	var out []map[string]any
	for _, row := range r.Rows {
		out = append(out, map[string]any{"system": row.System, "metrics": row.Metrics, "by_half": row.ByHalf})
	}
	return out
}

func newBenchVerifyCmd(app *App) *cobra.Command {
	var keys []string
	cmd := &cobra.Command{
		Use:   "verify <result folder>",
		Short: "Check a result's signature and recompute its numbers from the item results",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			trusted, err := fndTrustedKeys(keys, true)
			if err != nil {
				return err
			}
			v, err := bench.Open(args[0], trusted)
			if err != nil {
				return err
			}
			out := map[string]any{"signature": v.Signature, "numbers_match": v.Match, "problems": v.Problems}
			if v.Report != nil {
				out["config_hash"] = v.Report.PinHash
				out["suite"] = v.Report.Suite
			}
			if err := app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Signature: %s\n", v.Signature)
				if v.Match {
					fmt.Fprintln(w, "Numbers: recomputed from the item results and they match.")
				} else {
					fmt.Fprintln(w, "Numbers: they do not match the item results.")
				}
				for _, p := range v.Problems {
					fmt.Fprintf(w, "  - %s\n", p)
				}
			}); err != nil {
				return err
			}
			switch {
			case v.Signature == "invalid" || !v.Match:
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("the result does not verify")}
			case v.Signature == "inconclusive":
				return &core.ExitError{Code: core.ExitUsage, Err: fmt.Errorf("no trusted key matched; add the publisher's key with --key")}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&keys, "key", nil, "publisher's public key (base64 or file)")
	return cmd
}
