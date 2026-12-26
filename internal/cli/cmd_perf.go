// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/perf"
)

// perfAnswer is what the perf commands print with --json.
type perfAnswer struct {
	Limit       float64           `json:"limit"` // 0.1 is 10%
	Slower      int               `json:"slower"`
	CannotTell  int               `json:"cannot_tell"`
	Comparisons []perf.Comparison `json:"comparisons"`
	OnlyBefore  []string          `json:"only_before,omitempty"`
	OnlyAfter   []string          `json:"only_after,omitempty"`
}

type perfFlags struct {
	limit  float64
	strict bool
}

func (f *perfFlags) add(cmd *cobra.Command) {
	cmd.Flags().Float64Var(&f.limit, "limit", 100*perf.DefaultLimit, "smallest slowdown to report, in percent")
	cmd.Flags().BoolVar(&f.strict, "strict", false, "also fail when the measurements do not settle it")
}

func (f *perfFlags) check() error {
	if f.limit < 1 || f.limit > 1000 {
		return core.Usage("--limit must be between 1 and 1000 percent")
	}
	return nil
}

// newPerfCmd builds `kestiro perf`.
func newPerfCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "perf",
		Short: "Find out whether a change made your app slower",
		Long: `Compare how fast something was before and after a change: a command, benchmark
results, or the traces of a running service.

Times are never the same twice, so Kestiro does not compare two numbers. It
compares many measurements, gives the range in which the real change lies, and
reports a slowdown only when luck is very unlikely (less than 1 in 100, for all
compared operations together). When the measurements do not settle it, it says
so and tells how many more are needed.

The exit code is 1 when something became slower.`,
	}
	cmd.AddCommand(newPerfBenchCmd(app), newPerfCompareCmd(app), newPerfTracesCmd(app))
	return cmd
}

// perfFinish prints the answer and turns it into an exit code.
func perfFinish(app *App, f perfFlags, all []perf.Series, a perfAnswer) error {
	a.Limit = f.limit / 100
	a.Comparisons = perf.CompareAll(all, perf.Options{Limit: a.Limit})
	for _, c := range a.Comparisons {
		switch c.Result {
		case perf.Slower:
			a.Slower++
		case perf.CannotTell:
			a.CannotTell++
		}
	}
	if err := app.Print(a, func(w io.Writer) { printPerf(w, a) }); err != nil {
		return err
	}
	switch {
	case a.Slower > 0:
		return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d of %d became slower", a.Slower, len(a.Comparisons))}
	case f.strict && a.CannotTell > 0:
		return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("%d of %d could not be settled", a.CannotTell, len(a.Comparisons))}
	}
	return nil
}

func printPerf(w io.Writer, a perfAnswer) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RESULT\tWHAT\tBEFORE\tAFTER\tCHANGE")
	for _, c := range a.Comparisons {
		change := "-"
		if c.Before.Median > 0 && c.After.Count > 0 {
			change = fmt.Sprintf("%+.1f%%", 100*c.Change)
			if c.Low == 0 && c.High == 0 {
				change = "-"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Result, perfClip(c.Name, 60), perfSide(c.Before, c.Unit), perfSide(c.After, c.Unit), change)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
	for _, c := range a.Comparisons {
		if c.Result == perf.Slower || c.Result == perf.CannotTell || len(a.Comparisons) == 1 {
			fmt.Fprintf(w, "%s: %s.\n", perfClip(c.Name, 60), strings.TrimSuffix(c.Reason, "."))
		}
	}
	if n := len(a.OnlyBefore) + len(a.OnlyAfter); n > 0 {
		fmt.Fprintf(w, "Not compared, because they are on one side only: %s\n", strings.Join(append(a.OnlyBefore, a.OnlyAfter...), ", "))
	}
	switch {
	case a.Slower > 0:
		fmt.Fprintf(w, "\n%d became slower by %g%% or more.\n", a.Slower, 100*a.Limit)
	case a.CannotTell == len(a.Comparisons):
		fmt.Fprintln(w, "\nThe measurements do not settle whether anything became slower.")
	default:
		fmt.Fprintf(w, "\nNo slowdown of %g%% or more was found.\n", 100*a.Limit)
	}
}

func perfClip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}

func perfSide(s perf.Summary, unit string) string {
	if s.Count == 0 {
		return "none"
	}
	return fmt.Sprintf("%.4g%s (%d)", s.Median, map[bool]string{true: " " + unit}[unit != ""], s.Count)
}

func newPerfBenchCmd(app *App) *cobra.Command {
	var f perfFlags
	var base, command, setup, before, after string
	var runs, warmup int
	cmd := &cobra.Command{
		Use:   "bench",
		Short: "Time a command before and after your change",
		Long: `Run a command from an older version of your code and from the current folder,
in turns, and compare the times. The older version is checked out into a
temporary folder that is removed afterwards. Your folder is not changed.

--setup runs once in both folders first, for example to install or build. Give
--before and --after to compare two commands in the current folder.`,
		Example: `  kestiro perf bench --base main --setup "npm ci" --command "npm run build"
  kestiro perf bench --base HEAD~1 --command "go run ./cmd/import testdata/big.csv" --runs 30
  kestiro perf bench --before "./app-1.4 --self-test" --after "./app-1.5 --self-test"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := f.check(); err != nil {
				return err
			}
			if runs < 8 || runs > 1000 || warmup < 0 || warmup > 100 {
				return core.Usage("--runs must be between 8 and 1000, --warmup between 0 and 100")
			}
			two := before != "" && after != ""
			if two == (base != "" && command != "") || two && (base != "" || command != "" || setup != "") {
				return core.Usage("give --base and --command, or --before and --after")
			}
			here := app.Project()
			old := here
			if two {
				command = after
			} else {
				before = command
				dir, remove, err := perfCheckout(ctx, here, base)
				if err != nil {
					return err
				}
				defer remove()
				old = dir
			}
			if setup != "" {
				for _, d := range []string{old, here} {
					c := infraShell(ctx, setup)
					c.Dir = d
					if out, err := c.CombinedOutput(); err != nil {
						return fmt.Errorf("the setup command failed: %w: %s", err, infraTail(string(out), 500))
					}
				}
			}
			run := func(line, dir string) func(context.Context) *exec.Cmd {
				return func(ctx context.Context) *exec.Cmd {
					c := infraShell(ctx, line)
					c.Dir = dir
					return c
				}
			}
			app.Infof("Running each side %d times, in turns...", runs)
			b, a, err := perf.Bench{Before: run(before, old), After: run(command, here), Runs: runs, Warmup: warmup}.Run(ctx)
			if err != nil {
				return err
			}
			return perfFinish(app, f, []perf.Series{{Name: command, Unit: "ms", Before: b, After: a}}, perfAnswer{})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&base, "base", "", "version to compare with: a branch, tag or commit")
	fl.StringVar(&command, "command", "", "command to time")
	fl.StringVar(&setup, "setup", "", "command to run once in both folders first")
	fl.StringVar(&before, "before", "", "command for the old side")
	fl.StringVar(&after, "after", "", "command for the new side")
	fl.IntVar(&runs, "runs", 20, "how often to run each side")
	fl.IntVar(&warmup, "warmup", 1, "runs that do not count, first")
	f.add(cmd)
	return cmd
}

// perfCheckout puts another version of the code into a temporary folder.
func perfCheckout(ctx context.Context, repo, ref string) (dir string, remove func(), err error) {
	if strings.HasPrefix(ref, "-") {
		return "", nil, core.Usage("%q is not a version", ref)
	}
	git := func(ctx context.Context, args ...string) (string, error) {
		c := exec.CommandContext(ctx, "git", append([]string{"-C", repo, "-c", "core.hooksPath=" + os.DevNull}, args...)...)
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	commit, err := git(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", nil, core.Usage("there is no version %q in %s", ref, repo)
	}
	tmp, err := os.MkdirTemp("", "kestiro-perf-")
	if err != nil {
		return "", nil, err
	}
	top := filepath.Join(tmp, "before")
	if out, err := git(ctx, "worktree", "add", "--detach", top, commit); err != nil {
		_ = os.RemoveAll(tmp)
		return "", nil, fmt.Errorf("check out %s: %s", ref, infraTail(out, 300))
	}
	remove = func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, _ = git(ctx, "worktree", "remove", "--force", top)
		_ = os.RemoveAll(tmp)
	}
	// The project can be a folder inside the repository.
	inside, err := git(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		remove()
		return "", nil, err
	}
	dir = filepath.Join(top, filepath.FromSlash(inside))
	if _, err := os.Stat(dir); err != nil {
		remove()
		return "", nil, core.Usage("the version %q does not have the folder %s", ref, inside)
	}
	return dir, remove, nil
}

func newPerfCompareCmd(app *App) *cobra.Command {
	var f perfFlags
	cmd := &cobra.Command{
		Use:   "compare <before> <after>",
		Short: "Compare two files with benchmark results",
		Long: `Compare the results of a benchmark program from before and after a change.
Kestiro reads:

  go test -bench . -count 10
  hyperfine --export-json
  pytest --benchmark-json (with --benchmark-save-data)
  Google Benchmark --benchmark_format=json --benchmark_repetitions=10
  JMH -rf json
  plain numbers, one on each line (a higher number is slower)

Both files need at least 8 measurements of each benchmark, taken on the same
machine. Two machines, or a busy one, differ more than most changes do.`,
		Example: `  go test -bench . -count 10 ./... > after.txt
  kestiro perf compare before.txt after.txt`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := f.check(); err != nil {
				return err
			}
			var r [2]perf.Results
			for i, p := range args {
				b, err := os.ReadFile(p)
				if err != nil {
					return core.Usage("%v", err)
				}
				if r[i], err = perf.ReadResults(b); err != nil {
					return core.Usage("%s: %v", p, err)
				}
			}
			if r[0].Unit != r[1].Unit {
				return core.Usage("the two files do not use the same unit (%q and %q)", r[0].Unit, r[1].Unit)
			}
			all, before, after := perf.Pair(r[0], r[1])
			if len(all) == 0 {
				return core.Usage("the two files have no benchmark in common")
			}
			return perfFinish(app, f, all, perfAnswer{OnlyBefore: before, OnlyAfter: after})
		},
	}
	f.add(cmd)
	return cmd
}

func newPerfTracesCmd(app *App) *cobra.Command {
	var f perfFlags
	var service, changed, before, after, headerEnv string
	var window, skip time.Duration
	var most int
	cmd := &cobra.Command{
		Use:   "traces <file or address>...",
		Short: "Find operations that became slower in traces of a running service",
		Long: `Compare how long the operations of a service take before and after a release.
Give files with traces as OpenTelemetry (OTLP), Jaeger or Zipkin JSON, or the
address of a Jaeger or Zipkin server.

Say when the change went live with --changed-at, or compare two versions with
--before-version and --after-version (the service.version of the traces).

Requests that failed are left out. An operation counts once for each request.
An operation whose times also moved before the change is reported only when it
moved more than that. For a server that needs a login, put the header in an
environment variable, for example "Authorization: Bearer ...", and name the
variable with --header-env.`,
		Example: `  kestiro perf traces traces.json --changed-at "2026-12-01 14:30"
  kestiro perf traces https://jaeger.example.com --service shop --changed-at 2026-12-01T14:30:00Z --window 6h
  kestiro perf traces traces.json --before-version 1.4.0 --after-version 1.5.0`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := f.check(); err != nil {
				return err
			}
			sp := perf.Split{BeforeVersion: before, AfterVersion: after, Skip: skip, Service: service}
			byVersion := before != "" && after != ""
			if byVersion == (changed != "") || !byVersion && (before != "" || after != "") {
				return core.Usage("give --changed-at, or --before-version and --after-version")
			}
			now := time.Now()
			from, to := now.Add(-window), now
			if !byVersion {
				var err error
				if sp.At, err = incParseTime(changed); err != nil {
					return err
				}
				from, to = sp.At.Add(-window), sp.At.Add(window)
				if to.After(now) {
					to = now
				}
			}
			var spans []perf.Span
			for _, a := range args {
				var got []perf.Span
				var err error
				if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
					if app.Offline {
						return core.Refused("--offline does not allow reading traces from a server")
					}
					if service == "" {
						return core.Usage("name the service with --service")
					}
					q := perf.Fetch{URL: a, Service: service, Limit: most}
					if headerEnv != "" {
						if q.Header = os.Getenv(headerEnv); !strings.Contains(q.Header, ":") {
							return core.Usage("the environment variable %s must hold a header, as \"Name: value\"", headerEnv)
						}
					}
					app.Infof("Reading traces from %s to %s...", from.Local().Format("2 Jan 15:04"), to.Local().Format("2 Jan 15:04"))
					got, err = q.Spans(ctx, from, to)
				} else {
					var b []byte
					if b, err = os.ReadFile(a); err == nil {
						got, err = perf.ReadSpans(b)
					}
				}
				if err != nil {
					var pe *os.PathError
					if errors.As(err, &pe) {
						return core.Usage("%v", err)
					}
					return fmt.Errorf("%s: %w", a, err)
				}
				spans = append(spans, got...)
			}
			var all []perf.Series
			var a perfAnswer
			for _, s := range perf.OperationSeries(spans, sp) {
				switch {
				case len(s.Before) == 0:
					a.OnlyAfter = append(a.OnlyAfter, s.Name)
				case len(s.After) == 0:
					a.OnlyBefore = append(a.OnlyBefore, s.Name)
				default:
					all = append(all, s)
				}
			}
			if len(all) == 0 {
				return core.Usage("no operation has traces from before and after the change (%d spans read)", len(spans))
			}
			return perfFinish(app, f, all, a)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&service, "service", "", "only this service (needed for a server)")
	fl.StringVar(&changed, "changed-at", "", "when the change went live")
	fl.StringVar(&before, "before-version", "", "service.version before the change")
	fl.StringVar(&after, "after-version", "", "service.version after the change")
	fl.DurationVar(&window, "window", 24*time.Hour, "how much time to read on each side of the change, from a server")
	fl.DurationVar(&skip, "skip", 2*time.Minute, "time after the change that does not count, while the service warms up")
	fl.IntVar(&most, "max-traces", 200, "most traces to ask a server for in one request (there are 10)")
	fl.StringVar(&headerEnv, "header-env", "", "environment variable with a header for the server")
	f.add(cmd)
	return cmd
}
