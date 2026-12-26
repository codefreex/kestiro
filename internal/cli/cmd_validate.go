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
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/validation"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/validate"
)

// validateOpen connects the protection tests to this installation.
func validateOpen(ctx context.Context, app *App) (*validate.Engine, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	kill, err := grdKill(ctx, app)
	if err != nil {
		return nil, err
	}
	fnd, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	paths, err := grdPaths()
	if err != nil {
		return nil, err
	}
	teller := alertTeller(app, db)
	return validation.New(validation.Setup{DB: db, Home: home, Actor: fndActor(), Version: core.Version, Kill: kill, Findings: fnd, Guard: paths, Signer: ptSigner,
		Tell: validation.ToPeople(func(ctx context.Context, key string, e notify.Event) (int, error) {
			e.Link = teller.Hub.Page(ctx, e.Link)
			return teller.Tell(context.WithoutCancel(ctx), key, e)
		})})
}

func validateErr(err error) error {
	if errors.Is(err, validate.ErrNotFound) {
		return core.Usage("%v", err)
	}
	return err
}

// newCoverageTestCmd builds `kestiro coverage test` (EID-007).
func newCoverageTestCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "test",
		Short: "Test that your protection notices and stops attacks",
		Long: `Each protection test is one small harmless action that a layer should notice or
stop, for example a web request with attack text, an invented key in outgoing
text, or a request for a package that is known to be bad. The tests contain no
harmful code, change no data, and clean up after themselves. They run only
against this computer and against websites that you registered and verified.

First make a plan. It lists every test, what it does and what it touches, and
sends nothing. Then run the plan. Stop agents ends a run at once. A test that
does not go as it should becomes a finding; the finding closes when the same
test passes again.`,
		Example: `  kestiro coverage test list
  kestiro coverage test plan --web https://staging.example.com
  kestiro coverage test run plan_1a2b3c
  kestiro coverage test schedule add plan_1a2b3c --every 24h --name "Every night"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newValidateListCmd(app), newValidatePlanCmd(app), newValidateRunCmd(app), newValidateResultsCmd(app), newValidateShowCmd(app),
		newValidateScheduleCmd(app), newValidateToolsCmd(app))
	return cmd
}

func newValidateListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the protection tests and what each one does",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return app.Print(map[string]any{"tests": validate.Tests}, func(w io.Writer) {
				for _, t := range validate.Tests {
					fmt.Fprintf(w, "%s  (%s)\n    %s\n    Touches: %s\n    Clean-up: %s\n", t.ID, t.Title, t.Does, t.Touches, t.CleanUp)
					var ms []string
					for _, q := range t.Techniques {
						ms = append(ms, q.ID+" "+q.Name)
					}
					if len(ms) > 0 {
						fmt.Fprintf(w, "    Stands for: %s\n", strings.Join(ms, ", "))
					}
				}
			})
		},
	}
}

func newValidatePlanCmd(app *App) *cobra.Command {
	var o validate.Options
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Make a plan: what each test would do here. Nothing is sent",
		Example: `  kestiro coverage test plan
  kestiro coverage test plan --web https://staging.example.com --tests web-sql,web-script
  kestiro coverage test plan --destination http://127.0.0.1:9000 --tool "Falco"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			p, err := e.Plan(cmd.Context(), o)
			if err != nil {
				return validateErr(err)
			}
			return app.Print(p, func(w io.Writer) {
				fmt.Fprintf(w, "Plan %s: %d of %d tests will run.\n\n", p.ID, p.WillRun(), len(p.Steps))
				for _, s := range p.Steps {
					if !s.Will {
						continue
					}
					fmt.Fprintf(w, "%s  on %s\n    %s\n    %s\n", s.Title, s.Target, s.Does, s.ExpectText)
				}
				first := true
				for _, s := range p.Steps {
					if s.Will {
						continue
					}
					if first {
						fmt.Fprintln(w, "\nWill not run:")
						first = false
					}
					fmt.Fprintf(w, "  %s: %s\n", s.Title, s.WhyNot)
				}
				for _, n := range p.Notes {
					fmt.Fprintf(w, "\n%s", n)
				}
				fmt.Fprintf(w, "\nRun it within 30 minutes with: kestiro coverage test run %s\n", p.ID)
			})
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&o.Tests, "tests", nil, "only these tests (see kestiro coverage test list)")
	f.StringVar(&o.Web, "web", "", "address of your website or app, registered and verified")
	f.StringVar(&o.WebArea, "web-layer", "", "layer that should act on web requests: edge (default) or app")
	f.BoolVar(&o.Production, "production", false, "allow a website that is marked as production")
	f.StringVar(&o.Destination, "destination", "", "your own address that the server should not be able to reach")
	f.StringSliceVar(&o.Controls, "tool", nil, "your other security tools that should notice a test (see kestiro coverage test tools)")
	return cmd
}

func newValidateRunCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "run <plan>",
		Short: "Run a plan",
		Long: `Runs the tests of a plan once, checks what noticed each one, cleans up and signs
the result. Ends with exit code 1 when a test did not go as it should.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			e.OnResult = func(r validate.Result) { app.Infof("%s: %s", r.Title, r.Label) }
			r, err := e.Run(cmd.Context(), a[0])
			if err != nil {
				return validateErr(err)
			}
			return validatePrintRun(app, e, r)
		},
	}
}

func validatePrintRun(app *App, e *validate.Engine, r *validate.Run) error {
	found := false
	if err := app.Print(r, func(w io.Writer) {
		fmt.Fprintf(w, "%s  %s: %d good, %d not as they should be, %d not run\n", r.ID, r.StartedAt.Local().Format("2 January 2006 15:04"), r.Good, r.Bad, r.NotRun)
		if r.Note != "" {
			fmt.Fprintln(w, r.Note)
		}
		for _, x := range r.Results {
			fmt.Fprintf(w, "\n%s: %s\n    %s\n", x.Title, x.Label, x.Why)
			if x.Fix != "" {
				fmt.Fprintf(w, "    What to do: %s\n", x.Fix)
			}
			if x.Finding != "" {
				fmt.Fprintf(w, "    Finding: %s\n", x.Finding)
				found = true
			}
			if x.Left != "" {
				fmt.Fprintf(w, "    Left behind: %s\n", x.Left)
			}
		}
		if r.SignedRef != "" {
			fmt.Fprintf(w, "\nSigned result: %s\n", r.SignedRef)
		}
		if found {
			fmt.Fprintf(w, "See the findings with: kestiro findings list --project \"%s\"\n", e.FindingsDir())
		}
	}); err != nil {
		return err
	}
	switch {
	case r.State == validate.RunEnded || r.State == validate.RunBroken:
		return &core.ExitError{Code: core.ExitPartial, Err: errors.New("the run did not finish")}
	case r.Bad > 0:
		return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%s did not go as it should", fndCount(r.Bad, "test"))}
	}
	return nil
}

func newValidateResultsCmd(app *App) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "results",
		Short: "List earlier runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			rs, err := e.Runs(cmd.Context(), limit)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"runs": append([]validate.Run{}, rs...)}, func(w io.Writer) {
				if len(rs) == 0 {
					fmt.Fprintln(w, "No protection tests have run yet. Start with: kestiro coverage test plan")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "RUN\tSTARTED\tGOOD\tNOT GOOD\tNOT RUN\tSTATE")
				for _, r := range rs {
					fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\n", r.ID, r.StartedAt.Local().Format("2006-01-02 15:04"), r.Good, r.Bad, r.NotRun, r.State)
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "how many runs")
	return cmd
}

func newValidateShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <run>",
		Short: "Show one run",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			r, err := e.RunByID(cmd.Context(), a[0])
			if err != nil {
				return validateErr(err)
			}
			return validatePrintRun(app, e, r)
		},
	}
}

func newValidateScheduleCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Run protection tests again and again",
		Long: `A schedule repeats the tests of a plan. It runs while the console, or another
Kestiro program that stays open, is running; or let your own scheduler call
kestiro coverage test schedule run. When a layer that worked before is switched
off or no longer running, its tests become findings. The same goes for a layer
that never ran here, if you named its tests with --tests when you made the plan.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			ss, err := e.Schedules(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"schedules": append([]validate.Schedule{}, ss...)}, func(w io.Writer) {
				if len(ss) == 0 {
					fmt.Fprintln(w, "No schedules yet. Make a plan, then: kestiro coverage test schedule add <plan>")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "SCHEDULE\tNAME\tEVERY\tNEXT\tLAST RUN\tNOTE")
				for _, s := range ss {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Name, everyText(s.EveryS), s.NextAt.Local().Format("2006-01-02 15:04"), s.LastRun, s.LastNote)
				}
				tw.Flush()
			})
		},
	}
	var name string
	var every time.Duration
	add := &cobra.Command{
		Use:     "add <plan>",
		Short:   "Repeat the tests of a plan",
		Example: `  kestiro coverage test schedule add plan_1a2b3c --every 24h --name "Every night"`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			s, err := e.AddSchedule(cmd.Context(), name, a[0], every)
			if err != nil {
				return validateErr(err)
			}
			return app.Print(s, func(w io.Writer) {
				fmt.Fprintf(w, "%s: runs every %s. Remove it with: kestiro coverage test schedule remove %s\n", s.Name, everyText(s.EveryS), s.ID)
			})
		},
	}
	add.Flags().StringVar(&name, "name", "", "name of the schedule")
	add.Flags().DurationVar(&every, "every", 24*time.Hour, "time between runs, from 15m to 31 days")
	remove := &cobra.Command{
		Use:   "remove <schedule>",
		Short: "Remove a schedule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := e.RemoveSchedule(cmd.Context(), a[0]); err != nil {
				return validateErr(err)
			}
			return app.Print(map[string]any{"removed": a[0]}, func(w io.Writer) { fmt.Fprintln(w, "Removed.") })
		},
	}
	run := &cobra.Command{
		Use:   "run",
		Short: "Run every schedule that is due now, once",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			rs, err := e.RunDue(cmd.Context())
			if err != nil {
				return err
			}
			bad := 0
			for _, r := range rs {
				bad += r.Bad
			}
			if err := app.Print(map[string]any{"runs": append([]*validate.Run{}, rs...)}, func(w io.Writer) {
				if len(rs) == 0 {
					fmt.Fprintln(w, "Nothing is due.")
				}
				for _, r := range rs {
					fmt.Fprintf(w, "%s: %d good, %d not as they should be, %d not run\n", r.ID, r.Good, r.Bad, r.NotRun)
					for _, x := range r.Results {
						if x.Finding != "" {
							fmt.Fprintf(w, "  %s  %s: %s\n", x.Finding, x.Title, x.Label)
						}
					}
				}
				if bad > 0 {
					fmt.Fprintf(w, "See the findings with: kestiro findings list --project \"%s\"\n", e.FindingsDir())
				}
			}); err != nil {
				return err
			}
			if bad > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%s did not go as it should", fndCount(bad, "test"))}
			}
			return nil
		},
	}
	cmd.AddCommand(add, remove, run)
	return cmd
}

func newValidateToolsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Your other security tools that should notice a test",
		Long: `Kestiro can check that another tool of yours, for example Falco, osquery or an
endpoint sensor, notices the tests on this computer. Name the log file it writes.
Kestiro only reads what is added to the file during a test and looks for the
marker of that test.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			cs, err := e.Controls(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"tools": append([]validate.Control{}, cs...)}, func(w io.Writer) {
				if len(cs) == 0 {
					fmt.Fprintln(w, "No other tools yet. Add one with: kestiro coverage test tools add <name> --log <file>")
				}
				for _, c := range cs {
					fmt.Fprintf(w, "%s  %s  %s\n", c.ID, c.Name, c.LogPath)
				}
			})
		},
	}
	var c validate.Control
	add := &cobra.Command{
		Use:     "add <name>",
		Short:   "Add a tool by the log file it writes",
		Example: `  kestiro coverage test tools add "Falco" --log /var/log/falco.json`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			c.Name = a[0]
			got, err := e.AddControl(cmd.Context(), c)
			if err != nil {
				return validateErr(err)
			}
			return app.Print(got, func(w io.Writer) {
				fmt.Fprintf(w, "%s is added. Use it with: kestiro coverage test plan --tool %q\n", got.Name, got.Name)
			})
		},
	}
	add.Flags().StringVar(&c.LogPath, "log", "", "log file the tool writes")
	add.Flags().StringSliceVar(&c.StoppedWords, "stopped-word", nil, "word in a log line that says the tool stopped the action")
	add.Flags().StringSliceVar(&c.Tests, "tests", nil, "tests the tool should notice (default: the tests on this computer)")
	remove := &cobra.Command{
		Use:   "remove <tool>",
		Short: "Remove a tool from the list",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := e.RemoveControl(cmd.Context(), a[0]); err != nil {
				return validateErr(err)
			}
			return app.Print(map[string]any{"removed": a[0]}, func(w io.Writer) { fmt.Fprintln(w, "Removed.") })
		},
	}
	cmd.AddCommand(add, remove)
	return cmd
}

// ---------------------------------------------------------------------------
// wrong alarms (IRD-006)

// everyText writes a time between runs: "day", "6 hours", "15 minutes".
func everyText(seconds int64) string {
	for _, u := range []struct {
		n    int64
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		switch {
		case seconds == u.n:
			return u.name
		case seconds > u.n && seconds%u.n == 0:
			return fmt.Sprintf("%d %ss", seconds/u.n, u.name)
		}
	}
	return fmt.Sprintf("%d seconds", seconds)
}

// newWrongAlarmCmd builds `kestiro runtime wrong-alarms`.
func newWrongAlarmCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "wrong-alarms",
		Short: "Mark wrong alarms, and see when a layer returns to record only",
		Long: `When a protection layer stops ordinary use too often, Kestiro sets it back to
Monitor (record only) by itself and tells you. Each layer has a limit: a number
of wrong alarms, or a share of what it stopped.

Only two things count as a wrong alarm: a record that a person marked, and an
ordinary-use test of Kestiro that was stopped. Many blocks alone never count, so
an attacker cannot switch protection off by causing them.`,
		Example: `  kestiro runtime wrong-alarms
  kestiro runtime wrong-alarms mark evt_1a2b3c --note "Our own search page"
  kestiro runtime wrong-alarms limit edge --count 10 --hours 48`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			ss, err := e.Limits(cmd.Context())
			if err != nil {
				return err
			}
			as, err := e.Alarms(cmd.Context(), 20)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"layers": append([]validate.Standing{}, ss...), "wrong_alarms": append([]validate.Alarm{}, as...)}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "LAYER\tMODE\tWRONG\tSTOPPED\tRETURNS TO MONITOR AT")
				for _, s := range ss {
					at := "never (switched off)"
					if s.On {
						at = fmt.Sprintf("%d in %d hours, or %g percent of at least %d", s.Count, s.Hours, s.Percent, s.AtLeast)
					}
					fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", s.Name, s.ModeLabel, s.Wrong, s.Stopped, at)
				}
				tw.Flush()
				for _, s := range ss {
					if s.Revert != nil {
						fmt.Fprintf(w, "\n%s was set to %s on %s: %s\n", s.Name, s.Revert.To.Label(), s.Revert.At.Local().Format("2 January 2006 15:04"), s.Revert.Reason)
						if s.Revert.Note != "" {
							fmt.Fprintln(w, s.Revert.Note)
						}
					}
				}
			})
		},
	}
	var note string
	mark := &cobra.Command{
		Use:   "mark <record>",
		Short: "Mark a record as a wrong alarm",
		Long: `The record is the id of a runtime event (evt_...), a session and a number of a
guard record (ses_.../12), or a package that was refused (npm:name@version).

A person has to confirm in a terminal, because enough marks set a layer back to
record only. In the console the same is a button on each event.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			if err := aPersonSays(app, fmt.Sprintf("Was %s a wrong alarm?", a[0])); err != nil {
				return err
			}
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			l, r, err := e.MarkWrong(cmd.Context(), a[0], note)
			if err != nil {
				return validateErr(err)
			}
			info, _ := l.Info()
			return app.Print(map[string]any{"layer": l, "revert": r}, func(w io.Writer) {
				fmt.Fprintf(w, "Counted as a wrong alarm of: %s.\n", info.Name)
				if r != nil {
					fmt.Fprintf(w, "The limit is reached: %s. The layer only records now.\n", r.Reason)
					if r.Note != "" {
						fmt.Fprintln(w, r.Note)
					}
				}
			})
		},
	}
	mark.Flags().StringVar(&note, "note", "", "what was really going on")
	unmark := &cobra.Command{
		Use:   "unmark <record>",
		Short: "Take a mark back",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := e.UnmarkWrong(cmd.Context(), a[0]); err != nil {
				return validateErr(err)
			}
			return app.Print(map[string]any{"unmarked": a[0]}, func(w io.Writer) { fmt.Fprintln(w, "The mark is taken back.") })
		},
	}
	var lim validate.Limit
	var off bool
	limit := &cobra.Command{
		Use:   "limit <layer>",
		Short: "Set how many wrong alarms a layer may have",
		Long:  "Layers: edge, app, host, agents, packages. Options you leave out keep their value.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			if err := aPersonSays(app, "Change the limit?"); err != nil {
				return err
			}
			e, err := validateOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			ss, err := e.Limits(cmd.Context())
			if err != nil {
				return err
			}
			id := shield.Layer(strings.ToLower(a[0]))
			for _, s := range ss {
				if s.Layer != id {
					continue
				}
				now := s.Limit
				f := cmd.Flags()
				if f.Changed("count") {
					now.Count = lim.Count
				}
				if f.Changed("percent") {
					now.Percent = lim.Percent
				}
				if f.Changed("at-least") {
					now.AtLeast = lim.AtLeast
				}
				if f.Changed("hours") {
					now.Hours = lim.Hours
				}
				if f.Changed("off") {
					now.On = !off
				}
				if err := e.SetLimit(cmd.Context(), now); err != nil {
					return err
				}
				return app.Print(now, func(w io.Writer) { fmt.Fprintln(w, "Saved.") })
			}
			return core.Usage("there is no layer %q (use edge, app, host, agents or packages)", a[0])
		},
	}
	f := limit.Flags()
	f.IntVar(&lim.Count, "count", 0, "wrong alarms in the time window")
	f.Float64Var(&lim.Percent, "percent", 0, "or this share of everything the layer stopped")
	f.IntVar(&lim.AtLeast, "at-least", 0, "use the share only when at least this many were stopped")
	f.IntVar(&lim.Hours, "hours", 0, "time window")
	f.BoolVar(&off, "off", false, "never set this layer back by itself")
	cmd.AddCommand(mark, unmark, limit)
	return cmd
}

// aPersonSays asks at the terminal. There is no option to skip it: marks
// can lower protection, so a program must not be able to give them.
func aPersonSays(app *App, question string) error {
	if !grdInteractive() {
		return core.Refused("a person has to answer this in a terminal, or in the console (kestiro ui)")
	}
	fmt.Fprintf(app.Err, "%s [y/N] ", question)
	line, err := bufio.NewReader(validateIn).ReadString('\n')
	if err != nil && line == "" {
		return core.Refused("not confirmed")
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return nil
	}
	return core.Refused("not confirmed")
}

// validateIn is where the answer comes from (tests replace it).
var validateIn io.Reader = os.Stdin
