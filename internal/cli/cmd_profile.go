// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/profile"
)

// newProfileCmd builds `kestiro profile` (CMP-003).
func newProfileCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Named sets of scan settings, shared with your team",
		Long: `A profile says which checks run, in which order and depth, for how much money, which folders are left
out and what the model review should look at. Kestiro has a few; your own are files in .kestiro/profiles
in the repository, so your team, CI and the console use the same ones and get the same plan.

Use one with kestiro scan --profile <name>. With --diff, the profile is read as it stands before the
change, so a change cannot alter how it is scanned.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return profileList(cmd.Context(), app) },
	}
	list := &cobra.Command{Use: "list", Short: "List the profiles of this project", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return profileList(cmd.Context(), app) }}
	show := &cobra.Command{Use: "show <name>", Short: "Show what a scan with a profile does", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := loadProfile(cmd.Context(), app.Project(), args[0], "")
			if err != nil {
				return err
			}
			pl := p.Plan()
			return app.Print(pl, func(w io.Writer) { printProfilePlan(w, p, pl) })
		}}
	var np profile.Profile
	var from string
	var budget float64
	var force bool
	add := &cobra.Command{Use: "new <name>", Short: "Write a profile file into the repository", Args: cobra.ExactArgs(1),
		Example: `  kestiro profile new nightly --from deep --budget-usd 30
  kestiro profile new payments --checks code,secrets,deps --instructions "Look at refunds and webhooks first"`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.ToLower(args[0])
			if ps, _, err := profile.List(ctx, app.Project()); err != nil {
				return err
			} else if !force {
				for _, p := range ps {
					if p.Name == name && p.Source == "project" {
						return core.Usage("%s exists already; pass --force to write it again", p.File)
					}
				}
			}
			base, err := loadProfile(ctx, app.Project(), from, "")
			if err != nil {
				return err
			}
			p := *base
			p.Name = name
			fl := cmd.Flags()
			if fl.Changed("checks") {
				p.Checks = np.Checks
			}
			if fl.Changed("depth") {
				p.Depth = np.Depth
			}
			if fl.Changed("budget-usd") {
				p.BudgetUSD = &budget
			}
			if fl.Changed("exclude") {
				p.Exclude = np.Exclude
			}
			if fl.Changed("instructions") {
				p.Instructions = np.Instructions
			}
			p.Description = np.Description
			saved, err := profile.Save(app.Project(), p)
			if err != nil {
				return err
			}
			return app.Print(saved, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote %s. Commit it so your team and CI use it too.\nScan with it: kestiro scan --profile %s\n", saved.File, saved.Name)
			})
		}}
	fl := add.Flags()
	fl.StringVar(&from, "from", "standard", "start from this profile")
	fl.StringVar(&np.Description, "description", "", "what the profile is for")
	fl.StringSliceVar(&np.Checks, "checks", nil, "the checks to run, in order: code, secrets, deps, config, ci, ai, mcp, frontend, cms")
	fl.StringVar(&np.Depth, "depth", "", "quick (no model), standard or deep (also the Git history and a longer review)")
	fl.Float64Var(&budget, "budget-usd", 0, "most a scan may spend on models")
	fl.StringSliceVar(&np.Exclude, "exclude", nil, "paths to leave out, such as docs/**")
	fl.StringVar(&np.Instructions, "instructions", "", "what the model review should look at first")
	fl.BoolVar(&force, "force", false, "replace a profile of the same name")
	cmd.AddCommand(list, show, add)
	return cmd
}

func loadProfile(ctx context.Context, root, name, base string) (*profile.Profile, error) {
	p, err := profile.Load(ctx, root, name, base)
	if errors.Is(err, profile.ErrNotFound) {
		return nil, core.Usage("there is no profile %q; see kestiro profile list", name)
	}
	return p, err
}

func profileList(ctx context.Context, app *App) error {
	ps, notes, err := profile.List(ctx, app.Project())
	if err != nil {
		return err
	}
	out := struct {
		Profiles []profile.Profile `json:"profiles"`
		Notes    []string          `json:"notes,omitempty"`
	}{ps, notes}
	return app.Print(out, func(w io.Writer) {
		for _, p := range ps {
			from := "built in"
			if p.File != "" {
				from = p.File
			}
			fmt.Fprintf(w, "%-16s %-9s %s\n%-16s %-9s %s\n", p.Name, p.Depth, from, "", "", p.Description)
		}
		for _, n := range notes {
			fmt.Fprintln(w, "Not usable: "+n)
		}
		fmt.Fprintln(w, "\nScan with one: kestiro scan --profile <name>")
	})
}

func printProfilePlan(w io.Writer, p *profile.Profile, pl profile.Plan) {
	fmt.Fprintln(w, pl.Text())
	if p.Description != "" {
		fmt.Fprintln(w, p.Description)
	}
	for i, s := range pl.Steps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, s.Name)
	}
	if pl.ModelReview {
		fmt.Fprintf(w, "The model review reads up to %d files.\n", pl.ReviewFiles)
	}
	if pl.Prove {
		fmt.Fprintln(w, "The serious findings are then reproduced.")
	}
	if pl.BudgetUSD != nil {
		fmt.Fprintf(w, "Budget: %.2f USD\n", *pl.BudgetUSD)
	}
	if pl.Instructions != "" {
		fmt.Fprintf(w, "For the model review: %s\n", pl.Instructions)
	}
}

// useProfile applies a profile to a scan. Whatever the person set by hand
// stays: the profile only fills in the other flags.
func (run *scanRun) useProfile(ctx context.Context, cmd *cobra.Command) (*profile.Plan, error) {
	p, err := loadProfile(ctx, run.Root, run.Profile, run.Diff)
	if err != nil {
		return nil, err
	}
	pl := p.Plan()
	run.fromPlan(pl)
	set := func(name, value string) {
		if f := cmd.Flags().Lookup(name); f != nil && !f.Changed {
			_ = cmd.Flags().Set(name, value)
		}
	}
	var checks []string
	for _, s := range pl.Steps {
		checks = append(checks, s.Check)
	}
	if f := cmd.Flags().Lookup("review-max-files"); f != nil && f.Changed {
		n, _ := strconv.Atoi(f.Value.String())
		run.MaxFiles = n
	}
	set("only", strings.Join(checks, ","))
	set("no-review", strconv.FormatBool(!pl.ModelReview))
	if f := cmd.Flags().Lookup("verify"); f != nil && !f.Changed && !pl.Prove {
		_ = cmd.Flags().Set("verify", "false")
	}
	if pl.BudgetUSD != nil {
		set("budget", strconv.FormatFloat(*pl.BudgetUSD, 'f', -1, 64))
	}
	return &pl, nil
}

// fromPlan takes over what a profile says about the scan itself.
func (run *scanRun) fromPlan(pl profile.Plan) {
	run.plan = &pl
	run.Kinds = pl.Kinds()
	run.Review = pl.ModelReview
	if pl.ReviewFiles > 0 {
		run.MaxFiles = pl.ReviewFiles
	}
	if pl.HistoryCommits > 0 && !run.History {
		run.History, run.HistoryDepth = true, pl.HistoryCommits
	}
}

// withProfile adds what a profile leaves out and asks for.
func (run *scanRun) withProfile(scope *scan.Scope, background string) (*scan.Scope, string) {
	if run.plan == nil {
		return scope, background
	}
	if len(run.plan.Exclude) > 0 {
		s := scan.Scope{}
		if scope != nil {
			s = *scope
		}
		s.Paths = append(append([]string(nil), s.Paths...), run.plan.Exclude...)
		scope = &s
	}
	if run.plan.Instructions != "" {
		background = strings.TrimSpace(background + "\n\nWhat this team asks the review to look at first:\n" + run.plan.Instructions)
	}
	return scope, background
}
