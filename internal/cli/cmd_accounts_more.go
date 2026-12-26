// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/ti"
	"github.com/codefreex/kestiro/pkg/verify"
)

type acctFixed struct {
	ID      string          `json:"id"`
	Account string          `json:"account"`
	Fix     string          `json:"fix"`
	Branch  string          `json:"branch"`
	Summary string          `json:"summary"`
	Files   []string        `json:"files"`
	Checks  []fix.FileCheck `json:"checks"`
	Notes   []string        `json:"notes"`
	Pull    *deliver.Pull   `json:"pull_request"`
}

func newAccountsFixCmd(app *App) *cobra.Command {
	var pull, ready bool
	var isolation string
	cmd := &cobra.Command{
		Use:   "fix <finding>",
		Short: "Repair a finding in the Terraform code of the account",
		Long: `Changes the Terraform code that manages the account, on a new branch, and has OpenTofu check the result.
Link the code once with kestiro accounts connect and --code. The account itself is not touched: that
happens when you apply the merged code.

When the code does not manage the resource, follow the steps in kestiro findings show.`,
		Example: "  kestiro accounts fix KST-12\n  kestiro accounts fix KST-12 --pr",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ready && !pull {
				return core.Usage("--ready needs --pr")
			}
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			a, f, err := acctFinding(ctx, app, e, args[0])
			if err != nil {
				return err
			}
			// Say at once when the code does not manage the resource.
			if _, err := e.PlanCode(ctx, f); err != nil {
				return posture.Problem(err)
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			svc, err := fixService(ctx, app, db, e.Findings, false)
			if err != nil {
				return err
			}
			run, end, on, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer end()
			if on != nil {
				return vfyAgentsStopped(on, "kestiro accounts fix")
			}
			var protected []string
			if a.Code != "" {
				if pc, _, err := config.LoadProject(e.Dir, a.Code, false); err == nil && pc != nil {
					protected = pc.ProtectedBranches
				}
			}
			sb := &verify.Sandbox{Runners: vfySandboxRunners(), Preference: isolation, DB: db}
			var res *fix.Result
			rec, _, err := svc.Make(run, deliver.MakeRun{Finding: f, By: fndActor(), Root: a.Code, Protected: protected, Run: func(ctx context.Context) (*fix.Result, error) {
				var err error
				res, err = e.FixCode(ctx, f, posture.CodeOptions{Protected: protected, Actor: fndActor(), Validate: func(ctx context.Context, dir, module string) (bool, string, error) {
					return fix.CheckTerraform(ctx, sb, app.Offline, dir, module)
				}})
				return res, err
			}})
			if err != nil {
				if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
					return core.Refused("Stop agents ended this fix")
				}
				return posture.Problem(err)
			}
			out := acctFixed{ID: f.ID, Account: a.ID, Branch: res.Branch, Files: []string{}, Checks: []fix.FileCheck{}, Notes: append([]string{}, res.Notes...)}
			why := ""
			for _, c := range res.Candidates {
				out.Summary, out.Files, out.Checks, why = c.Summary, append(out.Files, c.Files...), append(out.Checks, c.FileChecks...), c.Discarded
			}
			if rec != nil {
				out.Fix = rec.ID
				if pull && res.Commit != "" {
					if rec, err = svc.OpenPull(ctx, rec.ID, fndActor(), !ready); err != nil {
						return fmt.Errorf("the change is on the branch %s, but it was not proposed: %w", res.Branch, err)
					}
				}
				out.Pull = rec.Pull
			}
			if err := app.Print(out, func(w io.Writer) {
				if res.Commit == "" {
					fmt.Fprintf(w, "No fix for %s: %s\n", f.ID, why)
					return
				}
				fmt.Fprintf(w, "%s\n\nThe branch %s in %s changes %s.\n", out.Summary, out.Branch, a.Code, strings.Join(out.Files, ", "))
				for _, x := range out.Checks {
					fmt.Fprintf(w, "%s in %s: %s. %s\n", x.Tool, x.Target, x.State, x.Detail)
				}
				for _, n := range out.Notes {
					fmt.Fprintln(w, n)
				}
				if out.Pull != nil {
					fmt.Fprintf(w, "Proposed: %s\n", out.Pull.URL)
					return
				}
				fmt.Fprintf(w, "See it with: git -C %q show %s\nPropose it from Fixes in kestiro ui, or run this again with --pr.\n", a.Code, out.Branch)
			}); err != nil {
				return err
			}
			if res.Commit == "" {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("the change did not pass its checks")}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&pull, "pr", false, "open a draft pull request with the change")
	f.BoolVar(&ready, "ready", false, "with --pr: open it ready for review instead of as a draft")
	f.StringVar(&isolation, "sandbox", "auto", "how OpenTofu is kept apart from this computer, as for kestiro fix")
	return cmd
}

type acctBreach struct {
	Breach    posture.Breach     `json:"breach"`
	Suppliers []posture.Supplier `json:"suppliers"`
}

func newAccountsSuppliersCmd(app *App) *cobra.Command {
	var changes bool
	cmd := &cobra.Command{
		Use:   "suppliers",
		Short: "Show what other companies and their apps may do in your accounts",
		Long: `Lists every other company that has access to a connected account: apps, tokens, roles and guests, what each
may do, when it was last used and when it ends. Suppliers with a known break-in come first.`,
		Example: "  kestiro accounts suppliers\n  kestiro accounts suppliers --changes\n  kestiro accounts suppliers breach \"Example Analytics\" --happened 2026-12-01",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			out := struct {
				Suppliers []posture.Supplier    `json:"suppliers"`
				Changes   []posture.GrantChange `json:"changes"`
			}{[]posture.Supplier{}, []posture.GrantChange{}}
			if changes {
				if out.Changes, err = e.Store.Changes(ctx, 200); err != nil {
					return err
				}
				return app.Print(out, func(w io.Writer) {
					for _, c := range out.Changes {
						fmt.Fprintf(w, "%s  %-8s %s: %s. %s\n", c.At.Local().Format("2 Jan 2006 15:04"), c.Kind, c.Supplier, c.App, c.Detail)
					}
					if len(out.Changes) == 0 {
						fmt.Fprintln(w, "No change yet. The first check is the start of the record.")
					}
				})
			}
			if out.Suppliers, err = e.Store.Suppliers(ctx); err != nil {
				return err
			}
			return app.Print(out, func(w io.Writer) { printSuppliers(w, out.Suppliers) })
		},
	}
	cmd.Flags().BoolVar(&changes, "changes", false, "show what was added, changed and taken away")
	cmd.AddCommand(newSuppliersNameCmd(app), newSuppliersBreachCmd(app), newSuppliersCloseCmd(app), newSuppliersNewsCmd(app))
	return cmd
}

func newSuppliersNameCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "name <shown now> <real name>",
		Short: "Say who is behind an unknown name or number",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := e.Store.NameSupplier(cmd.Context(), args[0], args[1]); err != nil {
				return err
			}
			out := struct {
				Was  string `json:"was"`
				Name string `json:"name"`
			}{args[0], args[1]}
			return app.Print(out, func(w io.Writer) { fmt.Fprintf(w, "%s is shown as %s from now on.\n", args[0], args[1]) })
		},
	}
}

func newSuppliersBreachCmd(app *App) *cobra.Command {
	var b posture.Breach
	var happened string
	cmd := &cobra.Command{
		Use:     "breach <supplier>",
		Short:   "Record a break-in at a supplier and list every right to take away",
		Long:    "Every right that the supplier still has becomes a finding, with the step that takes it away.",
		Example: `  kestiro accounts suppliers breach "Example Analytics" --happened 2026-12-01 --url https://example.com/notice`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			b.Supplier, b.AddedBy = args[0], fndActor()
			if happened != "" {
				t, err := time.Parse("2006-01-02", happened)
				if err != nil {
					return core.Usage("write --happened as a date, for example 2026-12-01")
				}
				b.Happened = t
			}
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			nb, err := e.Breach(ctx, b)
			if err != nil {
				return posture.Problem(err)
			}
			l, err := e.Store.Suppliers(ctx)
			if err != nil {
				return err
			}
			out := acctBreach{Breach: nb, Suppliers: []posture.Supplier{}}
			for _, s := range l {
				if slices.ContainsFunc(s.Breaches, func(x posture.Breach) bool { return x.ID == nb.ID }) {
					out.Suppliers = append(out.Suppliers, s)
				}
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Recorded as %s.\n\n", nb.ID)
				if len(out.Suppliers) == 0 {
					fmt.Fprintln(w, "This company has no access to a connected account, as far as the last checks saw.")
					return
				}
				printSuppliers(w, out.Suppliers)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&happened, "happened", "", "when it happened, as 2026-12-01")
	f.StringVar(&b.Title, "title", "", "short title")
	f.StringVar(&b.URL, "url", "", "where it is described (https://...)")
	f.StringVar(&b.Detail, "detail", "", "what is known")
	f.StringVar(&b.Domain, "domain", "", "the supplier's domain, to find its access under other names")
	return cmd
}

func newSuppliersCloseCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "close <break-in>",
		Short: "Say that a break-in was dealt with",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("closing a break-in"); err != nil {
				return err
			}
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := e.CloseBreach(cmd.Context(), args[0]); err != nil {
				return posture.Problem(err)
			}
			out := struct {
				Closed string `json:"closed"`
			}{args[0]}
			return app.Print(out, func(w io.Writer) { fmt.Fprintln(w, "Closed.") })
		},
	}
}

func newSuppliersNewsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "news",
		Short: "Compare the public list of known break-ins with your suppliers",
		Long: `Reads the public list of Have I Been Pwned (haveibeenpwned.com, CC BY 4.0) and keeps the entries about
companies that have access to your accounts. The whole list is read and compared on this computer, so nobody
learns who your suppliers are.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Usage("this reads a public list, so it cannot run with --offline")
			}
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			if on, err := ti.Open(db).SourceEnabled(cmd.Context(), posture.BreachSource); err != nil {
				return err
			} else if !on {
				return core.Usage("this source is turned off; turn it on with: kestiro coverage intel sources enable %s", posture.BreachSource)
			}
			l, err := e.News(cmd.Context(), "")
			if err != nil {
				return posture.Problem(err)
			}
			out := struct {
				New    []posture.Breach `json:"new"`
				Source string           `json:"source"`
			}{append([]posture.Breach{}, l...), posture.BreachFeedCredit}
			return app.Print(out, func(w io.Writer) {
				for _, b := range l {
					fmt.Fprintf(w, "%s (%s). %s\n  %s\n", b.Title, assetsDate(b.Happened), b.Detail, b.URL)
				}
				if len(l) == 0 {
					fmt.Fprintln(w, "Nothing new about your suppliers.")
				}
				fmt.Fprintf(w, "Source: %s\n", posture.BreachFeedCredit)
			})
		},
	}
}

// fndProjectOf is the project of one finding. A long id like fnd_1a2b is
// unique on this computer, so it works from every folder; findings about
// connected accounts have no folder at all.
func fndProjectOf(ctx context.Context, app *App, st *findings.Store, ref string) (*findings.Project, error) {
	if _, uid, err := findings.ParseRef(ref); err != nil || uid == "" {
		return fndProject(ctx, app, st, false)
	}
	f, err := st.Get(ctx, "", ref)
	if err != nil {
		return nil, err
	}
	return st.Project(ctx, f.ProjectID)
}

func printSuppliers(w io.Writer, l []posture.Supplier) {
	if len(l) == 0 {
		fmt.Fprintln(w, "No other company has access to a connected account, as far as the last checks saw.")
	}
	for _, s := range l {
		fmt.Fprintf(w, "%s: %s in %s\n", s.Name, posture.LevelWord(s.Level), fndCount(s.Accounts, "account"))
		for _, b := range s.Breaches {
			fmt.Fprintf(w, "  %s (%s, source: %s)\n", b.Title, b.ID, b.Source)
		}
		for _, g := range s.Grants {
			end, used := "no end date", ""
			if !g.Expires.IsZero() {
				end = "ends " + assetsDate(g.Expires)
			}
			if !g.LastUsed.IsZero() {
				used = ", last used " + assetsDate(g.LastUsed)
			}
			fmt.Fprintf(w, "  - %s in %s %s: %s, %s%s\n", g.App, g.Provider.Label(), g.AccountName, posture.LevelWord(g.Level), end, used)
			if g.Broad != "" {
				fmt.Fprintf(w, "    %s\n", g.Broad)
			}
			fmt.Fprintf(w, "    To take it away: %s\n", g.Revoke)
		}
	}
}
