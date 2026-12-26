// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/hunt"
	"github.com/codefreex/kestiro/pkg/scan"
)

func huntOpen(ctx context.Context, app *App) (*hunt.Service, error) {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return &hunt.Service{DB: db, Store: st}, nil
}

// newHuntCmd builds `kestiro hunt` (CMP-017).
func newHuntCmd(app *App) *cobra.Command {
	var call, in, title, cwe, sev string
	var real bool
	var max int
	cmd := &cobra.Command{
		Use:   "hunt [finding]",
		Short: "Search all your projects for one flaw",
		Long: `Takes one real flaw and looks for it in every project Kestiro knows on this computer: a confirmed finding,
or the risky call that a report from outside describes (a bug bounty report, for example). What it finds is
saved in each project as unconfirmed. The search is kept, and every later scan of any project runs it too.`,
		Example: `  kestiro hunt KST-12
  kestiro hunt KST-30 --real
  kestiro hunt --call yaml.load --in python --title "Unsafe YAML load" --cwe CWE-502 --severity high
  kestiro hunt list`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if (len(args) == 1) == (call != "") {
				return core.Usage("name one finding, or a call with --call and --in")
			}
			svc, err := huntOpen(ctx, app)
			if err != nil {
				return err
			}
			var r *hunt.Rule
			if len(args) == 1 {
				p, err := fndProject(ctx, app, svc.Store, false)
				if err != nil {
					return fndErr(err)
				}
				if r, err = svc.FromFinding(ctx, p.ID, args[0], real, fndActor()); err != nil {
					return fndErr(err)
				}
			} else {
				s := core.SevMedium
				if sev != "" {
					if s, err = core.ParseSeverity(sev); err != nil {
						return core.Usage("--severity: %v", err)
					}
				}
				if r, err = svc.FromCall(ctx, call, in, title, cwe, s, fndActor()); err != nil {
					return err
				}
			}
			res, err := svc.Run(ctx, r, max, fndActor())
			if err != nil {
				return fndErr(err)
			}
			return app.Print(res, func(w io.Writer) { printHunt(w, res) })
		},
	}
	f := cmd.Flags()
	f.StringVar(&call, "call", "", "the risky call to look for, such as yaml.load")
	f.StringVar(&in, "in", "", "with --call: the language (go, python, javascript, java, c, ruby, php, csharp, rust)")
	f.StringVar(&title, "title", "", "with --call: what the flaw is")
	f.StringVar(&cwe, "cwe", "", "with --call: its CWE number")
	f.StringVar(&sev, "severity", "", "with --call: how bad it is (critical, high, medium, low)")
	f.BoolVar(&real, "real", false, "start from a finding that is not confirmed, because you know the flaw is real")
	f.IntVar(&max, "max", hunt.DefaultPerProject, "most places to look for in one project (1 to 200)")
	cmd.AddCommand(
		&cobra.Command{Use: "list", Short: "List the kept searches", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := huntOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			rs, err := svc.Rules(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(rs, func(w io.Writer) {
				if len(rs) == 0 {
					fmt.Fprintln(w, "No searches are kept. Start one with kestiro hunt <finding>.")
				}
				for _, r := range rs {
					fmt.Fprintf(w, "%s  %s\n    call %s, since %s\n", r.ID, r.Title, orWord(r.Call, "(built-in check "+r.Check+")"), r.CreatedAt.Format("2 Jan 2006"))
				}
			})
		}},
		&cobra.Command{Use: "remove <id>", Short: "Stop running a kept search", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := huntOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := svc.Remove(cmd.Context(), args[0]); errors.Is(err, hunt.ErrNotFound) {
				return core.Usage("no search has the id %s", args[0])
			} else if err != nil {
				return err
			}
			return app.Print(map[string]any{"removed": args[0]}, func(w io.Writer) { fmt.Fprintln(w, "Removed. The findings it gave stay.") })
		}},
	)
	return cmd
}

func printHunt(w io.Writer, res *hunt.Result) {
	fmt.Fprintf(w, "Looked for: %s", res.Rule.Title)
	if res.Rule.Call != "" {
		fmt.Fprintf(w, " (calls of %s)", res.Rule.Call)
	}
	fmt.Fprintln(w)
	for _, p := range res.Projects {
		if p.Problem != "" {
			fmt.Fprintf(w, "  %-28s not searched: %s\n", p.Name, p.Problem)
			continue
		}
		fmt.Fprintf(w, "  %-28s %s read, %d found, %d new\n", p.Name, fndCount(p.Searched, "file"), p.Found, p.New)
	}
	if len(res.Found) > 0 {
		fmt.Fprintln(w)
	}
	for _, f := range res.Found {
		mark := ""
		if f.New {
			mark = " (new)"
		}
		fmt.Fprintf(w, "%s  %s  %s:%d%s\n    %s\n", f.Project, f.ID, f.File, f.Line, mark, f.Snippet)
	}
	if len(res.Found) > 0 {
		fmt.Fprintln(w, "\nThese are unconfirmed. Check one from its project with kestiro verify <ID>.")
	}
	fmt.Fprintf(w, "The search is kept as %s; later scans of any project run it too.\n", res.Rule.ID)
}

// huntInputs adds what the kept searches find to a scan's own results.
func huntInputs(ctx context.Context, app *App, st *findings.Store, projectID, root string, kinds []scan.Kind, hits []scan.Hit) ([]findings.Input, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return (&hunt.Service{DB: db, Store: st}).Inputs(ctx, projectID, root, kinds, hits)
}
