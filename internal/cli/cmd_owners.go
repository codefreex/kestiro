// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/owners"
)

func newFindingsOwnersCmd(app *App) *cobra.Command {
	var apply bool
	cmd := &cobra.Command{
		Use:   "owners",
		Short: "Show who looks after each finding, from CODEOWNERS or Git history",
		Long: `Reads the project's CODEOWNERS file (GitHub, GitLab or Bitbucket) and, when that file does not name anyone, the Git history of the finding's lines.

A person who already assigned a finding is never overwritten. Pass --apply to write the worked-out owners onto findings that nobody has taken.`,
		Example: `  kestiro findings owners
  kestiro findings owners --apply
  kestiro findings owners --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if err != nil {
				return fndErr(err)
			}
			if apply {
				if err := findings.RouteOwners(ctx, st, proj, nil); err != nil {
					return err
				}
			}
			list, err := st.List(ctx, findings.Filter{ProjectID: proj.ID})
			if err != nil {
				return fndErr(err)
			}
			file, _ := owners.Load(proj.Root)
			type row struct {
				ID          string `json:"id"`
				File        string `json:"file"`
				Assignee    string `json:"assignee,omitempty"`
				OwnerSource string `json:"owner_source,omitempty"`
				OwnerWhy    string `json:"owner_why,omitempty"`
				Suggested   string `json:"suggested,omitempty"`
			}
			out := make([]row, 0, len(list))
			for i := range list {
				f := &list[i]
				r := row{ID: f.ID, File: f.Location.File, Assignee: f.Assignee, OwnerSource: f.OwnerSource, OwnerWhy: f.OwnerWhy}
				if c := owners.Of(ctx, proj.Root, f.Location.File, f.Location.StartLine, f.Location.EndLine); c != nil {
					r.Suggested = c.Name
				}
				out = append(out, r)
			}
			return app.Print(map[string]any{"codeowners": file, "findings": out}, func(w io.Writer) {
				if file == nil {
					fmt.Fprintln(w, "This project has no CODEOWNERS file. Owners then come from Git history.")
				} else {
					fmt.Fprintf(w, "CODEOWNERS: %s (%s)\n", file.Path, file.Host.Label())
				}
				if len(out) == 0 {
					fmt.Fprintln(w, "No findings recorded for this project yet.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tFile\tAssigned to\tFrom\tSuggested")
				for _, r := range out {
					who := r.Assignee
					if who == "" {
						who = "nobody"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.File, who, r.OwnerSource, r.Suggested)
				}
				tw.Flush()
				if !apply {
					fmt.Fprintln(w, "\nWrite these owners onto findings nobody has taken: kestiro findings owners --apply")
				}
			})
		},
	}
	cmd.Flags().BoolVar(&apply, "apply", false, "write worked-out owners onto findings a person has not assigned")
	return cmd
}

func newOwnersCmd(app *App) *cobra.Command {
	cmd := newFindingsOwnersCmd(app)
	cmd.Use = "owners"
	cmd.Short = "Show who looks after each finding"
	return cmd
}
