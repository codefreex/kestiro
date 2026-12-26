// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// newVariantsCmd builds `kestiro variants` (also `kestiro findings variants`).
func newVariantsCmd(app *App) *cobra.Command {
	var max int
	var rescan, list bool
	cmd := &cobra.Command{
		Use:   "variants <finding>",
		Short: "Look for the same flaw elsewhere, starting from a confirmed finding",
		Long: `Takes the risky call a confirmed finding is about (for example db.Query built from input, strcpy or
exec.Command) and looks for the same call across the project. Every match is saved as an unconfirmed
finding linked to the confirmed one, with its severity capped at medium until it is verified on its own.

Run it again with --rescan after the fix is merged: matches that are gone are closed as fixed.`,
		Example: `  kestiro variants KST-12
  kestiro variants KST-12 --rescan
  kestiro variants KST-12 --list`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			p, err := fndProject(ctx, app, st, false)
			if err != nil {
				if findings.IsNotFound(err) {
					return core.Usage("no findings are recorded for %s yet; run kestiro scan first", app.Project())
				}
				return fndErr(err)
			}
			if list {
				vs, err := st.Variants(ctx, p.ID, args[0])
				if err != nil {
					return fndErr(err)
				}
				return app.Print(vs, func(w io.Writer) {
					if len(vs) == 0 {
						fmt.Fprintf(w, "No variants of %s are recorded. Look for some with kestiro variants %s.\n", args[0], args[0])
						return
					}
					for _, v := range vs {
						fmt.Fprintf(w, "%-8s %-11s %s:%d  %s\n", v.ID, findings.LabelShort(v.Label), v.Location.File, v.Location.StartLine, v.Location.Snippet)
					}
				})
			}
			h, err := st.HuntVariants(ctx, p.ID, args[0], findings.VariantOptions{MaxResults: max, Rescan: rescan, Actor: fndActor()})
			if err != nil {
				return fndErr(err)
			}
			return app.Print(h, func(w io.Writer) {
				if h.Sink != "" {
					fmt.Fprintf(w, "Looked for %s, the call %s is about, in %s.\n", h.Sink, h.FindingID, fndCount(h.Searched, "file"))
				}
				if h.Found == 0 {
					fmt.Fprintln(w, "No variants found.")
				} else {
					fmt.Fprintf(w, "Found %s (%d new), saved as unconfirmed:\n", fndCount(h.Found, "variant"), h.New)
					for _, v := range h.Variants {
						mark := ""
						if v.New {
							mark = " (new)"
						}
						fmt.Fprintf(w, "  %-8s %s:%d%s\n           %s\n", v.ID, v.File, v.Line, mark, v.Snippet)
					}
					fmt.Fprintln(w, "Check one with kestiro verify <ID>.")
				}
				if h.Closed > 0 {
					fmt.Fprintf(w, "Closed %s that no longer match.\n", fndCount(h.Closed, "earlier variant"))
				}
				for _, n := range h.Notes {
					fmt.Fprintln(w, "Note: "+n)
				}
			})
		},
	}
	cmd.Flags().IntVar(&max, "max", findings.DefaultVariantResults, "most variants to look for (1 to 200)")
	cmd.Flags().BoolVar(&rescan, "rescan", false, "also close earlier variants that no longer match (after a fix)")
	cmd.Flags().BoolVar(&list, "list", false, "list the recorded variants instead of looking again")
	return cmd
}
