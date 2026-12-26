// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/codegraph"
)

func newGraphCmd(app *App) *cobra.Command {
	var callers, callees string
	cmd := &cobra.Command{
		Use:   "graph",
		Short: "Map functions, calls and imports in this project",
		Long: `Reads the project's source and prints a local code graph: files, functions, calls and imports.

The graph stays on this computer. It is not an inventory of Cloud projects.`,
		Example: `  kestiro graph
  kestiro graph --callers Save
  kestiro graph --callees Handle --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			g, err := codegraph.Build(cmd.Context(), app.Project())
			if err != nil {
				return err
			}
			if callers != "" {
				nodes := g.Callers(callers)
				return app.Print(nodes, func(w io.Writer) {
					if len(nodes) == 0 {
						fmt.Fprintf(w, "Nothing in this project calls %s.\n", callers)
						return
					}
					for _, n := range nodes {
						fmt.Fprintf(w, "%s  %s:%d\n", n.Name, n.File, n.Line)
					}
				})
			}
			if callees != "" {
				nodes := g.Callees(callees)
				return app.Print(nodes, func(w io.Writer) {
					if len(nodes) == 0 {
						fmt.Fprintf(w, "%s does not call a function this graph knows.\n", callees)
						return
					}
					for _, n := range nodes {
						fmt.Fprintf(w, "%s  %s:%d\n", n.Name, n.File, n.Line)
					}
				})
			}
			return app.Print(g, func(w io.Writer) {
				fmt.Fprintf(w, "%d nodes, %d edges in %s\n", len(g.Nodes), len(g.Edges), g.Root)
			})
		},
	}
	cmd.Flags().StringVar(&callers, "callers", "", "functions that call this name")
	cmd.Flags().StringVar(&callees, "callees", "", "functions this name calls")
	cmd.MarkFlagsMutuallyExclusive("callers", "callees")
	return cmd
}
