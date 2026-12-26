// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/access"
)

// routesResult is the answer of `kestiro routes --json`.
type routesResult struct {
	Path   string         `json:"path"`
	Routes []access.Route `json:"routes"`
	// Total and Open count all routes, also when --open or --write leaves
	// some out.
	Total int      `json:"total"`
	Open  int      `json:"open"`
	Notes []string `json:"notes,omitempty"`
}

// newRoutesCmd builds `kestiro routes`.
func newRoutesCmd(app *App) *cobra.Command {
	var open, write bool
	cmd := &cobra.Command{
		Use:   "routes [path]",
		Short: "List every route of an application and who can call it",
		Long: `Reads the code and lists the addresses an application answers on, with the checks a request passes
first: nobody, a signed-in user, a role, or only the owner of the record. Works for Express, Fastify,
NestJS, Next.js, Django, Flask, FastAPI, Spring, ASP.NET, Laravel, Symfony, WordPress, Rails, Go,
GraphQL and tRPC.

The list comes from the code alone and nothing is called, so a check in a gateway in front of the
application does not show here. kestiro scan uses the same list to find routes that forget a check.`,
		Example: `  kestiro routes
  kestiro routes --open
  kestiro routes --open --write
  kestiro routes ./api --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			root := app.Project()
			if len(args) == 1 {
				root = args[0]
			}
			abs, err := filepath.Abs(root)
			if err != nil {
				return core.Usage("cannot use the folder %s: %v", root, err)
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return core.Usage("the folder %s does not exist", root)
			}
			all, notes, err := scan.Routes(cmd.Context(), abs)
			if err != nil {
				return err
			}
			res := routesResult{Path: abs, Routes: []access.Route{}, Total: len(all), Notes: notes}
			for _, r := range all {
				if !r.SignIn && !r.Role {
					res.Open++
				} else if open {
					continue
				}
				if write && len(r.Writes) == 0 {
					continue
				}
				res.Routes = append(res.Routes, r)
			}
			sort.SliceStable(res.Routes, func(i, j int) bool {
				a, b := res.Routes[i], res.Routes[j]
				if a.Path != b.Path {
					return a.Path < b.Path
				}
				return a.Method < b.Method
			})
			return app.Print(res, func(w io.Writer) { printRoutes(w, res) })
		},
	}
	cmd.Flags().BoolVar(&open, "open", false, "only routes that answer without a sign-in")
	cmd.Flags().BoolVar(&write, "write", false, "only routes that change stored data")
	return cmd
}

func printRoutes(w io.Writer, res routesResult) {
	if res.Total == 0 {
		fmt.Fprintf(w, "No routes were found in %s.\n", res.Path)
		return
	}
	wide := 10
	for _, r := range res.Routes {
		wide = min(max(wide, len(r.Name())), 48)
	}
	for _, r := range res.Routes {
		line := fmt.Sprintf("%-*s  %-13s  %s:%d", wide, r.Name(), whoCan(r), r.File, r.Line)
		var does []string
		if len(r.Writes) > 0 {
			does = append(does, "changes "+strings.Join(r.Writes, ", "))
		}
		if len(r.Reads) > 0 {
			does = append(does, "reads "+strings.Join(r.Reads, ", "))
		}
		if len(does) > 0 {
			line += "  " + strings.Join(does, "; ")
		}
		fmt.Fprintln(w, line)
	}
	if len(res.Routes) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%s, %d of them answer without a sign-in.\n", scnCount(res.Total, "route", "routes"), res.Open)
	for _, n := range res.Notes {
		fmt.Fprintln(w, n)
	}
}

// whoCan says in a word or two who gets past the checks of a route.
func whoCan(r access.Route) string {
	switch {
	case r.Role:
		return "a role"
	case r.SignIn && r.Owner:
		return "the owner"
	case r.SignIn:
		return "signed in"
	}
	return "anyone"
}
