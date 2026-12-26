// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/scan/threatmodel"
	"github.com/codefreex/kestiro/pkg/store"
)

// newThreatModelCmd builds `kestiro threat-model` (DET-032).
func newThreatModelCmd(app *App) *cobra.Command {
	var output, contextFile string
	var force, plan, noModel, toStdout, repoConfig bool
	cmd := &cobra.Command{
		Use:   "threat-model [path]",
		Short: "Draft a threat model for review",
		Long: `Draft a STRIDE threat model from the code: what the system is, its assets, entry points, trust
boundaries, threats per STRIDE category, abuse cases to test and questions for the team. Every route,
data store and third-party service found in the code is listed at the end.

With a model set up, the model writes the draft from the facts Kestiro found (within your budget; --plan
shows the cost first). Without one, Kestiro writes a structured outline from the code alone.

The draft is written to .kestiro/threat-model.md in the project for the team to review and edit.`,
		Example: `  kestiro threat-model
  kestiro threat-model --plan
  kestiro threat-model --no-model --stdout
  kestiro threat-model -o docs/threat-model.md --context notes.md`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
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
			name := filepath.Base(abs)
			if home, err := store.Home(); err == nil {
				if proj, _, err := config.LoadProject(home, abs, repoConfig); err == nil && proj != nil && proj.Name != "" {
					name = proj.Name
				}
			}
			m, err := threatmodel.Build(ctx, os.DirFS(abs), name)
			if err != nil {
				return err
			}
			background := ""
			if contextFile != "" {
				b, err := os.ReadFile(contextFile)
				if err != nil {
					return core.Usage("--context: %v", err)
				}
				if len(b) > 32<<10 {
					b = b[:32<<10]
				}
				background = string(b)
			}
			dest := output
			if dest == "" && !toStdout {
				dest = filepath.Join(abs, ".kestiro", "threat-model.md")
			}
			if dest != "" && output == "" {
				// The default location is inside the scanned repository, which
				// may not be trusted: never follow a link planted there.
				if p := linkedPath(abs, dest); p != "" {
					return core.Usage("%s is a link; Kestiro does not write through links inside the project. Remove it, or pass -o to choose the file", p)
				}
			}
			if dest != "" && !force && fileExists(dest) && !plan {
				return core.Usage("%s already exists; pass --force to replace it, or -o to write somewhere else", dest)
			}

			useModel := false
			if !noModel {
				cfg, err := loadUserConfig(app)
				if err != nil {
					return err
				}
				useModel = app.Model != "" || cfg.Model.Default != "" || cfg.Model.Local != "" || cfg.Model.Tasks["threat-model"] != ""
			}
			now := time.Now()
			var text, modelUsed string
			var cost float64
			var notes []string
			if useModel {
				rt, err := newModelRuntime(cmd, app, "threat-model")
				if err != nil {
					return err
				}
				if plan {
					cp, err := rt.Router.Plan(ctx, threatmodel.Request(m, app.Model, rt.Scope, background), 1)
					if err != nil {
						return err
					}
					if !app.JSON {
						fmt.Fprintf(app.Out, "Found %s, %s and %s in %s.\n\n", fndCount(len(m.Routes), "route"), fndCount(len(m.DataStores), "data store"), scnCount(len(m.Services), "third-party service", "third-party services"), fndCount(m.Files, "file"))
					}
					return printCostPlan(app, cp)
				}
				t, res, err := threatmodel.ModelDraft(ctx, rt.Router, m, app.Model, rt.Scope, background, now)
				var fe *router.FailedError
				switch {
				case err == nil:
					text, modelUsed, cost = t, res.Provider+":"+res.Model, res.CostUSD
				case errors.As(err, &fe):
					notes = append(notes, "The model could not be used ("+err.Error()+"), so Kestiro wrote an outline from the code instead.")
				default:
					return err
				}
			} else if plan {
				return app.Print(map[string]any{"routes": len(m.Routes), "data_stores": len(m.DataStores), "cost_usd": 0}, func(w io.Writer) {
					fmt.Fprintf(w, "Found %s and %s. No model will be used, so this costs nothing. Nothing was sent.\n", fndCount(len(m.Routes), "route"), fndCount(len(m.DataStores), "data store"))
				})
			}
			if text == "" {
				text = threatmodel.Outline(m, now)
				if !noModel && !useModel {
					notes = append(notes, "No AI model is connected, so this is an outline built from the code. Connect one in Settings, Models (or run kestiro models connect with your provider's name) for a fuller draft.")
				}
			}
			if dest == "" {
				if app.JSON {
					return app.Print(map[string]any{"draft": text, "routes": len(m.Routes), "data_stores": len(m.DataStores), "services": len(m.Services),
						"model": modelUsed, "cost_usd": cost, "notes": notes}, nil)
				}
				_, err := io.WriteString(app.Out, text)
				for _, n := range notes {
					app.Infof("Note: %s", n)
				}
				return err
			}
			if err := fndWriteFile(dest, []byte(text)); err != nil {
				return err
			}
			return app.Print(map[string]any{"path": dest, "routes": len(m.Routes), "data_stores": len(m.DataStores), "services": len(m.Services),
				"model": modelUsed, "cost_usd": cost, "notes": notes}, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote the threat model draft to %s.\n", dest)
				fmt.Fprintf(w, "It covers %s, %s and %s.\n", fndCount(len(m.Routes), "route"), fndCount(len(m.DataStores), "data store"), scnCount(len(m.Services), "third-party service", "third-party services"))
				if modelUsed != "" {
					fmt.Fprintf(w, "Written with %s for $%.4f.\n", modelUsed, cost)
				}
				for _, n := range notes {
					fmt.Fprintln(w, "Note: "+n)
				}
				fmt.Fprintln(w, "Review and edit it with your team before relying on it.")
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&output, "output", "o", "", "write the draft here (default: .kestiro/threat-model.md in the project)")
	fl.BoolVar(&toStdout, "stdout", false, "print the draft instead of writing a file")
	fl.BoolVar(&force, "force", false, "replace an existing draft")
	fl.BoolVar(&plan, "plan", false, "show what would be sent and the cost range, then stop")
	fl.BoolVar(&noModel, "no-model", false, "write the outline from the code without using a model")
	fl.StringVar(&contextFile, "context", "", "file with background for the draft (architecture notes, deployment)")
	fl.BoolVar(&repoConfig, "repo-config", false, "also read project settings from the repository's .kestiro folder")
	return cmd
}

// linkedPath returns the first existing symbolic link (or other non-regular,
// non-folder entry) on the way from root to dest, or "" when there is none.
// dest must be inside root.
func linkedPath(root, dest string) string {
	rel, err := filepath.Rel(root, dest)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "" // does not exist yet: nothing further can be a link
		}
		if fi.Mode()&os.ModeSymlink != 0 || (!fi.IsDir() && !fi.Mode().IsRegular()) {
			return cur
		}
	}
	return ""
}
