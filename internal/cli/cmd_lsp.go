// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/lsp"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
)

func newLSPCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lsp",
		Short: "Language server for editors (stdio, this computer only)",
		Long: `Speaks the Language Server Protocol on standard input and output.

Editors such as VS Code start this command. It checks the text that is in the editor, saved or not, with the
local scanner, and shows findings as diagnostics. It uses the same checks, scope and accepted risks as
kestiro scan. It never goes online: known flaws in packages come from what kestiro scan or kestiro coverage
intel stored on this computer. It never sends source off this computer.`,
		Example: "  kestiro lsp",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			srv := &lsp.Server{
				Settings: func(ctx context.Context, root string, o *scan.Options) error { return lspSettings(ctx, app, root, o) },
				Decide: func(ctx context.Context, root, text string, hits []scan.Hit) ([]scan.Hit, error) {
					return lspDecide(ctx, app, root, text, hits)
				},
			}
			return srv.Serve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	// Many editors add this to the command. It asks for what always happens.
	cmd.Flags().Bool("stdio", true, "Use standard input and output")
	_ = cmd.Flags().MarkHidden("stdio")
	return cmd
}

// lspHasDB reports whether there is a database. The editor does not make one.
func lspHasDB() bool {
	home, err := store.Home()
	return err == nil && fileExists(filepath.Join(home, "kestiro.db"))
}

// lspProjectFile is a file next to the user's own settings for a project, or
// "" when there is none. As with a normal scan, the .kestiro folder of the
// project itself is not read.
func lspProjectFile(root, name string) (string, error) {
	home, err := store.Home()
	if err != nil {
		return "", err
	}
	p, err := config.UserProjectPath(home, root)
	if err != nil {
		return "", err
	}
	if p = filepath.Join(filepath.Dir(p), name); !fileExists(p) {
		return "", nil
	}
	return p, nil
}

// lspSettings gives a check in the editor what runScan gives a scan.
func lspSettings(ctx context.Context, app *App, root string, o *scan.Options) error {
	if lspHasDB() {
		o.Advisories = deps.Sources{offlineAdvisories(ctx, app), &deps.GitHub{CacheDir: scan.DefaultCacheDir(), Offline: true}}
	}
	if root == "" {
		return nil
	}
	p, err := lspProjectFile(root, "scope.yaml")
	if err == nil && p != "" {
		o.Scope, err = scan.LoadScope(p)
	}
	return err
}

// lspDecide leaves out findings that a person decided on, here or in the
// suppressions file. It saves nothing.
func lspDecide(ctx context.Context, app *App, root, text string, hits []scan.Hit) ([]scan.Hit, error) {
	var sup *scan.Suppressions
	p, err := lspProjectFile(root, "suppressions.yaml")
	if err == nil && p != "" {
		sup, err = scan.LoadSuppressions(p, time.Now())
	}
	if err != nil {
		return nil, err
	}
	inputs := make([]findings.Input, len(hits))
	for i := range hits {
		inputs[i] = hits[i].Input()
	}
	known := make([]*findings.Finding, len(hits))
	if lspHasDB() {
		st, err := fndOpen(ctx, app)
		if err != nil {
			return nil, err
		}
		if known, err = st.Preview(ctx, root, map[string]string{hits[0].File: text}, inputs); err != nil {
			return nil, err
		}
	}
	var out []scan.Hit
	at := map[string]int{}
	for i, f := range known {
		if f == nil {
			f = &findings.Finding{Finding: inputs[i].Finding}
		} else if first, ok := at[f.ID]; ok {
			// The scan stores both as one finding, under the later title.
			out[first].Title, out[first].Severity = f.Title, f.Severity
			continue
		}
		if f.Status != core.StatusAccepted && f.Status != core.StatusNotReproduced && sup.Match(f) == nil {
			if f.ID != "" {
				at[f.ID] = len(out)
			}
			out = append(out, hits[i])
		}
	}
	return out, nil
}
