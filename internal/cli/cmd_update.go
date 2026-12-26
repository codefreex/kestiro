// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/update"
)

// newUpdateCmd builds `kestiro update` (CLI-006).
func newUpdateCmd(app *App) *cobra.Command {
	var (
		check          bool
		version        string
		baseURL        string
		allowDowngrade bool
	)
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update Kestiro after checking its signature",
		Long: `Download the newest Kestiro release and replace this binary with it.

Before anything changes, Kestiro checks that the release's checksum list is
signed with the Kestiro release key built into this binary, and that the
downloaded archive matches its checksum. The new binary is started once
("kestiro version") before it replaces the old one. If any check fails,
nothing is changed.

Set KESTIRO_NO_UPDATE=1 or use --no-update or --offline to turn update checks
off; Kestiro then makes no network request. Kestiro never looks for updates on
its own: only this command does.

If you installed Kestiro with Homebrew, Scoop, winget, npm or a Linux package,
update it with that tool instead.`,
		Example: `  kestiro update --check
  kestiro update
  kestiro update --version 0.4.1`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			o := update.Options{
				BaseURL:        baseURL,
				Version:        version,
				Offline:        app.Offline,
				NoUpdate:       app.NoUpdate,
				AllowDowngrade: allowDowngrade,
			}
			if off, why := update.Disabled(o); off {
				return core.Refused("%s. Nothing was checked", why)
			}
			ctx := cmd.Context()
			if check {
				rel, err := update.Check(ctx, o)
				if err != nil {
					return err
				}
				return app.Print(map[string]any{
					"current_version":  rel.Current,
					"latest_version":   rel.Version,
					"update_available": rel.Newer,
					"archive":          rel.Archive,
					"sha256":           rel.SHA256,
					"signature":        "verified",
				}, func(w io.Writer) {
					if rel.Newer {
						fmt.Fprintf(w, "Kestiro %s is available (you have %s). Run: kestiro update\n", rel.Version, rel.Current)
						return
					}
					fmt.Fprintf(w, "Kestiro %s is up to date.\n", rel.Current)
				})
			}
			app.Infof("Checking for a signed release...")
			res, err := update.Update(ctx, o)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{
				"current_version": res.Release.Current,
				"latest_version":  res.Release.Version,
				"updated":         res.Updated,
				"path":            res.Path,
				"archive":         res.Release.Archive,
				"sha256":          res.Release.SHA256,
				"signature":       "verified",
			}, func(w io.Writer) {
				if !res.Updated {
					fmt.Fprintf(w, "Kestiro %s is up to date.\n", res.Release.Current)
					return
				}
				fmt.Fprintf(w, "Updated Kestiro %s to %s (signature and checksum checked).\n", res.Release.Current, res.Release.Version)
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&check, "check", false, "only say whether a newer release exists")
	f.StringVar(&version, "version", "", "install this release instead of the newest, e.g. 0.4.1")
	f.StringVar(&baseURL, "from", "", "download from this release folder (a mirror); the signature is still checked")
	f.BoolVar(&allowDowngrade, "allow-downgrade", false, "allow installing an older release than the one you have")
	return cmd
}
