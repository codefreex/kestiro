// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show version, commit and build date",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v := map[string]string{
				"version": core.Version, "commit": core.Commit, "build_date": core.BuildDate,
				"os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version(),
			}
			return app.Print(v, func(w io.Writer) {
				fmt.Fprintf(w, "Kestiro %s (%s, built %s) %s/%s\n", core.Version, core.Commit, core.BuildDate, runtime.GOOS, runtime.GOARCH)
			})
		},
	}
}
