// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/lsp"
)

func newLSPCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "lsp",
		Short: "Language server for editors (stdio, this computer only)",
		Long: `Speaks the Language Server Protocol on standard input and output.

Editors such as VS Code start this command. It scans the open file with the local scanner and shows findings as diagnostics. It never contacts Kestiro Cloud and never sends source off this computer.`,
		Example: "  kestiro lsp",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return lsp.Serve(cmd.Context(), os.Stdin, os.Stdout)
		},
	}
}
