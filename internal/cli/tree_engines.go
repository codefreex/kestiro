// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/crypto"
)

// addEnginesCommands adds the commands of WP-3: tools, binary analysis,
// fuzzing and variants, plus `kestiro findings variants` and
// `kestiro sbom cbom` under the existing commands. Root calls it once, so
// tree.go stays the one place where the tree is put together.
func addEnginesCommands(app *App, root *cobra.Command) {
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("find", newBinaryCmd(app), newFuzzCmd(app), newVariantsCmd(app))
	add("more", newToolsCmd(app))
	for _, c := range root.Commands() {
		switch c.Name() {
		case "findings":
			c.AddCommand(newVariantsCmd(app))
		case "sbom":
			c.AddCommand(newCBOMCmd(app))
		}
	}
}

// newCBOMCmd builds `kestiro sbom cbom`.
func newCBOMCmd(app *App) *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "cbom [path]",
		Short: "List the cryptography the project uses as a CycloneDX 1.6 CBOM",
		Long: `Reads the source for cryptography (hashes, ciphers and their modes, RSA key sizes, elliptic curves,
key agreement, post-quantum algorithms) and writes a CycloneDX 1.6 cryptography bill of materials with
every place each algorithm is used.

Each algorithm is marked weak (broken today: MD5, SHA-1, DES, RC4, ECB mode, short RSA keys), quantum
vulnerable (fine today, breakable by a large quantum computer: RSA, elliptic curves, Diffie-Hellman) or ok.`,
		Example: "  kestiro sbom cbom -o cbom.json\n  kestiro sbom cbom ./services/auth --json",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := app.Project()
			if len(args) == 1 {
				dir = args[0]
			}
			abs, err := filepath.Abs(dir)
			if err != nil {
				return core.Usage("cannot use the folder %s: %v", dir, err)
			}
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return core.Usage("the folder %s does not exist", dir)
			}
			inv, err := crypto.Scan(abs)
			if err != nil {
				return err
			}
			bom := crypto.CBOM(inv, filepath.Base(abs), core.Version, time.Now())
			if output != "" && output != "-" {
				f, err := os.OpenFile(output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				if err := crypto.WriteCBOM(f, bom); err != nil {
					f.Close()
					return err
				}
				if err := f.Close(); err != nil {
					return err
				}
				return app.Print(inv, func(w io.Writer) {
					printInventory(w, inv)
					fmt.Fprintf(w, "Wrote the CycloneDX 1.6 CBOM to %s.\n", output)
				})
			}
			if app.JSON {
				return crypto.WriteCBOM(app.Out, bom)
			}
			printInventory(app.Out, inv)
			fmt.Fprintln(app.Out, "Write the CycloneDX 1.6 CBOM with -o <file>.")
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the CBOM to this file")
	return cmd
}

func printInventory(w io.Writer, inv *crypto.Inventory) {
	if len(inv.Assets) == 0 {
		fmt.Fprintf(w, "No cryptography found in %s.\n", fndCount(inv.Files, "source file"))
		return
	}
	word := map[crypto.Class]string{crypto.ClassWeak: "weak", crypto.ClassQuantum: "quantum vulnerable", crypto.ClassOK: "ok"}
	for _, a := range inv.Assets {
		u := a.Uses[0]
		more := ""
		if len(a.Uses) > 1 {
			more = fmt.Sprintf(" and %d more", len(a.Uses)-1)
		}
		fmt.Fprintf(w, "%-20s %-19s %s:%d%s\n  %s\n", a.Name, word[a.Class], u.File, u.Line, more, a.Why)
	}
	fmt.Fprintf(w, "%s: %d weak, %d quantum vulnerable.\n", fndCount(len(inv.Assets), "algorithm"), inv.Weak, inv.Quantum)
}
