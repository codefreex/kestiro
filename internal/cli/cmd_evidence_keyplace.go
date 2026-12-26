// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router/config"
)

func init() {
	evidence.UseKeychain(
		func() (evidence.Keychain, error) {
			k, err := keys.SystemKeychain()
			if err != nil {
				return nil, err
			}
			return evidenceKeychain{k}, nil
		},
		// keys.backend: keychain says that every secret belongs there. With
		// auto the key starts in the file: scheduled jobs and sign-ins over SSH
		// often cannot open the keychain, and would then not be able to sign.
		func() bool {
			p, err := config.Path("")
			if err != nil {
				return false
			}
			cfg, err := config.Load(p)
			return err == nil && cfg.Keys.Backend == keys.BackendKeychain
		})
}

type evidenceKeychain struct{ keys.Backend }

func (k evidenceKeychain) Delete(name string) error {
	if err := k.Backend.Delete(name); err != nil && !errors.Is(err, keys.ErrNotFound) {
		return err
	}
	return nil
}

func evidencePlaceText(place string) string {
	if place == evidence.KeyInKeychain {
		return "in the system keychain"
	}
	return "in a file that only you can read"
}

func newEvidenceMoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "move <keychain|file>",
		Short: "Keep the signing key in the system keychain, or in a file",
		Long: `Move the private signing key into the system keychain (Windows Credential
Manager, macOS Keychain, Secret Service on Linux), or back into a file that only
you can read. The key stays the same, so all your proof stays valid.

Keep it in the file when Kestiro signs proof in scheduled jobs or over SSH: the
keychain is often locked there.`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{evidence.KeyInKeychain, evidence.KeyInFile},
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != evidence.KeyInKeychain && args[0] != evidence.KeyInFile {
				return core.Usage("say keychain or file, not %q", args[0])
			}
			dir, err := fndKeyDir()
			if err != nil {
				return err
			}
			moved, err := evidence.MoveKey(dir, args[0])
			if errors.Is(err, evidence.ErrNoKeychain) {
				return core.Refused("%v. The key stays where it is", err)
			}
			if err != nil {
				return err
			}
			list, err := listEvidenceKeys()
			if err != nil {
				return err
			}
			return app.Print(list, func(w io.Writer) {
				if !moved {
					fmt.Fprintf(w, "The signing key is already %s.\n", evidencePlaceText(args[0]))
					return
				}
				fmt.Fprintf(w, "The signing key is now %s. Your proof stays valid.\n", evidencePlaceText(args[0]))
				if args[0] == evidence.KeyInKeychain {
					fmt.Fprintln(w, "Backups of this computer may still hold the file. If that matters, make a new key: kestiro evidence keys rotate")
				}
			})
		},
	}
}
