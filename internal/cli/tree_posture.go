// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"net"
	"os"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/store"
)

// addPostureCommands adds `kestiro accounts`: read-only checks of cloud
// accounts, sign-in directories, GitHub organizations and databases. Ownership
// of cloud accounts is proven through the same access, for every command that
// asks for a proof.
func addPostureCommands(app *App, root *cobra.Command) {
	c := newAccountsCmd(app)
	c.GroupID = "find"
	root.AddCommand(c)
	assets.RegisterVerifier(assets.KindCloudAccount, cloudProof{app})
}

// openPosture is the engine of `kestiro accounts` on the database of this
// computer.
func openPosture(ctx context.Context, app *App) (*posture.Engine, error) {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	ks := &fixKeys{app: app}
	return posture.Open(posture.Setting{DB: db, Findings: st, Home: home, Actor: fndActor(), Keys: ks, Progress: func(s string) { app.Infof("%s", s) },
		GitHubToken: posture.GitHubSignIn(os.Getenv, (&connectors.Store{DB: db, Keys: ks}).CodeHostAccount)}), nil
}

// cloudProof opens the database only when a proof is asked for.
type cloudProof struct{ app *App }

func (c cloudProof) proof(ctx context.Context) (*posture.CloudProof, error) {
	e, err := openPosture(ctx, c.app)
	if err != nil {
		return nil, err
	}
	return e.Ownership(), nil
}

func (c cloudProof) Verify(ctx context.Context, a assets.Asset) (assets.ProofMethod, error) {
	p, err := c.proof(ctx)
	if err != nil {
		return assets.ProofNone, err
	}
	return p.Verify(ctx, a)
}

func (c cloudProof) VerifyHost(ctx context.Context, a assets.Asset, ips []net.IP) error {
	p, err := c.proof(ctx)
	if err != nil {
		return err
	}
	return p.VerifyHost(ctx, a, ips)
}
