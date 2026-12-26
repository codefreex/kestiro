// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package validation connects the protection tests (pkg/validate) to the
// protection of this installation. The command line and the console both use
// it, so a test means the same wherever it is started.
package validation

import (
	"context"
	"os"
	"path/filepath"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/validate"
)

// Setup is what the engine needs from its caller.
type Setup struct {
	DB   *store.DB
	Home string
	// UserHome is the person's home folder (default os.UserHomeDir).
	UserHome string
	Actor    string
	Version  string
	Kill     *killswitch.Switch
	Findings *findings.Store
	Registry *assets.Registry
	// Guard holds the places of Guard's files (default: those in Home).
	Guard  guard.Paths
	Signer func() (*evidence.Signer, error)
	Tell   func(ctx context.Context, key string, e notify.Event) error
}

// New builds the engine.
func New(s Setup) (*validate.Engine, error) {
	if s.UserHome == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		s.UserHome = h
	}
	if s.Guard.Dir == "" {
		p, err := guard.DefaultPaths()
		if err != nil {
			return nil, err
		}
		s.Guard = p
	}
	if s.Registry == nil {
		s.Registry = assets.New(s.DB)
	}
	ps := protection.Store{DB: s.DB.DB, Home: s.Home, Actor: s.Actor}
	auto := protection.Store{DB: s.DB.DB, Home: s.Home, Actor: "wrong-alarm limit"}
	return &validate.Engine{DB: s.DB, Home: s.Home, UserHome: s.UserHome, Registry: s.Registry, Findings: s.Findings, Signer: s.Signer, Kill: s.Kill,
		Guard: s.Guard, Actor: s.Actor, Version: s.Version, Tell: s.Tell,
		Layers: func(ctx context.Context) ([]validate.LayerNow, error) { return layers(ctx, ps, s.UserHome) },
		Lower: func(ctx context.Context, id shield.Layer, events []string, try bool) (validate.Lowered, error) {
			return lower(ctx, auto, id, events, try)
		},
	}, nil
}

func layers(ctx context.Context, ps protection.Store, userHome string) ([]validate.LayerNow, error) {
	ls, err := ps.Layers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]validate.LayerNow, 0, len(ls))
	for _, l := range ls {
		n := validate.LayerNow{ID: l.ID, Name: l.Name, Mode: l.Mode}
		if l.ID == shield.LayerAgents {
			// Somebody may have taken the check out of an agent's settings
			// by hand, so the settings are read, not Kestiro's own notes.
			if n.Running, err = connected(ps.Home, userHome, l.Running); err != nil {
				return nil, err
			}
		} else {
			for _, r := range l.Running {
				n.Running = append(n.Running, r.About)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func connected(home, userHome string, notes []shield.Running) ([]string, error) {
	if len(notes) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(notes))
	for _, r := range notes {
		ids = append(ids, r.Instance)
	}
	st, err := (&hooks.Manager{Dir: hooks.Dir{Root: filepath.Join(home, "guard", "hooks")}, Discovery: agents.Options{Home: userHome, Agents: ids}}).Status(nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range st.Agents {
		if a.Installed {
			out = append(out, a.Name)
		}
	}
	return out, nil
}
