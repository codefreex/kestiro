// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/posture"
)

// livePaths is `kestiro coverage paths` without files: the map is made of the
// connected accounts, the last test of every website and the projects of this
// computer.
func livePaths(ctx context.Context, app *App, controls string, keys []string) error {
	e, err := openPosture(ctx, app)
	if err != nil {
		return err
	}
	cp, err := domeControlsPath(controls)
	if err != nil {
		return err
	}
	cf, err := dome.LoadControls(cp)
	if err != nil {
		return core.Usage("%v", err)
	}
	trusted, err := fndTrustedKeys(keys, true)
	if err != nil {
		return err
	}
	o := posture.MapOptions{Trusted: trusted, Runs: filepath.Join(e.Dir, "pentest"), Critical: cf.CriticalSystems}
	if !app.Offline {
		o.Resolve = posture.LookUp
	}
	m, g, err := e.Map(ctx, o)
	if err != nil {
		return err
	}
	if len(g.Nodes) == 0 {
		return core.Usage("there is nothing to make a map of yet: connect an account with kestiro accounts setup, test a website with kestiro pentest, or give a source with --graph <file.json>")
	}
	return app.Print(m, func(w io.Writer) { printMap(w, m) })
}

func printMap(w io.Writer, m *posture.Map) {
	k := m.Kinds
	fmt.Fprintf(w, "From %s: %s, %d %s, %s, %s, %s.\n", fndCount(m.Accounts, "connected account"), fndCount(k.Assets+k.Data, "system"),
		k.Identities, plural(k.Identities, "identity", "identities"), fndCount(k.Software, "program"), fndCount(k.Findings, "finding")+" in their code", fndCount(k.Controls, "protection"))
	if len(m.Assumed) > 0 {
		fmt.Fprintf(w, "Nobody named the systems that matter most, so Kestiro took: %s. Name them with kestiro accounts connect and --critical.\n", strings.Join(m.Assumed, ", "))
	}
	for _, u := range m.Unknown {
		fmt.Fprintf(w, "Note: no source has the critical system %q, so no path to it can be shown.\n", u)
	}
	for n, p := range m.Paths {
		fmt.Fprintf(w, "\n%d. %s: from %s to %s\n", n+1, dome.PathLabelText(p.Label), p.Start, p.Target)
		for i, s := range p.Steps {
			mark := "no signed proof"
			if s.Proven {
				mark = "proven"
			}
			fmt.Fprintf(w, "   %d. %s (%s)\n", i+1, s.Text, mark)
			if s.Finding != "" {
				fmt.Fprintf(w, "      Repairing %s closes this step.\n", s.Finding)
			}
		}
		if len(p.Controls) > 0 {
			fmt.Fprintf(w, "   In the way: %s\n", strings.Join(p.Controls, "; "))
		}
	}
	switch {
	case len(m.Paths) == 0 && m.Complete:
		fmt.Fprintln(w, "\nNo path from outside to a critical system was found.")
	case !m.Complete:
		fmt.Fprintln(w, "\nThe map is too large to search completely, so there may be more paths.")
	}
	if len(m.Chokes) > 0 {
		fmt.Fprintln(w, "\nRepair these first, they close the most paths:")
		for _, c := range m.Chokes {
			id := ""
			if c.Step.Finding != "" {
				id = " (" + c.Step.Finding + ")"
			}
			fmt.Fprintf(w, "  %s%s: %s, from %s to %s\n", c.Step.Text, id, fndCount(c.Paths, "path"), c.Step.FromName, c.Step.ToName)
		}
	}
	if len(m.Unread) > 0 {
		fmt.Fprintln(w, "\nKestiro could not read these, so a path through them would be missing:")
		for _, u := range m.Unread {
			fmt.Fprintf(w, "  - %s, %s: %s\n", u.Account, u.What, u.Why)
		}
	}
}
