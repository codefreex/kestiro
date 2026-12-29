// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
)

func extErr(err error) error {
	switch {
	case errors.Is(err, extensions.ErrPlanChanged):
		return core.Usage("the tools changed since that digest; run kestiro extensions show and approve what it lists now")
	case errors.Is(err, extensions.ErrNeedsApproval):
		return core.Refused("approve the extension's tools first: kestiro extensions approve <id>")
	case errors.Is(err, extensions.ErrChanged):
		return core.Refused("%s; it stays blocked until you approve the new tools", err.Error())
	case errors.Is(err, extensions.ErrDisabled):
		return core.Refused("turn the extension on first")
	case errors.Is(err, extensions.ErrNotGit):
		return core.Usage("only an extension installed from git can move to another commit")
	}
	return installErr(err)
}

func newExtensionsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "extensions",
		Short: "Manage extensions: extra tools and MCP servers for Kestiro's agent",
		Long: `An extension adds tools to Kestiro's agent through MCP servers. Extensions are treated as
untrusted: they install from a pinned commit or a folder, start turned off, and are used only after
you approve their exact tools. If a server later offers a tool that differs from what you approved,
the extension is blocked until you approve it again. Every call an extension's tool makes goes
through Guard, so your policies, approvals and Stop agents apply to it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newExtListCmd(app), newExtShowCmd(app), newExtAddCmd(app), newExtApproveCmd(app), newExtToggleCmd(app, true),
		newExtToggleCmd(app, false), newExtUpdateCmd(app), newExtCheckCmd(app), newExtRemoveCmd(app))
	return cmd
}

func newExtListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List extensions", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			all, err := st.List(cmd.Context())
			if err != nil {
				return err
			}
			type row struct {
				extensions.Extension
				Review string `json:"review"`
			}
			rows := make([]row, 0, len(all))
			for _, e := range all {
				rows = append(rows, row{e, e.Review()})
			}
			return app.Print(rows, func(w io.Writer) {
				if len(all) == 0 {
					fmt.Fprintln(w, "No extensions yet. Add one with kestiro extensions add.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tNAME\tSTATE\tREVIEW\tTOOLS")
				for _, e := range all {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", e.ID, e.Manifest.Name, onOff(e.Enabled), e.Review(), len(e.Tools()))
				}
				tw.Flush()
			})
		},
	}
}

func newExtShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "show <id>", Short: "Show an extension's tools, capabilities and review", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, err := st.Get(cmd.Context(), args[0])
			if err != nil {
				return extErr(err)
			}
			c := e.Manifest.Capabilities()
			out := map[string]any{"extension": e, "review": e.Review(), "tools": e.Tools(), "tools_digest": e.Digest(), "capabilities": c}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "%s (%s) %s, %s, review: %s\n", e.Manifest.Name, e.ID, e.Version(), onOff(e.Enabled), e.Review())
				fmt.Fprintf(w, "Licence: %s · From: %s\n", e.Manifest.Licence, e.Source.Kind)
				fmt.Fprintf(w, "Starts: %s\nRemote servers: %s\nReads tokens: %s\nTalks to: %s\nFiles: %s\n",
					list(c.Commands), list(c.Remote), list(c.Credentials), list(c.Network), c.Filesystem)
				fmt.Fprintln(w, "\nTools (descriptions are shown as data):")
				for _, t := range e.Tools() {
					fmt.Fprintf(w, "  [%s] %s/%s  %s\n      %s\n", t.State, t.Server, t.Name, t.Hash[:12], t.Description)
				}
				fmt.Fprintf(w, "\nTo approve exactly these tools: kestiro extensions approve %s --digest %s\n", e.ID, e.Digest())
			})
		},
	}
}

func list(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func newExtAddCmd(app *App) *cobra.Command {
	var f sourceFlags
	cmd := &cobra.Command{
		Use:   "add [folder | https-repository]",
		Short: "Install an extension from a pinned commit or a folder (off and unreviewed)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, err := st.Install(cmd.Context(), f.source(args))
			if err != nil {
				return extErr(err)
			}
			return app.Print(e, func(w io.Writer) {
				fmt.Fprintf(w, "Installed %s (%s). It is off and not approved. Look at it with kestiro extensions show %s\n", e.Manifest.Name, e.ID, e.ID)
			})
		},
	}
	f.add(cmd)
	return cmd
}

func newExtApproveCmd(app *App) *cobra.Command {
	var digest string
	cmd := &cobra.Command{
		Use: "approve <id>", Short: "Approve the extension's current tools (by their digest)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("approving an extension"); err != nil {
				return err
			}
			if digest == "" {
				return core.Usage("give the digest that kestiro extensions show %s prints, with --digest", args[0])
			}
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			if rt, err := openGuardRuntime(cmd, app); err == nil {
				st.Pins = rt.Pins
			}
			e, err := st.Approve(cmd.Context(), args[0], digest, fndActor())
			if err != nil {
				return extErr(err)
			}
			return app.Print(e, func(w io.Writer) {
				fmt.Fprintf(w, "Approved the tools of %s. Turn it on with kestiro extensions enable %s\n", e.Manifest.Name, e.ID)
			})
		},
	}
	cmd.Flags().StringVar(&digest, "digest", "", "the tools digest you reviewed")
	return cmd
}

func openGuardRuntime(cmd *cobra.Command, app *App) (*guard.Runtime, error) {
	db, err := app.DB(cmd.Context())
	if err != nil {
		return nil, err
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	return guard.Open(cmd.Context(), db, guard.Options{Paths: &gp, ApprovalWait: -1})
}

func newExtToggleCmd(app *App, on bool) *cobra.Command {
	use, short := "disable <id>", "Turn an extension off"
	if on {
		use, short = "enable <id>", "Turn an approved extension on"
	}
	return &cobra.Command{
		Use: use, Short: short, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if on {
				if err := needPerson("turning on an extension"); err != nil {
					return err
				}
			}
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, err := st.SetEnabled(cmd.Context(), args[0], on)
			if err != nil {
				return extErr(err)
			}
			return app.Print(e, func(w io.Writer) { fmt.Fprintf(w, "%s is %s.\n", e.Manifest.Name, onOff(e.Enabled)) })
		},
	}
}

func newExtUpdateCmd(app *App) *cobra.Command {
	var commit string
	cmd := &cobra.Command{
		Use: "update <id>", Short: "Move a git extension to another pinned commit and show what changed", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, d, err := st.Update(cmd.Context(), args[0], commit)
			if err != nil {
				return extErr(err)
			}
			return app.Print(map[string]any{"extension": e, "review": e.Review(), "diff": d}, func(w io.Writer) {
				fmt.Fprintf(w, "%s moved from %s to %s.\n", e.Manifest.Name, short(d.From), short(d.To))
				fmt.Fprintf(w, "Added tools: %s\nRemoved tools: %s\nChanged tools: %s\nNew tokens read: %s\nNew hosts: %s\nNew programs: %s\n",
					list(d.AddedTools), list(d.RemovedTools), list(d.ChangedTools), list(d.NewCredentials), list(d.NewNetwork), list(d.NewCommands))
				if e.Review() != extensions.ReviewApproved {
					fmt.Fprintf(w, "It is blocked until you approve it again: kestiro extensions show %s\n", e.ID)
				}
			})
		},
	}
	cmd.Flags().StringVar(&commit, "commit", "", "the full commit to move to (40 or 64 characters)")
	return cmd
}

func short(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

func newExtCheckCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "check <id>", Short: "Start the extension's servers through Guard and compare their tools with your approval", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("checking an extension"); err != nil {
				return err
			}
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, err := st.Get(cmd.Context(), args[0])
			if err != nil {
				return extErr(err)
			}
			if err := e.Usable(); err != nil {
				return extErr(err)
			}
			rt, err := openGuardRuntime(cmd, app)
			if err != nil {
				return err
			}
			st.Pins = rt.Pins
			gw := gateway.New(rt, gateway.Options{ApprovalWait: -1})
			defer gw.Close()
			conns, err := openConnectors(cmd.Context(), app)
			if err != nil {
				return err
			}
			id := gateway.Identity{Agent: "extension-check-" + e.ID, Team: "extensions", Source: "extension"}
			for _, srv := range e.Manifest.Servers {
				s, err := st.Connect(cmd.Context(), e.ID, extensions.ConnectOptions{Server: srv.Name, Guard: gw, Identity: id, Secret: conns.Secret})
				if err != nil {
					return extErr(err)
				}
				_ = s.Close()
			}
			app.Infof("%s offers the tools you approved.", e.Manifest.Name)
			return nil
		},
	}
}

func newExtRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "remove <id>", Short: "Remove an extension", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openExtensions(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := st.Remove(cmd.Context(), args[0]); err != nil {
				return extErr(err)
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
}
