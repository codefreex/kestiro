// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/extensions/pinned"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/store"
)

// autoInteractive reports whether a person is at the terminal. Turning
// on skills and extensions, approving tools, storing tokens and reviewing
// scheduled jobs are a person's actions, never an agent's. Tests replace it.
var autoInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// autoFetch tunes pinned sources; only tests allow file:// repositories.
var autoFetch pinned.Options

func needPerson(what string) error {
	if !autoInteractive() {
		return core.Refused("%s needs a person at an interactive terminal; agents cannot do it for themselves", what)
	}
	return nil
}

func openSkills(ctx context.Context, app *App) (*skills.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	st := skills.New(db, home)
	st.Fetch = autoFetch
	return st, nil
}

func openExtensions(ctx context.Context, app *App) (*extensions.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	st := extensions.New(db, home)
	st.Fetch = autoFetch
	return st, nil
}

func openConnectors(ctx context.Context, app *App) (*connectors.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := loadUserConfig(app)
	if err != nil {
		return nil, err
	}
	ks, err := openKeyStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &connectors.Store{DB: db, Keys: ks}, nil
}

// sourceFlags are the flags that say where to install from.
type sourceFlags struct{ git, commit, subdir, path string }

func (f *sourceFlags) add(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.git, "git", "", "https address of a git repository")
	fl.StringVar(&f.commit, "commit", "", "the full commit to pin, 40 or 64 characters (required with --git)")
	fl.StringVar(&f.subdir, "subdir", "", "folder inside the repository")
	fl.StringVar(&f.path, "path", "", "a folder on this machine")
}

func (f sourceFlags) source(args []string) pinned.Source {
	s := pinned.Source{Git: f.git, Commit: strings.ToLower(f.commit), Subdir: f.subdir, Path: f.path}
	if len(args) == 1 && s.Git == "" && s.Path == "" {
		if strings.HasPrefix(args[0], "https://") {
			s.Git = args[0]
		} else {
			s.Path = args[0]
		}
	}
	return s
}

// installErr turns install problems into usage errors (exit 2) with the
// package's plain message.
func installErr(err error) error {
	switch {
	case errors.Is(err, pinned.ErrUnpinned), errors.Is(err, pinned.ErrInvalid), errors.Is(err, pinned.ErrTooLarge),
		errors.Is(err, skills.ErrInvalid), errors.Is(err, skills.ErrExists), errors.Is(err, extensions.ErrInvalid), errors.Is(err, extensions.ErrExists):
		return core.Usage("%s", plainMsg(err))
	case errors.Is(err, skills.ErrNotFound), errors.Is(err, extensions.ErrNotFound):
		return core.Usage("%s", plainMsg(err))
	}
	return err
}

func plainMsg(err error) string {
	msg := err.Error()
	for _, e := range []error{pinned.ErrUnpinned, pinned.ErrInvalid, skills.ErrInvalid, extensions.ErrInvalid} {
		msg = strings.TrimPrefix(msg, e.Error()+": ")
	}
	return msg
}

func newSkillsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skills",
		Short: "Manage the skills Kestiro's agent may load",
		Long: `A skill is a folder with a SKILL.md file: a short guide the agent can load for one kind of job
(for example a dependency review). Built-in skills ship with Kestiro. Others install from a git
repository pinned to a full commit, from a folder, or from a signed registry, and start turned
off. Nothing in a skill is run when it is installed, and a repository's own .kestiro folder is
never loaded on its own.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newSkillsListCmd(app), newSkillsShowCmd(app), newSkillsAddCmd(app), newSkillsToggleCmd(app, true),
		newSkillsToggleCmd(app, false), newSkillsRemoveCmd(app), newSkillsExportCmd(app),
		newSkillsBrowseCmd(app), newSkillsInstallCmd(app), newSkillsRegistryCmd(app))
	return cmd
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func newSkillsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List skills", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			all, err := st.List(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(all, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tNAME\tSTATE\tFROM")
				for _, s := range all {
					from := s.Source.Kind
					if s.Source.Commit != "" {
						from += " " + s.Source.Commit[:12]
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.ID, s.Meta.Name, onOff(s.Enabled), from)
				}
				tw.Flush()
			})
		},
	}
}

func newSkillsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "show <id>", Short: "Show a skill's details and instructions", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			s, err := st.Get(cmd.Context(), args[0])
			if err != nil {
				return installErr(err)
			}
			body, err := st.Instructions(s)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"skill": s, "version": s.Version(), "instructions": body, "scripts": s.HasScripts()}, func(w io.Writer) {
				fmt.Fprintf(w, "%s (%s), %s\n%s\n", s.Meta.Name, s.ID, onOff(s.Enabled), s.Meta.Description)
				fmt.Fprintf(w, "Version: %s · From: %s · Tools: %s\n", s.Version(), s.Source.Kind, strings.Join(s.Meta.Tools, ", "))
				if sc := s.HasScripts(); len(sc) > 0 {
					fmt.Fprintf(w, "Files that look runnable (Kestiro never runs them): %s\n", strings.Join(sc, ", "))
				}
				fmt.Fprintf(w, "\n--- instructions (shown as data) ---\n%s\n", body)
			})
		},
	}
}

func newSkillsAddCmd(app *App) *cobra.Command {
	var f sourceFlags
	cmd := &cobra.Command{
		Use:   "add [folder | https-repository]",
		Short: "Install a skill from a pinned commit or a folder (it starts turned off)",
		Example: `  kestiro skills add --git https://github.com/acme/skills --commit 0123456789abcdef0123456789abcdef01234567 --subdir header-review
  kestiro skills add ./my-skill`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			s, err := st.Install(cmd.Context(), f.source(args), fndActor())
			if err != nil {
				return installErr(err)
			}
			return app.Print(s, func(w io.Writer) {
				fmt.Fprintf(w, "Installed %s (%s). It is off; turn it on with kestiro skills enable %s\n", s.Meta.Name, s.ID, s.ID)
				if sc := s.HasScripts(); len(sc) > 0 {
					fmt.Fprintf(w, "It contains files that look runnable: %s. Kestiro did not run them.\n", strings.Join(sc, ", "))
				}
			})
		},
	}
	f.add(cmd)
	return cmd
}

func newSkillsToggleCmd(app *App, on bool) *cobra.Command {
	use, short := "disable <id>", "Turn a skill off"
	if on {
		use, short = "enable <id>", "Turn a skill on"
	}
	return &cobra.Command{
		Use: use, Short: short, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if on {
				if err := needPerson("turning on a skill"); err != nil {
					return err
				}
			}
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			s, err := st.SetEnabled(cmd.Context(), args[0], on, fndActor())
			if err != nil {
				return installErr(err)
			}
			return app.Print(s, func(w io.Writer) { fmt.Fprintf(w, "%s is %s.\n", s.Meta.Name, onOff(s.Enabled)) })
		},
	}
}

func newSkillsRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "remove <id>", Short: "Remove an installed skill", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := st.Remove(cmd.Context(), args[0]); err != nil {
				if errors.Is(err, skills.ErrBuiltin) {
					return core.Usage("built-in skills cannot be removed; turn it off with kestiro skills disable %s", args[0])
				}
				return installErr(err)
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
}

func newSkillsExportCmd(app *App) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use: "export <id>", Short: "Write a skill's folder as a zip file", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openSkills(cmd.Context(), app)
			if err != nil {
				return err
			}
			if out == "" {
				out = args[0] + ".zip"
			}
			f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return core.Usage("cannot write %s: %v", out, err)
			}
			if err := st.Export(cmd.Context(), args[0], f); err != nil {
				f.Close()
				_ = os.Remove(out)
				return installErr(err)
			}
			if err := f.Close(); err != nil {
				return err
			}
			app.Infof("Wrote %s.", out)
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", "", "file to write (default <id>.zip)")
	return cmd
}
