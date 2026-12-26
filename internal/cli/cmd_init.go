// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

type initOutput struct {
	Project      *config.Project `json:"project"`
	Path         string          `json:"path"`
	RepoPath     string          `json:"repo_path,omitempty"`
	Created      bool            `json:"created"`
	Updated      bool            `json:"updated,omitempty"`
	Model        string          `json:"model,omitempty"`
	RepoIgnored  bool            `json:"repo_settings_ignored,omitempty"`
	NextCommands []string        `json:"next,omitempty"`
}

func newInitCmd(app *App) *cobra.Command {
	var force, repo bool
	var name, testCmd, buildCmd string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Detect the stack and set up Kestiro for this project",
		Long: `Looks at file names and package manifests in the project folder to find the
languages, package managers, and test and build commands, then saves your own copy
of the project settings under ~/.kestiro/projects/. Nothing is run, and nothing in
the repository is followed as an instruction.

A settings file inside the repository (.kestiro/project.yaml) is only read when you
pass --repo-config to a command. Use --repo to write one for your team.

Choose the model at the same time with --model provider:model.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := app.Project()
			home, err := store.Home()
			if err != nil {
				return err
			}
			userPath, err := config.UserProjectPath(home, dir)
			if err != nil {
				return err
			}
			out := initOutput{Path: userPath}

			existing, _, err := config.LoadProject(home, dir, false)
			if err != nil && !force {
				return core.Usage("%v (use --force to detect again)", err)
			}
			if existing != nil && !force {
				out.Project = existing
				// Corrections given as flags apply to the saved copy without
				// detecting again.
				changed := false
				if name != "" && name != existing.Name {
					existing.Name, changed = name, true
				}
				if cmd.Flags().Changed("test-cmd") && testCmd != existing.TestCommand {
					existing.TestCommand, changed = testCmd, true
				}
				if cmd.Flags().Changed("build-cmd") && buildCmd != existing.BuildCommand {
					existing.BuildCommand, changed = buildCmd, true
				}
				if changed {
					if err := config.SaveProject(userPath, existing); err != nil {
						return err
					}
					out.Updated = true
				}
			} else {
				p, err := config.Detect(dir)
				if err != nil {
					return core.Usage("%v", err)
				}
				if name != "" {
					p.Name = name
				}
				if cmd.Flags().Changed("test-cmd") {
					p.TestCommand = testCmd
				}
				if cmd.Flags().Changed("build-cmd") {
					p.BuildCommand = buildCmd
				}
				if err := config.SaveProject(userPath, p); err != nil {
					return err
				}
				out.Project, out.Created = p, true
			}

			root := out.Project.Root
			if root == "" {
				if root, err = filepath.Abs(dir); err != nil {
					return fmt.Errorf("resolve project folder: %w", err)
				}
			}
			repoPath := filepath.Join(root, filepath.FromSlash(config.RepoProjectFile))
			if repo {
				if fileExists(repoPath) && !force {
					return core.Usage("%s already exists; use --force to replace it", repoPath)
				}
				shared := *out.Project
				shared.Root = "" // machine-specific; not for the shared copy
				if err := config.SaveProject(repoPath, &shared); err != nil {
					return err
				}
				out.RepoPath = repoPath
			} else if fileExists(repoPath) {
				out.RepoIgnored = true
			}

			// Model choice: --model sets the default model.
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			if app.Model != "" {
				ref, err := router.ParseRef(app.Model)
				if err != nil {
					return err
				}
				cfgPath, err := config.Path(app.ConfigPath)
				if err != nil {
					return err
				}
				if cfg, err = config.Set(cfgPath, "model.default", ref.String()); err != nil {
					return mapConfigErr(err)
				}
			}
			out.Model = cfg.Model.Default
			if out.Model == "" {
				out.NextCommands = append(out.NextCommands, "kestiro models connect <provider>", "kestiro models set default <provider:model>")
			}
			out.NextCommands = append(out.NextCommands, "kestiro scan --plan")

			return app.Print(out, func(w io.Writer) {
				p := out.Project
				switch {
				case out.Created:
					fmt.Fprintf(w, "Set up %s.\n", p.Name)
				case out.Updated:
					fmt.Fprintf(w, "Updated the settings for %s.\n", p.Name)
				default:
					fmt.Fprintf(w, "%s is already set up (use --force to detect again).\n", p.Name)
				}
				list := func(v []string) string {
					if len(v) == 0 {
						return "none found"
					}
					return strings.Join(v, ", ")
				}
				orNone := func(s string) string {
					if s == "" {
						return "not found (set it with --test-cmd)"
					}
					return s
				}
				fmt.Fprintf(w, "  Languages:        %s\n", list(p.Languages))
				fmt.Fprintf(w, "  Package managers: %s\n", list(p.PackageManagers))
				fmt.Fprintf(w, "  Test command:     %s\n", orNone(p.TestCommand))
				if p.BuildCommand != "" {
					fmt.Fprintf(w, "  Build command:    %s\n", p.BuildCommand)
				}
				fmt.Fprintf(w, "  Protected:        %s\n", list(p.ProtectedBranches))
				if out.Model != "" {
					fmt.Fprintf(w, "  Model:            %s\n", out.Model)
				}
				fmt.Fprintf(w, "Saved to %s\n", out.Path)
				if out.RepoPath != "" {
					fmt.Fprintf(w, "Shared copy written to %s (read only with --repo-config).\n", out.RepoPath)
				}
				if out.RepoIgnored {
					fmt.Fprintf(w, "This repository has its own %s. Kestiro ignores it unless you pass --repo-config.\n", config.RepoProjectFile)
				}
				fmt.Fprintln(w, "\nNext:")
				for _, n := range out.NextCommands {
					fmt.Fprintln(w, "  "+n)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "detect again and replace the saved settings")
	cmd.Flags().BoolVar(&repo, "repo", false, "also write .kestiro/project.yaml in the project for your team")
	cmd.Flags().StringVar(&name, "name", "", "project name (default: folder name)")
	cmd.Flags().StringVar(&testCmd, "test-cmd", "", "test command, if detection is wrong")
	cmd.Flags().StringVar(&buildCmd, "build-cmd", "", "build command, if detection is wrong")
	return cmd
}
