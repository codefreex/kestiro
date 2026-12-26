// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Commands around kestiro verify that get a project ready for a proof:
// verify check, verify settings, verify registry and verify packages.

func newVerifyCheckCmd(app *App) *cobra.Command {
	var file, sb, image string
	cmd := &cobra.Command{
		Use:   "check [-- <test command>]",
		Short: "Check that this project's packages install and its tests run",
		Long: `Installs the project's packages and runs its own tests the way a proof runs: the packages come only
from the project's own registries, and the tests then run with the network off. It needs no model and
costs nothing, so it is a good first step before kestiro verify and kestiro fix.

Examples:
  kestiro verify check
  kestiro verify check --file services/api/app.py
  kestiro verify check -- npm run test:unit`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if sb == sandbox.PreferBasic {
				return core.Refused("this check needs real isolation (Docker or stronger); the basic runner only runs your own test commands")
			}
			s := &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sb, Image: image, Log: func(m string) { app.Infof("%s", m) }}
			c, err := s.Check(cmd.Context(), app.Project(), file, args, app.Offline, "")
			if err != nil {
				var pe *verify.PackagesError
				if errors.As(err, &pe) && pe.Output != "" {
					app.Infof("The package manager said:\n%s", indentLines(tailLines(pe.Output, 40), "  "))
				}
				return err
			}
			if err := app.Print(c, func(w io.Writer) { printVerifyCheck(w, c) }); err != nil {
				return err
			}
			if !c.Passed {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("the project's own tests did not pass here, so a proof may not run either")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "a file of the part of the project to check (for a repository with several projects)")
	isolationFlag(cmd.Flags(), &sb, sandbox.PreferAuto, "isolation to use: auto, microvm, gvisor or docker")
	cmd.Flags().StringVar(&image, "image", "", "container image (default: chosen from the project)")
	return cmd
}

func printVerifyCheck(w io.Writer, c *verify.CheckResult) {
	where := ""
	if c.Dir != "" && c.Dir != "." {
		where = " in " + c.Dir
	}
	fmt.Fprintf(w, "%s%s\n", c.Project, where)
	if c.From != "" {
		fmt.Fprintf(w, "  Version:   %s (from %s)\n", c.Version, c.From)
	}
	fmt.Fprintf(w, "  Image:     %s\n", c.Image)
	fmt.Fprintf(w, "  Isolation: %s (%s)\n", c.Isolation, c.Runner)
	if c.Note != "" {
		fmt.Fprintf(w, "             %s\n", c.Note)
	}
	printPackages(w, "  Packages:  ", c.Packages)
	if len(c.Command) > 0 {
		res := "passed"
		switch {
		case c.TimedOut:
			res = "ran out of time"
		case c.Limit != "":
			res = "stopped at the " + c.Limit + " limit"
		case c.NoTests:
			res = "none ran"
		case !c.Passed:
			res = fmt.Sprintf("failed (exit code %d)", c.ExitCode)
		}
		fmt.Fprintf(w, "  Tests:     %s in %.1f s with the network off: %s\n", res, c.Seconds, strings.Join(c.Command, " "))
	} else {
		fmt.Fprintf(w, "  Tests:     Kestiro does not know this project's test command; give one after --\n")
	}
	if c.NoTests {
		fmt.Fprintf(w, "             The command ended well but ran no test. To check another one, put it after --\n")
	}
	for _, n := range c.Notes {
		fmt.Fprintf(w, "  Note:      %s\n", n)
	}
	if !c.Passed && c.Output != "" {
		fmt.Fprintf(w, "\n%s\n", indentLines(tailLines(c.Output, 40), "  "))
	}
}

// printPackages says where a project's packages came from.
func printPackages(w io.Writer, label string, p *sandbox.PackagesInfo) {
	if p == nil {
		return
	}
	from := "no registry needed"
	if len(p.Hosts) > 0 {
		from = "from " + strings.Join(p.Hosts, ", ")
	}
	if p.Reused {
		fmt.Fprintf(w, "%sinstalled %s, %s; reused\n", label, p.InstalledAt.Local().Format("2 Jan 2006 15:04"), from)
	} else {
		fmt.Fprintf(w, "%sinstalled in %.0f s, %s\n", label, p.Seconds, from)
	}
	if p.Isolation != "" {
		// Not always the same as for the run: a virtual machine gets its
		// packages from a container.
		fmt.Fprintf(w, "%sinstalled in a %s\n", strings.Repeat(" ", len(label)), p.Isolation)
	}
	if p.Warning != "" {
		fmt.Fprintf(w, "%s%s\n", strings.Repeat(" ", len(label)), p.Warning)
	}
}

func indentLines(s, by string) string {
	return by + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+by)
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func newVerifySettingsCmd(app *App) *cobra.Command {
	var set verify.Settings
	var add []string
	var clearAll bool
	cmd := &cobra.Command{
		Use:   "settings",
		Short: "Show or change how this project's packages are installed for a proof",
		Long: `Shows or changes how Kestiro installs this project's packages before a proof. The settings are kept
in your Kestiro folder on this computer, not in the project, so a project cannot change them itself.

Examples:
  kestiro verify settings
  kestiro verify settings --system-package libpq-dev --system-package libxml2-dev
  kestiro verify settings --memory 4096 --install-minutes 60
  kestiro verify settings --install-command "npm ci --legacy-peer-deps"
  kestiro verify settings --image corp/shop-tests:3 --packages-in-image
  kestiro verify settings --clear`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			cur, err := verify.LoadSettings(home, app.Project())
			if err != nil && !clearAll { // settings that cannot be read can still be cleared
				return err
			}
			f := cmd.Flags()
			if clearAll {
				cur = verify.Settings{}
			}
			changed := clearAll
			for name, apply := range map[string]func(){
				"image":             func() { cur.Image = strings.TrimSpace(set.Image) },
				"packages-in-image": func() { cur.PackagesInImage = set.PackagesInImage },
				"install-command":   func() { cur.Install = strings.TrimSpace(set.Install) },
				"build-command":     func() { cur.Build = strings.TrimSpace(set.Build) },
				"memory":            func() { cur.MemoryMB = set.MemoryMB },
				"install-minutes":   func() { cur.InstallMinute = set.InstallMinute },
				"system-package": func() {
					for _, p := range add {
						if p = strings.TrimSpace(p); p != "" && !containsString(cur.SystemPackages, p) {
							cur.SystemPackages = append(cur.SystemPackages, p)
						}
					}
				},
			} {
				if f.Changed(name) {
					apply()
					changed = true
				}
			}
			if changed {
				if err := verify.SaveSettings(home, app.Project(), cur); err != nil {
					return err
				}
			}
			return app.Print(cur, func(w io.Writer) { printProofSettings(w, app.Project(), cur, changed) })
		},
	}
	f := cmd.Flags()
	f.StringVar(&set.Image, "image", "", "container image to use for this project")
	f.BoolVar(&set.PackagesInImage, "packages-in-image", false, "the image already has the project's packages, so nothing is installed (works without a network)")
	f.StringArrayVar(&add, "system-package", nil, "system package the project needs, for example libpq-dev (repeat for more)")
	f.StringVar(&set.Install, "install-command", "", "command that installs the packages, instead of the one Kestiro picks")
	f.StringVar(&set.Build, "build-command", "", "command that runs after it with the network off")
	f.IntVar(&set.MemoryMB, "memory", 0, "memory limit in MB")
	f.IntVar(&set.InstallMinute, "install-minutes", 0, "time limit for installing packages")
	f.BoolVar(&clearAll, "clear", false, "go back to what Kestiro picks by itself")
	return cmd
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func printProofSettings(w io.Writer, root string, s verify.Settings, saved bool) {
	if saved {
		fmt.Fprintf(w, "Saved for %s\n", root)
	} else {
		fmt.Fprintf(w, "%s\n", root)
	}
	line := func(k, v string) {
		if v == "" || v == "0" {
			v = "chosen by Kestiro"
		}
		fmt.Fprintf(w, "  %-18s %s\n", k, v)
	}
	mem, min := "", ""
	if s.MemoryMB > 0 {
		mem = fmt.Sprintf("%d MB", s.MemoryMB)
	}
	if s.InstallMinute > 0 {
		min = fmt.Sprintf("%d minutes", s.InstallMinute)
	}
	line("Image", s.Image)
	if s.PackagesInImage {
		line("Packages", "already in the image")
	}
	line("System packages", strings.Join(s.SystemPackages, ", "))
	line("Install command", s.Install)
	line("Build command", s.Build)
	line("Memory", mem)
	line("Install time", min)
}

func newVerifyRegistryCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "registry",
		Short: "Allow a private package registry for proofs and fixes",
		Long: `Kestiro installs a project's packages from the public registries of its language only. Add your own
registry here when a project needs one. Its token stays outside the isolated run: Kestiro adds it to
requests for that host itself, so the project's code never sees it.

Examples:
  kestiro verify registry add npm.corp.example --private --token-env NPM_TOKEN
  kestiro verify registry add https://pypi.corp.example/simple --type pypi --user bot --token-stdin
  kestiro verify registry list
  kestiro verify registry remove npm.corp.example`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newVerifyRegistryAddCmd(app), newVerifyRegistryListCmd(app), newVerifyRegistryRemoveCmd(app))
	return cmd
}

func newVerifyRegistryAddCmd(app *App) *cobra.Command {
	var r verify.Registry
	var stdin, only bool
	cmd := &cobra.Command{
		Use:   "add <host or https address>",
		Short: "Allow a package registry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if stdin && r.TokenEnv != "" {
				return core.Usage("use --token-env or --token-stdin, not both")
			}
			if r.User != "" && !stdin && r.TokenEnv == "" {
				return core.Usage("--user needs a password or token: add --token-env or --token-stdin")
			}
			home, err := store.Home()
			if err != nil {
				return err
			}
			r.Host = args[0]
			if only {
				r.Projects = []string{app.Project()}
			}
			var secret string
			var ks *keys.Store
			if stdin {
				if secret, err = readSecret(cmd, "Token for the registry: "); err != nil {
					return err
				}
				if secret = strings.TrimSpace(secret); secret == "" {
					return core.Usage("no token was given")
				}
				cfg, err := loadUserConfig(app)
				if err != nil {
					return err
				}
				if ks, err = openKeyStore(cmd.Context(), cfg); err != nil {
					return err
				}
			}
			if err := verify.AddRegistry(home, r, secret, ks); err != nil {
				return err
			}
			list, err := verify.Registries(home)
			if err != nil {
				return err
			}
			return app.Print(list, func(w io.Writer) { printRegistries(w, list) })
		},
	}
	f := cmd.Flags()
	f.StringVar(&r.Type, "type", "", "pypi or go when Kestiro should point pip, uv or go at it (other tools read the address from the project)")
	f.BoolVar(&r.Private, "private", false, "the registry has an address inside your own network")
	f.BoolVar(&r.Git, "git", false, "also allow reading Git repositories from this host")
	f.StringVar(&r.User, "user", "", "user name, when the registry wants a name and password")
	f.StringVar(&r.TokenEnv, "token-env", "", "environment variable that holds the token")
	f.BoolVar(&stdin, "token-stdin", false, "read the token from standard input and keep it in the system keychain")
	f.BoolVar(&only, "this-project", false, "allow it for this project only")
	return cmd
}

func newVerifyRegistryListCmd(app *App) *cobra.Command {
	return &cobra.Command{Use: "list", Short: "Show the registries you allowed", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			list, err := verify.Registries(home)
			if err != nil {
				return err
			}
			if list == nil {
				list = []verify.Registry{}
			}
			return app.Print(list, func(w io.Writer) { printRegistries(w, list) })
		}}
}

func newVerifyRegistryRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{Use: "remove <host>", Short: "Stop allowing a registry and forget its token", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			ks, err := openKeyStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			ok, err := verify.RemoveRegistry(home, args[0], ks)
			if err != nil {
				return err
			}
			if !ok {
				return core.Usage("%s is not in the list; see kestiro verify registry list", args[0])
			}
			return app.Print(map[string]string{"removed": strings.ToLower(args[0])}, func(w io.Writer) {
				fmt.Fprintf(w, "Removed %s.\n", strings.ToLower(args[0]))
			})
		}}
}

func printRegistries(w io.Writer, list []verify.Registry) {
	if len(list) == 0 {
		fmt.Fprintln(w, "No registries added. Packages come from the public registries of each project's language.")
		return
	}
	for _, r := range list {
		var d []string
		if r.Type != "" {
			d = append(d, r.Type)
		}
		if r.Private {
			d = append(d, "inside your network")
		}
		if r.Git {
			d = append(d, "Git")
		}
		switch {
		case r.TokenEnv != "":
			d = append(d, "token from $"+r.TokenEnv)
		case r.Stored:
			d = append(d, "token in the key storage")
		}
		if len(r.Projects) > 0 {
			d = append(d, "only for "+strings.Join(r.Projects, ", "))
		}
		if len(d) == 0 {
			d = append(d, "no token")
		}
		fmt.Fprintf(w, "%-34s %s\n", r.Host, strings.Join(d, "; "))
	}
}

// packagesUnavailable says where the kept packages are and what to do.
func packagesUnavailable(err error) error {
	why := strings.TrimPrefix(err.Error(), sandbox.ErrUnavailable.Error()+": ")
	return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("Kestiro keeps installed packages in Docker or Podman, which cannot be used right now (%s). Start it and try again", why)}
}

func newVerifyPackagesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "packages",
		Short: "Show the installed packages Kestiro keeps for proofs",
		Long: `Kestiro keeps each project's installed packages, so the next proof starts at once. They are installed
again when the project's lock file changes, and for each branch. Only the newest ones are kept.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sets, err := (&verify.Sandbox{Runners: vfySandboxRunners()}).Packages(cmd.Context())
			if err != nil {
				return packagesUnavailable(err)
			}
			if sets == nil {
				sets = []sandbox.PackageSet{}
			}
			return app.Print(sets, func(w io.Writer) {
				if len(sets) == 0 {
					fmt.Fprintln(w, "No installed packages are kept yet.")
				}
				for _, s := range sets {
					base, _, _ := strings.Cut(s.Info.Base, "@")
					if base == "" { // the layer under a project's packages
						base = "system: " + strings.Join(s.Info.SystemPackages, " ")
					}
					fmt.Fprintf(w, "%-17s %-9s %-28s %s\n", s.Info.InstalledAt.Local().Format(time.DateTime)[:16], s.Size, base, strings.Join(s.Info.Hosts, ", "))
				}
			})
		},
	}
	cmd.AddCommand(&cobra.Command{Use: "clear", Short: "Delete them, so they are installed again next time", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := (&verify.Sandbox{Runners: vfySandboxRunners()}).ClearPackages(cmd.Context())
			if err != nil {
				return packagesUnavailable(err)
			}
			return app.Print(map[string]int{"deleted": n}, func(w io.Writer) { fmt.Fprintf(w, "Deleted %d.\n", n) })
		}})
	return cmd
}
