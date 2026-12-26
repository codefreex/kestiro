// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/harden"
	"github.com/codefreex/kestiro/pkg/store"
)

// newHardenCmd builds `kestiro harden`: a read-only host baseline and
// reversible fixes for it.
func newHardenCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "harden",
		Short: "Check a server or computer for unsafe settings and fix them, with undo",
		Long: `Check this machine against a security baseline and fix what is unsafe. Every
fix can be undone.

  Linux:   SSH, sudo, accounts, open ports, databases and control services
           open to the network, firewall, updates, kernel settings, file
           permissions, certificates, nginx, Apache, PHP, Redis, PostgreSQL,
           MySQL, MongoDB, Elasticsearch
  Windows: firewall, Microsoft Defender, BitLocker, Remote Desktop, file
           sharing, login methods, updates, outdated encryption, open ports
  macOS:   FileVault, firewall, Gatekeeper, updates, sharing, login and lock
           screen, open ports

Items name the matching numbers of the CIS benchmark for the system where
there are any (Ubuntu, Debian, the Red Hat family, Windows and macOS).

"check" never changes anything. "apply" shows exactly what it will change
and needs --yes. Each change is made on its own, tested, and taken back at
once if a service does not come back healthy. "undo" restores what was there
before.`,
		Example: `  sudo kestiro harden check
  sudo kestiro harden apply            # preview, changes nothing
  sudo kestiro harden apply --yes      # make the changes
  sudo kestiro harden confirm          # keep them, from a new SSH connection
  sudo kestiro harden undo`,
	}
	cmd.AddCommand(newHardenCheckCmd(app), newHardenApplyCmd(app), newHardenConfirmCmd(app), newHardenUndoCmd(app))
	return cmd
}

func hardenStatusMark(s harden.Status) string {
	switch s {
	case harden.StatusPass:
		return "[ok]  "
	case harden.StatusFail:
		return "[fix] "
	case harden.StatusUnknown:
		return "[?]   "
	}
	return "[-]   "
}

func hardenOSLabel(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "darwin":
		return "macOS"
	}
	return goos
}

func printHardenReport(w io.Writer, r harden.Report, all bool) {
	host := r.Hostname
	if host == "" {
		host = "this machine"
	}
	fmt.Fprintf(w, "Security baseline for %s (%s)\n", host, hardenOSLabel(r.OS))
	fmt.Fprintf(w, "%s. %d of %d items in order (score %d/100), %d need attention, %d could not be checked, %d about software that is not here\n",
		r.Rating, r.Passed, r.Passed+r.Failed, r.Score, r.Failed, r.Unknown, r.NotUsed)
	area := ""
	for _, c := range r.Checks {
		if !all && (c.Status == harden.StatusPass || c.Status == harden.StatusNotApplicable) {
			continue
		}
		if c.Area != area {
			area = c.Area
			fmt.Fprintf(w, "\n%s\n", area)
		}
		line := hardenStatusMark(c.Status) + c.Title
		if c.Status == harden.StatusFail {
			line += " (" + string(c.Severity) + ")"
		}
		fmt.Fprintln(w, line)
		if c.Current != "" && c.Status != harden.StatusPass {
			fmt.Fprintf(w, "      Now:      %s\n", c.Current)
		}
		if c.Detail != "" && c.Status != harden.StatusPass {
			fmt.Fprintf(w, "      Why:      %s\n", c.Detail)
		}
		if c.Status != harden.StatusFail {
			continue
		}
		fmt.Fprintf(w, "      Expected: %s\n", c.Expected)
		if c.AutoFix {
			fmt.Fprintf(w, "      Fix:      kestiro harden apply --only %s\n                or by hand: %s\n", c.ID, c.Fix)
			if c.ByName != "" {
				fmt.Fprintf(w, "      Careful:  %s\n", c.ByName)
			}
		} else if c.Fix != "" {
			fmt.Fprintf(w, "      Fix:      %s\n", c.Fix)
		}
		if len(c.References) > 0 {
			var n []string
			for _, ref := range c.References {
				n = append(n, ref.Item)
			}
			fmt.Fprintf(w, "      See:      %s, %s\n", c.References[0].Benchmark, strings.Join(n, ", "))
		}
	}
	if r.Note != "" {
		fmt.Fprintf(w, "\n%s\n", r.Note)
	}
	fmt.Fprint(w, "\nNothing was changed.")
	if !all && r.Passed > 0 {
		fmt.Fprint(w, " Show the items that are in order with --all.")
	}
	fmt.Fprintln(w)
}

func newHardenCheckCmd(app *App) *cobra.Command {
	var failOn string
	var all bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check this machine against the baseline (changes nothing)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var threshold core.Severity
			if failOn != "" {
				s, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("%v", err)
				}
				threshold = s
			}
			rep, err := harden.CheckHost(cmd.Context(), harden.OSSystem{})
			if errors.Is(err, harden.ErrUnsupportedOS) {
				return core.Usage("%v", err)
			}
			if err != nil {
				return err
			}
			if err := app.Print(rep, func(w io.Writer) { printHardenReport(w, rep, all) }); err != nil {
				return err
			}
			if threshold != "" {
				if n := rep.FailedAtOrAbove(threshold); n > 0 {
					return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d baseline item(s) at %s or above need attention", n, threshold)}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 1 if an item at this severity or above fails (critical, high, medium, low)")
	cmd.Flags().BoolVar(&all, "all", false, "also show the items that are in order or not used here")
	return cmd
}

func printHardenPlan(w io.Writer, p harden.Plan) {
	if len(p.Changes) == 0 {
		fmt.Fprintln(w, "Nothing to change automatically.")
	} else {
		fmt.Fprintf(w, "These %d change(s) will be made, one at a time:\n", len(p.Changes))
		for i, c := range p.Changes {
			fmt.Fprintf(w, "\n%d. %s\n", i+1, c.Title)
			if c.Warning != "" {
				fmt.Fprintf(w, "   Careful: %s\n", c.Warning)
			}
			for _, f := range c.Files {
				what := "edit"
				if !f.Existed {
					what = "create"
				}
				fmt.Fprintf(w, "   File (%s, backed up first): %s\n", what, f.Path)
			}
			if c.Diff != "" {
				for _, line := range strings.Split(strings.TrimRight(c.Diff, "\n"), "\n") {
					fmt.Fprintf(w, "     %s\n", line)
				}
			}
			for _, s := range c.Settings {
				kind, name, _ := strings.Cut(s.ID, ":")
				fmt.Fprintf(w, "   Set %s %s: %s -> %s\n", strings.ReplaceAll(kind, "-", " "), name, s.Before, s.After)
			}
			if len(c.Commands) > 0 {
				fmt.Fprintln(w, "   Then:")
				for _, cm := range c.Commands {
					fmt.Fprintf(w, "     - %s\n", cm)
				}
				fmt.Fprintln(w, "     - if any step fails, put everything back straight away")
			}
		}
	}
	for _, c := range p.Changes {
		if c.NeedsConfirm {
			fmt.Fprintln(w, "\nIf you are connected over SSH, changes to SSH, the firewall and remote login wait for you: log in once more and run\n\"kestiro harden confirm\" there. Without that they are taken back by themselves.")
			break
		}
	}
	if len(p.Skipped) > 0 {
		fmt.Fprintln(w, "\nNot changed automatically:")
		for _, s := range p.Skipped {
			fmt.Fprintf(w, "  - %s: %s\n", s.Title, s.Reason)
		}
	}
}

func newHardenApplyCmd(app *App) *cobra.Command {
	var only []string
	var healthURL, healthCmd string
	var confirmIn time.Duration
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Fix unsafe settings, with undo (preview unless --yes)",
		Long: `Show the exact changes that fix failing baseline items, and make them when
--yes is given. Changes are made one at a time. For each one Kestiro keeps
what was there, tests the new settings, reloads the service, and checks that
the item is in order, that the service runs and that every open port still
answers. If anything is wrong, that change is taken back at once.

Changes that can stop something in use, such as turning on the firewall, are
made only when you name them with --only.

When you are connected over SSH, changes to SSH and the firewall are taken
back by themselves after 5 minutes unless you log in once more and run
"kestiro harden confirm" there. So a mistake cannot lock you out.

Add your own check with --health-url or --health-command, for example the
address of your website. It must work before the first change and after each
one.`,
		Example: `  sudo kestiro harden apply
  sudo kestiro harden apply --yes --health-url https://example.com/health
  sudo kestiro harden apply --only linux.firewall --yes`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// A terminal that is closed takes the change that is under way back.
			ctx, end := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer end()
			eng, err := harden.NewEngine()
			if err != nil {
				return err
			}
			if confirmIn < time.Minute || confirmIn > time.Hour {
				return core.Usage("--confirm-within must be between 1m and 1h")
			}
			eng.ConfirmWithin, eng.ScheduleUndo, eng.CancelUndo = confirmIn, hardenScheduleUndo, hardenCancelUndo
			if eng.Health, err = hardenHealth(healthURL, healthCmd); err != nil {
				return err
			}
			rep, err := harden.CheckHost(ctx, eng.Sys)
			if errors.Is(err, harden.ErrUnsupportedOS) {
				return core.Usage("%v", err)
			}
			if err != nil {
				return err
			}
			plan, err := eng.PlanFixes(ctx, rep, hardenSplitIDs(only))
			if err != nil {
				return err
			}
			if !app.Yes || len(plan.Changes) == 0 {
				if err := app.Print(map[string]any{"applied": false, "plan": plan}, func(w io.Writer) { printHardenPlan(w, plan) }); err != nil {
					return err
				}
				if len(plan.Changes) == 0 {
					return nil
				}
				return core.Usage("Nothing was changed. Run again with --yes to make these changes.")
			}
			if err := infraNotStopped(ctx, app); err != nil {
				return err
			}
			run, done, stopped, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer done()
			if stopped != nil {
				return infraNotStopped(ctx, app)
			}
			app.Infof("Making %d change(s)...", len(plan.Changes))
			batch, err := eng.Apply(run, plan)
			if err != nil {
				return err
			}
			reverted := 0
			if err := app.Print(map[string]any{"applied": true, "batch": batch, "skipped": plan.Skipped}, func(w io.Writer) {
				for _, c := range batch.Changes {
					switch c.Status {
					case harden.ChangeApplied:
						fmt.Fprintf(w, "[done]     %s\n", c.Title)
					case harden.ChangeReverted:
						fmt.Fprintf(w, "[restored] %s\n           %s\n", c.Title, c.Detail)
					default:
						fmt.Fprintf(w, "[skipped]  %s\n           %s\n", c.Title, c.Detail)
					}
				}
				if batch.WaitsForConfirm() {
					fmt.Fprintf(w, "\nCheck now that you can still log in. Open a new SSH connection to this machine and run there:\n\n  sudo kestiro harden confirm %s\n\nWithout that, the changes to SSH and the firewall are taken back at %s.\n",
						batch.ID, batch.ConfirmBy.Local().Format("15:04:05"))
				}
				fmt.Fprintf(w, "\nUndo these changes with: kestiro harden undo %s\n", batch.ID)
			}); err != nil {
				return err
			}
			for _, c := range batch.Changes {
				if c.Status != harden.ChangeApplied {
					reverted++
				}
			}
			if reverted > 0 {
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("%d of %d change(s) were not kept", reverted, len(batch.Changes))}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&only, "only", nil, "make only these changes (ids from kestiro harden check --json)")
	cmd.Flags().StringVar(&healthURL, "health-url", "", "address that must answer without an error before and after each change")
	cmd.Flags().StringVar(&healthCmd, "health-command", "", "command that must succeed before and after each change")
	cmd.Flags().DurationVar(&confirmIn, "confirm-within", 5*time.Minute, "how long to wait for kestiro harden confirm when you are connected over SSH")
	return cmd
}

func newHardenConfirmCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "confirm [change-set id]",
		Short: "Keep changes to SSH or the firewall after logging in again",
		Long: `Changes to SSH, the firewall and remote login that you make over SSH are taken
back by themselves unless you confirm them. Open a new connection to the
machine after the change and run this command there, outside tmux and screen:
that shows that you can still log in.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := harden.NewEngine()
			if err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				id = args[0]
			}
			eng.CancelUndo = hardenCancelUndo
			b, err := eng.Confirm(cmd.Context(), id)
			if err != nil {
				return core.Refused("%v", err)
			}
			return app.Print(b, func(w io.Writer) {
				fmt.Fprintf(w, "The changes stay. Undo them with: kestiro harden undo %s\n", b.ID)
			})
		},
	}
}

func hardenSplitIDs(in []string) []string {
	var out []string
	for _, s := range in {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func newHardenUndoCmd(app *App) *cobra.Command {
	var force, list, unconfirmed bool
	var after time.Duration
	cmd := &cobra.Command{
		Use:   "undo [change-set id]",
		Short: "Put back what kestiro harden apply changed",
		Long: `Undo the most recent hardening changes (or the change set you name),
newest first. A file or setting that was changed after Kestiro changed it is left alone
unless --force is given. Use --list to see past change sets.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := harden.NewEngine()
			if err != nil {
				return err
			}
			if list {
				hist, err := eng.History()
				if err != nil {
					return err
				}
				return app.Print(hist, func(w io.Writer) {
					if len(hist) == 0 {
						fmt.Fprintln(w, "No hardening changes have been made on this machine.")
						return
					}
					for _, b := range hist {
						state := "active"
						if !b.UndoneAt.IsZero() {
							state = "undone " + assetsDate(b.UndoneAt)
						}
						fmt.Fprintf(w, "%s  %s  %d change(s)  %s\n", b.ID, assetsDate(b.CreatedAt), len(b.Changes), state)
						for _, c := range b.Changes {
							fmt.Fprintf(w, "    %-9s %s\n", c.Status, c.Title)
						}
					}
				})
			}
			eng.CancelUndo = hardenCancelUndo
			id := ""
			if len(args) == 1 {
				id = args[0]
			}
			undo := func() (harden.Batch, error) { return eng.Undo(cmd.Context(), id, force) }
			if unconfirmed {
				if id == "" {
					return core.Usage("name the change set")
				}
				select {
				case <-time.After(after):
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				}
				undo = func() (harden.Batch, error) { return eng.UndoUnconfirmed(cmd.Context(), id) }
			}
			b, err := undo()
			if errors.Is(err, harden.ErrNothingToUndo) {
				return app.Print(map[string]any{"undone": false}, func(w io.Writer) { fmt.Fprintln(w, "There are no hardening changes to undo.") })
			}
			if err != nil && core.CodeOf(err) != core.ExitPartial {
				// Nothing was restored (unknown id, not root, altered record):
				// report the error alone instead of an empty change set.
				return err
			}
			perr := app.Print(b, func(w io.Writer) {
				for _, c := range b.Changes {
					switch c.Status {
					case harden.ChangeUndone:
						fmt.Fprintf(w, "[undone]   %s\n", c.Title)
					case harden.ChangeApplied, harden.ChangeStarted:
						fmt.Fprintf(w, "[kept]     %s\n           %s\n", c.Title, c.Detail)
					}
				}
			})
			if err != nil {
				return err
			}
			return perr
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "restore the old state even if something was changed since")
	cmd.Flags().BoolVar(&list, "list", false, "list past change sets")
	cmd.Flags().BoolVar(&unconfirmed, "if-unconfirmed", false, "undo only changes that waited for a confirmation and got none")
	cmd.Flags().DurationVar(&after, "after", 0, "wait this long first")
	_ = cmd.Flags().MarkHidden("if-unconfirmed")
	_ = cmd.Flags().MarkHidden("after")
	return cmd
}

// hardenHealth builds the person's own health check.
func hardenHealth(address, command string) (func(context.Context) error, error) {
	if address == "" && command == "" {
		return nil, nil
	}
	if address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return nil, core.Usage("--health-url needs an address that starts with http:// or https://")
		}
	}
	client := &http.Client{Timeout: 10 * time.Second}
	once := func(ctx context.Context) error {
		if address != "" {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("%s does not answer: %w", address, err)
			}
			resp.Body.Close()
			if resp.StatusCode >= 400 {
				return fmt.Errorf("%s answers with status %d", address, resp.StatusCode)
			}
		}
		if command != "" {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			if out, err := infraShell(ctx, command).CombinedOutput(); err != nil {
				return fmt.Errorf("your health command failed: %w %s", err, infraTail(string(out), 300))
			}
		}
		return nil
	}
	return func(ctx context.Context) error {
		var err error
		for try := 0; try < 3; try++ { // a reload can drop one request
			if err = once(ctx); err == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		return err
	}, nil
}

// hardenScheduleUndo starts "kestiro harden undo --if-unconfirmed" so that it
// runs even when this connection ends.
func hardenScheduleUndo(ctx context.Context, id string, after time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	home, err := store.Home()
	if err != nil {
		return err
	}
	if home, err = filepath.Abs(home); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		if run, err := exec.LookPath("systemd-run"); err == nil {
			if err := hardenTimer(ctx, run, exe, home, id, after); err == nil {
				return nil
			}
			hardenCancelUndo(ctx, id)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// No systemd runs here, as in a container, or it may not start this
			// program: wait with a program of our own.
		}
	}
	cmd := exec.Command(exe, "harden", "undo", id, "--if-unconfirmed", "--after", after.String())
	cmd.Env = append(os.Environ(), "KESTIRO_HOME="+home)
	cmd.Dir = home
	return startInfraDetached(cmd)
}

const hardenUnits = "/etc/systemd/system/"

// hardenUnit is the service that takes unconfirmed changes back when the
// machine is restarted: a timer does not survive that, and a restart is what
// people try when they are locked out.
func hardenUnit(id string) string { return "kestiro-undo-at-start-" + id + ".service" }

func hardenTimer(ctx context.Context, run, exe, home, id string, after time.Duration) error {
	// systemd may not start every program, for example not from a home folder
	// on a system with SELinux. Find out now and not when it matters.
	try, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(try, run, "--quiet", "--wait", "--collect", "--setenv=KESTIRO_HOME="+home, exe, "version").Run(); err != nil {
		return err
	}
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s) + `"`
	}
	unit := "[Unit]\nDescription=Take back Kestiro hardening changes that nobody confirmed\nAfter=network.target ssh.service sshd.service ufw.service firewalld.service\n\n" +
		"[Service]\nType=oneshot\nEnvironment=" + quote("KESTIRO_HOME="+home) + "\nExecStart=" + quote(exe) + " harden undo " + id + " --if-unconfirmed\n\n" +
		"[Install]\nWantedBy=multi-user.target\n"
	if err := (harden.OSSystem{}).WriteFile(hardenUnits+hardenUnit(id), []byte(unit), 0o644); err != nil {
		return err
	}
	if err := exec.CommandContext(ctx, "systemctl", "enable", "--quiet", hardenUnit(id)).Run(); err != nil {
		return err
	}
	return exec.CommandContext(ctx, run, "--quiet", fmt.Sprintf("--on-active=%d", int(after.Seconds())), "--timer-property=AccuracySec=1s",
		"--unit=kestiro-undo-"+id, "--setenv=KESTIRO_HOME="+home, exe, "harden", "undo", id, "--if-unconfirmed").Run()
}

// hardenCancelUndo takes away what hardenScheduleUndo left on Linux.
func hardenCancelUndo(ctx context.Context, id string) {
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := os.Stat(hardenUnits + hardenUnit(id)); err != nil {
		return
	}
	_ = exec.CommandContext(ctx, "systemctl", "disable", "--quiet", hardenUnit(id)).Run()
	_ = os.Remove(hardenUnits + hardenUnit(id))
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	_ = exec.CommandContext(ctx, "systemctl", "stop", "--quiet", "kestiro-undo-"+id+".timer").Run()
}
