// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/update"
	"github.com/codefreex/kestiro/pkg/usage"
)

// addReleaseCommands adds the commands about the program itself: removing
// it, usage data and the published output formats. Root calls it once.
func addReleaseCommands(app *App, root *cobra.Command) {
	for _, c := range []*cobra.Command{newUninstallCmd(app), newUsageDataCmd(app), newSchemaCmd(app)} {
		c.GroupID = "more"
		root.AddCommand(c)
	}
	addEvidenceKeyCommands(app, root)
	jsonHelp(app, root)
}

// ---------------------------------------------------------------------------
// kestiro uninstall
// ---------------------------------------------------------------------------

// uninstallStep is one thing that is (or would be) removed.
type uninstallStep struct {
	What   string `json:"what"`
	Path   string `json:"path,omitempty"`
	Status string `json:"status"` // would_remove, removed, kept, not_found, failed
	Detail string `json:"detail,omitempty"`
}

type uninstallReport struct {
	DryRun bool            `json:"dry_run"`
	Steps  []uninstallStep `json:"steps"`
	// Next is what the person has to run themselves, if anything.
	Next []string `json:"next"`
	OK   bool     `json:"ok"`
}

// uninstallExe finds the installed program (replaced in tests).
var uninstallExe = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Abs(p)
}

func newUninstallCmd(app *App) *cobra.Command {
	var dryRun, deleteData, keepProgram bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove Kestiro from this computer",
		Long: `Remove what Kestiro added to this computer:

  - the Guard hooks in your coding agents (their settings files go back to how
    they were)
  - the program, its short name kst and, on Windows, its entry in your PATH

Your findings, evidence and recovery points in the Kestiro folder stay, so you
can install again without losing them. To delete them too, together with the
model keys and sign-ins Kestiro stored in the system keychain, add
--delete-data. Deleted recovery points cannot be brought back.

Files in your projects (.kestiro folders, CI workflows, pull requests) are
never touched. If Homebrew, Scoop, winget, npm or a Linux package installed
Kestiro, the program itself is left to that tool, and the command to run is
printed.`,
		Example: `  kestiro uninstall --dry-run
  kestiro uninstall
  kestiro uninstall --delete-data --yes`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !dryRun && !app.Yes {
				q := "Remove Kestiro from this computer? Your findings and evidence stay."
				if deleteData {
					q = "Remove Kestiro and delete all its data, stored keys and recovery points? This cannot be undone."
				}
				if !rcvInteractive() {
					return core.Refused("nothing was removed. Add --yes to confirm, or --dry-run to see what would be removed")
				}
				if !rcvConfirm(cmd, app, q) {
					return core.Refused("nothing was removed")
				}
			}
			rep, err := runUninstall(app, dryRun, deleteData, keepProgram)
			if err != nil {
				return err
			}
			if err := app.Print(rep, func(w io.Writer) { printUninstall(w, rep) }); err != nil {
				return err
			}
			if !rep.OK {
				return fmt.Errorf("some parts could not be removed; see the list above")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&dryRun, "dry-run", false, "only show what would be removed")
	f.BoolVar(&deleteData, "delete-data", false, "also delete findings, evidence, recovery points, settings and stored keys")
	f.BoolVar(&keepProgram, "keep-program", false, "remove the hooks (and data, with --delete-data) but keep the program")
	return cmd
}

func runUninstall(app *App, dryRun, deleteData, keepProgram bool) (*uninstallReport, error) {
	rep := &uninstallReport{DryRun: dryRun, Steps: []uninstallStep{}, Next: []string{}, OK: true}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	exe, err := uninstallExe()
	if err != nil {
		return nil, fmt.Errorf("find the kestiro program: %w", err)
	}

	// Checked first: removing the hooks may write into the folder.
	homeProblem := safeHome(home)
	uninstallHooks(app, rep, home, exe)

	unit := filepath.Join("/etc/systemd/system", shield.SensorUnitName)
	if _, err := os.Stat(unit); err == nil {
		rep.Steps = append(rep.Steps, uninstallStep{"The host sensor service", unit, "kept", "It needs administrator rights to remove."})
		rep.Next = append(rep.Next, "sudo systemctl disable --now "+shield.SensorUnitName+" && sudo rm "+unit)
	}

	switch {
	case !deleteData:
		rep.Steps = append(rep.Steps, uninstallStep{"Your data (findings, evidence, recovery points, settings)", home, "kept", "Delete it with: kestiro uninstall --delete-data"})
	case dryRun:
		rep.Steps = append(rep.Steps,
			uninstallStep{"Your data (findings, evidence, recovery points, settings)", home, "would_remove", ""},
			uninstallStep{"Model keys and sign-ins in the system keychain", "", "would_remove", ""})
	default:
		uninstallData(app, rep, home, homeProblem)
	}

	uninstallProgram(rep, exe, dryRun, keepProgram)
	return rep, nil
}

func uninstallHooks(app *App, rep *uninstallReport, home, exe string) {
	project := app.Project()
	m := &hooks.Manager{Dir: hooks.Dir{Root: filepath.Join(home, "guard", "hooks")}, Discovery: agents.Options{Project: project}, Project: project, Exe: exe, Actor: "local user"}
	const what = "Guard hook for "
	if rep.DryRun {
		st, err := m.Status(nil)
		if err != nil {
			rep.fail(uninstallStep{What: "Guard hooks in your coding agents", Detail: err.Error()})
			return
		}
		n := 0
		for _, a := range st.Agents {
			if a.Installed {
				n++
				rep.Steps = append(rep.Steps, uninstallStep{what + a.Name, a.Path, "would_remove", ""})
			}
		}
		if n == 0 {
			rep.Steps = append(rep.Steps, uninstallStep{"Guard hooks in your coding agents", "", "not_found", ""})
		}
		return
	}
	res, err := m.Uninstall(nil)
	if err != nil {
		rep.fail(uninstallStep{What: "Guard hooks in your coding agents", Detail: err.Error()})
		return
	}
	if len(res) == 0 {
		rep.Steps = append(rep.Steps, uninstallStep{"Guard hooks in your coding agents", "", "not_found", ""})
	}
	for _, r := range res {
		s := uninstallStep{what + r.Name, r.Path, "removed", r.Message}
		if r.Status == hooks.StFailed {
			rep.fail(s)
			continue
		}
		rep.Steps = append(rep.Steps, s)
	}
}

func (r *uninstallReport) fail(s uninstallStep) {
	s.Status = "failed"
	r.Steps = append(r.Steps, s)
	r.OK = false
}

func uninstallData(app *App, rep *uninstallReport, home string, problem error) {
	// Close our own handle: Windows cannot delete an open database.
	app.Close()
	app.db = nil
	ks := uninstallStep{What: "Model keys and sign-ins in the system keychain", Status: "removed"}
	if err := keys.KeychainAvailable(); err != nil {
		ks.Status, ks.Detail = "not_found", "This computer has no system keychain."
	} else if err := keyring.DeleteAll(keys.Service); err != nil && err != keyring.ErrNotFound {
		ks.Detail = err.Error()
		rep.fail(ks)
		ks.Status = ""
	}
	if ks.Status != "" {
		rep.Steps = append(rep.Steps, ks)
	}
	ds := uninstallStep{What: "Your data (findings, evidence, recovery points, settings)", Path: home, Status: "removed"}
	if problem != nil {
		ds.Detail = problem.Error()
		rep.fail(ds)
		return
	}
	if err := os.RemoveAll(home); err != nil {
		ds.Detail = fmt.Sprintf("%v. Stop any running kestiro ui or kestiro guard and try again.", err)
		rep.fail(ds)
		return
	}
	rep.Steps = append(rep.Steps, ds)
}

// safeHome refuses to delete a folder that is not a Kestiro folder, for
// example when KESTIRO_HOME points at the home folder by mistake.
func safeHome(home string) error {
	abs, err := filepath.Abs(home)
	if err != nil {
		return err
	}
	if uh, err := os.UserHomeDir(); err == nil && strings.EqualFold(filepath.Clean(uh), abs) {
		return fmt.Errorf("%s is your home folder, so it was not deleted", abs)
	}
	if filepath.Dir(abs) == abs {
		return fmt.Errorf("%s is the top of a disk, so it was not deleted", abs)
	}
	if n := strings.ToLower(filepath.Base(abs)); n == ".kestiro" || n == "kestiro" {
		return nil
	}
	// KESTIRO_HOME points somewhere else: every entry must be Kestiro's.
	ents, err := os.ReadDir(abs)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if n := e.Name(); !homeEntries[n] && !strings.HasPrefix(n, "kestiro.db") {
			return fmt.Errorf("%s also holds %q, which Kestiro did not make, so the folder was not deleted. Delete it yourself if you do not need it", abs, n)
		}
	}
	return nil
}

// homeEntries are the names Kestiro makes at the top of its folder.
var homeEntries = map[string]bool{
	"alerts.log": true, "artifacts": true, "bench": true, "cache": true, "cloud.json": true, "cloud-ai-routes.json": true, "config.yaml": true, "coverage": true,
	"dome": true, "evidence": true, "evidence_ed25519.key": true, "evidence_ed25519.pub": true, "extensions": true,
	"fuzz": true, "guard": true, "harden": true, "keys": true, "keys.enc": true, "machine-id": true, "pentest": true,
	"pkgfw": true, "projects": true, "protection": true, "redteam": true, "registries.yaml": true, "rewind": true, "rollout": true,
	"skills": true, "toolchain": true, "tools": true, "tools.json": true, "usage-data.json": true, "verify": true,
}

func uninstallProgram(rep *uninstallReport, exe string, dryRun, keep bool) {
	s := uninstallStep{What: "The kestiro program", Path: exe}
	owner := update.InstalledBy(exe)
	switch {
	case keep:
		s.Status = "kept"
	case owner != nil:
		s.Status, s.Detail = "kept", "It was installed with "+owner.Name+"."
		rep.Next = append(rep.Next, owner.RemoveWith)
	case dryRun:
		s.Status = "would_remove"
	default:
		if _, err := update.RemoveProgram(exe); err != nil {
			s.Detail = err.Error()
			rep.fail(s)
			return
		}
		s.Status = "removed"
		if dir := filepath.Dir(exe); !holdsOtherFiles(dir) {
			if changed, err := update.RemoveFromUserPath(dir); err != nil {
				s.Detail = fmt.Sprintf("The folder is still in your PATH: %v", err)
			} else if changed {
				s.Detail = "Its folder was taken out of your PATH."
			}
		}
	}
	rep.Steps = append(rep.Steps, s)
}

// holdsOtherFiles is true when someone keeps more than Kestiro in a folder:
// its other programs still need it in PATH.
func holdsOtherFiles(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return !os.IsNotExist(err)
	}
	for _, e := range ents {
		if n := strings.ToLower(e.Name()); !strings.HasPrefix(n, "kestiro") {
			return true
		}
	}
	return false
}

func printUninstall(w io.Writer, rep *uninstallReport) {
	label := map[string]string{"would_remove": "would remove", "removed": "removed", "kept": "kept", "not_found": "nothing to remove", "failed": "not removed"}
	for _, s := range rep.Steps {
		fmt.Fprintf(w, "  %-18s %s", label[s.Status], s.What)
		if s.Path != "" {
			fmt.Fprintf(w, "  (%s)", s.Path)
		}
		fmt.Fprintln(w)
		if s.Detail != "" {
			fmt.Fprintf(w, "  %-18s   %s\n", "", s.Detail)
		}
	}
	if len(rep.Next) > 0 {
		fmt.Fprintln(w, "\nRun this to finish:")
		for _, n := range rep.Next {
			fmt.Fprintln(w, "  "+n)
		}
	}
	if rep.DryRun {
		fmt.Fprintln(w, "\nNothing was changed.")
	}
}

// ---------------------------------------------------------------------------
// kestiro usage-data
// ---------------------------------------------------------------------------

type usageStatus struct {
	On        bool          `json:"on"`
	Reason    string        `json:"reason,omitempty"`
	SentTo    string        `json:"sent_to"`
	LastSent  string        `json:"last_sent,omitempty"`
	WouldSend *usage.Report `json:"would_send,omitempty"`
	Example   *usage.Report `json:"example,omitempty"`
	NeverSent []string      `json:"never_sent"`
}

var usageNeverSent = []string{"command arguments", "file, folder or project names", "code", "findings", "addresses", "account, organization or computer names", "keys"}

func usageClient(app *App) (*usage.Client, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	cfg, err := loadUserConfig(app)
	if err != nil {
		return nil, err
	}
	return &usage.Client{Home: home, On: cfg.Telemetry == "on", Offline: app.Offline}, nil
}

func newUsageDataCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "usage-data",
		Short: "Choose whether to share anonymous usage data (off by default)",
		Long: `Kestiro sends no usage data unless you turn it on here. When it is on, Kestiro
sends once a day which commands ran (the name only, such as "scan"), whether
they worked, roughly how long they took, the Kestiro version and your
operating system, with a random id that you can delete by turning it off.

It never sends arguments, file or project names, code or findings.
"kestiro usage-data show" prints exactly what would be sent. --offline and
DO_NOT_TRACK=1 always turn it off.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return showUsageData(app) },
	}
	cmd.AddCommand(
		&cobra.Command{
			Use: "show", Short: "Show the setting and exactly what is sent", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error { return showUsageData(app) },
		},
		&cobra.Command{
			Use: "on", Short: "Share anonymous usage data", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error { return setUsageData(app, true) },
		},
		&cobra.Command{
			Use: "off", Short: "Stop sharing usage data and delete the random id", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error { return setUsageData(app, false) },
		},
	)
	return cmd
}

func setUsageData(app *App, on bool) error {
	p, err := config.Path(app.ConfigPath)
	if err != nil {
		return err
	}
	val := "off"
	if on {
		val = "on"
	}
	if _, err := config.Set(p, "telemetry", val); err != nil {
		return mapConfigErr(err)
	}
	if err := applyUsageData(app, on); err != nil {
		return err
	}
	return showUsageData(app)
}

// applyUsageData makes or deletes the local file when the setting changes.
func applyUsageData(app *App, on bool) error {
	c, err := usageClient(app)
	if err != nil {
		return err
	}
	if on {
		return c.Start()
	}
	return c.Stop()
}

func showUsageData(app *App) error {
	c, err := usageClient(app)
	if err != nil {
		return err
	}
	st := usageStatus{SentTo: c.URL(), NeverSent: usageNeverSent}
	st.On, st.Reason = c.Active()
	if st.On {
		r, err := c.Pending()
		if err != nil {
			return err
		}
		st.WouldSend = &r
		if t := c.LastSent(); !t.IsZero() {
			st.LastSent = t.UTC().Format(time.RFC3339)
		}
	} else {
		e := usage.Example()
		st.Example = &e
	}
	return app.Print(st, func(w io.Writer) {
		show := func(r *usage.Report) {
			b, _ := json.MarshalIndent(r, "  ", "  ")
			fmt.Fprintf(w, "  %s\n", b)
		}
		if st.On {
			fmt.Fprintf(w, "Usage data is on. Once a day this is sent to %s:\n\n", st.SentTo)
			show(st.WouldSend)
			fmt.Fprintln(w, "\nTurn it off with: kestiro usage-data off")
		} else {
			fmt.Fprintf(w, "%s. Nothing is recorded and nothing is sent.\n\nIf you turn it on, this kind of report goes to %s once a day:\n\n", strings.ToUpper(st.Reason[:1])+st.Reason[1:], st.SentTo)
			show(st.Example)
			fmt.Fprintln(w, "\nTurn it on with: kestiro usage-data on")
		}
		fmt.Fprintf(w, "Never sent: %s.\n", strings.Join(st.NeverSent, ", "))
	})
}

// RecordUsage notes a finished command when the person turned usage data on.
// main calls it once, after the command.
func RecordUsage(app *App, cmd *cobra.Command, exitCode int, took time.Duration) {
	if cmd == nil || cmd.Hidden || !cmd.HasParent() {
		return
	}
	for p := cmd; p != nil; p = p.Parent() {
		// Never slow down a hook, and never count the commands about this.
		if p.Hidden || p.Name() == "usage-data" || p.Name() == "uninstall" {
			return
		}
	}
	// Look before opening anything: with the setting off this costs one
	// file read and makes no request.
	p, err := config.Path(app.ConfigPath)
	if err != nil {
		return
	}
	if b, err := os.ReadFile(p); err != nil || !strings.Contains(string(b), "telemetry") {
		return
	}
	c, err := usageClient(app)
	if err != nil {
		return
	}
	// The command is over, so its context is already cancelled; sending has
	// its own short time limit.
	c.Record(context.WithoutCancel(cmd.Context()), cmd.CommandPath(), exitCode, took)
}
