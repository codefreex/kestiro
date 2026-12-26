// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

func newConfigCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Read and change settings, run health checks",
		Long: `Settings live in ~/.kestiro/config.yaml (or the file given with --config).
Names use dots for sections; quote parts that contain dots or colons:

  kestiro config get model.default
  kestiro config set budget.per_day_usd 10
  kestiro config set 'prices."openai:gpt-4.1".input_per_mtok' 2
  kestiro config doctor

Model keys are never stored in settings; use kestiro models connect.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newConfigGetCmd(app), newConfigSetCmd(app), newConfigDoctorCmd(app))
	return cmd
}

func newConfigGetCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "get [name]",
		Short: "Show a setting (or every setting, defaults included)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			key := ""
			if len(args) == 1 {
				key = args[0]
			}
			v, err := cfg.Get(key)
			if err != nil {
				return core.Usage("%v", err)
			}
			out := map[string]any{"name": key, "value": v}
			if key == "" {
				out = map[string]any{"path": cfg.Path, "exists": cfg.Exists, "settings": v}
			}
			return app.Print(out, func(w io.Writer) {
				switch val := v.(type) {
				case map[string]any, []any:
					var buf bytes.Buffer
					enc := yaml.NewEncoder(&buf)
					enc.SetIndent(2)
					_ = enc.Encode(val)
					b := buf.Bytes()
					if key == "" {
						note := ""
						if !cfg.Exists {
							note = " (not created yet; showing defaults)"
						}
						fmt.Fprintf(w, "# %s%s\n", cfg.Path, note)
					}
					w.Write(b)
				default:
					fmt.Fprintln(w, val)
				}
			})
		},
	}
}

func newConfigSetCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "set <name> <value>",
		Short: "Change a setting (checked before it is saved)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := config.Path(app.ConfigPath)
			if err != nil {
				return err
			}
			cfg, err := config.Set(p, args[0], args[1])
			if err != nil {
				return mapConfigErr(err)
			}
			v, _ := cfg.Get(args[0])
			if args[0] == "telemetry" {
				// The same as `kestiro usage-data on` or `off`, which also
				// shows exactly what is sent.
				if err := applyUsageData(app, cfg.Telemetry == "on"); err != nil {
					return err
				}
				return showUsageData(app)
			}
			return app.Print(map[string]any{"name": args[0], "value": v, "path": p}, func(w io.Writer) {
				fmt.Fprintf(w, "Saved %s = %v in %s\n", args[0], v, p)
			})
		},
	}
}

// ---------------------------------------------------------------------------
// kestiro config doctor
// ---------------------------------------------------------------------------

// Check results.
const (
	checkOK   = "ok"
	checkWarn = "warn"
	checkFail = "fail"
	checkSkip = "skip"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// doctorDeps lets tests replace the slow or host-specific probes.
type doctorDeps struct {
	keychain  func() error
	lookPath  func(string) (string, error)
	runDocker func(ctx context.Context) (string, error)
}

func defaultDoctorDeps() doctorDeps {
	return doctorDeps{
		keychain: keys.KeychainAvailable,
		lookPath: exec.LookPath,
		runDocker: func(ctx context.Context) (string, error) {
			out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
	}
}

func newConfigDoctorCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check the setup: folders, settings, key storage, models, Docker, version",
		Long: `Runs health checks and says how to fix anything wrong. Model checks list each
provider's models, which spends nothing. Exit code 1 means at least one check failed;
warnings do not change the exit code.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(cmd, app, defaultDoctorDeps())
		},
	}
}

func runDoctor(cmd *cobra.Command, app *App, deps doctorDeps) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	var checks []doctorCheck
	add := func(c doctorCheck) { checks = append(checks, c) }

	// 1. Version.
	add(doctorCheck{Name: "Version", Status: checkOK,
		Detail: fmt.Sprintf("Kestiro v%s (commit %s, built %s), %s, %s/%s", core.Version, core.Commit, core.BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)})

	// 2. Home folder and file permissions.
	home, herr := store.Home()
	if herr != nil {
		add(doctorCheck{Name: "Kestiro folder", Status: checkFail, Detail: herr.Error(), Fix: "set KESTIRO_HOME to a folder you own"})
	} else {
		add(checkHomePerms(home))
	}

	// 3. Settings.
	cfgPath, _ := config.Path(app.ConfigPath)
	cfg, cerr := config.Load(cfgPath)
	switch {
	case cerr != nil:
		add(doctorCheck{Name: "Settings", Status: checkFail, Detail: cerr.Error(), Fix: "edit " + cfgPath + " or fix it with kestiro config set"})
	case !cfg.Exists:
		add(doctorCheck{Name: "Settings", Status: checkOK, Detail: "no settings file yet; using defaults (" + cfgPath + ")"})
	default:
		add(doctorCheck{Name: "Settings", Status: checkOK, Detail: "valid (" + cfgPath + ")"})
	}

	// 4. Key storage.
	var ks *keys.Store
	if cfg != nil && herr == nil {
		ks, _ = keys.Open(ctx, keys.Options{Home: home, Mode: cfg.Keys.Backend})
	}
	add(checkKeyStorage(deps, ks))

	// 5. Models.
	if cfg != nil {
		checks = append(checks, checkModels(ctx, app, cfg, ks)...)
	}

	// 6. Docker.
	add(checkDocker(ctx, deps))

	// 7. Database and budget.
	if herr == nil {
		db, err := app.DB(ctx)
		if err != nil {
			add(doctorCheck{Name: "Local database", Status: checkFail, Detail: err.Error(), Fix: "check that " + filepath.Join(home, "kestiro.db") + " is not open in another program"})
		} else {
			add(doctorCheck{Name: "Local database", Status: checkOK, Detail: db.Path})
			if cfg != nil {
				add(checkBudget(ctx, cmd, app, cfg, db))
			}
		}
	}

	failed := 0
	for _, c := range checks {
		if c.Status == checkFail {
			failed++
		}
	}
	err := app.Print(map[string]any{"checks": checks, "ok": failed == 0}, func(w io.Writer) {
		for _, c := range checks {
			mark := map[string]string{checkOK: "ok  ", checkWarn: "warn", checkFail: "FAIL", checkSkip: "skip"}[c.Status]
			fmt.Fprintf(w, "[%s] %s: %s\n", mark, c.Name, c.Detail)
			if c.Fix != "" && c.Status != checkOK {
				fmt.Fprintf(w, "       Fix: %s\n", c.Fix)
			}
		}
		if failed == 0 {
			fmt.Fprintln(w, "\nAll required checks passed.")
		}
	})
	if err != nil {
		return err
	}
	if failed > 0 {
		return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d check(s) failed", failed)}
	}
	return nil
}

func checkHomePerms(home string) doctorCheck {
	c := doctorCheck{Name: "Kestiro folder", Status: checkOK, Detail: home}
	if runtime.GOOS == "windows" {
		// Windows protects files with access lists, not mode bits. The folder
		// should sit in the user's own profile.
		uh, err := os.UserHomeDir()
		if err == nil && !insideFolder(home, uh) {
			c.Status = checkWarn
			c.Detail = home + " is outside your user profile, so other accounts may be able to read it"
			c.Fix = "set KESTIRO_HOME to a folder inside " + uh
			return c
		}
		c.Detail = home + " (inside your user profile)"
		return c
	}
	st, err := os.Stat(home)
	if err != nil {
		c.Status, c.Detail = checkFail, err.Error()
		return c
	}
	if st.Mode().Perm()&0o077 != 0 {
		c.Status = checkWarn
		c.Detail = fmt.Sprintf("%s can be read by other users (mode %o)", home, st.Mode().Perm())
		c.Fix = "chmod 700 " + home
		return c
	}
	var loose []string
	for _, f := range []string{config.FileName, keys.FileName, "kestiro.db"} {
		p := filepath.Join(home, f)
		if fst, err := os.Stat(p); err == nil && fst.Mode().Perm()&0o077 != 0 {
			loose = append(loose, p)
		}
	}
	if len(loose) > 0 {
		c.Status = checkWarn
		c.Detail = "other users can read " + strings.Join(loose, ", ")
		c.Fix = "chmod 600 " + strings.Join(loose, " ")
		return c
	}
	c.Detail = home + " (private to you)"
	return c
}

// insideFolder reports whether path is dir or below it, comparing without
// case (Windows paths). C:\Users\bob2 is not inside C:\Users\bob.
func insideFolder(path, dir string) bool {
	rel, err := filepath.Rel(strings.ToLower(filepath.Clean(dir)), strings.ToLower(filepath.Clean(path)))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func checkKeyStorage(deps doctorDeps, ks *keys.Store) doctorCheck {
	c := doctorCheck{Name: "Key storage"}
	kerr := deps.keychain()
	switch {
	case ks != nil && ks.Backend() != "":
		c.Status, c.Detail = checkOK, "keys are kept in the "+ks.Backend()
		if kerr != nil && ks.Backend() != "system keychain" {
			c.Detail += " (no system keychain on this machine)"
		}
	case ks != nil && ks.Unavailable() != nil:
		c.Status, c.Detail = checkWarn, ks.Unavailable().Error()
		c.Fix = "set " + keys.PassphraseEnv + " to a passphrase of at least 12 characters, or provide keys through environment variables"
	case kerr == nil:
		c.Status, c.Detail = checkOK, "system keychain available"
	default:
		c.Status, c.Detail = checkWarn, "system keychain not available: "+kerr.Error()
		c.Fix = "set " + keys.PassphraseEnv + " to keep keys in an encrypted file"
	}
	return c
}

func checkModels(ctx context.Context, app *App, cfg *config.Config, ks *keys.Store) []doctorCheck {
	uses := modelUses(cfg)
	if len(uses) == 0 {
		return []doctorCheck{{Name: "Models", Status: checkWarn, Detail: "no model is set",
			Fix: "kestiro models connect <provider>, then kestiro models set default <provider:model>"}}
	}
	var src router.KeySource
	if ks != nil {
		src = ks
	}
	refreshKestiroBaseURL(app, cfg)
	if _, ok := cfg.Providers[router.KestiroProvider]; ok {
		src = router.CloudKeys{Base: src, Token: cloudToken(ctx, app)}
	}
	rt, err := router.New(router.Options{Config: cfg, Keys: src, Offline: app.Offline})
	if err != nil {
		return []doctorCheck{{Name: "Models", Status: checkFail, Detail: err.Error()}}
	}
	names := make([]string, 0, len(uses))
	for n := range uses {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []doctorCheck
	for _, n := range names {
		c := doctorCheck{Name: "Model provider " + n}
		start := time.Now()
		source, err := rt.Ping(ctx, n)
		var re *router.Error
		switch {
		case err == nil:
			c.Status = checkOK
			c.Detail = fmt.Sprintf("reachable in %d ms, key from %s (used for %s)", time.Since(start).Milliseconds(), source, strings.Join(uses[n], ", "))
		case errors.As(err, &re) && re.Kind == router.KindOfflineDenied:
			c.Status, c.Detail = checkSkip, "not checked in offline mode"
		case errors.As(err, &re) && re.Kind == router.KindNoKey:
			c.Status, c.Detail = checkFail, "no key connected (used for "+strings.Join(uses[n], ", ")+")"
			c.Fix = "kestiro models connect " + n
		case errors.As(err, &re) && re.Kind == router.KindAuth:
			c.Status, c.Detail = checkFail, err.Error()
			c.Fix = "kestiro models connect " + n
		default:
			c.Status, c.Detail = checkFail, err.Error()
			c.Fix = "check your network, or the server address with kestiro models list"
		}
		out = append(out, c)
	}
	return out
}

func checkDocker(ctx context.Context, deps doctorDeps) doctorCheck {
	c := doctorCheck{Name: "Docker"}
	sandboxNote := "Kestiro uses it to reproduce findings in an isolated container"
	if runtime.GOOS == "linux" {
		sandboxNote += " (a virtual machine is used instead where KVM is available)"
	}
	if _, err := deps.lookPath("docker"); err != nil {
		c.Status, c.Detail = checkWarn, "not installed; "+sandboxNote
		c.Fix = "install Docker Desktop or Docker Engine"
		return c
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v, err := deps.runDocker(dctx)
	if err != nil || v == "" {
		c.Status, c.Detail = checkWarn, "installed but not running; "+sandboxNote
		c.Fix = "start Docker"
		return c
	}
	c.Status, c.Detail = checkOK, "running (server "+oneLine(v, 40)+")"
	return c
}

func checkBudget(ctx context.Context, cmd *cobra.Command, app *App, cfg *config.Config, db *store.DB) doctorCheck {
	l := budget.New(db, budgetLimitsFor(cmd, app, cfg))
	st, err := l.Status(ctx, budget.Scope{Team: cfg.Budget.Team})
	if err != nil {
		return doctorCheck{Name: "Model budget", Status: checkFail, Detail: err.Error()}
	}
	if len(st) == 0 {
		return doctorCheck{Name: "Model budget", Status: checkWarn, Detail: "no daily or monthly cap is set",
			Fix: "kestiro config set budget.per_day_usd 25"}
	}
	var parts []string
	status := checkOK
	for _, w := range st {
		parts = append(parts, fmt.Sprintf("%s: $%.2f of $%.2f used", w.Window.Label(w.Team), w.SpentUSD, w.LimitUSD))
		if w.SpentUSD >= w.LimitUSD*cfg.Budget.AlertAt {
			status = checkWarn
		}
	}
	return doctorCheck{Name: "Model budget", Status: status, Detail: strings.Join(parts, "; ") + fmt.Sprintf("; each command up to $%.2f", budgetLimitsFor(cmd, app, cfg).PerJobUSD)}
}

// fileExists reports whether p exists.
func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}
