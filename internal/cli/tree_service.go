// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/health"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/outside"
	"github.com/codefreex/kestiro/pkg/service"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

// addServiceCommands adds the background worker, the health score and the
// outside view of registered assets.
func addServiceCommands(app *App, root *cobra.Command) {
	svc := newServiceCmd(app)
	svc.GroupID = "start"
	root.AddCommand(svc)
	h := newHealthCmd(app)
	h.GroupID = "find"
	root.AddCommand(h)
	for _, c := range root.Commands() {
		if c.Name() == "coverage" {
			c.AddCommand(newOutsideCmd(app))
		}
	}
}

func newServiceCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Keep watching when the console is closed",
		Long: `Install a background service for this user account. It runs scheduled jobs,
checks for new advisories, checks registered assets from the outside, records
the daily health score and removes old change history. It needs no
administrator rights where the operating system allows a per-user service.

Twice a minute it asks every registered and verified web address whether it
answers. When one goes down it opens a finding and tells you through your
alert channels, once, and once more when it is back. Certificates and mail
records are compared with the last check every 6 hours.

Jobs still run only after a person reviewed them. Stop agents still stops
every agent within a second.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newServiceInstallCmd(app), newServiceStatusCmd(app), newServiceUninstallCmd(app), newServiceRunCmd(app))
	return cmd
}

func newServiceInstallCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "install", Short: "Install and start the background service for this user", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if err := service.Install(home, exe); err != nil {
				return err
			}
			return app.Print(service.Current(home), func(w io.Writer) {
				fmt.Fprintln(w, "Installed the Kestiro background service for this user.")
				fmt.Fprintln(w, "It keeps watching when the console is closed. Stop it with: kestiro service uninstall")
			})
		},
	}
}

func newServiceStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show whether the background service is installed and running", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			st := service.Current(home)
			return app.Print(st, func(w io.Writer) {
				fmt.Fprintln(w, st.Detail)
				if st.Running {
					fmt.Fprintf(w, "Process %d, started %s.\n", st.PID, st.StartedAt.Local().Format("2 Jan 2006 15:04"))
				}
			})
		},
	}
}

func newServiceUninstallCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "uninstall", Short: "Stop and remove the background service", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			if err := service.Uninstall(home); err != nil {
				return err
			}
			return app.Print(map[string]any{"installed": false}, func(w io.Writer) {
				fmt.Fprintln(w, "Removed the Kestiro background service.")
			})
		},
	}
}

func newServiceRunCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "run", Short: "Run the background worker until stopped", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runService(cmd, app)
		},
	}
}

func runService(cmd *cobra.Command, app *App) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	home, err := store.Home()
	if err != nil {
		return err
	}
	if err := service.WriteRunning(home); err != nil {
		return err
	}
	defer service.ClearRunning(home)

	_, end, err := consoleServer(ctx, app, false)
	if err != nil {
		return err
	}
	defer end()
	defer followCloudWhileRunning(ctx, app, "background service")()

	go serviceWatch(ctx, app)
	app.Infof("Kestiro background service is running. Stop it with Ctrl+C or kestiro service uninstall.")
	<-ctx.Done()
	return nil
}

func serviceWatch(ctx context.Context, app *App) {
	intel := time.NewTicker(ti.DefaultWatchInterval)
	out := time.NewTicker(6 * time.Hour)
	day := time.NewTicker(time.Hour)
	defer intel.Stop()
	defer out.Stop()
	defer day.Stop()
	// Uptime has its own loop: an outage must not wait for a slower check.
	go serviceUptimeWatch(ctx, app)
	serviceIntelRound(ctx, app)
	serviceOutsideRound(ctx, app)
	serviceHealthRound(ctx, app)
	for {
		select {
		case <-ctx.Done():
			return
		case <-intel.C:
			serviceIntelRound(ctx, app)
		case <-out.C:
			serviceOutsideRound(ctx, app)
		case <-day.C:
			serviceHealthRound(ctx, app)
		}
	}
}

func serviceIntelRound(ctx context.Context, app *App) {
	d, err := intelDB(ctx, app)
	if err != nil {
		app.Infof("advisory watch: %v", err)
		return
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		app.Infof("advisory watch: %v", err)
		return
	}
	projects, err := st.Projects(ctx)
	if err != nil {
		app.Infof("advisory watch: %v", err)
		return
	}
	for _, p := range projects {
		if ctx.Err() != nil {
			return
		}
		r := &ti.Runner{
			DB: d, Fetcher: intelFetcher(app), Findings: st, ProjectID: p.ID, Root: p.Root,
			Actor: "advisory watch", Offline: app.Offline,
		}
		if _, err := r.RunOnce(ctx); err != nil {
			app.Infof("advisory watch %s: %v", p.Name, err)
		}
	}
}

// serviceMonitor checks registered sites from the outside and tells people
// through the alert channels.
func serviceMonitor(ctx context.Context, app *App) (*outside.Monitor, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	return &outside.Monitor{DB: db, Registry: assets.New(db), Findings: st, Home: home, Logf: app.Infof,
		Tell: func(ctx context.Context, e notify.Event) error { return tellPeople(ctx, app, e) }}, nil
}

func serviceUptimeWatch(ctx context.Context, app *App) {
	if app.Offline {
		return
	}
	t := time.NewTicker(outside.UptimeEvery)
	defer t.Stop()
	var m *outside.Monitor
	for {
		var err error
		if m == nil {
			m, err = serviceMonitor(ctx, app)
		}
		if err == nil {
			err = m.Uptime(ctx)
		}
		if err != nil && ctx.Err() == nil {
			app.Infof("uptime checks: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func serviceOutsideRound(ctx context.Context, app *App) {
	if app.Offline {
		return
	}
	m, err := serviceMonitor(ctx, app)
	if err == nil {
		err = m.Inspect(ctx)
	}
	if err != nil && ctx.Err() == nil {
		app.Infof("outside checks: %v", err)
	}
}

func serviceHealthRound(ctx context.Context, app *App) {
	db, err := app.DB(ctx)
	if err != nil {
		return
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		return
	}
	projects, err := st.Projects(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, p := range projects {
		fs, err := st.List(ctx, findings.Filter{ProjectID: p.ID})
		if err != nil {
			continue
		}
		last, _ := health.LastScan(ctx, st, p.ID)
		sc := health.Compute(p.ID, fs, last, now)
		_ = health.Record(ctx, db, sc)
	}
}

func newHealthCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "health",
		Short: "Show this project's health score and how it is counted",
		Long:  health.Formula,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if err != nil {
				return fndErr(err)
			}
			fs, err := st.List(ctx, findings.Filter{ProjectID: proj.ID})
			if err != nil {
				return fndErr(err)
			}
			last, err := health.LastScan(ctx, st, proj.ID)
			if err != nil {
				return err
			}
			sc := health.Compute(proj.ID, fs, last, time.Now().UTC())
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			_ = health.Record(ctx, db, sc)
			trend, _ := health.Trend(ctx, db, proj.ID, 30)
			doc := map[string]any{"score": sc, "trend": trend}
			return app.Print(doc, func(w io.Writer) {
				fmt.Fprintf(w, "Health score: %d / 100\n%s\n", sc.Score, sc.Formula)
				for _, p := range sc.Parts {
					fmt.Fprintf(w, "  %s: %s (%+d)\n", p.Name, p.Detail, p.Delta)
				}
				for _, r := range sc.Raise {
					fmt.Fprintf(w, "  To raise it: %s\n", r)
				}
				if len(trend) > 0 {
					fmt.Fprintf(w, "Stored daily values: %d (days without a stored value are left out)\n", len(trend))
				}
			})
		},
	}
}

func newOutsideCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "outside",
		Short: "Check registered assets from the outside and give a grade",
		Long: `Check each registered, verified domain, host or web address: whether it
answers, when its certificate expires, and whether SPF and DMARC are
published. Unverified assets are skipped. Nothing is sent to a host that is
not registered and verified.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			reg := assets.New(db)
			list, err := reg.List(ctx)
			if err != nil {
				return err
			}
			mid, _ := assets.MachineID()
			now := time.Now()
			var results []outside.Result
			var skipped []string
			for _, a := range list {
				if a.Host == "" {
					continue
				}
				if a.StatusAt(now, mid) != assets.StatusVerified {
					skipped = append(skipped, a.Value+" (not verified)")
					continue
				}
				res, err := outside.Inspect(ctx, reg, a, outside.Options{})
				if err != nil {
					skipped = append(skipped, a.Value+": "+err.Error())
					continue
				}
				results = append(results, res)
			}
			if results == nil {
				results = []outside.Result{}
			}
			doc := map[string]any{"results": results, "skipped": skipped}
			return app.Print(doc, func(w io.Writer) {
				if len(results) == 0 {
					fmt.Fprintln(w, "No verified assets to check. Register and verify one with kestiro assets.")
				}
				for _, r := range results {
					fmt.Fprintf(w, "%s  grade %s (%d)\n", r.Host, r.Grade, r.Score)
					for _, reason := range r.Reasons {
						fmt.Fprintf(w, "  %s\n", reason)
					}
				}
				for _, s := range skipped {
					fmt.Fprintf(w, "Skipped: %s\n", s)
				}
			})
		},
	}
}
