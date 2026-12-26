// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/ti"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// jobUpgrades opens pull requests that upgrade vulnerable packages for a
// scheduled job: the same upgrades as kestiro fix upgrades, limited to what
// the job may do on its own and how many it may have open.
func jobUpgrades(app *App) watchers.UpgradeFunc {
	return func(ctx context.Context, r watchers.UpgradeRequest) ([]watchers.Upgrade, error) {
		a := uiJobApp(app, r.Root)
		db, err := a.DB(ctx)
		if err != nil {
			return nil, err
		}
		st, err := fndOpen(ctx, a)
		if err != nil {
			return nil, err
		}
		svc, err := fixService(ctx, a, db, st, true)
		if err != nil {
			return nil, err
		}
		svc.Automation = api.CapLevels(svc.Automation, r.Level)
		list, err := svc.Upgrades(ctx, deliver.UpgradeRun{ProjectID: r.ProjectID, Findings: r.Findings, Origin: deliver.OriginJob, AtMost: r.AtMost,
			Protected: fixProtected(r.Root), Make: fixUpgradeMaker(a), Log: func(s string) { app.Debugf("%s", s) }})
		out := make([]watchers.Upgrade, 0, len(list))
		for _, u := range list {
			out = append(out, watchers.Upgrade{FindingID: u.FindingID, Package: u.Package, To: u.To, Text: u.Text, FixID: u.FixID, URL: u.URL,
				Proposed: u.Action == deliver.UpgradeOpened || u.Action == deliver.UpgradeWaiting})
		}
		return out, err
	}
}

// jobOpenPulls counts how many of a job's pull requests are still open.
func jobOpenPulls(app *App) func(context.Context, []string) (int, error) {
	return func(ctx context.Context, ids []string) (int, error) {
		if len(ids) == 0 {
			return 0, nil
		}
		db, err := app.DB(ctx)
		if err != nil {
			return 0, err
		}
		st, err := fndOpen(ctx, app)
		if err != nil {
			return 0, err
		}
		svc, err := fixService(ctx, app, db, st, true)
		if err != nil {
			return 0, err
		}
		return api.JobOpenPulls(svc)(ctx, ids)
	}
}

// alertOptions are how the console and the job runner send alerts.
func alertOptions(app *App) api.AlertOptions {
	o := api.AlertOptions{CloudLink: alertCloudLink(app), Offline: app.Offline}
	if !app.Offline {
		o.Advisories = func() *ti.Fetcher { return intelFetcher(app) }
	}
	return o
}

func jobPolicyName(id string) string {
	gp, err := guard.DefaultPaths()
	if err != nil {
		return id
	}
	if id == "" {
		id = watchers.PolicyLocal
	}
	for _, p := range (watchers.Policies{Paths: gp}).List() {
		if p.ID == id {
			return p.Name
		}
	}
	return id + " (missing)"
}

func newJobsPoliciesCmd(app *App) *cobra.Command {
	open := func() (watchers.Policies, error) {
		gp, err := guard.DefaultPaths()
		return watchers.Policies{Paths: gp}, err
	}
	cmd := &cobra.Command{
		Use:   "policies",
		Short: "List the Guard policies a job can use",
		Long: `Lists the Guard policies a scheduled job can use. The policies in force on this computer always
apply. The one you choose for a job applies on top of them, so it can only make the job stricter.
Changing a policy pauses the jobs that use it until you review them again.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := open()
			if err != nil {
				return err
			}
			list := p.List()
			return app.Print(list, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tNAME\tWHAT IT DOES")
				for _, c := range list {
					about := c.About
					if c.Problem != "" {
						about = "Cannot be used: " + c.Problem
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\n", c.ID, c.Name, about)
				}
				tw.Flush()
			})
		},
	}
	add := &cobra.Command{
		Use: "add <file.yaml>", Short: "Check a Guard policy file and let jobs use it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("adding a Guard policy"); err != nil {
				return err
			}
			p, err := open()
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			id, _ := cmd.Flags().GetString("name")
			if id == "" {
				id = strings.TrimSuffix(filepath.Base(args[0]), filepath.Ext(args[0]))
			}
			c, err := p.Add(id, raw)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(c, func(w io.Writer) {
				fmt.Fprintf(w, "Jobs can use %s now: kestiro scheduled-jobs set <id> --guard-policy %s\n", c.ID, c.ID)
			})
		},
	}
	add.Flags().String("name", "", "name of the policy (default: the file's name)")
	rm := &cobra.Command{
		Use: "remove <id>", Short: "Remove a policy you added (jobs that use it are paused)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("removing a Guard policy"); err != nil {
				return err
			}
			p, err := open()
			if err != nil {
				return err
			}
			if err := p.Remove(args[0]); err != nil {
				if errors.Is(err, watchers.ErrNoPolicy) {
					return core.Usage("%v", err)
				}
				return err
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
	cmd.AddCommand(add, rm)
	return cmd
}

// newJobsServeCmd runs the jobs and the alerts without the console. A system
// service can run it.
func newJobsServeCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run scheduled jobs and send alerts until you stop it, without the console",
		Long: `Does what kestiro ui does in the background, without opening the console: it starts jobs when they
are due or when their event happens, watches for the events, and sends alerts. It opens no port.
When kestiro ui runs too, each run still starts only once.

It only runs jobs that a person reviewed. Actions that need an approval wait for one, and are denied
when nobody answers in time.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			_, end, err := consoleServer(ctx, app, false)
			if err != nil {
				return err
			}
			defer end()
			defer followCloudWhileRunning(ctx, app, "scheduled jobs")()
			app.Infof("Running scheduled jobs. Press Ctrl+C to stop.")
			<-ctx.Done()
			return nil
		},
	}
}
