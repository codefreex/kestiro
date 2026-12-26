// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/resilience"
	"github.com/codefreex/kestiro/pkg/store"
)

// addResilienceCommands adds undoing what agents did to files, and the checks
// that a business can come back after a bad day.
func addResilienceCommands(app *App, root *cobra.Command) {
	for _, c := range []*cobra.Command{newUndoCmd(app), newBackupsCmd(app), newWarningsCmd(app), newReconcileCmd(app), newJobsCmd(app), newDataHealthCmd(app), newRepairsCmd(app)} {
		c.GroupID = "recover"
		root.AddCommand(c)
	}
	sites := newSitesCmd(app)
	sites.GroupID = "find"
	root.AddCommand(sites)
}

// openResilience is the engine of these commands on the database of this
// computer.
func openResilience(ctx context.Context, app *App) (*resilience.Engine, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	fs, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	e := &resilience.Engine{DB: db, Findings: fs, Home: home, Offline: app.Offline, Approvals: approvals.New(db, approvals.Options{}), Progress: func(s string) { app.Infof("%s", s) }}
	e.Cloud = resilience.CloudFrom(func(ctx context.Context) (*posture.Engine, error) { return openPosture(ctx, app) })
	e.Stop = func(ctx context.Context, reason string) error {
		sw, err := killswitch.Open(ctx, db, killswitch.Options{})
		if err != nil {
			return err
		}
		_, err = sw.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: reason, Actor: "Kestiro", Source: "automatic"})
		return err
	}
	if !app.Offline {
		r := &resilience.Responder{Exec: dome.NewExecutor(db, resilience.EnvAdapters()...), Plans: func() ([]*dome.Playbook, error) {
			d, err := domePlaybookDir("")
			if err != nil {
				return nil, err
			}
			return dome.LoadPlaybooks(d)
		}, Accepted: func(p *dome.Playbook) bool { return dome.CheckRaise(p, fs.Trusted()) == nil }, Critical: func(n string) bool {
			p, err := domeControlsPath("")
			if err != nil {
				return true
			}
			f, err := dome.LoadControls(p)
			if err != nil {
				return !errors.Is(err, os.ErrNotExist)
			}
			for _, c := range f.CriticalSystems {
				if strings.EqualFold(c.Name, n) {
					return true
				}
			}
			return false
		}}
		e.Playbook, e.Isolate = r.Playbook, r.Isolate
	}
	return e, nil
}

// resErr turns the engine's errors into ones with the right exit code.
func resErr(k resilience.Kind, name string, err error) error {
	switch {
	case errors.Is(err, resilience.ErrNotFound):
		return core.Usage("there is no %s named %q; list them with: kestiro %s list", strings.ToLower(k.Label()), name, resCommand[k])
	case errors.Is(err, resilience.ErrBusy):
		return core.Refused("%s is being checked already; wait for it to finish", name)
	}
	return err
}

var resCommand = map[resilience.Kind]string{resilience.KindBackup: "backups", resilience.KindWatch: "early-warning", resilience.KindCompare: "reconcile", resilience.KindJobs: "jobs", resilience.KindHealth: "data-health"}

func resWhen(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2 Jan 2006 15:04")
}

func resState(r *resilience.Run) string {
	if r == nil {
		return "not checked yet"
	}
	switch r.Status {
	case resilience.StatusOK:
		return "good"
	case resilience.StatusAttention:
		return "needs attention"
	}
	return "could not be checked"
}

// resEvery reads how often a check runs by itself.
func resEvery(s string) (int, error) {
	if s = strings.TrimSpace(s); s == "" || s == "never" {
		return 0, nil
	}
	d, err := rcvDuration(s)
	if err != nil || d < 5*time.Minute {
		return 0, core.Usage("--every is a time of at least 5m, for example 1h or 1d, or never")
	}
	return int(d / time.Minute), nil
}

// resAdd is a command that saves a check and runs it once.
func resAdd(app *App, k resilience.Kind, every *string, cfg func() (any, error)) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		e, err := openResilience(ctx, app)
		if err != nil {
			return err
		}
		minutes, err := resEvery(*every)
		if err != nil {
			return err
		}
		c, err := cfg()
		if err != nil {
			return err
		}
		it, err := e.Save(ctx, k, args[0], minutes, c)
		if err != nil {
			return err
		}
		run, err := e.Check(ctx, it.ID, fndActor())
		if err != nil {
			return resErr(k, it.Name, err)
		}
		if it, err = e.Item(ctx, k, it.ID); err != nil {
			return err
		}
		return app.Print(it, func(w io.Writer) {
			fmt.Fprintf(w, "%s %s is set up.\n\n", k.Label(), it.Name)
			resPrintRun(w, k, run)
		})
	}
}

// resShared are the commands that every kind of check has.
func resShared(app *App, k resilience.Kind) []*cobra.Command {
	open := func(cmd *cobra.Command) (*resilience.Engine, error) { return openResilience(cmd.Context(), app) }
	name := strings.ToLower(k.Label())
	list := &cobra.Command{Use: "list", Short: "List them, with the last result", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		e, err := open(cmd)
		if err != nil {
			return err
		}
		items, err := e.Items(cmd.Context(), k)
		if err != nil {
			return err
		}
		return app.Print(items, func(w io.Writer) {
			if len(items) == 0 {
				fmt.Fprintf(w, "Nothing is set up yet. Start with: kestiro %s add --help\n", resCommand[k])
				return
			}
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			head := "NAME\tSTATE\tLAST CHECK\tRESULT"
			if k == resilience.KindBackup {
				head = "NAME\tSTATE\tLAST CHECK\tPROVEN RECOVERY TIME\tRESULT"
			}
			fmt.Fprintln(tw, head)
			for _, it := range items {
				at, sum := "never", ""
				if it.Last != nil {
					at, sum = resWhen(it.Last.StartedAt), it.Last.Summary
				}
				if k == resilience.KindBackup {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", it.Name, resState(it.Last), at, resProven(it), sum)
				} else {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Name, resState(it.Last), at, sum)
				}
			}
			tw.Flush()
		})
	}}
	show := &cobra.Command{Use: "show <name>", Short: "Show the last result", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := open(cmd)
		if err != nil {
			return err
		}
		it, err := e.Item(cmd.Context(), k, args[0])
		if err != nil {
			return resErr(k, args[0], err)
		}
		return app.Print(it, func(w io.Writer) {
			fmt.Fprintf(w, "%s: %s\n", it.Name, resState(it.Last))
			if it.Last != nil {
				resPrintRun(w, k, it.Last)
			}
			if it.Restore != nil {
				resPrintRestore(w, it.Restore)
			}
		})
	}}
	remove := &cobra.Command{Use: "remove <name>", Short: "Remove it and close its findings", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := open(cmd)
		if err != nil {
			return err
		}
		it, err := e.Item(cmd.Context(), k, args[0])
		if err != nil {
			return resErr(k, args[0], err)
		}
		if !app.JSON && !rcvConfirm(cmd, app, "Remove "+it.Name+" and its results?") {
			return core.Refused("nothing was removed")
		}
		if err := e.Remove(cmd.Context(), it.ID); err != nil {
			return err
		}
		return app.Print(map[string]any{"removed": it.Name}, func(w io.Writer) { fmt.Fprintf(w, "Removed %s.\n", it.Name) })
	}}
	out := []*cobra.Command{list, show, remove}
	if k == resilience.KindWatch {
		return out // a running look has its own command
	}
	check := &cobra.Command{Use: "check [name]", Short: "Check now", Long: "Checks one " + name + ", or all of them. The exit code is 1 when something needs attention.", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		e, err := open(cmd)
		if err != nil {
			return err
		}
		var items []resilience.Item
		if len(args) == 1 {
			it, err := e.Item(ctx, k, args[0])
			if err != nil {
				return resErr(k, args[0], err)
			}
			items = append(items, it)
		} else if items, err = e.Items(ctx, k); err != nil {
			return err
		}
		if len(items) == 0 {
			return core.Usage("nothing is set up yet; start with: kestiro %s add --help", resCommand[k])
		}
		var runs []*resilience.Run
		bad := 0
		for _, it := range items {
			r, err := e.Check(ctx, it.ID, fndActor())
			if err != nil {
				return resErr(k, it.Name, err)
			}
			runs = append(runs, r)
			if r.Status != resilience.StatusOK {
				bad++
			}
			if !app.JSON {
				fmt.Fprintf(app.Out, "%s: %s\n", it.Name, resState(r))
				resPrintRun(app.Out, k, r)
			}
		}
		if app.JSON {
			if err := app.Print(runs, func(io.Writer) {}); err != nil {
				return err
			}
		}
		if bad > 0 {
			return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d of %d need attention", bad, len(items))}
		}
		return nil
	}}
	return append(out, check)
}

// newWarningsRun looks at the watched places until it is stopped.
func newWarningsRun(app *App) *cobra.Command {
	var once bool
	cmd := &cobra.Command{Use: "run", Short: "Look now, and keep looking until you stop it", Args: cobra.NoArgs,
		Long: `Looks at every watched place: folders every 10 seconds, storage every 30. The console (kestiro ui)
does the same while it is open, so run this where no console runs, for example as a service on a
file server.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			e, err := openResilience(ctx, app)
			if err != nil {
				return err
			}
			found := 0
			tell := func(it resilience.Item, b *resilience.Burst, err error) {
				if err != nil {
					app.Infof("%s cannot be looked at: %v", it.Name, err)
				}
				if b == nil {
					return
				}
				found++
				if app.JSON {
					_ = app.Print(b, func(io.Writer) {})
				} else {
					resPrintBurst(app.Out, b)
				}
			}
			if once {
				// The first look only learns what is there.
				if err := e.LookAll(ctx, tell); err != nil {
					return err
				}
			} else {
				app.Infof("Looking. Stop with Ctrl+C.")
				t := time.NewTicker(2 * time.Second)
				defer t.Stop()
				for {
					if err := e.LookAll(ctx, tell); err != nil && ctx.Err() == nil {
						return err
					}
					select {
					case <-ctx.Done():
						return nil
					case <-t.C:
					}
				}
			}
			if found > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d warnings", found)}
			}
			return app.Print(map[string]any{"warnings": 0}, func(w io.Writer) { fmt.Fprintln(w, "No sign of files being encrypted or deleted in bulk.") })
		}}
	cmd.Flags().BoolVar(&once, "once", false, "look one time and stop")
	return cmd
}
