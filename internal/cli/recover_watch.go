// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// startRecoveryUpkeep removes old change history on schedule while a
// long-running command works (REC-015). It only looks after databases that
// are captured; with none it does nothing.
func startRecoveryUpkeep(ctx context.Context, db *store.DB, logf func(string, ...any)) error {
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		return err
	}
	go (&rewind.Janitor{Local: local, OnErr: func(name string, err error) { logf("%s", rcvUpkeepProblem(name, err)) }}).Run(ctx)
	return nil
}

func rcvUpkeepProblem(name string, err error) string {
	if name == "" {
		return "change history: " + redact.String(err.Error())
	}
	return fmt.Sprintf("change history of %s: %s", name, redact.String(err.Error()))
}

func newRcvWatchCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "watch",
		Short: "Keep change history up to date and remove old history on schedule",
		Long: `Runs until you stop it. It removes change history past the undo window every six hours, makes
recording follow tables that got a new shape, and, for PostgreSQL databases recorded from the
database's own log, reads that log so PostgreSQL can let go of old log files.

The console (kestiro ui), kestiro guard run, the Guard gateway and the database proxies do the same
while they run, so you need this command only when none of them is running.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			srcs, err := local.Sources(ctx)
			if err != nil {
				return err
			}
			stores, err := local.Stores(ctx)
			if err != nil {
				return err
			}
			var names []string
			for _, s := range srcs {
				names = append(names, s.Name)
			}
			for _, s := range stores {
				names = append(names, s.Name)
			}
			if len(names) == 0 {
				return core.Usage("nothing is recorded yet; start with: kestiro recover capture --postgres <url>, --mysql <url> or --sqlite <file>")
			}
			app.Infof("Looking after the change history of %s. Press Ctrl+C to stop.", strings.Join(names, ", "))
			(&rewind.Janitor{Local: local, OnErr: func(name string, err error) { app.Infof("Problem with %s", rcvUpkeepProblem(name, err)) }}).Run(ctx)
			return nil
		},
	}
}

func newRcvCleanupCmd(app *App) *cobra.Command {
	var show bool
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Remove change history past the undo window now, or show when that last happened",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			var list []rewind.Cleanup
			if show {
				list, err = local.Cleanups(ctx)
			} else {
				list, err = (&rewind.Janitor{Local: local}).Once(ctx)
			}
			if err != nil {
				return err
			}
			if list == nil {
				list = []rewind.Cleanup{}
			}
			if err := app.Print(list, func(w io.Writer) { rcvPrintCleanups(w, list, show) }); err != nil {
				return err
			}
			for _, c := range list {
				if c.Problem != "" {
					return &core.ExitError{Code: core.ExitPartial, Err: errors.New("not everything could be cleaned")}
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&show, "status", false, "only show when old history was last removed")
	return cmd
}

func rcvPrintCleanups(w io.Writer, list []rewind.Cleanup, show bool) {
	if len(list) == 0 {
		if show {
			fmt.Fprintln(w, "Old change history has not been removed yet. It is removed every six hours while the console, Guard or kestiro recover watch runs.")
			return
		}
		fmt.Fprintln(w, "Nothing is recorded yet.")
		return
	}
	for _, c := range list {
		if c.Problem != "" {
			fmt.Fprintf(w, "%s: %s\n", c.Name, c.Problem)
			continue
		}
		fmt.Fprintf(w, "%s: history is kept for %s", c.Name, rcvDays(c.Keep))
		if show && c.CleanedAt != nil {
			fmt.Fprintf(w, "; last cleaned %s, next after %s", c.CleanedAt.Local().Format(time.DateTime), c.NextAt.Local().Format(time.DateTime))
		} else if !show {
			fmt.Fprintf(w, "; removed %s", grdCount(int(c.Removed), "old record"))
		}
		fmt.Fprintln(w)
	}
}
