// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// rcvPlatforms are the kinds of places `recover store add` accepts.
var rcvPlatforms = []rewind.StoreKind{rewind.StoreWooCommerce, rewind.StoreShopify, rewind.StoreWordPress, rewind.StoreStripe, rewind.StoreBucket, rewind.StoreFiles}

// hookFiles copies what coding agents change, so kestiro undo can bring it
// back.
func hookFiles() hooks.Files {
	return hooks.Files{
		Before: func(ctx context.Context, db *store.DB, s hooks.FileStep) error {
			l, err := rewind.OpenLocal(ctx, db)
			if err != nil {
				return err
			}
			return l.BeforeCall(ctx, rewind.FileCall{Session: s.Session, Key: s.Step, What: s.What, Folder: s.Folder, Named: s.Named, Whole: s.Whole, Budget: s.Budget})
		},
		After: func(ctx context.Context, db *store.DB, session, step string) error {
			l, err := rewind.OpenLocal(ctx, db)
			if err != nil {
				return err
			}
			_, err = l.AfterCall(ctx, session, step)
			return err
		},
	}
}

// undoPlace is one place a session changed, with what undoing it does.
type undoPlace struct {
	c    *rewind.StoreCapture
	conn rewind.StoreConnector
	pv   *rcvStorePreview
}

// undoSession turns what a person calls a session into the recorded one: the
// agent's own session id works too.
func undoSession(ctx context.Context, db *store.DB, name string) (string, error) {
	var id string
	err := db.QueryRowContext(ctx, `SELECT session_id FROM guard_hook_sessions WHERE agent_session = ? OR session_id = ? ORDER BY last_seen DESC LIMIT 1`, name, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return name, nil
	}
	return id, err
}

// undoLatest is the newest agent session that changed files in the project,
// or anywhere when there is none.
func undoLatest(ctx context.Context, l *rewind.Local, project string) (string, error) {
	all, err := l.Stores(ctx)
	if err != nil {
		return "", err
	}
	if p, err := filepath.Abs(project); err == nil {
		project = p
	}
	best, bestAt, bestHere := "", time.Time{}, false
	for _, s := range all {
		if s.Kind != rewind.StoreFiles {
			continue
		}
		c, err := l.StoreCapture(ctx, s.Name)
		if err != nil {
			return "", err
		}
		list, err := c.Sessions(ctx, time.Time{})
		if err != nil {
			return "", err
		}
		here := s.URL != "" && rewind.InFolder(project, s.URL)
		for _, x := range list {
			if x.Actor != rewind.ActorAgent || x.RecoveryID != "" && x.NewChanges == 0 || strings.HasPrefix(x.SessionID, "outside-") {
				continue
			}
			if best == "" || here && !bestHere || here == bestHere && x.Last.After(bestAt) {
				best, bestAt, bestHere = x.SessionID, x.Last, here
			}
		}
	}
	return best, nil
}

func undoPlaces(ctx context.Context, app *App, session string, flat map[string]rewind.Resolution) ([]undoPlace, error) {
	l, err := rcvLocal(ctx, app)
	if err != nil {
		return nil, err
	}
	all, err := l.Stores(ctx)
	if err != nil {
		return nil, err
	}
	var out []undoPlace
	var already error
	for _, s := range all {
		c, conn, _, err := rcvStoreOpen(ctx, app, s.Name)
		if err != nil {
			return nil, err
		}
		// Choices may name the place: my-app:files/a.txt=original.
		own := map[string]rewind.Resolution{}
		for k, v := range flat {
			if rest, ok := strings.CutPrefix(k, s.Name+":"); ok {
				own[rest] = v
			} else {
				own[k] = v
			}
		}
		p, err := c.Preview(ctx, conn, []string{session}, rewind.PlanOptions{Resolutions: own})
		switch {
		case errors.Is(err, rewind.ErrNoChanges):
			continue
		case errors.Is(err, rewind.ErrAlreadyRecovered):
			already = err
			continue
		case err != nil:
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
		gate, reasons := rcvApprovalNeeds([]*rewind.Plan{p}, map[string]string{p.Source: c.Src.Env})
		out = append(out, undoPlace{c: c, conn: conn, pv: &rcvStorePreview{Plan: p, Fingerprint: p.Digest, NeedsApproval: true, StrictGate: gate, Reasons: reasons}})
	}
	if len(out) == 0 && already != nil {
		return nil, core.Refused("%v", already)
	}
	return out, nil
}

func newUndoCmd(app *App) *cobra.Command {
	var session, call, ticket string
	var choose []string
	var approve, rows, dry bool
	cmd := &cobra.Command{
		Use:   "undo [--session <id>] [--call <step>]",
		Short: "Undo what a coding agent did to your files",
		Long: `Brings back files, folders, Git branches and stashes that a coding agent changed or deleted, also
after git reset --hard or rm -rf. Kestiro keeps copies before each action of an agent whose hooks are
installed (kestiro guard hooks install), for 14 days.

Without --session it takes the newest agent session that changed this project. --call undoes one step
of a session; its number is in kestiro guard replay. What people changed later is kept: when both
changed the same lines, the current text stays unless you choose with --choose FILE=original.

Nothing is written until a person approves the plan. The undo can itself be undone.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if approve && ticket != "" {
				return core.Usage("give either --approve or --approval, not both")
			}
			if approve && !rcvInteractive() {
				return errNoTerminal
			}
			flat, err := rcvChoices(choose)
			if err != nil {
				return err
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			l, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			if session == "" {
				if session, err = undoLatest(ctx, l, app.Project()); err != nil {
					return err
				}
				if session == "" {
					return core.Usage("no coding agent changed files that Kestiro recorded. Install the hooks with: kestiro guard hooks install")
				}
			} else if session, err = undoSession(ctx, db, session); err != nil {
				return err
			}
			want := session
			if call != "" {
				want = rewind.StepOf(session, strings.TrimPrefix(call, "#"))
			}
			places, err := undoPlaces(ctx, app, want, flat)
			if err != nil {
				return err
			}
			if len(places) == 0 {
				if call != "" {
					return core.Usage("step %s of session %s changed nothing that Kestiro recorded", call, session)
				}
				return core.Usage("session %s changed nothing that Kestiro recorded; list sessions with: kestiro recover files sessions", session)
			}
			var plans []*rewind.Plan
			n, gate, blocked := 0, false, false
			for _, p := range places {
				plans = append(plans, p.pv.Plan)
				n += p.pv.Plan.Summary.RowsWritten
				gate = gate || p.pv.StrictGate
				blocked = blocked || p.pv.Plan.Blocked
			}
			fp := rcvFingerprint(plans)
			show := func(w io.Writer) {
				for _, p := range places {
					rcvPrintPlan(w, p.pv.Plan, rows)
				}
			}
			out := map[string]any{"session": session, "step": call, "plans": plans, "fingerprint": fp, "needs_approval": true}
			if dry || blocked || n == 0 {
				if err := app.Print(out, func(w io.Writer) {
					show(w)
					if n == 0 && !blocked && slices.ContainsFunc(plans, func(p *rewind.Plan) bool { return len(p.CannotUndo) > 0 }) {
						fmt.Fprintln(w, "\nNothing was changed. What cannot be undone here is listed above.")
					} else if n == 0 && !blocked {
						fmt.Fprintln(w, "\nEverything is as it was before the session, or was changed by people since. There is nothing to undo.")
					}
				}); err != nil {
					return err
				}
				if blocked {
					return core.Refused("%v", rewind.ErrBlocked)
				}
				return nil
			}
			if !app.JSON && ticket == "" {
				show(app.Out)
			}
			if !approve && ticket == "" && rcvInteractive() {
				approve = true // the question below is the approval
			}
			if approve && !app.JSON && !rcvConfirm(cmd, app, fmt.Sprintf("Undo this? %s", fileCount(n))) {
				return core.Refused("nothing was changed")
			}
			req := approvals.Request{
				Source: approvals.SourceRecovery, Kind: "recovery",
				What:   fmt.Sprintf("Undo what session %s did (%s)", want, fileCount(n)),
				Target: places[0].c.Src.Name, Who: "kestiro undo", Undo: "kestiro recover store undo <place> <recovery>", Gate: gate, Digest: fp,
				Data: map[string]any{"sessions": []string{want}, "fingerprint": rcvShort(fp)},
			}
			by, ref, err := rcvApprove(cmd, app, approve, ticket, req)
			var wait errWaiting
			if errors.As(err, &wait) {
				out["approval_id"], out["waiting_for_approval"] = wait.id, true
				_ = app.Print(out, func(w io.Writer) {
					fmt.Fprintf(w, "\nWaiting for approval: %s\nA person approves with: kestiro guard approvals approve %s\n", wait.id, wait.id)
					more := ""
					if call != "" {
						more = " --call " + call
					}
					for _, c := range choose { // the approval is for this plan
						if strings.ContainsAny(c, " \t'&|<>$;()") {
							c = `"` + c + `"`
						}
						more += " --choose " + c
					}
					fmt.Fprintf(w, "Then run: kestiro undo --session %s%s --approval %s\n", session, more, wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			var recs []*rewind.Recovery
			var bad error
			for _, p := range places {
				if p.pv.Plan.Summary.RowsWritten == 0 {
					continue
				}
				own := map[string]rewind.Resolution{}
				for k, v := range flat {
					own[strings.TrimPrefix(k, p.c.Src.Name+":")] = v
				}
				rec, err := p.c.Apply(ctx, p.conn, []string{want}, rewind.ApplyOptions{Digest: p.pv.Plan.Digest, ApprovedBy: by, ApprovalRef: ref,
					Resolutions: own, Autonomy: rcvAutonomy, Env: p.c.Src.Env})
				if rec != nil {
					recs = append(recs, rec)
				}
				if !app.JSON {
					rcvPrintStoreRecovery(app.Out, rec, err)
				}
				if err != nil {
					bad = rcvStoreExit(rec, err)
					break
				}
			}
			if app.JSON {
				if err := app.Print(map[string]any{"session": session, "step": call, "recoveries": recs}, func(io.Writer) {}); err != nil {
					return err
				}
			}
			return bad
		},
	}
	f := cmd.Flags()
	f.StringVar(&session, "session", "", "the agent session to undo (default: the newest one that changed this project)")
	f.StringVar(&call, "call", "", "undo only this step of the session")
	f.BoolVar(&dry, "preview", false, "show what would happen and change nothing")
	f.BoolVar(&approve, "approve", false, "approve it yourself (needs an interactive terminal)")
	f.StringVar(&ticket, "approval", "", "an approved request id")
	f.StringArrayVar(&choose, "choose", nil, "choice for a file: files/PATH=keep|original|agent|skip (repeatable)")
	f.BoolVar(&rows, "rows", false, "list every file")
	return cmd
}

func fileCount(n int) string { return fmt.Sprintf("%d %s", n, plural(n, "item", "items")) }

func rcvSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
}

func newRcvFilesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "files",
		Short: "Folders whose changes by agents can be undone",
		Long: `Kestiro copies files before a coding agent's action changes them, so kestiro undo can bring them back.
Projects are recorded by themselves when a hooked agent works in them; other folders can be added here.
Copies are compressed and encrypted, stay on this computer, and are removed after 14 days.`,
		Args: cobra.NoArgs,
	}
	list := &cobra.Command{Use: "list", Short: "List the recorded folders", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		l, err := rcvLocal(ctx, app)
		if err != nil {
			return err
		}
		folders, err := l.Folders(ctx)
		if err != nil {
			return err
		}
		set, err := l.FilesSetting()
		if err != nil {
			return err
		}
		n, size, err := l.CopiesKept(ctx)
		if err != nil {
			return err
		}
		return app.Print(map[string]any{"folders": folders, "automatic": set.Automatic, "copies": n, "copies_bytes": size}, func(w io.Writer) {
			for _, f := range folders {
				fmt.Fprintf(w, "%s  %s  %d files, %s, kept %d days\n", f.Name, f.Folder, f.Files, rcvSize(f.Bytes), max(f.Days, 14))
				if f.Waiting > 0 {
					fmt.Fprintf(w, "  %d files have no copy: too large, or not copied yet\n", f.Waiting)
				}
				for _, x := range f.LeftOut {
					fmt.Fprintf(w, "  not recorded: %s\n", x)
				}
			}
			if len(folders) == 0 {
				fmt.Fprintln(w, "No folder is recorded yet.")
			}
			if set.Automatic {
				fmt.Fprintln(w, "Projects are recorded when a hooked coding agent works in them. Turn that off with: kestiro recover files off")
			} else {
				fmt.Fprintln(w, "Only folders you add are recorded. Record every project an agent works in with: kestiro recover files on")
			}
			fmt.Fprintf(w, "Copies: %d, %s.\n", n, rcvSize(size))
		})
	}}
	var keep string
	add := &cobra.Command{Use: "add <folder>", Short: "Record a folder", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		d, err := rcvDuration(keep)
		if err != nil || d < 24*time.Hour {
			return core.Usage("--keep must be at least 1d, for example 14d")
		}
		l, err := rcvLocal(ctx, app)
		if err != nil {
			return err
		}
		s, err := l.AddFolder(ctx, args[0], int(d/(24*time.Hour)))
		if err != nil {
			return core.Usage("%v", err)
		}
		return app.Print(s, func(w io.Writer) {
			fmt.Fprintf(w, "Recording %s as %s. Changes can be undone for %s.\n", s.URL, s.Name, rcvDays(d))
		})
	}}
	add.Flags().StringVar(&keep, "keep", "14d", "how long copies are kept")
	look := &cobra.Command{Use: "look [name]", Short: "Look for changes now", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		l, err := rcvLocal(ctx, app)
		if err != nil {
			return err
		}
		if len(args) == 1 {
			n, err := l.LookAtFolder(ctx, args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(map[string]any{"name": args[0], "changes": n}, func(w io.Writer) { fmt.Fprintf(w, "%s: %d changes since the last look.\n", args[0], n) })
		}
		bad := l.LookAtFolders(ctx)
		probs := map[string]string{}
		for k, e := range bad {
			probs[k] = e.Error()
		}
		return app.Print(map[string]any{"problems": probs}, func(w io.Writer) {
			for k, e := range probs {
				fmt.Fprintf(w, "%s: %s\n", k, e)
			}
			if len(probs) == 0 {
				fmt.Fprintln(w, "Every recorded folder is up to date.")
			}
		})
	}}
	forget := &cobra.Command{Use: "forget <name>", Short: "Stop recording a folder and remove its history", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		l, err := rcvLocal(ctx, app)
		if err != nil {
			return err
		}
		s, err := l.Store(ctx, args[0])
		if err != nil || s.Kind != rewind.StoreFiles {
			return core.Usage("no recorded folder is named %q; see kestiro recover files list", args[0])
		}
		if !app.Yes && !rcvConfirm(cmd, app, "Forget "+s.Name+"? What agents changed there can then not be undone.") {
			return core.Refused("nothing was changed")
		}
		if err := l.RemoveStore(ctx, s.Name); err != nil {
			return err
		}
		return app.Print(map[string]any{"forgotten": s.Name}, func(w io.Writer) { fmt.Fprintf(w, "%s is no longer recorded.\n", s.Name) })
	}}
	sessions := &cobra.Command{Use: "sessions", Short: "List agent sessions that changed files", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		l, err := rcvLocal(ctx, app)
		if err != nil {
			return err
		}
		all, err := l.Stores(ctx)
		if err != nil {
			return err
		}
		list := []rewind.SessionSummary{}
		for _, s := range all {
			if s.Kind != rewind.StoreFiles {
				continue
			}
			c, err := l.StoreCapture(ctx, s.Name)
			if err != nil {
				return err
			}
			ss, err := c.Sessions(ctx, time.Time{})
			if err != nil {
				return err
			}
			for _, x := range ss {
				if x.Actor == rewind.ActorAgent {
					list = append(list, x)
				}
			}
		}
		sort.Slice(list, func(a, b int) bool { return list[a].Last.After(list[b].Last) })
		return app.Print(list, func(w io.Writer) {
			for _, s := range list {
				fmt.Fprintf(w, "%s  %s  %s: %d added, %d changed, %d deleted%s\n", s.SessionID, grdTime(s.Last), s.Source, s.Inserts, s.Updates, s.Deletes, rcvSessionState(s))
			}
			if len(list) == 0 {
				fmt.Fprintln(w, "No agent changed files that Kestiro recorded.")
				return
			}
			fmt.Fprintln(w, "\nUndo one with: kestiro undo --session <id>")
		})
	}}
	set := func(on bool) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			l, err := rcvLocal(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := l.SetFilesSetting(rewind.FilesSetting{Automatic: on}); err != nil {
				return err
			}
			return app.Print(map[string]any{"automatic": on}, func(w io.Writer) {
				if on {
					fmt.Fprintln(w, "Kestiro records every project a hooked coding agent works in.")
				} else {
					fmt.Fprintln(w, "Kestiro records only the folders you add. What agents change elsewhere cannot be undone.")
				}
			})
		}
	}
	cmd.AddCommand(list, add, look, forget, sessions,
		&cobra.Command{Use: "on", Short: "Record every project a hooked agent works in", Args: cobra.NoArgs, RunE: set(true)},
		&cobra.Command{Use: "off", Short: "Record only the folders you add", Args: cobra.NoArgs, RunE: set(false)})
	return cmd
}
