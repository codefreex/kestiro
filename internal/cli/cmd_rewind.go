// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dbproxy"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// The command is named `recover`; everything it prints says "recovery",
// "change history" and "undo window" (gap analysis section 7). Its first
// name, `rewind`, stays as a hidden, deprecated alias so scripts keep
// working (left out of help, a note on stderr when used).

// newRewindCmd builds `kestiro recover`.
func newRewindCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "recover",
		Aliases: []string{legacyRecoveryName},
		Short:   "Recovery: undo what an agent changed, keep what people changed",
		Long: `Recovery keeps a change history of your database: every row an agent inserts, updates or deletes,
with the row before and after and the agent session that made the change.

When an agent does damage, preview a recovery for its session. The preview shows which rows go back,
which later changes by people are kept, any conflicts, and the customers and money affected. Nothing
is written until a person approves that exact plan. A recovery runs in one transaction, is checked
afterwards, and can itself be undone during the undo window (30 days by default).

Recovery never moves money: refunds and charges become tasks for you.

For files, see kestiro undo and kestiro recover files. For WooCommerce and Shopify stores, WordPress
sites, Stripe accounts and object storage, see kestiro recover store.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newRcvFilesCmd(app), newRcvCaptureCmd(app), newRcvSessionsCmd(app), newRcvPreviewCmd(app), newRcvApplyCmd(app),
		newRcvUndoCmd(app), newRcvVerifyCmd(app), newRcvHeldCmd(app), newRcvTasksCmd(app), newRcvStoreCmd(app),
		newRcvWatchCmd(app), newRcvCleanupCmd(app))
	hideLegacyAlias(cmd, app, legacyRecoveryName)
	return cmd
}

// rcvInteractive is replaced in tests.
var rcvInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// rcvAutonomy is the automation configuration recoveries are routed with.
// Every recovery needs a person; this only decides which ones are a
// stricter human gate. Replaced in tests.
var rcvAutonomy = autonomy.Config{}

// ---------------------------------------------------------------------------
// Shared helpers (prefixed rcv).

type rcvEnv struct {
	local   *rewind.Local
	sources []rewind.Source
	targets []*rewind.Target
	envs    map[string]string
}

func (e *rcvEnv) close() {
	for _, t := range e.targets {
		t.Close()
	}
}

func rcvLocal(ctx context.Context, app *App) (*rewind.Local, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return rewind.OpenLocal(ctx, db)
}

// rcvOpen opens the captured databases (one when source is set) and purges
// history past the undo window when due.
func rcvOpen(ctx context.Context, app *App, source string) (*rcvEnv, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		return nil, err
	}
	srcs, err := local.Sources(ctx)
	if err != nil {
		return nil, err
	}
	if len(srcs) == 0 {
		return nil, core.Usage("no database has change history yet; start with: kestiro recover capture --postgres <url>, --mysql <url> or --sqlite <file>")
	}
	env := &rcvEnv{local: local, envs: map[string]string{}}
	var lost error
	for _, s := range srcs {
		if source != "" && s.Name != source {
			continue
		}
		t, err := dbproxy.OpenSource(ctx, db, s)
		if err != nil {
			if source == "" && len(srcs) > 1 {
				// The other databases still work; say what is missing.
				app.Infof("Database %s cannot be reached, so it is left out: %v", s.Name, redact.String(err.Error()))
				lost = fmt.Errorf("database %s: %w", s.Name, err)
				continue
			}
			env.close()
			return nil, fmt.Errorf("database %s: %w", s.Name, err)
		}
		if _, err := t.PurgeIfDue(ctx, time.Hour); err != nil && !errors.Is(err, rewind.ErrNotCaptured) {
			app.Infof("Could not remove old change history from %s: %v", s.Name, err)
		}
		env.sources = append(env.sources, s)
		env.targets = append(env.targets, t)
		env.envs[s.Name] = s.Env
	}
	if len(env.targets) == 0 && lost != nil {
		return nil, lost
	}
	if len(env.targets) == 0 {
		return nil, core.Usage("no captured database is named %q; see kestiro recover sessions", source)
	}
	return env, nil
}

// rcvDuration accepts 30d, 2w, 12h, 90m.
func rcvDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, nil
	}
	mult := time.Duration(0)
	switch {
	case strings.HasSuffix(s, "d"):
		mult = 24 * time.Hour
	case strings.HasSuffix(s, "w"):
		mult = 7 * 24 * time.Hour
	}
	if mult > 0 {
		n, err := strconv.Atoi(strings.TrimRight(s, "dw"))
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q is not a duration (use for example 30d, 2w or 12h)", s)
		}
		return time.Duration(n) * mult, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a duration (use for example 30d, 2w or 12h)", s)
	}
	return d, nil
}

// rcvEvery parses how often something happens; 0 is never.
func rcvEvery(s string) (time.Duration, error) {
	if strings.TrimSpace(s) == "0" {
		return 0, nil
	}
	return rcvDuration(s)
}

// rcvValue turns flag text into a JSON value: number, true/false or text.
func rcvValue(s string) any {
	if s == "true" || s == "false" {
		return s == "true"
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return json.Number(s)
	}
	return s
}

// rcvChoices parses --choose REF=CHOICE flags.
func rcvChoices(list []string) (map[string]rewind.Resolution, error) {
	flat := map[string]rewind.Resolution{}
	for _, c := range list {
		ref, choice, ok := strings.Cut(c, "=")
		if !ok || strings.TrimSpace(ref) == "" {
			return nil, core.Usage("--choose takes ROW=CHOICE, for example --choose orders/17=original")
		}
		r, err := rewind.ParseResolution(choice)
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		flat[strings.TrimSpace(ref)] = r
	}
	return flat, nil
}

// rcvPerSource gives every source the same row choices (row references
// carry the table, and a choice for a row a database lacks is ignored).
func rcvPerSource(env *rcvEnv, flat map[string]rewind.Resolution) map[string]map[string]rewind.Resolution {
	out := map[string]map[string]rewind.Resolution{}
	for _, t := range env.targets {
		out[t.Name] = flat
	}
	return out
}

// rcvFingerprint binds approval to the exact plans of every database.
func rcvFingerprint(plans []*rewind.Plan) string {
	parts := make([]string, 0, len(plans))
	for _, p := range plans {
		parts = append(parts, p.Source+"="+p.Digest)
	}
	sort.Strings(parts)
	h := sha256.Sum256([]byte(strings.Join(parts, ";")))
	return hex.EncodeToString(h[:])
}

func rcvShort(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func rcvMoney(m []rewind.MoneyImpact) string {
	var parts []string
	for _, x := range m {
		if x.ChangedMinor == 0 && x.AgentMinor == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s in amounts changed back (the agent's net change was %s)", policy.FormatMinor(x.ChangedMinor, x.Currency), rcvSigned(x.AgentMinor, x.Currency)))
	}
	if len(parts) == 0 {
		return "no money amounts change"
	}
	return strings.Join(parts, "; ")
}

func rcvSigned(v int64, cur string) string {
	if v < 0 {
		return "-" + policy.FormatMinor(-v, cur)
	}
	return "+" + policy.FormatMinor(v, cur)
}

func rcvVal(v any) string {
	switch x := v.(type) {
	case nil:
		return "empty"
	case string:
		if size, hex, ok := rewind.Blob(x); ok {
			if len(hex) > 64 {
				hex = hex[:64] + "..."
			}
			return fmt.Sprintf("0x%s (%d bytes)", hex, size)
		}
		return strconv.Quote(rewind.PlainText(x))
	case json.Number:
		return x.String()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// rcvApprovalNeeds routes every plan through the automation rules.
func rcvApprovalNeeds(plans []*rewind.Plan, envs map[string]string) (gate bool, reasons []string) {
	seen := map[string]bool{}
	for _, p := range plans {
		d := rewind.ApprovalDecision(p, rcvAutonomy, envs[p.Source])
		if rewind.IsGate(d) {
			gate = true
		}
		for _, r := range d.Reasons {
			if !seen[r] {
				seen[r] = true
				reasons = append(reasons, r)
			}
		}
	}
	return gate, reasons
}

func rcvPrintPlan(w io.Writer, p *rewind.Plan, rows bool) {
	kind, noun := "Database", "rows"
	if sk := rewind.StoreKind(p.Engine); len(sk.Objects()) > 0 {
		word := sk.Word()
		kind, noun = strings.ToUpper(word[:1])+word[1:], sk.Noun()
	}
	fmt.Fprintf(w, "\n%s %s (%s), sessions %s\n", kind, p.Source, p.Engine.Label(), strings.Join(p.Sessions, ", "))
	s := p.Summary
	lines := []struct {
		n     int
		label string
	}{
		{s.Restore, noun + " restored"},
		{s.Merge, noun + " restored, later changes by people kept"},
		{s.Conflicts, noun + " with conflicts (current value kept unless you choose)"},
		{s.Deletes, noun + " the agent added, removed"},
		{s.Voids, noun + " the agent added, marked void"},
		{s.Reinserts, noun + " the agent deleted, put back"},
		{s.Kept, noun + " left as they are"},
	}
	for _, l := range lines {
		if l.n > 0 {
			if l.n == 1 {
				l.label = strings.TrimSuffix(noun, "s") + strings.TrimPrefix(l.label, noun)
			}
			fmt.Fprintf(w, "  %6d  %s\n", l.n, l.label)
		}
	}
	if noun == "files" || p.Engine == rewind.Engine(rewind.StoreBucket) || p.Engine == rewind.Engine(rewind.StoreWordPress) {
		fmt.Fprintf(w, "  Written: %d.\n", s.RowsWritten)
	} else {
		fmt.Fprintf(w, "  Rows written: %d. Customers affected: %d. Orders affected: %d. Money: %s.\n",
			s.RowsWritten, p.Impact.Customers, p.Impact.Orders, rcvMoney(p.Impact.Money))
	}
	if p.TouchesPII {
		fmt.Fprintln(w, "  Touches personal data.")
	}
	rcvPrintSchema(w, p)
	rcvPrintBulk(w, p, rows)
	var conflicts, blocked, kept []rewind.Step
	for _, st := range p.Steps {
		switch {
		case st.Blocking:
			blocked = append(blocked, st)
		case st.Kind == rewind.StepConflict:
			conflicts = append(conflicts, st)
		case st.Kind == rewind.StepKeep:
			kept = append(kept, st)
		}
	}
	if len(blocked) > 0 {
		fmt.Fprintln(w, "\n  Must be resolved before anything is written:")
		for _, st := range blocked {
			fmt.Fprintf(w, "    %s: %s\n", st.Ref, st.Note)
		}
	}
	if len(conflicts) > 0 {
		fmt.Fprintln(w, "\n  Conflicts (before the session / agent's value / now -> what the recovery writes):")
		for _, st := range conflicts {
			for _, f := range st.Fields {
				if !f.Later {
					continue
				}
				fmt.Fprintf(w, "    %s %s: %s / %s / %s -> %s\n", st.Ref, f.Field, rcvVal(f.Original), rcvVal(f.Agent), rcvVal(f.Current), map[string]string{
					"keep": "keep now", "original": "before the session", "agent": "agent's value"}[f.Choice])
			}
		}
		fmt.Fprintln(w, "    Choose with --choose ROW=original, --choose ROW=agent or --choose ROW=skip.")
	}
	if len(kept) > 0 {
		fmt.Fprintln(w, "\n  Left as they are:")
		for i, st := range kept {
			if i == 10 && !rows {
				fmt.Fprintf(w, "    ... and %d more (use --rows to list all)\n", len(kept)-10)
				break
			}
			fmt.Fprintf(w, "    %s: %s\n", st.Ref, st.Note)
		}
	}
	if rows {
		fmt.Fprintln(w, "\n  Every row, in the order it is written:")
		for _, st := range p.Steps {
			if st.Write {
				fmt.Fprintf(w, "    %4d  %-36s %s\n", st.Seq, st.Ref, st.Kind.Label())
			}
		}
	}
	if len(p.OwnerTasks) > 0 {
		fmt.Fprintln(w, "\n  Tasks for you (Kestiro never refunds or charges anyone):")
		for _, t := range p.OwnerTasks {
			fmt.Fprintf(w, "    - %s\n", t.Text)
		}
	}
	if len(p.CannotUndo) > 0 {
		fmt.Fprintln(w, "\n  Cannot be undone here:")
		for _, c := range p.CannotUndo {
			fmt.Fprintf(w, "    - %s\n", c)
		}
	}
	for _, x := range p.Warnings {
		fmt.Fprintf(w, "  Note: %s\n", x)
	}
}

// rcvConfirm asks the person at the terminal unless --yes was given.
func rcvConfirm(cmd *cobra.Command, app *App, question string) bool {
	if app.Yes {
		return true
	}
	fmt.Fprintf(app.Err, "%s [y/N] ", question)
	line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

// rcvApprove returns who approved and the approval request id. With
// --approve the person at an interactive terminal approves now; with
// --approval an already approved request is used once; otherwise a request
// is created for someone to answer and the command stops.
func rcvApprove(cmd *cobra.Command, app *App, approve bool, ticket string, req approvals.Request) (by, ref string, err error) {
	ctx := cmd.Context()
	db, err := app.DB(ctx)
	if err != nil {
		return "", "", err
	}
	svc := approvals.New(db, approvals.Options{})
	switch {
	case ticket != "":
		r, err := svc.Get(ctx, ticket)
		if errors.Is(err, approvals.ErrNotFound) {
			return "", "", core.Usage("no approval request %s", ticket)
		}
		if err != nil {
			return "", "", err
		}
		if r.Source != approvals.SourceRecovery {
			return "", "", core.Refused("approval %s is not for a recovery", ticket)
		}
		if _, err := svc.Consume(ctx, ticket, req.Digest); err != nil {
			switch {
			case errors.Is(err, approvals.ErrDigestMismatch):
				return "", "", core.Refused("approval %s was given for a different plan; the data changed since. Preview again and ask for a new approval", ticket)
			case errors.Is(err, approvals.ErrNotApproved):
				return "", "", core.Refused("approval %s is %s", ticket, strings.ToLower(r.Status.Label()))
			default:
				return "", "", core.Refused("%v", err)
			}
		}
		return r.DecidedBy, ticket, nil
	case approve:
		if !rcvInteractive() {
			return "", "", errNoTerminal
		}
		r, err := confirmHere(cmd, app, svc, req)
		if err != nil {
			return "", "", err
		}
		return r.DecidedBy, r.ID, nil
	default:
		r, err := svc.Request(ctx, req)
		if err != nil {
			return "", "", err
		}
		return "", r.ID, errWaiting{id: r.ID}
	}
}

var errNoTerminal = core.Refused("approving needs an interactive terminal, so an agent cannot approve a recovery. Run it without --approve to ask a person for approval")

type errWaiting struct{ id string }

func (e errWaiting) Error() string { return "waiting for approval " + e.id }

// ---------------------------------------------------------------------------
// kestiro recover capture

func newRcvCaptureCmd(app *App) *cobra.Command {
	var sqlitePath, pgURL, myURL, name, tables, keep, hold, envName, method string
	var appendOnly, checks, money, pii []string
	var stop, move bool
	cmd := &cobra.Command{
		Use:   "capture",
		Short: "Start recording a database's change history",
		Long: `Installs triggers that record every row change with the row before and after and the agent
session that made it. Run it again after schema changes so new columns are recorded.

On PostgreSQL, schema changes (DROP, ALTER and others) and TRUNCATE by agents are held until a person
approves them once, and the table is saved before an approved one runs, so it can be undone. On MySQL and
MariaDB the Guard database proxy does this (kestiro guard db-proxy --engine mysql).

Changes count as a person's work unless they are marked as an agent's. On PostgreSQL, MySQL and MariaDB
the Guard database proxy marks them; a program that connects without it marks them itself with a Kestiro
session helper library (see the integrations folder). SQLite has no proxy: its changes count as a person's
work unless the program marks them with the session helper library.

The first database is named main. Give every other one a name of its own with --name. A name is never
taken over by another database: when a database was moved or renamed, say so with --move.

Examples:
  kestiro recover capture --postgres "$DATABASE_URL" --tables orders,customers
  kestiro recover capture --mysql "mysql://app:secret@db.internal/shop?tls=true"
  kestiro recover capture --sqlite ./app.db --keep 14d
  kestiro recover capture --sqlite ./data/app.db --name main --move
  kestiro recover capture --postgres "$DATABASE_URL" --check "stock never negative=SELECT id FROM products WHERE stock < 0"
  kestiro recover capture --postgres "$DATABASE_URL" --money "orders:amount=total_cents,currency=currency,customer=customer_id,status=status,paid=paid|captured"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			var src rewind.Source
			given := 0
			for _, v := range []string{sqlitePath, pgURL, myURL} {
				if v != "" {
					given++
				}
			}
			switch {
			case given > 1:
				return core.Usage("give one of --postgres, --mysql and --sqlite")
			case myURL != "":
				src = rewind.Source{Engine: rewind.MySQL, DSN: myURL}
			case sqlitePath != "":
				src = rewind.Source{Engine: rewind.SQLite, DSN: sqlitePath}
			case pgURL != "":
				src = rewind.Source{Engine: rewind.Postgres, DSN: pgURL}
			case name == "":
				return core.Usage("say which database: --postgres <url>, --mysql <url> or --sqlite <file>")
			}
			if move && stop {
				return core.Usage("give either --move or --stop")
			}
			place, err := rcvPick(ctx, local, src, name, stop, move)
			if err != nil {
				return err
			}
			src, name = place.src, place.src.Name
			if envName != "" {
				src.Env = envName
			}
			if !stop {
				environment := envName
				if environment == "" && src.Env != "" && !isProduction(src.Env) {
					environment = src.Env
				}
				captureProductionNotice(app, environment, name, src.Engine == rewind.SQLite)
			}
			t, err := rewind.Open(ctx, src.Engine, src.DSN, src.Name)
			if err != nil {
				return err
			}
			defer t.Close()
			if stop {
				var list []string
				if tables != "" {
					list = strings.Split(tables, ",")
				}
				if _, err := t.Settings(ctx); errors.Is(err, rewind.ErrNotCaptured) {
					return core.Usage("%s: no changes are recorded there, so there is nothing to stop", name)
				}
				if err := rcvWriteErr(src, t.Uncapture(ctx, list)); err != nil {
					return err
				}
				return app.Print(map[string]any{"source": name, "stopped": true}, func(w io.Writer) {
					fmt.Fprintf(w, "Stopped recording changes to %s. Change history already recorded stays until the undo window ends.\n", name)
				})
			}
			settings, err := t.Settings(ctx)
			fresh := errors.Is(err, rewind.ErrNotCaptured)
			if err != nil && !fresh {
				return err
			}
			hasTables := true
			if fresh && src.Engine == rewind.SQLite {
				if hasTables, err = t.HasTables(ctx); err != nil {
					return err
				}
			}
			if fresh && place.was != nil && !move && place.was.RelativePath() {
				// The file in this folder only has the same name.
				return core.Usage("%s has no change history, so it is not the database that %s stands for. Nothing was changed.\n  %s\n  To record this file as well, give it a name of its own with --name.",
					src.DSN, name, place.was.MoveHint())
			}
			if !hasTables {
				return core.Usage("%s has no tables, so there is nothing to record. Check that this is the right file, or create the tables first and run this again", src.DSN)
			}
			how, err := rewind.ParseMethod(method)
			if err != nil {
				return core.Usage("--method: %v", err)
			}
			f := cmd.Flags()
			if f.Changed("keep") {
				d, err := rcvDuration(keep)
				if err != nil {
					return core.Usage("--keep: %v", err)
				}
				settings.Retention = d
			}
			if f.Changed("hold-schema-changes") {
				m, err := rewind.ParseHoldMode(hold)
				if err != nil {
					return core.Usage("--hold-schema-changes: %v", err)
				}
				settings.Hold = m
			}
			if f.Changed("append-only") {
				settings.AppendOnly = map[string]rewind.VoidSpec{}
				for _, a := range appendOnly {
					tbl, rest, _ := strings.Cut(a, ":")
					v := rewind.VoidSpec{}
					if rest != "" {
						col, val, ok := strings.Cut(rest, "=")
						if !ok {
							return core.Usage("--append-only takes TABLE or TABLE:COLUMN=VALUE, for example ledger:voided=true")
						}
						v = rewind.VoidSpec{Column: col, Value: rcvValue(val)}
					}
					settings.AppendOnly[tbl] = v
				}
			}
			if f.Changed("check") {
				settings.Checks = nil
				for _, c := range checks {
					n, q, ok := strings.Cut(c, "=")
					if !ok || strings.TrimSpace(n) == "" || strings.TrimSpace(q) == "" {
						return core.Usage("--check takes NAME=SQL; the SQL lists rows that break the rule")
					}
					settings.Checks = append(settings.Checks, rewind.Check{Name: strings.TrimSpace(n), SQL: strings.TrimSpace(q)})
				}
			}
			if f.Changed("money") {
				settings.Money = map[string]rewind.MoneySpec{}
				for _, m := range money {
					spec, tbl, err := rcvMoneySpec(m)
					if err != nil {
						return err
					}
					settings.Money[tbl] = spec
				}
			}
			if f.Changed("personal-data") {
				settings.PIIColumns = pii
			}
			var list []string
			if tables != "" {
				for _, x := range strings.Split(tables, ",") {
					if x = strings.TrimSpace(x); x != "" {
						list = append(list, x)
					}
				}
			}
			rep, err := t.Capture(ctx, rewind.CaptureOptions{Tables: list, Settings: &settings, Method: how})
			if err != nil {
				return rcvWriteErr(src, err)
			}
			if place.moved && fresh {
				rep.Notes = append(rep.Notes, fmt.Sprintf("This database had no change history, so its history starts now. Earlier changes were recorded in %s.", place.was.Display))
			}
			if err := local.SaveSource(ctx, src); err != nil {
				return err
			}
			return app.Print(rep, func(w io.Writer) {
				if len(rep.Tables) == 0 {
					fmt.Fprintf(w, "No changes are recorded for %s (%s) yet: no table can be recorded. Run this again when that is solved.\n", name, rep.Engine.Label())
				} else {
					fmt.Fprintf(w, "Recording changes to %s (%s): %s\n", name, rep.Engine.Label(), strings.Join(rep.Tables, ", "))
				}
				for _, s := range rep.Skipped {
					fmt.Fprintf(w, "  Not recorded: %s (%s)\n", s.Table, s.Reason)
				}
				fmt.Fprintf(w, "Undo window: %s\n", rcvDays(rep.Retention))
				if rep.MethodNote != "" {
					fmt.Fprintf(w, "How changes are recorded: %s. %s\n", rep.Method.Label(), rep.MethodNote)
				}
				if rep.Engine == rewind.Postgres {
					if rep.SchemaChangesHeld {
						fmt.Fprintf(w, "Schema changes and truncates: %s\n", rep.Hold.Label())
					} else {
						fmt.Fprintln(w, "Schema changes and truncates: recorded, not held")
					}
				}
				for _, n := range rep.Notes {
					fmt.Fprintf(w, "Note: %s\n", n)
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&sqlitePath, "sqlite", "", "SQLite database file")
	f.StringVar(&method, "method", "", "how changes are recorded: triggers (default), log (PostgreSQL only: read the database's own log) or auto (log where it is possible)")
	f.StringVar(&pgURL, "postgres", "", "PostgreSQL connection URL")
	f.StringVar(&myURL, "mysql", "", "MySQL or MariaDB connection URL: mysql://user:password@host:3306/database?tls=true")
	f.StringVar(&name, "name", "", "a short name for this database (default: the name it already has, otherwise main)")
	f.BoolVar(&move, "move", false, "the database that --name stands for was moved or renamed: record it at the place given now")
	f.StringVar(&tables, "tables", "", "comma-separated tables to record (default: every table with a primary key)")
	f.StringVar(&keep, "keep", "", "undo window: how long change history is kept (default 30d)")
	f.StringVar(&hold, "hold-schema-changes", "", "hold schema changes and truncates for approval: agents (default), all or off")
	f.StringSliceVar(&appendOnly, "append-only", nil, "table that only takes new entries; rows the agent added are marked void (TABLE:COLUMN=VALUE) or kept (TABLE)")
	f.StringArrayVar(&checks, "check", nil, "check run after every recovery: NAME=SQL listing rows that break it (repeatable)")
	f.StringArrayVar(&money, "money", nil, "money columns of a table: TABLE:amount=COL,unit=minor|major,currency=COL,customer=COL,status=COL,paid=a|b (repeatable)")
	f.StringSliceVar(&pii, "personal-data", nil, "extra columns that hold personal data")
	f.StringVar(&envName, "env", "", "environment of this database: production (default), staging or lab")
	f.BoolVar(&stop, "stop", false, "stop recording (the given --tables, or all)")
	return cmd
}

func rcvDays(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		n := int(d / (24 * time.Hour))
		if n == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", n)
	}
	return d.String()
}

func rcvMoneySpec(s string) (rewind.MoneySpec, string, error) {
	tbl, rest, ok := strings.Cut(s, ":")
	if !ok || tbl == "" {
		return rewind.MoneySpec{}, "", core.Usage("--money takes TABLE:amount=COLUMN,..., for example orders:amount=total_cents,currency=currency")
	}
	var m rewind.MoneySpec
	for _, kv := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return m, "", core.Usage("--money: %q should be key=value", kv)
		}
		switch k {
		case "amount":
			m.Amount = v
		case "unit":
			if v != "minor" && v != "major" {
				return m, "", core.Usage("--money: unit is minor (cents) or major")
			}
			m.Unit = v
		case "currency":
			if len(v) == 3 && strings.ToUpper(v) == v {
				m.DefaultCurrency = v
			} else {
				m.Currency = v
			}
		case "customer":
			m.Customer = v
		case "status":
			m.Status = v
		case "paid":
			m.Paid = strings.Split(v, "|")
		case "orders":
			m.Orders = v == "true" || v == "yes"
		default:
			return m, "", core.Usage("--money: unknown key %q (use amount, unit, currency, customer, status, paid, orders)", k)
		}
	}
	if m.Amount == "" {
		return m, "", core.Usage("--money: amount=COLUMN is required")
	}
	return m, tbl, nil
}

// ---------------------------------------------------------------------------
// kestiro recover sessions

func newRcvSessionsCmd(app *App) *cobra.Command {
	var source, since string
	var all bool
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "List agent sessions that changed data",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := rcvDuration(since)
			if err != nil {
				return core.Usage("--since: %v", err)
			}
			from := time.Time{}
			if d > 0 {
				from = time.Now().Add(-d)
			}
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			var list []rewind.SessionSummary
			for i, t := range env.targets {
				ss, err := t.Sessions(ctx, from)
				if errors.Is(err, rewind.ErrNotCaptured) {
					app.Infof("%s: %s", t.Name, rcvNotSetUp(env.sources[i]))
					continue
				}
				if err != nil {
					return fmt.Errorf("%s: %w", t.Name, err)
				}
				for _, s := range ss {
					if all || s.Actor == rewind.ActorAgent {
						list = append(list, s)
					}
				}
			}
			sort.SliceStable(list, func(i, j int) bool { return list[i].Last.After(list[j].Last) })
			if list == nil {
				list = []rewind.SessionSummary{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No agent changes recorded in that time.")
					return
				}
				for _, s := range list {
					var tbls []string
					for tname, n := range s.Tables {
						tbls = append(tbls, fmt.Sprintf("%s %d", tname, n))
					}
					sort.Strings(tbls)
					state := rcvSessionState(s)
					fmt.Fprintf(w, "%s  %s  %s  %d changes (%d added, %d changed, %d deleted)%s\n", s.SessionID, s.Source, grdTime(s.Last),
						s.Changes, s.Inserts, s.Updates, s.Deletes, state)
					fmt.Fprintf(w, "  %s: %s\n", s.Actor.Label(), strings.Join(tbls, ", "))
					if s.Schema > 0 {
						fmt.Fprintf(w, "  Schema changes: %d\n", s.Schema)
					}
				}
				fmt.Fprintln(w, "\nPreview a recovery with: kestiro recover preview <session>")
			})
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "only this captured database")
	cmd.Flags().StringVar(&since, "since", "24h", "how far back to look, for example 24h or 7d")
	cmd.Flags().BoolVar(&all, "all", false, "include Kestiro's own recovery sessions")
	return cmd
}

// rcvSessionState says whether a session was recovered, and whether it
// changed something after that.
func rcvSessionState(s rewind.SessionSummary) string {
	switch {
	case s.RecoveryID == "":
		return ""
	case s.Unfinished:
		return "  recovery not finished (" + s.RecoveryID + ")"
	case s.NewChanges == 1:
		return "  recovered (" + s.RecoveryID + "), 1 change since"
	case s.NewChanges > 1:
		return fmt.Sprintf("  recovered (%s), %d changes since", s.RecoveryID, s.NewChanges)
	}
	return "  recovered (" + s.RecoveryID + ")"
}

// ---------------------------------------------------------------------------
// kestiro recover preview

type rcvPreview struct {
	Sessions      []string          `json:"sessions"`
	Fingerprint   string            `json:"fingerprint"`
	Plans         []*rewind.Plan    `json:"plans"`
	Errors        map[string]string `json:"errors,omitempty"`
	Warning       string            `json:"warning,omitempty"`
	NeedsApproval bool              `json:"needs_approval"`
	StrictGate    bool              `json:"strict_gate"`
	Reasons       []string          `json:"reasons,omitempty"`
	Blocked       bool              `json:"blocked"`
}

func rcvBuildPreview(ctx context.Context, env *rcvEnv, sessions []string, flat map[string]rewind.Resolution) (*rcvPreview, error) {
	mp, err := rewind.PreviewAll(ctx, env.targets, sessions, rcvPerSource(env, flat))
	if errors.Is(err, rewind.ErrNoChanges) {
		return nil, core.Usage("no recorded changes for %s; list sessions with kestiro recover sessions", strings.Join(sessions, ", "))
	}
	if err != nil {
		return nil, err
	}
	out := &rcvPreview{Sessions: mp.Sessions, Plans: mp.Plans, Errors: mp.Errors, Warning: mp.Warning, NeedsApproval: true}
	out.Fingerprint = rcvFingerprint(mp.Plans)
	out.StrictGate, out.Reasons = rcvApprovalNeeds(mp.Plans, env.envs)
	for _, p := range mp.Plans {
		if p.Blocked {
			out.Blocked = true
		}
	}
	if len(mp.Plans) == 0 {
		msgs := make([]string, 0, len(mp.Errors))
		for s, e := range mp.Errors {
			msgs = append(msgs, s+": "+e)
		}
		sort.Strings(msgs)
		return nil, core.Refused("%s", strings.Join(msgs, "; "))
	}
	return out, nil
}

func rcvPrintPreview(w io.Writer, pv *rcvPreview, rows bool) {
	fmt.Fprintf(w, "Recovery preview for %s\n", strings.Join(pv.Sessions, ", "))
	if pv.Warning != "" {
		fmt.Fprintf(w, "%s\n", pv.Warning)
	}
	for _, p := range pv.Plans {
		rcvPrintPlan(w, p, rows)
	}
	srcs := make([]string, 0, len(pv.Errors))
	for s := range pv.Errors {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, s := range srcs {
		fmt.Fprintf(w, "\nDatabase %s: cannot preview: %s\n", s, pv.Errors[s])
	}
	fmt.Fprintf(w, "\nPlan fingerprint: %s\n", rcvShort(pv.Fingerprint))
	if pv.StrictGate {
		fmt.Fprintln(w, "Needs approval from a person: this recovery touches money, personal data or many rows.")
	} else {
		fmt.Fprintln(w, "Needs approval from a person.")
	}
	if pv.Blocked {
		fmt.Fprintln(w, "Nothing can be written until the rows above are resolved.")
	}
}

func newRcvPreviewCmd(app *App) *cobra.Command {
	var source string
	var choose []string
	var rows bool
	cmd := &cobra.Command{
		Use:   "preview <session>...",
		Short: "Show what a recovery would restore, keep and change (writes nothing)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			flat, err := rcvChoices(choose)
			if err != nil {
				return err
			}
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			pv, err := rcvBuildPreview(ctx, env, args, flat)
			if err != nil {
				return err
			}
			return app.Print(pv, func(w io.Writer) {
				rcvPrintPreview(w, pv, rows)
				if !pv.Blocked {
					fmt.Fprintf(w, "Apply it with: kestiro recover apply %s --approve --plan %s\n", strings.Join(pv.Sessions, " "), rcvShort(pv.Fingerprint))
				}
			})
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "only this captured database")
	cmd.Flags().StringArrayVar(&choose, "choose", nil, "choice for a row: ROW=keep|original|agent|skip, for example orders/17=original (repeatable)")
	cmd.Flags().BoolVar(&rows, "rows", false, "list every row")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro recover apply

type rcvApplyResult struct {
	Fingerprint string              `json:"fingerprint"`
	ApprovalID  string              `json:"approval_id,omitempty"`
	ApprovedBy  string              `json:"approved_by,omitempty"`
	Result      *rewind.MultiResult `json:"result,omitempty"`
	Waiting     bool                `json:"waiting_for_approval,omitempty"`
}

func newRcvApplyCmd(app *App) *cobra.Command {
	var source, ticket, plan, agent string
	var choose []string
	var approve bool
	cmd := &cobra.Command{
		Use:   "apply <session>... (--approve | --approval <request>)",
		Short: "Apply a recovery in one transaction, after a person approves it",
		Long: `Applies the recovery shown by preview. Kestiro saves a snapshot of every row it changes, writes
everything in one transaction per database, checks the result and rolls back if any check fails.

--approve lets the person at this terminal approve. Without it, Kestiro creates an approval request
that a person answers with kestiro guard approvals approve <request> (or from their phone or Slack),
then you run apply again with --approval <request>. Approvals are bound to the exact plan: if the data
changes in between, preview again.`,
		Args: cobra.MinimumNArgs(1),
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
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			pv, err := rcvBuildPreview(ctx, env, args, flat)
			if err != nil {
				return err
			}
			if pv.Blocked {
				if !app.JSON {
					rcvPrintPreview(app.Out, pv, false)
				}
				return core.Refused("%v", rewind.ErrBlocked)
			}
			if len(pv.Errors) > 0 {
				return core.Refused("some databases cannot be previewed; fix them or choose one with --source")
			}
			if plan != "" && !strings.HasPrefix(pv.Fingerprint, strings.ToLower(strings.TrimSpace(plan))) {
				if !app.JSON {
					rcvPrintPreview(app.Out, pv, false)
				}
				return core.Refused("the plan changed since the preview you approved (fingerprint %s, now %s); review it again", plan, rcvShort(pv.Fingerprint))
			}
			if approve && !app.JSON {
				rcvPrintPreview(app.Out, pv, false)
				if !rcvConfirm(cmd, app, "Apply this recovery?") {
					return core.Refused("not applied")
				}
			}
			rows, back := 0, 0
			var srcs []string
			for _, p := range pv.Plans {
				rows += p.Summary.RowsWritten
				for _, s := range p.Schema {
					if s.Write {
						back++
					}
				}
				srcs = append(srcs, p.Source)
			}
			req := approvals.Request{
				Source: approvals.SourceRecovery, Kind: "recovery",
				What:   rcvWhat(rows, back, pv.Sessions),
				Target: strings.Join(srcs, ", "), Who: "kestiro recover",
				Undo: "kestiro recover undo <recovery> during the undo window",
				Gate: pv.StrictGate, Digest: pv.Fingerprint,
				Data: map[string]any{"sessions": pv.Sessions, "fingerprint": rcvShort(pv.Fingerprint)},
			}
			by, ref, err := rcvApprove(cmd, app, approve, ticket, req)
			var wait errWaiting
			if errors.As(err, &wait) {
				res := rcvApplyResult{Fingerprint: pv.Fingerprint, ApprovalID: wait.id, Waiting: true}
				_ = app.Print(res, func(w io.Writer) {
					rcvPrintPreview(w, pv, false)
					fmt.Fprintf(w, "\nWaiting for approval: %s\n", wait.id)
					fmt.Fprintf(w, "A person approves with: kestiro guard approvals approve %s\n", wait.id)
					fmt.Fprintf(w, "Then run: kestiro recover apply %s --approval %s\n", strings.Join(pv.Sessions, " "), wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			opts := map[string]rewind.ApplyOptions{}
			for _, p := range pv.Plans {
				opts[p.Source] = rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: by, ApprovalRef: ref, Resolutions: flat,
					Autonomy: rcvAutonomy, Env: env.envs[p.Source], Agent: agent}
			}
			mr, applyErr := rewind.ApplyAll(ctx, env.targets, pv.Sessions, opts)
			if mr != nil {
				for _, rec := range mr.Applied {
					if err := env.local.RecordRecovery(ctx, rec); err != nil {
						app.Infof("Could not index recovery %s: %v", rec.ID, err)
					}
				}
			}
			out := rcvApplyResult{Fingerprint: pv.Fingerprint, ApprovalID: ref, ApprovedBy: by, Result: mr}
			if perr := app.Print(out, func(w io.Writer) { rcvPrintApply(w, mr, applyErr) }); perr != nil {
				return perr
			}
			switch {
			case applyErr == nil:
				return nil
			case mr != nil && mr.Partial:
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New(mr.Warning)}
			case errors.Is(applyErr, rewind.ErrPlanChanged), errors.Is(applyErr, rewind.ErrVerifyFailed), errors.Is(applyErr, rewind.ErrBlocked),
				mr != nil && mr.Failed != nil:
				return core.Refused("%v", applyErr)
			}
			return applyErr
		},
	}
	f := cmd.Flags()
	f.StringVar(&source, "source", "", "only this captured database")
	f.BoolVar(&approve, "approve", false, "approve the recovery yourself (needs an interactive terminal)")
	f.StringVar(&ticket, "approval", "", "an approved request id")
	f.StringVar(&plan, "plan", "", "the plan fingerprint you reviewed; apply refuses if the plan changed")
	f.StringArrayVar(&choose, "choose", nil, "choice for a row: ROW=keep|original|agent|skip (repeatable)")
	f.StringVar(&agent, "agent", "", "the agent's name, used in the suggested Guard rule")
	return cmd
}

func rcvPrintApply(w io.Writer, mr *rewind.MultiResult, applyErr error) {
	if mr == nil {
		if applyErr != nil {
			fmt.Fprintf(w, "Nothing changed: %v\n", applyErr)
		}
		return
	}
	for _, rec := range mr.Applied {
		fmt.Fprintf(w, "%s: %s (recovery %s)\n", rec.Source, rec.Status.Label(), rec.ID)
		if rec.Status == rewind.StatusFailed {
			for _, r := range rec.Reasons {
				fmt.Fprintf(w, "  - %s\n", r)
			}
			continue
		}
		if rec.Plan != nil {
			fmt.Fprintf(w, "  %d rows written; snapshot saved, so this can be undone with: kestiro recover undo %s\n", rec.Plan.Summary.RowsWritten, rec.ID)
			for _, t := range rec.Plan.OwnerTasks {
				fmt.Fprintf(w, "  Task for you: %s\n", t.Text)
			}
		}
		rcvPrintNotes(w, rec)
		for _, c := range rec.Checks {
			fmt.Fprintf(w, "  Check %q passed\n", c.Name)
		}
		if rec.Proposal != nil {
			fmt.Fprintf(w, "\n  Suggested Guard rule so this needs approval next time:\n  %s\n", rec.Proposal.Reason)
			for _, line := range strings.Split(strings.TrimRight(rec.Proposal.YAML, "\n"), "\n") {
				fmt.Fprintf(w, "    %s\n", line)
			}
		}
	}
	if mr.Failed != nil && (len(mr.Applied) == 0 || mr.Applied[len(mr.Applied)-1].Source != mr.Failed.Source) {
		fmt.Fprintf(w, "%s: nothing changed: %s\n", mr.Failed.Source, mr.Failed.Error)
	}
	if mr.Warning != "" {
		fmt.Fprintf(w, "\n%s\n", mr.Warning)
	}
}

// ---------------------------------------------------------------------------
// kestiro recover undo

func newRcvUndoCmd(app *App) *cobra.Command {
	var ticket string
	var approve bool
	cmd := &cobra.Command{
		Use:   "undo <recovery> (--approve | --approval <request>)",
		Short: "Undo a recovery, returning every row it changed to exactly how it was",
		Long: `Puts back the snapshot taken before the recovery. It refuses if any of those rows changed after the
recovery (so later work is never overwritten) or if the undo window has ended.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			id := args[0]
			if approve && ticket != "" {
				return core.Usage("give either --approve or --approval, not both")
			}
			if approve && !rcvInteractive() {
				return errNoTerminal
			}
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			src, err := local.FindRecovery(ctx, id)
			if errors.Is(err, rewind.ErrRecoveryNotFound) {
				return core.Usage("no recovery %s on this machine", id)
			}
			if err != nil {
				return err
			}
			if _, serr := local.Store(ctx, src); serr == nil {
				return core.Usage("recovery %s is for the store %s; undo it with: kestiro recover store undo %s %s --approve", id, src, src, id)
			}
			env, err := rcvOpen(ctx, app, src)
			if err != nil {
				return err
			}
			defer env.close()
			t := env.targets[0]
			rec, err := t.Recovery(ctx, id)
			if err != nil {
				return err
			}
			if err := t.MayUndo(ctx, rec); errors.Is(err, rewind.ErrUndoLaterFirst) {
				return core.Refused("%v", err)
			} else if err != nil {
				return err
			}
			if approve && !app.JSON {
				fmt.Fprintf(app.Out, "Recovery %s on %s (%s), %d rows.\n", id, src, rec.Status.Label(), rec.Plan.Summary.RowsWritten)
				if !rcvConfirm(cmd, app, "Undo this recovery?") {
					return core.Refused("not undone")
				}
			}
			req := approvals.Request{
				Source: approvals.SourceRecovery, Kind: "recovery_undo",
				What:   fmt.Sprintf("Undo recovery %s (%d rows)", id, rec.Plan.Summary.RowsWritten),
				Target: src, Who: "kestiro recover", Undo: "preview and apply the recovery again",
				Gate: true, Digest: approvals.ActionDigest("undo", id, rec.Digest),
			}
			by, ref, err := rcvApprove(cmd, app, approve, ticket, req)
			var wait errWaiting
			if errors.As(err, &wait) {
				_ = app.Print(map[string]any{"approval_id": wait.id, "waiting_for_approval": true}, func(w io.Writer) {
					fmt.Fprintf(w, "Waiting for approval: %s\nA person approves with: kestiro guard approvals approve %s\nThen run: kestiro recover undo %s --approval %s\n", wait.id, wait.id, id, wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			u, err := t.Undo(ctx, id, rewind.UndoOptions{ApprovedBy: by, ApprovalRef: ref})
			switch {
			case errors.Is(err, rewind.ErrChangedSince), errors.Is(err, rewind.ErrUndoWindowOver), errors.Is(err, rewind.ErrRowsBusy), errors.Is(err, rewind.ErrUndoLaterFirst):
				return core.Refused("%v", err)
			case err != nil:
				return err
			}
			_ = env.local.RecordRecovery(ctx, u)
			return app.Print(u, func(w io.Writer) {
				fmt.Fprintf(w, "Undone: every row recovery %s changed is back to how it was before it.\n", id)
				rcvPrintNotes(w, u)
			})
		},
	}
	cmd.Flags().BoolVar(&approve, "approve", false, "approve the undo yourself (needs an interactive terminal)")
	cmd.Flags().StringVar(&ticket, "approval", "", "an approved request id")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro recover verify

func newRcvVerifyCmd(app *App) *cobra.Command {
	var source string
	cmd := &cobra.Command{
		Use:   "verify [<recovery>]",
		Short: "Check that change recording works, or that a recovery still holds",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 1 {
				local, err := rcvLocal(ctx, app)
				if err != nil {
					return err
				}
				src, err := local.FindRecovery(ctx, args[0])
				if errors.Is(err, rewind.ErrRecoveryNotFound) {
					return core.Usage("no recovery %s on this machine", args[0])
				}
				if err != nil {
					return err
				}
				env, err := rcvOpen(ctx, app, src)
				if err != nil {
					return err
				}
				defer env.close()
				rep, err := env.targets[0].VerifyRecovery(ctx, args[0])
				if err != nil {
					return err
				}
				if err := app.Print(rep, func(w io.Writer) {
					fmt.Fprintf(w, "Recovery %s: %s\n", rep.RecoveryID, rep.Status.Label())
					if rep.OK {
						fmt.Fprintln(w, "Every row still holds what the recovery wrote, and all checks pass.")
					}
					for _, c := range rep.Changed {
						fmt.Fprintf(w, "  Changed since the recovery: %s\n", c)
					}
					for _, c := range rep.Checks {
						switch {
						case c.Error != "":
							fmt.Fprintf(w, "  Check %q could not run: %s\n", c.Name, c.Error)
						case !c.Passed:
							fmt.Fprintf(w, "  Check %q fails: %d rows break it\n", c.Name, c.Breaking)
						default:
							fmt.Fprintf(w, "  Check %q passes\n", c.Name)
						}
					}
				}); err != nil {
					return err
				}
				if !rep.OK {
					return &core.ExitError{Code: core.ExitFindings, Err: errors.New("the recovery no longer holds as applied")}
				}
				return nil
			}
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			var list []*rewind.Health
			ok := true
			for i, t := range env.targets {
				hl, err := t.Health(ctx)
				if errors.Is(err, rewind.ErrNotCaptured) {
					hl = &rewind.Health{Source: t.Name, Engine: t.Engine, Problems: []string{rcvNotSetUp(env.sources[i])}}
				} else if err != nil {
					return fmt.Errorf("%s: %w", t.Name, err)
				}
				if !hl.OK() {
					ok = false
				}
				if err := env.local.SaveCheckup(ctx, hl.CheckupOf(time.Now())); err != nil {
					return err
				}
				list = append(list, hl)
			}
			if err := app.Print(list, func(w io.Writer) {
				for _, hl := range list {
					state := "recording"
					if !hl.OK() {
						state = "needs attention"
					}
					fmt.Fprintf(w, "%s (%s): %s\n", hl.Source, hl.Engine.Label(), state)
					var names []string
					for _, t := range hl.Tables {
						if t.Recording && !t.ShapeChanged {
							names = append(names, t.Table)
						}
					}
					if len(names) > 0 {
						fmt.Fprintf(w, "  Recording: %s\n", strings.Join(names, ", "))
					}
					fmt.Fprintf(w, "  Change history: %d changes; undo window %s\n", hl.Changes, rcvDays(hl.Retention))
					if hl.MethodNote != "" {
						fmt.Fprintf(w, "  How changes are recorded: %s. %s\n", hl.Method.Label(), hl.MethodNote)
					}
					if hl.Engine == rewind.Postgres {
						if hl.SchemaChangesHeld {
							fmt.Fprintf(w, "  Schema changes and truncates: %s\n", hl.Hold.Label())
						} else {
							fmt.Fprintln(w, "  Schema changes and truncates: not held")
						}
					}
					for _, c := range hl.Checks {
						fmt.Fprintf(w, "  Check after each recovery: %s\n", c.Name)
					}
					for _, p := range hl.Problems {
						fmt.Fprintf(w, "  Problem: %s\n", p)
					}
				}
			}); err != nil {
				return err
			}
			if !ok {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("change recording needs attention")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "only this captured database")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro recover held

func newRcvHeldCmd(app *App) *cobra.Command {
	var source string
	cmd := &cobra.Command{
		Use:   "held",
		Short: "Schema changes and truncates: list them and allow a held one once",
		Long: `On PostgreSQL, Kestiro holds schema changes (DROP, ALTER and others) and TRUNCATE made by agents.
The agent's statement fails with a hold code such as KST-H-1A2B3C4D5E. A person allows that exact
statement once with kestiro recover held approve <code>; the agent then retries it. Rows of a dropped
or truncated table are saved first, so they can be put back.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			type row struct {
				Source string `json:"source"`
				rewind.DDLEvent
			}
			var list []row
			for _, t := range env.targets {
				ev, err := t.SchemaEvents(ctx, nil, 50)
				if err != nil && !errors.Is(err, rewind.ErrNotCaptured) {
					return err
				}
				for _, e := range ev {
					list = append(list, row{t.Name, e})
				}
			}
			if list == nil {
				list = []row{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No schema changes or truncates recorded.")
					return
				}
				for _, r := range list {
					how := ""
					if r.Approved {
						how = " (allowed once with " + r.Code + ")"
					}
					who := r.Actor.Label()
					if r.SessionID != "" {
						who += " " + r.SessionID
					}
					fmt.Fprintf(w, "%s  %s  %s  by %s%s\n", grdTime(r.At), r.Source, r.Tag, who, how)
				}
			})
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "only this captured database")
	var forDur string
	approve := &cobra.Command{
		Use:   "approve <code>",
		Short: "Allow one held schema change or truncate to run once",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if !rcvInteractive() {
				return core.Refused("approving needs an interactive terminal, so an agent cannot approve its own schema change")
			}
			ttl, err := rcvDuration(forDur)
			if err != nil {
				return core.Usage("--for: %v", err)
			}
			env, err := rcvOpen(ctx, app, source)
			if err != nil {
				return err
			}
			defer env.close()
			if len(env.targets) > 1 {
				return core.Usage("more than one database has change history; say which with --source")
			}
			if err := env.targets[0].ApproveHeld(ctx, args[0], grdActor(), ttl); err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(map[string]any{"code": strings.ToUpper(args[0]), "approved": true}, func(w io.Writer) {
				fmt.Fprintf(w, "Allowed once: %s. The agent can retry the exact same statement now. Its rows are saved first.\n", strings.ToUpper(args[0]))
			})
		},
	}
	approve.Flags().StringVar(&source, "source", "", "the captured database")
	approve.Flags().StringVar(&forDur, "for", "15m", "how long the approval stays valid (at most 24h)")
	cmd.AddCommand(approve)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro recover tasks

func newRcvTasksCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "tasks",
		Short: "Refunds, charges and reviews a recovery left for you",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			list, err := local.Tasks(ctx, all)
			if err != nil {
				return err
			}
			if list == nil {
				list = []rewind.StoredTask{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No open tasks.")
					return
				}
				for _, t := range list {
					state := ""
					if t.Status != "open" {
						state = " (done)"
					}
					fmt.Fprintf(w, "%s%s  %s  %s\n  %s\n", t.ID, state, t.Source, policy.FormatMinor(t.AmountMinor, t.Currency), t.Text)
				}
				fmt.Fprintln(w, "\nMark one done with: kestiro recover tasks done <task>")
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include done tasks")
	cmd.AddCommand(&cobra.Command{
		Use:   "done <task>",
		Short: "Mark a task done",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			local, err := rcvLocal(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := local.CloseTask(cmd.Context(), args[0], grdActor()); err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(map[string]any{"task": args[0], "status": "done"}, func(w io.Writer) {
				fmt.Fprintf(w, "Done: %s\n", args[0])
			})
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro recover store ... (WooCommerce and Shopify, REC-003)

// rcvStoreHTTP is the HTTP client for store APIs; replaced in tests.
var rcvStoreHTTP = &http.Client{Timeout: 60 * time.Second}

// Store credentials come from the environment, never from flags, so they
// do not end up in shell history or process lists.
const (
	rcvEnvStoreKey     = "KESTIRO_STORE_KEY"
	rcvEnvStoreSecret  = "KESTIRO_STORE_SECRET"
	rcvEnvStoreToken   = "KESTIRO_STORE_TOKEN"
	rcvEnvStoreWebhook = "KESTIRO_STORE_WEBHOOK_SECRET"
)

func newRcvStoreCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "store",
		Short: "Change history and recovery for a store, website, Stripe account or object storage",
		Long: `Records the change history of a store, and recovers what an agent changed while keeping what
people changed. Besides WooCommerce and Shopify stores it works for WordPress sites (posts, pages,
plugins and settings), Stripe accounts (customers, products and prices) and S3-compatible storage.

Changes an agent makes through kestiro recover store proxy, or kestiro guard run --store, are recorded
with its session. Everyone else's changes come from the store's signed webhooks (kestiro recover store
listen) and from snapshots that catch anything a webhook missed (kestiro recover store snapshot).

A store has no transactions, so a recovery runs step by step. If the store stops answering, run
kestiro recover store resume: confirmed steps are not repeated. If the checks after a recovery fail,
every step is reversed. Kestiro never creates, changes or removes refunds: those become tasks for you.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newRcvStoreAddCmd(app), newRcvStoreListCmd(app), newRcvStoreSnapshotCmd(app), newRcvStoreListenCmd(app),
		newRcvStoreSessionsCmd(app), newRcvStorePreviewCmd(app), newRcvStoreApplyCmd(app), newRcvStoreResumeCmd(app),
		newRcvStoreUndoCmd(app), newRcvStoreProxyCmd(app))
	return cmd
}

// rcvStoreOpen opens capture for a saved store and its API client.
func rcvStoreOpen(ctx context.Context, app *App, name string) (*rewind.StoreCapture, rewind.StoreConnector, *rewind.Local, error) {
	local, err := rcvLocal(ctx, app)
	if err != nil {
		return nil, nil, nil, err
	}
	c, err := local.StoreCapture(ctx, name)
	if errors.Is(err, rewind.ErrNoStore) {
		return nil, nil, nil, core.Usage("no captured store is named %q; add one with: kestiro recover store add %s --platform woocommerce|shopify --url <address>", name, name)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	c.HTTP = rcvStoreHTTP
	conn, err := c.Src.Connector(rcvStoreHTTP)
	if err != nil {
		return nil, nil, nil, core.Usage("%v", err)
	}
	return c, conn, local, nil
}

func rcvStoreObjects(list string) ([]string, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var out []string
	for _, o := range strings.Split(list, ",") {
		if o = strings.ToLower(strings.TrimSpace(o)); o == "" {
			continue
		}
		known := o == rewind.ObjectVariations
		for _, k := range rcvPlatforms {
			known = known || k.HasObject(o)
		}
		if !known {
			return nil, core.Usage("%q is not something Kestiro records (use orders, products, variations, customers or refunds)", o)
		}
		out = append(out, o)
	}
	return out, nil
}

func rcvPrintSnapshot(w io.Writer, rep *rewind.SnapshotReport) {
	var parts []string
	for o, n := range rep.Objects {
		parts = append(parts, fmt.Sprintf("%d %s", n, o))
	}
	sort.Strings(parts)
	fmt.Fprintf(w, "Snapshot of %s: %s.\n", rep.Source, strings.Join(parts, ", "))
	fmt.Fprintf(w, "Changes recorded: %d (%d removed).\n", rep.Changes, rep.Removed)
}

func newRcvStoreAddCmd(app *App) *cobra.Command {
	var platform, address, envName, currency, keep, apiVersion string
	var bucket, region, prefix string
	var noSnapshot, hostStyle bool
	cmd := &cobra.Command{
		Use:   "add <name> --platform woocommerce|shopify|wordpress|stripe|storage --url <address>",
		Short: "Start recording the change history of a store, website, account or storage",
		Long: `Saves the store's address and API credentials (sealed with this machine's key) and takes the first
snapshot. Credentials are read from environment variables so they never appear on the command line:

  WooCommerce: KESTIRO_STORE_KEY and KESTIRO_STORE_SECRET (a REST API key with read access, or
               read/write to apply recoveries)
  Shopify:     KESTIRO_STORE_TOKEN (an Admin API access token from a custom app with the access scopes
               read_orders, read_all_orders, read_products and read_customers, and to apply
               recoveries write_orders, write_products, write_customers and write_inventory)
  WordPress:   KESTIRO_STORE_KEY (a user name) and KESTIRO_STORE_SECRET (an application password of that
               user, from Users, Profile in WordPress; an administrator, to include plugins and settings)
  Stripe:      KESTIRO_STORE_KEY (a restricted key: read access to charges, refunds, customers,
               products and prices, and write access to the last three to apply recoveries)
  Storage:     KESTIRO_STORE_KEY and KESTIRO_STORE_SECRET (an access key of S3-compatible storage), with
               --bucket. Give --url for storage outside AWS.
  All stores:  KESTIRO_STORE_WEBHOOK_SECRET (the secret webhooks are signed with), optional`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			kind, err := rewind.ParseStoreKind(platform)
			if err != nil {
				return core.Usage("--platform: %v", err)
			}
			d, err := rcvDuration(keep)
			if err != nil || d < 24*time.Hour {
				return core.Usage("--keep must be at least 1d, for example 30d")
			}
			src := rewind.StoreSource{Name: args[0], Kind: kind, URL: address, Env: envName, Currency: strings.ToUpper(currency),
				RetentionDays: int(d / (24 * time.Hour)), APIVersion: apiVersion,
				Key: os.Getenv(rcvEnvStoreKey), Secret: os.Getenv(rcvEnvStoreSecret), Token: os.Getenv(rcvEnvStoreToken),
				WebhookSecret: os.Getenv(rcvEnvStoreWebhook)}
			local, err := rcvLocal(ctx, app)
			if err != nil {
				return err
			}
			switch {
			case kind == rewind.StoreFiles:
				return core.Usage("record a folder with: kestiro recover files add <folder>")
			case kind == rewind.StoreBucket:
				if bucket == "" {
					return core.Usage("say which bucket with --bucket")
				}
				if !cmd.Flags().Changed("keep") {
					src.RetentionDays = 14
				}
				src.Options = map[string]string{rewind.OptionBucket: bucket, rewind.OptionRegion: region, rewind.OptionPrefix: prefix}
				if hostStyle {
					src.Options[rewind.OptionHostStyle] = "true"
				}
				if src.URL == "" {
					src.URL = "https://s3." + orDefault(region, "us-east-1") + ".amazonaws.com"
				}
				src.Currency = "USD"
			case bucket != "" || prefix != "":
				return core.Usage("--bucket and --prefix are for storage")
			case kind == rewind.StoreStripe && src.URL == "":
				src.URL = "https://api.stripe.com"
			}
			local.Attach(&src)
			conn, err := src.Connector(rcvStoreHTTP)
			if err != nil {
				hint := rcvEnvStoreKey + " and " + rcvEnvStoreSecret
				if kind == rewind.StoreShopify {
					hint = rcvEnvStoreToken
				}
				return core.Usage("%v (credentials are read from %s)", err, hint)
			}
			var access rewind.StoreAccess
			if k, ok := conn.(interface {
				Access(context.Context) (rewind.StoreAccess, error)
			}); ok {
				// A store that does not say is asked for its data below.
				if access, err = k.Access(ctx); err == nil && len(access.MissingRead) > 0 {
					return core.Usage("this access token may not read everything Kestiro records. Add %s to the app's access scopes in Shopify's admin, install it again and run add again", strings.Join(access.MissingRead, ", "))
				}
			}
			assumed := false
			if src.Currency == "" {
				if src.Currency, err = conn.Currency(ctx); err != nil {
					src.Currency, assumed = "USD", true
				}
			} else if len(src.Currency) != 3 {
				return core.Usage("--currency must be a three-letter code, for example EUR")
			}
			if err := local.SaveStore(ctx, src); err != nil {
				return core.Usage("%v", err)
			}
			out := map[string]any{"name": src.Name, "platform": string(kind), "retention_days": src.RetentionDays,
				"webhooks": src.WebhookSecret != "", "currency": src.Currency, "currency_assumed": assumed}
			readOnly := false
			if k, ok := conn.(interface{ ReadOnly(context.Context) bool }); ok {
				readOnly = k.ReadOnly(ctx)
				out["key_read_only"] = readOnly
			}
			if len(access.MissingWrite) > 0 || access.RecentOrdersOnly {
				out["access"] = access
			}
			var rep *rewind.SnapshotReport
			if !noSnapshot {
				c, conn, _, err := rcvStoreOpen(ctx, app, src.Name)
				if err != nil {
					return err
				}
				rep, err = c.Snapshot(ctx, conn, nil)
				if err != nil {
					return fmt.Errorf("first snapshot of %s: %w", src.Name, err)
				}
				out["snapshot"] = rep
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Recording changes to %s (%s): %s.\n", src.Name, kind.Label(), strings.Join(kind.Objects(), ", "))
				fmt.Fprintf(w, "Undo window: %s.\n", rcvDays(time.Duration(src.RetentionDays)*24*time.Hour))
				if kind == rewind.StoreBucket || kind == rewind.StoreWordPress {
					if rep != nil {
						rcvPrintSnapshot(w, rep)
					}
					fmt.Fprintln(w, "Kestiro looks for changes while kestiro ui, kestiro guard run or kestiro recover watch runs.")
					return
				}
				if assumed {
					fmt.Fprintln(w, "The store did not say which currency it uses: refunds are counted in USD. Set the right one with --currency.")
				} else {
					fmt.Fprintf(w, "Refunds are counted in %s.\n", src.Currency)
				}
				if rep != nil {
					rcvPrintSnapshot(w, rep)
				}
				if readOnly {
					fmt.Fprintln(w, "This API key can only read: changes are recorded, but a recovery cannot write them back. Give Kestiro a key with read and write access and run add again.")
				}
				if len(access.MissingWrite) > 0 {
					fmt.Fprintf(w, "This access token cannot write everything back: changes are recorded, but a recovery needs %s. Add that to the app's access scopes in Shopify's admin, install it again and run add again.\n", strings.Join(access.MissingWrite, ", "))
				}
				if access.RecentOrdersOnly {
					fmt.Fprintln(w, "Shopify shows this access token only the orders of the last 60 days. Ask Shopify for read_all_orders to record changes to older ones.")
				}
				if src.WebhookSecret == "" {
					fmt.Fprintf(w, "No webhook secret set: changes made in the store admin are only seen by snapshots.\nSet %s and run add again, then: kestiro recover store listen %s\n", rcvEnvStoreWebhook, src.Name)
				} else {
					fmt.Fprintf(w, "Receive the store's webhooks with: kestiro recover store listen %s\n", src.Name)
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&platform, "platform", "", "woocommerce, shopify, wordpress, stripe or storage")
	f.StringVar(&bucket, "bucket", "", "storage: the bucket to record")
	f.StringVar(&region, "region", "", "storage: the region of the bucket (default us-east-1)")
	f.StringVar(&prefix, "prefix", "", "storage: record only objects whose name starts with this")
	f.BoolVar(&hostStyle, "host-style", false, "storage: put the bucket name in the host name")
	f.StringVar(&address, "url", "", "the address, for example https://shop.example.com or my-shop.myshopify.com (not needed for Stripe and AWS)")
	f.StringVar(&envName, "env", "production", "environment: production, staging or lab")
	f.StringVar(&currency, "currency", "", "the store's currency, used for refunds (default: read from the store)")
	f.StringVar(&keep, "keep", "30d", "how long to keep change history (the undo window)")
	f.StringVar(&apiVersion, "api-version", "", "Shopify Admin API version (default "+rewind.DefaultShopifyAPIVersion+")")
	f.BoolVar(&noSnapshot, "no-snapshot", false, "save the store without taking the first snapshot")
	return cmd
}

func newRcvStoreListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List captured stores",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			local, err := rcvLocal(cmd.Context(), app)
			if err != nil {
				return err
			}
			list, err := local.Stores(cmd.Context())
			if err != nil {
				return err
			}
			if list == nil {
				list = []rewind.StoreSource{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No stores are recorded yet. Add one with: kestiro recover store add <name> --platform woocommerce|shopify|wordpress|stripe|storage --url <address>")
					return
				}
				for _, s := range list {
					if s.Kind == rewind.StoreFiles {
						continue // kestiro recover files list
					}
					hooks := "snapshots only"
					if s.WebhookSecret != "" {
						hooks = "webhooks and snapshots"
					}
					fmt.Fprintf(w, "%s  %s  %s  %s, undo window %d days, %s\n", s.Name, s.Kind.Label(), s.URL, s.Env, s.RetentionDays, hooks)
				}
			})
		},
	}
}

func newRcvStoreSnapshotCmd(app *App) *cobra.Command {
	var objects string
	cmd := &cobra.Command{
		Use:   "snapshot <name>",
		Short: "Read the whole store and record what changed since the last look",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			objs, err := rcvStoreObjects(objects)
			if err != nil {
				return err
			}
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			if _, err := c.Purge(ctx); err != nil {
				app.Infof("Could not remove old change history: %v", err)
			}
			rep, err := c.Snapshot(ctx, conn, objs)
			if err != nil {
				return err
			}
			return app.Print(rep, func(w io.Writer) { rcvPrintSnapshot(w, rep) })
		},
	}
	cmd.Flags().StringVar(&objects, "objects", "", "only these, for example orders,products")
	return cmd
}

func newRcvStoreListenCmd(app *App) *cobra.Command {
	var addr, every string
	cmd := &cobra.Command{
		Use:   "listen <name>",
		Short: "Receive the store's webhooks and take snapshots on a schedule",
		Long: `Runs until stopped (Ctrl+C). Point the store's webhooks for orders, products, customers and refunds
at http://<this machine>:<port>/webhook. Every webhook must be signed with the store's webhook secret;
unsigned ones are refused. A snapshot runs on start and then on the --every schedule.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := rcvEvery(every)
			if err != nil {
				return core.Usage("--every: %v", err)
			}
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			if c.Src.WebhookSecret == "" {
				return core.Usage("no webhook secret is set for %s; set %s and run kestiro recover store add again", c.Src.Name, rcvEnvStoreWebhook)
			}
			mux := http.NewServeMux()
			mux.Handle("/webhook", c.WebhookHandler())
			srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second}
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", addr, err)
			}
			app.Infof("Receiving webhooks for %s at http://%s/webhook", c.Src.Name, ln.Addr())
			errc := make(chan error, 1)
			go func() { errc <- srv.Serve(ln) }()
			clean := func() {
				if _, err := c.Purge(ctx); err != nil {
					app.Infof("Could not remove old change history: %v", err)
				}
			}
			snap := func() {
				rep, err := c.Snapshot(ctx, conn, nil)
				if err != nil {
					app.Infof("Snapshot failed: %v", err)
					return
				}
				app.Infof("Snapshot: %d changes recorded", rep.Changes)
			}
			clean()
			snap()
			cleaning := time.NewTicker(6 * time.Hour)
			defer cleaning.Stop()
			var tick <-chan time.Time
			if d > 0 {
				t := time.NewTicker(d)
				defer t.Stop()
				tick = t.C
			}
			for {
				select {
				case <-ctx.Done():
					sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = srv.Shutdown(sctx)
					return nil
				case err := <-errc:
					if errors.Is(err, http.ErrServerClosed) {
						return nil
					}
					return err
				case <-tick:
					snap()
				case <-cleaning.C:
					clean()
				}
			}
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8787", "address to receive webhooks on")
	cmd.Flags().StringVar(&every, "every", "15m", "how often to take a snapshot (0 to turn off)")
	return cmd
}

func newRcvStoreSessionsCmd(app *App) *cobra.Command {
	var since string
	var all bool
	cmd := &cobra.Command{
		Use:   "sessions <name>",
		Short: "List agent sessions that changed the store",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := rcvDuration(since)
			if err != nil {
				return core.Usage("--since: %v", err)
			}
			from := time.Time{}
			if d > 0 {
				from = time.Now().Add(-d)
			}
			c, _, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			ss, err := c.Sessions(ctx, from)
			if err != nil {
				return err
			}
			list := []rewind.SessionSummary{}
			for _, s := range ss {
				if all || s.Actor == rewind.ActorAgent {
					list = append(list, s)
				}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No agent changes recorded in that time.")
					return
				}
				for _, s := range list {
					var objs []string
					for o, n := range s.Tables {
						objs = append(objs, fmt.Sprintf("%s %d", o, n))
					}
					sort.Strings(objs)
					state := rcvSessionState(s)
					fmt.Fprintf(w, "%s  %s  %d changes (%d added, %d changed, %d deleted)%s\n", s.SessionID, grdTime(s.Last),
						s.Changes, s.Inserts, s.Updates, s.Deletes, state)
					fmt.Fprintf(w, "  %s: %s\n", s.Actor.Label(), strings.Join(objs, ", "))
				}
				fmt.Fprintf(w, "\nPreview a recovery with: kestiro recover store preview %s <session>\n", args[0])
			})
		},
	}
	cmd.Flags().StringVar(&since, "since", "24h", "how far back to look, for example 24h or 7d")
	cmd.Flags().BoolVar(&all, "all", false, "include Kestiro's own recovery sessions")
	return cmd
}

type rcvStorePreview struct {
	Plan          *rewind.Plan `json:"plan"`
	Fingerprint   string       `json:"fingerprint"`
	NeedsApproval bool         `json:"needs_approval"`
	StrictGate    bool         `json:"strict_gate"`
	Reasons       []string     `json:"reasons,omitempty"`
}

func rcvStoreBuild(ctx context.Context, c *rewind.StoreCapture, conn rewind.StoreConnector, sessions []string, flat map[string]rewind.Resolution) (*rcvStorePreview, error) {
	p, err := c.Preview(ctx, conn, sessions, rewind.PlanOptions{Resolutions: flat})
	switch {
	case errors.Is(err, rewind.ErrNoChanges):
		return nil, core.Usage("no recorded changes for %s; list sessions with kestiro recover store sessions %s", strings.Join(sessions, ", "), c.Src.Name)
	case errors.Is(err, rewind.ErrAlreadyRecovered):
		return nil, core.Refused("%v", err)
	case err != nil:
		return nil, err
	}
	gate, reasons := rcvApprovalNeeds([]*rewind.Plan{p}, map[string]string{p.Source: c.Src.Env})
	return &rcvStorePreview{Plan: p, Fingerprint: p.Digest, NeedsApproval: true, StrictGate: gate, Reasons: reasons}, nil
}

func rcvPrintStorePreview(w io.Writer, pv *rcvStorePreview, rows bool) {
	rcvPrintPlan(w, pv.Plan, rows)
	fmt.Fprintf(w, "\nPlan fingerprint: %s\n", rcvShort(pv.Fingerprint))
	if pv.Plan.Blocked {
		fmt.Fprintln(w, "Nothing can be written until the items above are resolved.")
		return
	}
	fmt.Fprintf(w, "A person must approve before anything is written: kestiro recover store apply %s %s --approve\n", pv.Plan.Source, strings.Join(pv.Plan.Sessions, " "))
}

func newRcvStorePreviewCmd(app *App) *cobra.Command {
	var choose []string
	var rows bool
	cmd := &cobra.Command{
		Use:   "preview <name> <session>...",
		Short: "Show what a store recovery would restore, keep and change (writes nothing)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			flat, err := rcvChoices(choose)
			if err != nil {
				return err
			}
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			pv, err := rcvStoreBuild(ctx, c, conn, args[1:], flat)
			if err != nil {
				return err
			}
			return app.Print(pv, func(w io.Writer) { rcvPrintStorePreview(w, pv, rows) })
		},
	}
	cmd.Flags().StringArrayVar(&choose, "choose", nil, "choice for an object: OBJECT=keep|original|agent|skip, for example orders/17=original (repeatable)")
	cmd.Flags().BoolVar(&rows, "rows", false, "list every object")
	return cmd
}

func rcvPrintStoreRecovery(w io.Writer, rec *rewind.Recovery, err error) {
	if rec == nil {
		if err != nil {
			fmt.Fprintf(w, "Nothing changed: %v\n", err)
		}
		return
	}
	switch rec.Status {
	case rewind.StatusVerified:
		n := 0
		if rec.Plan != nil {
			n = rec.Plan.Summary.RowsWritten
		}
		fmt.Fprintf(w, "%s: %s (recovery %s). %s written and checked.\n", rec.Source, rec.Status.Label(), rec.ID, rcvObjects(n))
		fmt.Fprintf(w, "It can be undone with: kestiro recover store undo %s %s --approve\n", rec.Source, rec.ID)
		if rec.Plan != nil {
			for _, t := range rec.Plan.OwnerTasks {
				fmt.Fprintf(w, "Task for you: %s\n", t.Text)
			}
		}
		if rec.Proposal != nil {
			fmt.Fprintf(w, "\nSuggested Guard rule so this needs approval next time:\n%s\n", rec.Proposal.Reason)
			for _, line := range strings.Split(strings.TrimRight(rec.Proposal.YAML, "\n"), "\n") {
				fmt.Fprintf(w, "  %s\n", line)
			}
		}
	case rewind.StatusApplied:
		fmt.Fprintf(w, "%s: stopped partway (recovery %s).\n", rec.Source, rec.ID)
		for _, r := range rec.Reasons {
			fmt.Fprintf(w, "  - %s\n", r)
		}
		fmt.Fprintf(w, "Continue from the last confirmed step with: kestiro recover store resume %s %s\n", rec.Source, rec.ID)
	default:
		what := "every step was reversed"
		if errors.Is(err, rewind.ErrReverseStopped) {
			what = "not every step is reversed yet"
		} else if rec.Incomplete {
			what = "its steps were reversed, except where it says so"
		}
		fmt.Fprintf(w, "%s: %s (recovery %s); %s.\n", rec.Source, rec.Status.Label(), rec.ID, what)
		for _, r := range rec.Reasons {
			fmt.Fprintf(w, "  - %s\n", r)
		}
		if errors.Is(err, rewind.ErrReverseStopped) {
			fmt.Fprintf(w, "Reverse the rest with: kestiro recover store resume %s %s\n", rec.Source, rec.ID)
		}
	}
}

func rcvStoreExit(rec *rewind.Recovery, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rewind.ErrBatchStopped), errors.Is(err, rewind.ErrReverseStopped), errors.Is(err, rewind.ErrUndoStopped):
		return &core.ExitError{Code: core.ExitPartial, Err: err}
	case errors.Is(err, rewind.ErrStoreRefused), errors.Is(err, rewind.ErrPlanChanged), errors.Is(err, rewind.ErrVerifyFailed), errors.Is(err, rewind.ErrBlocked),
		errors.Is(err, rewind.ErrAlreadyRecovered), errors.Is(err, rewind.ErrApprovalRequired), errors.Is(err, rewind.ErrChangedSince),
		errors.Is(err, rewind.ErrUndoWindowOver), errors.Is(err, rewind.ErrUndoLaterFirst):
		return core.Refused("%v", err)
	}
	return err
}

func newRcvStoreApplyCmd(app *App) *cobra.Command {
	var ticket, plan, agent string
	var choose []string
	var approve bool
	cmd := &cobra.Command{
		Use:   "apply <name> <session>... (--approve | --approval <request>)",
		Short: "Apply a store recovery after a person approves it",
		Long: `Applies the recovery shown by preview, step by step, then reads every object back and runs the
checks. If the store stops answering, resume it; if a check fails, every step is reversed.

--approve lets the person at this terminal approve. Without it, Kestiro creates an approval request
that a person answers with kestiro guard approvals approve <request>; then run apply again with
--approval <request>. Approvals are bound to the exact plan.`,
		Args: cobra.MinimumNArgs(2),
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
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			pv, err := rcvStoreBuild(ctx, c, conn, args[1:], flat)
			if err != nil {
				return err
			}
			if pv.Plan.Blocked {
				if !app.JSON {
					rcvPrintStorePreview(app.Out, pv, false)
				}
				return core.Refused("%v", rewind.ErrBlocked)
			}
			if plan != "" && !strings.HasPrefix(pv.Fingerprint, strings.ToLower(strings.TrimSpace(plan))) {
				return core.Refused("the plan changed since the preview you approved (fingerprint %s, now %s); review it again", plan, rcvShort(pv.Fingerprint))
			}
			if approve && !app.JSON {
				rcvPrintStorePreview(app.Out, pv, false)
				if !rcvConfirm(cmd, app, "Apply this recovery?") {
					return core.Refused("not applied")
				}
			}
			req := approvals.Request{
				Source: approvals.SourceRecovery, Kind: "recovery",
				What:   fmt.Sprintf("Recover %s of a store changed by %s", rcvObjects(pv.Plan.Summary.RowsWritten), strings.Join(pv.Plan.Sessions, ", ")),
				Target: c.Src.Name, Who: "kestiro recover",
				Undo: "kestiro recover store undo <name> <recovery> during the undo window",
				Gate: pv.StrictGate, Digest: pv.Fingerprint,
				Data: map[string]any{"sessions": pv.Plan.Sessions, "fingerprint": rcvShort(pv.Fingerprint)},
			}
			by, ref, err := rcvApprove(cmd, app, approve, ticket, req)
			var wait errWaiting
			if errors.As(err, &wait) {
				_ = app.Print(map[string]any{"approval_id": wait.id, "waiting_for_approval": true, "fingerprint": pv.Fingerprint}, func(w io.Writer) {
					rcvPrintStorePreview(w, pv, false)
					fmt.Fprintf(w, "\nWaiting for approval: %s\nA person approves with: kestiro guard approvals approve %s\n", wait.id, wait.id)
					fmt.Fprintf(w, "Then run: kestiro recover store apply %s %s --approval %s\n", c.Src.Name, strings.Join(pv.Plan.Sessions, " "), wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			rec, applyErr := c.Apply(ctx, conn, pv.Plan.Sessions, rewind.ApplyOptions{Digest: pv.Plan.Digest, ApprovedBy: by, ApprovalRef: ref,
				Resolutions: flat, Autonomy: rcvAutonomy, Env: c.Src.Env, Agent: agent})
			if perr := app.Print(rec, func(w io.Writer) { rcvPrintStoreRecovery(w, rec, applyErr) }); perr != nil {
				return perr
			}
			return rcvStoreExit(rec, applyErr)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&approve, "approve", false, "approve the recovery yourself (needs an interactive terminal)")
	f.StringVar(&ticket, "approval", "", "an approved request id")
	f.StringVar(&plan, "plan", "", "the plan fingerprint you reviewed; apply refuses if the plan changed")
	f.StringArrayVar(&choose, "choose", nil, "choice for an object: OBJECT=keep|original|agent|skip (repeatable)")
	f.StringVar(&agent, "agent", "", "the agent's name, used in the suggested Guard rule")
	return cmd
}

func newRcvStoreResumeCmd(app *App) *cobra.Command {
	var agent string
	cmd := &cobra.Command{
		Use:   "resume <name> <recovery>",
		Short: "Continue a store recovery that stopped because the store did not answer",
		Long:  `Sends the remaining steps of an approved recovery. Steps the store already confirmed are not sent again.`,
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			rec, err := c.Resume(ctx, conn, args[1], agent)
			if errors.Is(err, rewind.ErrRecoveryNotFound) {
				return core.Usage("no recovery %s for store %s", args[1], args[0])
			}
			if perr := app.Print(rec, func(w io.Writer) { rcvPrintStoreRecovery(w, rec, err) }); perr != nil {
				return perr
			}
			return rcvStoreExit(rec, err)
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "the agent's name, used in the suggested Guard rule")
	return cmd
}

func rcvObjects(n int) string { return fmt.Sprintf("%d %s", n, plural(n, "object", "objects")) }

func newRcvStoreUndoCmd(app *App) *cobra.Command {
	var ticket string
	var approve bool
	cmd := &cobra.Command{
		Use:   "undo <name> <recovery> (--approve | --approval <request>)",
		Short: "Undo a store recovery",
		Long: `Reverses every step of a completed store recovery. It refuses if any object the recovery wrote
changed after it (so later work is never overwritten) or if the undo window has ended.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if approve && ticket != "" {
				return core.Usage("give either --approve or --approval, not both")
			}
			if approve && !rcvInteractive() {
				return errNoTerminal
			}
			c, conn, _, err := rcvStoreOpen(ctx, app, args[0])
			if err != nil {
				return err
			}
			id := args[1]
			rec, err := c.StoreRecovery(ctx, id)
			if errors.Is(err, rewind.ErrRecoveryNotFound) {
				return core.Usage("no recovery %s for store %s", id, args[0])
			}
			if err != nil {
				return err
			}
			if err := c.MayUndo(ctx, rec); err != nil {
				return rcvStoreExit(nil, err)
			}
			n := 0
			if rec.Plan != nil {
				n = rec.Plan.Summary.RowsWritten
			}
			if approve && !app.JSON {
				fmt.Fprintf(app.Out, "Recovery %s on %s (%s), %s.\n", id, rec.Source, rec.Status.Label(), rcvObjects(n))
				if !rcvConfirm(cmd, app, "Undo this recovery?") {
					return core.Refused("not undone")
				}
			}
			req := approvals.Request{
				Source: approvals.SourceRecovery, Kind: "recovery_undo",
				What:   fmt.Sprintf("Undo store recovery %s (%s)", id, rcvObjects(n)),
				Target: rec.Source, Who: "kestiro recover", Undo: "preview and apply the recovery again",
				Gate: true, Digest: approvals.ActionDigest("undo", id, rec.Digest),
			}
			by, ref, err := rcvApprove(cmd, app, approve, ticket, req)
			var wait errWaiting
			if errors.As(err, &wait) {
				_ = app.Print(map[string]any{"approval_id": wait.id, "waiting_for_approval": true}, func(w io.Writer) {
					fmt.Fprintf(w, "Waiting for approval: %s\nA person approves with: kestiro guard approvals approve %s\nThen run: kestiro recover store undo %s %s --approval %s\n",
						wait.id, wait.id, args[0], id, wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			u, err := c.Undo(ctx, conn, id, rewind.UndoOptions{ApprovedBy: by, ApprovalRef: ref})
			if err != nil {
				return rcvStoreExit(u, err)
			}
			return app.Print(u, func(w io.Writer) {
				if u.Incomplete {
					fmt.Fprintf(w, "Undone: the steps of recovery %s were reversed, except where it says so.\n", id)
				} else {
					fmt.Fprintf(w, "Undone: every step of recovery %s was reversed.\n", id)
				}
				for _, r := range u.Reasons {
					fmt.Fprintf(w, "  - %s\n", r)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&approve, "approve", false, "approve the undo yourself (needs an interactive terminal)")
	cmd.Flags().StringVar(&ticket, "approval", "", "an approved request id")
	return cmd
}
