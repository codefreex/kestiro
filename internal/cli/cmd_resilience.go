// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/resilience"
	"github.com/codefreex/kestiro/pkg/store"
)

func resProven(it resilience.Item) string {
	var b resilience.BackupResult
	if it.Last == nil || json.Unmarshal(it.Last.Result, &b) != nil || b.ProvenAt == nil {
		return "not proven"
	}
	return resilience.Took(b.ProvenMS) + " on " + b.ProvenAt.Local().Format("2 Jan 2006")
}

func resPrintRun(w io.Writer, k resilience.Kind, r *resilience.Run) {
	fmt.Fprintf(w, "  %s\n", r.Summary)
	switch k {
	case resilience.KindBackup:
		var b resilience.BackupResult
		if json.Unmarshal(r.Result, &b) != nil {
			return
		}
		for _, t := range b.Tests {
			mark := map[string]string{resilience.Good: "yes", resilience.Bad: "NO", resilience.Unknown: "?"}[t.State]
			fmt.Fprintf(w, "  %-4s %s %s\n", mark, t.Title, t.Detail)
			if t.State != resilience.Good && t.Fix != "" {
				fmt.Fprintf(w, "       What to do: %s\n", t.Fix)
			}
		}
	case resilience.KindWatch:
		var b resilience.Burst
		if r.What == "burst" && json.Unmarshal(r.Result, &b) == nil {
			resPrintBurst(w, &b)
		}
	case resilience.KindHealth:
		var h resilience.HealthResult
		if json.Unmarshal(r.Result, &h) != nil {
			return
		}
		for _, f := range h.Faults {
			at := f.Table
			if f.Column != "" {
				at += "." + f.Column
			}
			fmt.Fprintf(w, "  [%s] %s: %s\n         %s\n         What to do: %s\n", f.Severity, at, f.Title, f.Detail, f.Fix)
			if len(f.Examples) > 0 {
				fmt.Fprintf(w, "         For example: %s\n", strings.Join(f.Examples, ", "))
			}
		}
	default:
		var c struct {
			Cases []resilience.Case `json:"cases"`
			Notes []string          `json:"notes"`
		}
		if json.Unmarshal(r.Result, &c) != nil {
			return
		}
		for _, x := range c.Cases {
			amount := ""
			if x.Amount != "" {
				amount = " (" + x.Amount + ")"
			}
			fmt.Fprintf(w, "  [%s] %s%s\n         %s\n", x.Severity, x.Title, amount, x.Explain)
			for _, o := range x.Options {
				fmt.Fprintf(w, "         %s=%s  %s\n", x.ID, o.ID, o.Label)
			}
		}
		for _, n := range c.Notes {
			fmt.Fprintf(w, "  Note: %s\n", n)
		}
		if len(c.Cases) > 0 {
			fmt.Fprintf(w, "  Repair with: kestiro repairs plan <name> --choose CASE=WAY\n")
		}
	}
}

func resPrintRestore(w io.Writer, r *resilience.Run) {
	fmt.Fprintf(w, "\nLast restore test, %s: %s\n", resWhen(r.StartedAt), r.Summary)
	var x resilience.RestoreResult
	if json.Unmarshal(r.Result, &x) != nil {
		return
	}
	for _, p := range x.Problems {
		fmt.Fprintf(w, "  Problem: %s\n", p)
	}
	for _, t := range x.Tables {
		live := ""
		if t.Live != nil && *t.Live >= 0 {
			live = fmt.Sprintf(" (%d in the database in use)", *t.Live)
		}
		fmt.Fprintf(w, "  %s: %d rows%s\n", t.Name, t.Rows, live)
	}
	for _, n := range x.Notes {
		fmt.Fprintf(w, "  Note: %s\n", n)
	}
}

func resPrintBurst(w io.Writer, b *resilience.Burst) {
	fmt.Fprintf(w, "\n%s\n  First at %s, seen at %s. For example: %s\n", b.Title(), resWhen(b.FirstAt), resWhen(b.FoundAt), strings.Join(b.Examples, ", "))
	for _, s := range b.Steps {
		fmt.Fprintf(w, "  %-7s %s: %s\n", s.State, s.What, s.Detail)
	}
	if b.Recorded > 0 {
		fmt.Fprintf(w, "  Put the files back with: kestiro undo --session %s\n", b.Session)
	}
	if b.Approval != "" && !b.Answered {
		fmt.Fprintf(w, "  Agree to cut the computer off with: kestiro guard approvals approve %s\n", b.Approval)
	}
}

func resRules(list []string) ([]resilience.Rule, error) {
	out := []resilience.Rule{}
	for _, x := range list {
		n, q, ok := strings.Cut(x, "=")
		if !ok || strings.TrimSpace(n) == "" || strings.TrimSpace(q) == "" {
			return nil, core.Usage("write a rule as \"Name=SELECT ...\"; the statement returns the rows that are wrong")
		}
		out = append(out, resilience.Rule{Name: strings.TrimSpace(n), SQL: strings.TrimSpace(q)})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// kestiro backups

func newBackupsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "backups", Short: "Check that backups exist, are safe, and really restore", Args: cobra.NoArgs,
		Long: `Asks the questions that matter on a bad day: is there a backup, is it recent, does it survive whoever
takes over the server, and does it restore? The last question is answered by doing it: Kestiro restores
the newest backup into a throwaway database that nothing else can reach, counts and checks the rows,
deletes it, and tells how long it took. That is the proven recovery time.

It works for PostgreSQL and MySQL dumps, folders, S3-compatible storage, and the backups that AWS,
Google Cloud and Azure make by themselves (connect those with kestiro accounts connect).
Restoring a database needs Docker or Podman on this computer.`}
	var b resilience.Backup
	var age, test, goal, every string
	var rules []string
	add := &cobra.Command{Use: "add <name>", Short: "Say where backups are and what you expect of them", Args: cobra.ExactArgs(1),
		Example: `  kestiro backups add shop --holds postgres --folder /var/backups/shop --protects shop-db --test-every 7d --goal 60m
  kestiro backups add shop-offsite --holds postgres --storage backup-bucket --prefix shop/ --max-age 26h
  kestiro backups add documents --holds files --folder /mnt/backup/documents --protects /srv/documents
  kestiro backups add orders-aws --holds cloud --account shop-aws --resource orders-db`}
	add.RunE = resAdd(app, resilience.KindBackup, &every, func() (any, error) {
		for _, x := range []struct {
			flag, text string
			unit       time.Duration
			to         *int
		}{{"--max-age", age, time.Hour, &b.MaxAgeHours}, {"--test-every", test, 24 * time.Hour, &b.TestEveryDays}, {"--goal", goal, time.Minute, &b.GoalMinutes}} {
			if x.text == "" || x.text == "never" {
				continue
			}
			d, err := rcvDuration(x.text)
			if err != nil || d < x.unit {
				return nil, core.Usage("%s is a time such as 26h, 7d or 60m", x.flag)
			}
			*x.to = int(d / x.unit)
		}
		var err error
		b.Rules, err = resRules(rules)
		return b, err
	})
	f := add.Flags()
	f.StringVar(&b.Holds, "holds", "", "what is backed up: postgres, mysql, files, storage or cloud")
	f.StringVar(&b.Protects, "protects", "", "the recorded database or storage, or the folder, that it is a backup of; a restore is compared with it")
	f.StringVar(&b.Folder, "folder", "", "the folder with the backups")
	f.StringVar(&b.Storage, "storage", "", "the recorded storage with the backups (kestiro recover store add)")
	f.StringVar(&b.Prefix, "prefix", "", "only what starts with this, in storage")
	f.StringVar(&b.Account, "account", "", "the connected cloud account (kestiro accounts list)")
	f.StringVar(&b.Resource, "resource", "", "the database or disk in that account")
	f.StringVar(&b.Pattern, "pattern", "", "only files such as *.dump.gz")
	f.StringVar(&age, "max-age", "", "how old the newest backup may be (default 26h)")
	f.StringVar(&test, "test-every", "", "restore the newest backup by itself this often, for example 7d")
	f.StringVar(&goal, "goal", "", "how long a recovery may take, for example 60m")
	f.StringVar(&b.Image, "image", "", "container image for the throwaway database, when the normal one does not fit")
	f.StringArrayVar(&rules, "rule", nil, "\"Name=SELECT ...\" that must return no rows after a restore (repeatable)")
	f.StringVar(&every, "every", "1h", "how often the backups are looked at, or never")

	try := &cobra.Command{Use: "test <name>", Short: "Restore the newest backup into a throwaway database and measure it", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := openResilience(cmd.Context(), app)
		if err != nil {
			return err
		}
		it, err := e.Item(cmd.Context(), resilience.KindBackup, args[0])
		if err != nil {
			return resErr(resilience.KindBackup, args[0], err)
		}
		r, err := e.TestRestore(cmd.Context(), it.ID, fndActor())
		if err != nil {
			return resErr(resilience.KindBackup, it.Name, err)
		}
		if err := app.Print(r, func(w io.Writer) { resPrintRestore(w, r) }); err != nil {
			return err
		}
		if r.Status != resilience.StatusOK {
			return &core.ExitError{Code: core.ExitFindings, Err: errors.New("the restore did not pass")}
		}
		return nil
	}}
	var minutes float64
	var note string
	var failed bool
	tested := &cobra.Command{Use: "tested <name> --minutes <n>", Short: "Write down a restore that you did yourself", Args: cobra.ExactArgs(1),
		Long: "For backups that Kestiro cannot restore by itself, such as those of a cloud provider: restore one, look at it, and write down how long it took.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if minutes <= 0 {
				return core.Usage("say how long it took with --minutes")
			}
			e, err := openResilience(cmd.Context(), app)
			if err != nil {
				return err
			}
			it, err := e.Item(cmd.Context(), resilience.KindBackup, args[0])
			if err != nil {
				return resErr(resilience.KindBackup, args[0], err)
			}
			r, err := e.Tested(cmd.Context(), it.ID, fndActor(), note, time.Duration(minutes*float64(time.Minute)), !failed)
			if err != nil {
				return resErr(resilience.KindBackup, it.Name, err)
			}
			return app.Print(r, func(w io.Writer) { resPrintRestore(w, r) })
		}}
	tested.Flags().Float64Var(&minutes, "minutes", 0, "how long it took from the start to a working system")
	tested.Flags().StringVar(&note, "note", "", "what was restored and how it was checked")
	tested.Flags().BoolVar(&failed, "failed", false, "the restore did not work")
	cmd.AddCommand(append(resShared(app, resilience.KindBackup), add, try, tested)...)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro early-warning

func newWarningsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "early-warning", Short: "Notice files being encrypted or deleted in bulk, and keep the good copies", Args: cobra.NoArgs,
		Long: `Looks at folders and S3-compatible storage for the first signs of an extortion attack: many files that
turn unreadable, get a new ending, or disappear within minutes. When that happens Kestiro keeps the
state from before, opens an incident, and asks whether to take the computer off the network. With
--action hold it also stops every agent at once.

Nothing on the computer is cut off without a person, unless a response plan that was approved
beforehand says so (--plan).`}
	var c resilience.Watch
	add := &cobra.Command{Use: "add <name>", Short: "Watch a folder or a storage", Args: cobra.ExactArgs(1),
		Example: "  kestiro early-warning add documents --folder /srv/documents --action hold\n  kestiro early-warning add uploads --storage uploads-bucket", RunE: func(cmd *cobra.Command, args []string) error {
			e, err := openResilience(cmd.Context(), app)
			if err != nil {
				return err
			}
			it, err := e.Save(cmd.Context(), resilience.KindWatch, args[0], 0, c)
			if err != nil {
				return err
			}
			if _, err := e.Look(cmd.Context(), it); err != nil {
				return err
			}
			return app.Print(it, func(w io.Writer) {
				fmt.Fprintf(w, "Watching %s. It is looked at while the console is open (kestiro ui), or by: kestiro early-warning run\n", it.Name)
			})
		}}
	f := add.Flags()
	f.StringVar(&c.Folder, "folder", "", "the folder to watch")
	f.StringVar(&c.Storage, "storage", "", "the recorded storage to watch (kestiro recover store add)")
	f.StringVar(&c.Prefix, "prefix", "", "only what starts with this, in storage")
	f.StringVar(&c.Action, "action", "alert", "alert tells people and asks; hold also stops every agent at once")
	f.IntVar(&c.MinFiles, "files", 10, "how many files must turn unreadable within ten minutes")
	f.StringVar(&c.Playbook, "plan", "", "a response plan, approved beforehand, that runs instead of asking")
	f.StringVar(&c.Device, "device", "", "this computer's device ID in CrowdStrike, to cut it off after a person agreed")
	handled := &cobra.Command{Use: "close <name>", Short: "Close a warning that you looked at", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := openResilience(cmd.Context(), app)
		if err != nil {
			return err
		}
		if err := needPerson("closing a warning"); err != nil {
			return err
		}
		r, err := e.Handled(cmd.Context(), args[0], fndActor())
		if err != nil {
			return resErr(resilience.KindWatch, args[0], err)
		}
		return app.Print(r, func(w io.Writer) { fmt.Fprintln(w, "Closed. Kestiro goes on looking.") })
	}}
	cmd.AddCommand(append(resShared(app, resilience.KindWatch), add, newWarningsRun(app), handled)...)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro reconcile

func newReconcileCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "reconcile", Short: "Compare payments, shop orders and your database, and explain what differs", Args: cobra.NoArgs,
		Long: `Compares the payments in Stripe, the orders in WooCommerce or Shopify, and the orders table of your
database: customers charged twice, payments without an order, paid orders without a payment, amounts
and refunds that differ. Each difference comes with ways to put it right.

Kestiro writes only to the shop and the database, and only after a person approved the plan
(kestiro repairs). Refunds and charges are never made by Kestiro: it gives you the link.`}
	var c resilience.Compare
	var every string
	add := &cobra.Command{Use: "add <name>", Short: "Say what to compare, and compare it", Args: cobra.ExactArgs(1),
		Example: "  kestiro reconcile add shop --stripe stripe-live --store shop --database shop-db --table orders"}
	add.RunE = resAdd(app, resilience.KindCompare, &every, func() (any, error) { return c, nil })
	f := add.Flags()
	f.StringVar(&c.Stripe, "stripe", "", "the recorded Stripe account (kestiro recover store add --kind stripe)")
	f.StringVar(&c.Store, "store", "", "the recorded shop")
	f.StringVar(&c.Database, "database", "", "the recorded database (kestiro recover capture)")
	f.StringVar(&c.Table.Name, "table", "", "the table with the orders")
	f.StringVar(&c.Table.Payment, "payment-column", "", "its column with the Stripe payment id (default: found by name)")
	f.StringVar(&c.Table.Number, "number-column", "", "its column with the order number of the shop (default: found by name)")
	f.StringVar(&c.Table.Amount, "amount-column", "", "its column with the amount (default: found by name)")
	f.StringVar(&c.Table.Status, "status-column", "", "its column with the status (default: found by name)")
	f.IntVar(&c.Days, "days", 30, "how many days back to compare")
	f.IntVar(&c.WaitMinutes, "wait", 30, "how many minutes a difference may last before it counts")
	f.StringVar(&every, "every", "1d", "how often to compare, or never")
	cmd.AddCommand(append(resShared(app, resilience.KindCompare), add)...)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro jobs

const jobsExample = `place: shop-db
table: orders
only: t.status <> 'cancelled'
stuck_minutes: 60
steps:
  - name: Pay
    done: t.payment_id IS NOT NULL
    task: Send the customer a new payment link.
  - name: Pack
    done: EXISTS (SELECT 1 FROM shipments s WHERE s.order_id = t.id)
    task: Pack the order.
  - name: Tell the customer
    done: t.mailed_at IS NOT NULL
    set: {status: ready_to_mail}
back:
  set: {status: cancelled}
`

func newJobsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "jobs", Short: "Find work that stopped halfway, and finish it or take it back", Args: cobra.NoArgs,
		Long: `Finds agent sessions that stopped in the middle of changing things, and rows in your database that
started a job and never finished it: paid but not shipped, invoiced but not booked. For each one Kestiro
offers to finish the missing steps or to take the job back. A person approves (kestiro repairs).`}
	var c resilience.Jobs
	var file, every string
	add := &cobra.Command{Use: "add <name>", Short: "Say what a finished job looks like", Args: cobra.ExactArgs(1),
		Long:    "With --agents it looks at recorded agent sessions. With --file it looks at a table of a recorded database; the file says which steps make a job complete:\n\n" + jobsExample,
		Example: "  kestiro jobs add agents --agents\n  kestiro jobs add orders --file orders-job.yaml"}
	add.RunE = resAdd(app, resilience.KindJobs, &every, func() (any, error) {
		if file == "" {
			return c, nil
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		var v any
		if err := yaml.Unmarshal(raw, &v); err != nil {
			return nil, core.Usage("%s cannot be read: %v", file, err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, core.Usage("%s cannot be read: %v", file, err)
		}
		agents := c.Agents
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&c); err != nil {
			return nil, core.Usage("%s: %v", file, err)
		}
		c.Agents = c.Agents || agents
		return c, nil
	})
	f := add.Flags()
	f.BoolVar(&c.Agents, "agents", false, "look at recorded agent sessions")
	f.StringVar(&file, "file", "", "a YAML or JSON file that describes the job")
	f.IntVar(&c.StuckMinutes, "stuck", 60, "how many minutes a job may stand still")
	f.StringVar(&every, "every", "1h", "how often to look, or never")
	cmd.AddCommand(append(resShared(app, resilience.KindJobs), add)...)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro data-health

func newDataHealthCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "data-health", Short: "Find data that contradicts itself", Args: cobra.NoArgs,
		Long: `Looks through a recorded PostgreSQL, MySQL or SQLite database for rows that point to nothing, totals that
do not add up, duplicates, impossible dates and amounts below zero, plus your own rules. It only reads.
What follows from the names of columns is said to be a guess.`}
	var c resilience.Health
	var every string
	var rules []string
	add := &cobra.Command{Use: "add <name>", Short: "Check a recorded database", Args: cobra.ExactArgs(1),
		Example: "  kestiro data-health add shop --database shop-db --rule \"Shipped without payment=SELECT id FROM orders WHERE shipped AND paid_at IS NULL\""}
	add.RunE = resAdd(app, resilience.KindHealth, &every, func() (any, error) {
		var err error
		c.Rules, err = resRules(rules)
		return c, err
	})
	f := add.Flags()
	f.StringVar(&c.Place, "database", "", "the recorded database (kestiro recover capture)")
	f.StringArrayVar(&rules, "rule", nil, "your own rule: \"Name=SELECT ...\" that returns the rows that are wrong (repeatable)")
	f.StringSliceVar(&c.Ignore, "ignore", nil, "tables, or table.column, to leave out")
	f.StringVar(&every, "every", "1d", "how often to check, or never")
	cmd.AddCommand(append(resShared(app, resilience.KindHealth), add)...)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro repairs

func resPrintRepair(w io.Writer, r *resilience.Repair) {
	fmt.Fprintf(w, "\nRepair %s: %s\n", r.ID, r.Status)
	for i, s := range r.Steps {
		who := "Kestiro"
		if s.Kind == resilience.StepTask {
			who = "You"
		}
		fmt.Fprintf(w, "  %d. [%s] %s: %s\n", i+1, s.State, who, s.Text)
		if s.Link != "" {
			fmt.Fprintf(w, "     %s\n", s.Link)
		}
		if s.Detail != "" {
			fmt.Fprintf(w, "     %s\n", s.Detail)
		}
	}
}

func newRepairsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "repairs", Short: "Plan, approve and undo repairs of payments, orders and unfinished jobs", Args: cobra.NoArgs}
	var choose []string
	plan := &cobra.Command{Use: "plan <name>", Short: "Choose how to put things right; nothing is written yet", Args: cobra.ExactArgs(1),
		Example: "  kestiro reconcile show shop\n  kestiro repairs plan shop --choose no_order:pi_123=create", RunE: func(cmd *cobra.Command, args []string) error {
			picks := map[string]string{}
			for _, x := range choose {
				i := strings.LastIndex(x, "=")
				if i <= 0 {
					return core.Usage("write a choice as CASE=WAY; both are in the last result")
				}
				picks[x[:i]] = x[i+1:]
			}
			e, err := openResilience(cmd.Context(), app)
			if err != nil {
				return err
			}
			r, err := e.Plan(cmd.Context(), args[0], picks)
			if errors.Is(err, resilience.ErrNotFound) {
				return core.Usage("there is no comparison or job check named %q", args[0])
			}
			if err != nil {
				return err
			}
			return app.Print(r, func(w io.Writer) {
				resPrintRepair(w, r)
				fmt.Fprintf(w, "\nNothing was written. A person approves with: kestiro repairs apply %s\n", r.ID)
			})
		}}
	plan.Flags().StringArrayVar(&choose, "choose", nil, "CASE=WAY from the last result (repeatable)")
	list := &cobra.Command{Use: "list", Short: "List repairs", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		e, err := openResilience(cmd.Context(), app)
		if err != nil {
			return err
		}
		all, err := e.Repairs(cmd.Context(), "")
		if err != nil {
			return err
		}
		return app.Print(all, func(w io.Writer) {
			if len(all) == 0 {
				fmt.Fprintln(w, "No repair was planned yet.")
				return
			}
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "REPAIR\tSTATE\tSTEPS\tPLANNED\tAPPROVED BY")
			for _, r := range all {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", r.ID, r.Status, len(r.Steps), resWhen(r.CreatedAt), r.ApprovedBy)
			}
			tw.Flush()
		})
	}}
	get := func(cmd *cobra.Command, id string) (*resilience.Engine, *resilience.Repair, error) {
		e, err := openResilience(cmd.Context(), app)
		if err != nil {
			return nil, nil, err
		}
		r, err := e.Repair(cmd.Context(), id)
		if errors.Is(err, resilience.ErrNotFound) {
			return nil, nil, core.Usage("there is no repair %s; list them with: kestiro repairs list", id)
		}
		return e, r, err
	}
	show := &cobra.Command{Use: "show <repair>", Short: "Show the steps of a repair", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		_, r, err := get(cmd, args[0])
		if err != nil {
			return err
		}
		return app.Print(r, func(w io.Writer) { resPrintRepair(w, r) })
	}}
	var approve bool
	var ticket string
	apply := &cobra.Command{Use: "apply <repair>", Short: "Write an approved repair", Args: cobra.ExactArgs(1),
		Long: "Writes the steps that Kestiro can do, after a person approved exactly this plan. A row that changed since the plan was made is left alone. Steps for a person stay open until you close them with kestiro repairs done.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if approve && ticket != "" {
				return core.Usage("give either --approve or --approval, not both")
			}
			e, r, err := get(cmd, args[0])
			if err != nil {
				return err
			}
			if r.Status != "draft" {
				return core.Refused("this repair is %s already", r.Status)
			}
			n := 0
			for _, s := range r.Steps {
				if s.Kind == resilience.StepWrite {
					n++
				}
			}
			if !app.JSON {
				resPrintRepair(app.Out, r)
			}
			if approve = approve || ticket == "" && rcvInteractive(); approve && !app.JSON && !rcvConfirm(cmd, app, fmt.Sprintf("Write %d %s?", n, plural(n, "change", "changes"))) {
				return core.Refused("nothing was written")
			}
			by, _, err := rcvApprove(cmd, app, approve, ticket, resilience.RepairRequest(r))
			var wait errWaiting
			if errors.As(err, &wait) {
				_ = app.Print(map[string]any{"repair": r, "approval_id": wait.id, "waiting_for_approval": true}, func(w io.Writer) {
					fmt.Fprintf(w, "\nWaiting for approval: %s\nA person approves with: kestiro guard approvals approve %s\nThen run: kestiro repairs apply %s --approval %s\n", wait.id, wait.id, r.ID, wait.id)
				})
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
			}
			if err != nil {
				return err
			}
			if r, err = e.ApplyRepair(cmd.Context(), r.ID, r.Digest, by); err != nil {
				return err
			}
			if err := app.Print(r, func(w io.Writer) { resPrintRepair(w, r) }); err != nil {
				return err
			}
			if r.Status == "failed" || r.Status == "partly" {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("not every step was written")}
			}
			return nil
		}}
	apply.Flags().BoolVar(&approve, "approve", false, "approve it yourself (needs an interactive terminal)")
	apply.Flags().StringVar(&ticket, "approval", "", "an approved request id")
	undo := &cobra.Command{Use: "undo <repair>", Short: "Plan to take a repair back", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, r, err := get(cmd, args[0])
		if err != nil {
			return err
		}
		if r, err = e.UndoRepair(cmd.Context(), r.ID); err != nil {
			return err
		}
		return app.Print(r, func(w io.Writer) {
			resPrintRepair(w, r)
			fmt.Fprintf(w, "\nNothing was written. A person approves with: kestiro repairs apply %s\n", r.ID)
		})
	}}
	var step int
	done := &cobra.Command{Use: "done <repair> --step <n>", Short: "Close a step that you did yourself", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if err := needPerson("closing a step"); err != nil {
			return err
		}
		e, r, err := get(cmd, args[0])
		if err != nil {
			return err
		}
		if step < 1 || step > len(r.Steps) {
			return core.Usage("--step is a number from 1 to %d", len(r.Steps))
		}
		if r, err = e.TaskDone(cmd.Context(), r.ID, step-1, fndActor()); err != nil {
			return err
		}
		return app.Print(r, func(w io.Writer) { resPrintRepair(w, r) })
	}}
	done.Flags().IntVar(&step, "step", 0, "the number of the step")
	cmd.AddCommand(plan, list, show, apply, undo, done)
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro sites

func newSitesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "sites", Short: "Check WordPress, WooCommerce, Shopify and Stripe accounts", Args: cobra.NoArgs,
		Long: `Shows what is in your websites, shops and payment accounts (plugins, people, rights, messages to other
systems) and what is set up in a way that attackers use. Connect one first, with kestiro connect
wordpress, woocommerce, shopify or stripe. Reading changes nothing.

kestiro sites record keeps every change from then on, so that what an agent breaks can be undone.`}
	look := func(cmd *cobra.Command, ref string) ([]connectors.SiteState, *connectors.Store, error) {
		st, err := openConnectors(cmd.Context(), app)
		if err != nil {
			return nil, nil, err
		}
		if ref != "" {
			s, err := st.SiteByID(cmd.Context(), ref)
			if errors.Is(err, connectors.ErrUnknown) {
				return nil, nil, core.Usage("%s is not connected; connect it with: kestiro connect %s", ref, ref)
			}
			return []connectors.SiteState{s}, st, err
		}
		all, err := st.Sites(cmd.Context())
		return all, st, err
	}
	print := func(w io.Writer, s connectors.SiteState) {
		fmt.Fprintf(w, "\n%s  %s\n", s.Name, s.URL)
		if s.Problem != "" {
			fmt.Fprintf(w, "  Could not be read: %s\n", s.Problem)
		}
		if s.Recorded != "" {
			fmt.Fprintf(w, "  Changes are recorded as %s and can be undone.\n", s.Recorded)
		}
		if s.Report == nil {
			fmt.Fprintf(w, "  Not looked at yet. Run: kestiro sites check\n")
			return
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		for _, i := range s.Report.Items {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", i.Kind, i.Name, i.Version, i.State, i.Detail)
		}
		tw.Flush()
		for _, i := range s.Report.Issues {
			fmt.Fprintf(w, "  [%s] %s: %s\n         %s\n         What to do: %s\n", i.Severity, i.Title, i.On, i.Why, i.Fix)
		}
		if len(s.Report.NotRead) > 0 {
			fmt.Fprintf(w, "  The sign-in may not read: %s.\n", strings.Join(s.Report.NotRead, ", "))
		}
	}
	list := &cobra.Command{Use: "list", Short: "Show each site with its inventory", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		all, _, err := look(cmd, "")
		if err != nil {
			return err
		}
		return app.Print(all, func(w io.Writer) {
			if len(all) == 0 {
				fmt.Fprintln(w, "No site is connected. Connect one with: kestiro connect wordpress --url https://example.com")
			}
			for _, s := range all {
				print(w, s)
			}
		})
	}}
	var private bool
	check := &cobra.Command{Use: "check [name]", Short: "Read the sites now and report what is wrong", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if app.Offline {
			return core.Refused("offline mode is on, so no site was contacted")
		}
		ref := ""
		if len(args) == 1 {
			ref = args[0]
		}
		all, st, err := look(cmd, ref)
		if err != nil {
			return err
		}
		if len(all) == 0 {
			return core.Usage("no site is connected; connect one with: kestiro connect wordpress --url https://example.com")
		}
		fs, err := fndOpen(ctx, app)
		if err != nil {
			return err
		}
		home, err := store.Home()
		if err != nil {
			return err
		}
		o := connectors.LookOptions{Versions: connectors.WordPressVersions}
		if private {
			o.Versions = ""
		}
		var out []connectors.SiteState
		bad, failed := 0, 0
		for _, s := range all {
			got, err := st.LookAt(ctx, s, o)
			if err != nil {
				failed++
			} else if err := resilience.SaveSite(ctx, fs, home, got); err != nil {
				return err
			}
			if got.Report != nil {
				bad += len(got.Report.Issues)
			}
			out = append(out, got)
			if !app.JSON {
				print(app.Out, got)
			}
		}
		if app.JSON {
			if err := app.Print(out, func(io.Writer) {}); err != nil {
				return err
			}
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d sites could not be read", failed, len(all))
		}
		if bad > 0 {
			return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d things to look at", bad)}
		}
		return nil
	}}
	check.Flags().BoolVar(&private, "no-version-lookup", false, "do not ask wordpress.org for the newest versions of your plugins")
	record := &cobra.Command{Use: "record <name>", Short: "Record changes from now on, so they can be undone", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		all, st, err := look(cmd, args[0])
		if err != nil {
			return err
		}
		n, err := st.Record(cmd.Context(), all[0])
		if err != nil {
			return err
		}
		return app.Print(map[string]any{"recorded": n}, func(w io.Writer) {
			fmt.Fprintf(w, "Changes to %s are recorded. See them with: kestiro recover store sessions %q\n", n, n)
		})
	}}
	cmd.AddCommand(list, check, record)
	return cmd
}
