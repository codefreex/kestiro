// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/incident"
	"github.com/codefreex/kestiro/pkg/notify"
)

// newIncidentCmd builds `kestiro incident`: incident commander mode with a
// tamper-evident timeline, reporting clocks and draft notices.
func newIncidentCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "incident",
		Short: "Run an incident with timeline and deadlines",
		Long: `Open an incident, keep its timeline, and see every reporting deadline
that applies (GDPR, NIS2, EU Cyber Resilience Act, DORA, US SEC 8-K, India
CERT-In). Kestiro drafts each notice; a person reviews it with counsel and
files it, then records the filing here. Kestiro never sends a notice.

` + incident.LegalNotice,
		Example: `  kestiro incident open "Customer data exported by an agent" --rules gdpr,nis2 --severity critical
  kestiro incident clocks 1
  kestiro incident note 1 "Agents stopped, API key rotated" --kind containment
  kestiro incident milestone 1 contained
  kestiro incident draft 1 gdpr notification --out gdpr-draft.md
  kestiro incident file 1 gdpr notification --by "Dana Lee" --reference ICO-12345
  kestiro incident close 1 --summary "Root cause fixed"`,
	}
	cmd.AddCommand(newIncidentOpenCmd(app), newIncidentListCmd(app), newIncidentTimelineCmd(app), newIncidentClocksCmd(app),
		newIncidentNoteCmd(app), newIncidentMilestoneCmd(app), newIncidentRulesCmd(app), newIncidentDraftCmd(app),
		newIncidentFileCmd(app), newIncidentCloseCmd(app), newIncidentReopenCmd(app))
	return cmd
}

func incStore(ctx context.Context, app *App) (*incident.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return incident.New(db), nil
}

// incParseTime accepts RFC 3339, "2006-01-02 15:04" (local time), or "now".
func incParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "now") {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	for _, l := range []string{"2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, core.Usage("%q is not a time; use 2026-12-20T08:00:00Z or \"2026-12-20 09:00\" (local time)", s)
}

func incWhen(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("Mon 2 Jan 15:04 MST")
}

func incSevText(s core.Severity) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

func newIncidentOpenCmd(app *App) *cobra.Command {
	var rules []string
	var sev, aware, note, actor string
	cmd := &cobra.Command{
		Use:   "open <title>",
		Short: "Open an incident and start its reporting clocks",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			at, err := incParseTime(aware)
			if err != nil {
				return err
			}
			severity := core.SevHigh
			if sev != "" {
				if severity, err = core.ParseSeverity(sev); err != nil {
					return core.Usage("%v", err)
				}
			}
			if actor == "" {
				actor = fndActor()
			}
			inc, err := st.Open(ctx, incident.OpenRequest{Title: strings.Join(args, " "), Severity: severity, Regimes: rules, AwareAt: at, Actor: actor, Note: note})
			if err != nil {
				return err
			}
			clocks := incident.Clocks(inc, nil, time.Now().UTC())
			incNotify(cmd, app, inc, clocks)
			return app.Print(map[string]any{"incident": inc, "clocks": clocks}, func(w io.Writer) {
				fmt.Fprintf(w, "Opened %s: %s\n", inc.Label(), inc.Title)
				if len(inc.Regimes) == 0 {
					fmt.Fprintln(w, "No reporting rules declared. Add them with: kestiro incident rules", inc.Seq, "gdpr,nis2,...")
					return
				}
				incPrintClocks(w, clocks)
			})
		},
	}
	cmd.Flags().StringSliceVar(&rules, "rules", nil, "reporting rules that apply: "+strings.Join(incRegimeKeys(), ", "))
	cmd.Flags().StringVar(&sev, "severity", "high", "critical, high, medium or low")
	cmd.Flags().StringVar(&aware, "aware-at", "", "when your organization became aware (default: now)")
	cmd.Flags().StringVar(&note, "note", "", "first note for the timeline")
	cmd.Flags().StringVar(&actor, "by", "", "who is opening it (default: your user name)")
	return cmd
}

// incNotify sends an alert to the configured Slack channel when clocks
// start. Without a channel it does nothing; a failed alert never fails the
// command.
func incNotify(cmd *cobra.Command, app *App, inc *incident.Incident, clocks []incident.Clock) {
	running := 0
	var first incident.Clock
	for _, c := range clocks {
		if c.State != incident.ClockWaiting {
			if running == 0 {
				first = c
			}
			running++
		}
	}
	if running == 0 {
		return
	}
	ev := notify.Event{ID: inc.ID, Type: notify.EventIncidentClockStarted, Time: time.Now().UTC(), Severity: inc.Severity,
		Title:   fmt.Sprintf("%s opened: %s", inc.Label(), inc.Title),
		Summary: fmt.Sprintf("%d reporting deadlines started. First: %s (%s) due %s.", running, first.Title, first.RegimeName, incWhen(first.DueAt))}
	if err := domeSendAlert(cmd, app, ev); err != nil {
		app.Infof("Warning: the alert was not delivered: %v", err)
	}
}

func incRegimeKeys() []string {
	var out []string
	for _, r := range incident.Regimes() {
		out = append(out, r.Key)
	}
	return out
}

func incPrintClocks(w io.Writer, clocks []incident.Clock) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tREPORT\tDUE\tSTATUS\tTO")
	for _, c := range clocks {
		due := incWhen(c.DueAt)
		status := incident.ClockStateText(c.State)
		switch c.State {
		case incident.ClockWaiting:
			due = "starts when " + c.WaitingFor + " is recorded"
		case incident.ClockFiled:
			status += " by " + c.Filed.FiledBy
		default:
			status += " (" + incident.FormatRemaining(c.Remaining) + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.RegimeName, c.Title, due, status, c.Recipient)
	}
	tw.Flush()
	fmt.Fprintln(w, "\n"+incident.LegalNotice)
}

func newIncidentListCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List open incidents (--all for closed ones too)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			list, err := st.List(ctx, all)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"incidents": list}, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No incidents.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "INCIDENT\tSEVERITY\tSTATUS\tOPENED\tRULES\tTITLE")
				for _, i := range list {
					fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", i.Seq, incSevText(i.Severity), i.Status, incWhen(i.CreatedAt), strings.Join(i.Regimes, ","), fndTrunc(i.Title, 60))
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include closed incidents")
	return cmd
}

func newIncidentTimelineCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "timeline <incident>",
		Short: "Show the timeline and check that no entry was changed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.Get(ctx, args[0])
			if err != nil {
				return err
			}
			tl, err := st.Timeline(ctx, inc.ID)
			if err != nil {
				return err
			}
			broken, verr := incident.VerifyTimeline(inc.ID, tl)
			out := map[string]any{"incident": inc, "timeline": tl, "intact": verr == nil}
			if verr != nil {
				out["problem"] = verr.Error()
			}
			if err := app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s (%s, %s)\n\n", inc.Label(), inc.Title, incSevText(inc.Severity), inc.Status)
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				for _, e := range tl {
					mark := " "
					if e.Seq == broken {
						mark = "!"
					}
					fmt.Fprintf(tw, "%s%s\t%s\t%s\t%s\n", mark, incWhen(e.At), e.Source, e.Actor, e.Text)
				}
				tw.Flush()
				if verr != nil {
					fmt.Fprintf(w, "\nThe timeline was changed after it was written: %v\n", verr)
				} else {
					fmt.Fprintf(w, "\nTimeline intact: %d entries, each linked to the one before.\n", len(tl))
				}
			}); err != nil {
				return err
			}
			if verr != nil {
				return &core.ExitError{Code: core.ExitFindings, Err: verr}
			}
			return nil
		},
	}
}

func newIncidentClocksCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "clocks [incident]",
		Short: "Show reporting deadlines (or the list of rules, with no incident)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 0 {
				regs := incident.Regimes()
				return app.Print(map[string]any{"rules": regs, "rules_version": incident.RulesVersion}, func(w io.Writer) {
					tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
					fmt.Fprintln(tw, "RULE\tNAME\tAPPLIES TO\tREFERENCE")
					for _, r := range regs {
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Key, r.Name, r.AppliesTo, r.Reference)
					}
					tw.Flush()
					fmt.Fprintf(w, "\nRules reviewed %s. %s\n", incident.RulesVersion, incident.LegalNotice)
				})
			}
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.Get(ctx, args[0])
			if err != nil {
				return err
			}
			fs, err := st.Filings(ctx, inc.ID)
			if err != nil {
				return err
			}
			clocks := incident.Clocks(inc, fs, time.Now().UTC())
			return app.Print(map[string]any{"incident": inc, "clocks": clocks, "notice": incident.LegalNotice}, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s\n\n", inc.Label(), inc.Title)
				if len(clocks) == 0 {
					fmt.Fprintf(w, "No reporting rules declared. Add them with: kestiro incident rules %d gdpr,nis2,...\n", inc.Seq)
					return
				}
				incPrintClocks(w, clocks)
			})
		},
	}
}

func newIncidentNoteCmd(app *App) *cobra.Command {
	var kind, source, actor string
	cmd := &cobra.Command{
		Use:   "note <incident> <text>",
		Short: "Add an entry to the timeline",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			if actor == "" {
				actor = fndActor()
			}
			ev, err := st.AddNote(ctx, args[0], kind, source, actor, strings.Join(args[1:], " "))
			if err != nil {
				return err
			}
			return app.Print(ev, func(w io.Writer) { fmt.Fprintf(w, "Added entry %d to the timeline.\n", ev.Seq) })
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "note", "note, detection, containment, evidence or communication")
	cmd.Flags().StringVar(&source, "source", "person", "where the entry comes from (person, guard, recovery, monitoring)")
	cmd.Flags().StringVar(&actor, "by", "", "who wrote it (default: your user name)")
	return cmd
}

func newIncidentMilestoneCmd(app *App) *cobra.Command {
	var at string
	cmd := &cobra.Command{
		Use:   "milestone <incident> <" + strings.Join(incident.Milestones, "|") + ">",
		Short: "Record when a key moment happened (starts the clocks that depend on it)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			t, err := incParseTime(at)
			if err != nil {
				return err
			}
			inc, err := st.SetMilestone(ctx, args[0], args[1], t, fndActor())
			if err != nil {
				return err
			}
			fs, _ := st.Filings(ctx, inc.ID)
			clocks := incident.Clocks(inc, fs, time.Now().UTC())
			return app.Print(map[string]any{"incident": inc, "clocks": clocks}, func(w io.Writer) {
				fmt.Fprintf(w, "Recorded %q for %s.\n\n", incident.MilestoneText(args[1]), inc.Label())
				if len(clocks) > 0 {
					incPrintClocks(w, clocks)
				}
			})
		},
	}
	cmd.Flags().StringVar(&at, "at", "", "when it happened (default: now)")
	return cmd
}

func newIncidentRulesCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "rules <incident> <rule,...>",
		Short: "Set which reporting rules apply to an incident",
		Long:  "Rules: " + strings.Join(incRegimeKeys(), ", ") + ". Run kestiro incident clocks with no incident to see what each covers.",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.SetRegimes(ctx, args[0], []string{args[1]}, fndActor())
			if err != nil {
				return err
			}
			fs, _ := st.Filings(ctx, inc.ID)
			clocks := incident.Clocks(inc, fs, time.Now().UTC())
			return app.Print(map[string]any{"incident": inc, "clocks": clocks}, func(w io.Writer) {
				fmt.Fprintf(w, "%s now follows: %s\n\n", inc.Label(), strings.Join(inc.Regimes, ", "))
				incPrintClocks(w, clocks)
			})
		},
	}
}

func newIncidentDraftCmd(app *App) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "draft <incident> <rule> <report>",
		Short: "Write a draft notice for a person to review and file",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.Get(ctx, args[0])
			if err != nil {
				return err
			}
			fs, _ := st.Filings(ctx, inc.ID)
			now := time.Now().UTC()
			var clock *incident.Clock
			var choices []string
			for _, c := range incident.Clocks(inc, fs, now) {
				choices = append(choices, fmt.Sprintf("%s %s (%s)", c.Regime, c.Report, c.Title))
				if c.Regime == strings.ToLower(args[1]) && strings.EqualFold(c.Report, args[2]) {
					cc := c
					clock = &cc
				}
			}
			if clock == nil {
				if len(choices) == 0 {
					return core.Usage("%s has no reporting rules yet; add them with kestiro incident rules %d <rule,...>", inc.Label(), inc.Seq)
				}
				return core.Usage("%s has no %s %s report. Reports for this incident:\n  %s", inc.Label(), args[1], args[2], strings.Join(choices, "\n  "))
			}
			tl, err := st.Timeline(ctx, inc.ID)
			if err != nil {
				return err
			}
			draft := incident.Draft(inc, *clock, tl, now)
			if out != "" {
				if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(out, []byte(draft), 0o600); err != nil {
					return fmt.Errorf("write draft: %w", err)
				}
			}
			return app.Print(map[string]any{"incident": inc.Seq, "rule": clock.Regime, "report": clock.Report, "draft": draft, "file": out}, func(w io.Writer) {
				if out != "" {
					fmt.Fprintf(w, "Draft written to %s. Review it with counsel; Kestiro does not send it.\n", out)
					return
				}
				fmt.Fprint(w, draft)
			})
		},
	}
	cmd.Flags().StringVarP(&out, "out", "o", "", "write the draft to this file")
	return cmd
}

func newIncidentFileCmd(app *App) *cobra.Command {
	var by, ref, at string
	cmd := &cobra.Command{
		Use:   "file <incident> <rule> <report>",
		Short: "Record that a person filed a report (Kestiro never files it)",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			t, err := incParseTime(at)
			if err != nil {
				return err
			}
			f, err := st.RecordFiling(ctx, args[0], strings.ToLower(args[1]), args[2], by, ref, t)
			if err != nil {
				return err
			}
			return app.Print(f, func(w io.Writer) {
				fmt.Fprintf(w, "Recorded: %s filed the %s report %q at %s.\n", f.FiledBy, f.Regime, f.Report, incWhen(f.FiledAt))
			})
		},
	}
	cmd.Flags().StringVar(&by, "by", "", "name of the person who filed it (required)")
	cmd.Flags().StringVar(&ref, "reference", "", "receipt or case number from the authority")
	cmd.Flags().StringVar(&at, "at", "", "when it was filed (default: now)")
	return cmd
}

func newIncidentCloseCmd(app *App) *cobra.Command {
	var summary string
	cmd := &cobra.Command{
		Use:   "close <incident>",
		Short: "Close an incident (reports still owed stay on its clocks)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.Close(ctx, args[0], fndActor(), summary)
			if err != nil {
				return err
			}
			fs, _ := st.Filings(ctx, inc.ID)
			owed := 0
			for _, c := range incident.Clocks(inc, fs, time.Now().UTC()) {
				if c.State != incident.ClockFiled {
					owed++
				}
			}
			return app.Print(map[string]any{"incident": inc, "reports_not_filed": owed}, func(w io.Writer) {
				fmt.Fprintf(w, "Closed %s.\n", inc.Label())
				if owed > 0 {
					fmt.Fprintf(w, "%d reports are not recorded as filed yet; see kestiro incident clocks %d.\n", owed, inc.Seq)
				}
			})
		},
	}
	cmd.Flags().StringVar(&summary, "summary", "", "closing summary for the timeline")
	return cmd
}

func newIncidentReopenCmd(app *App) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "reopen <incident>",
		Short: "Reopen a closed incident",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(reason) == "" {
				return core.Usage("give a reason with --reason")
			}
			ctx := cmd.Context()
			st, err := incStore(ctx, app)
			if err != nil {
				return err
			}
			inc, err := st.Reopen(ctx, args[0], fndActor(), reason)
			if err != nil {
				return err
			}
			return app.Print(inc, func(w io.Writer) { fmt.Fprintf(w, "Reopened %s.\n", inc.Label()) })
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why it is reopened")
	return cmd
}
