// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
)

// kestiro disclose list, draft, drop, ... : reading and editing drafts, and
// writing down what happened after a report. None of these send anything.

func dskPrintReport(app *App, r *desk.Report, say string) error {
	return app.Print(dskPublic(r), func(w io.Writer) {
		if say != "" {
			fmt.Fprintln(w, say)
		}
		dskReportLine(w, r)
	})
}

// dskPublic is a report without the bytes of the fix.
func dskPublic(r *desk.Report) *desk.Report {
	c := *r
	if r.Patch != nil {
		p := *r.Patch
		p.Files = nil
		c.Patch = &p
	}
	return &c
}

var dskStates = map[string]string{desk.ReportReview: "to read", desk.ReportReady: "ready to send", desk.ReportHanded: "to submit by you", desk.ReportSent: "sent", desk.ReportClosed: "answered", desk.ReportDropped: "dropped"}

func dskReportLine(w io.Writer, r *desk.Report) {
	fmt.Fprintf(w, "%s  [%s] %s\n    %s, %s", r.ID, r.Severity, r.Draft.Title, desk.PlatformName(r.Platform), dskStates[r.State])
	if r.Sent != nil {
		fmt.Fprintf(w, " on %s", r.Sent.At.Local().Format(time.DateOnly))
		if r.Sent.Reference != "" {
			fmt.Fprintf(w, " as %s", r.Sent.Reference)
		}
	}
	if r.Outcome != "" {
		fmt.Fprintf(w, ", %s", r.OutcomeText())
	}
	if r.Clock != nil && r.Publication == nil {
		if r.Clock.FixAt != nil {
			fmt.Fprintf(w, ", fixed on %s", r.Clock.FixAt.Format(time.DateOnly))
		} else {
			fmt.Fprintf(w, ", disclosure date %s", r.Clock.Ends().Format(time.DateOnly))
		}
	}
	if r.SendNote != "" {
		fmt.Fprintf(w, ". %s", r.SendNote)
	}
	fmt.Fprintln(w)
}

// dskPrintView shows exactly what would go out, and what is still missing.
func dskPrintView(w io.Writer, v *desk.View) {
	o := v.Outgoing
	fmt.Fprintf(w, "%s\nTo: %s\nTitle: %s\nSeverity: %s (%s)\n\n%s\n", strings.Repeat("-", 72), o.To, o.Title, v.Report.Severity, v.Report.CVSS, o.Body)
	for _, k := range dskKeys(o.Fields) {
		fmt.Fprintf(w, "%s: %s\n", k, o.Fields[k])
	}
	fmt.Fprintln(w, strings.Repeat("-", 72))
	for _, c := range v.Checks {
		mark := "ok"
		if !c.OK {
			mark = "NOT YET"
		}
		fmt.Fprintf(w, "  %-8s %s. %s\n", mark, c.Title, c.Detail)
	}
}

func newDiscloseReportCmds(app *App) []*cobra.Command {
	var state, platform string
	list := &cobra.Command{Use: "list", Short: "List drafts and reports", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, _ []string) error {
			f := desk.ReportFilter{State: state}
			if platform != "" {
				p, err := dskPlatform(platform)
				if err != nil {
					return err
				}
				f.Platform = p
			}
			if _, ok := dskStates[state]; !ok && state != "" {
				return core.Usage("--state is one of review, ready, handed, sent, closed, dropped")
			}
			rs, err := s.Reports(cmd.Context(), f)
			if err != nil {
				return err
			}
			for i := range rs {
				rs[i] = *dskPublic(&rs[i])
			}
			return app.Print(map[string]any{"reports": rs}, func(w io.Writer) {
				if len(rs) == 0 {
					fmt.Fprintln(w, "No report here. Drafts come from: kestiro disclose research <repository>")
				}
				for i := range rs {
					dskReportLine(w, &rs[i])
				}
			})
		})(cmd, args)
	}}
	list.Flags().StringVar(&state, "state", "", "review, ready, handed, sent, closed or dropped")
	list.Flags().StringVar(&platform, "platform", "", "only this platform")

	var title, summary, impact, steps, fixText, severity, vector, channel string
	var edits []string // the flags that change something
	draft := &cobra.Command{Use: "draft <report>", Short: "Show a draft as it would be sent, or change it", Args: cobra.ExactArgs(1),
		Long: `Shows the exact text that would go out and what still keeps it from being sent. With a flag, changes that part
first; give @file to read a longer text from a file. The severity cannot be raised above what the evidence
supports.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			show := func(cmd *cobra.Command, s *desk.Service, args []string) error {
				r, err := dskReport(cmd.Context(), s, args[0])
				if err != nil {
					return err
				}
				var e desk.ReportEdit
				change := false
				for name, x := range map[string]struct {
					dst **string
					v   *string
				}{"title": {&e.Title, &title}, "summary": {&e.Summary, &summary}, "impact": {&e.Impact, &impact}, "steps": {&e.Steps, &steps}, "fix": {&e.Fix, &fixText}, "severity": {&e.Severity, &severity}, "cvss": {&e.CVSS, &vector}, "channel": {&e.Channel, &channel}} {
					if !cmd.Flags().Changed(name) {
						continue
					}
					if p, ok := strings.CutPrefix(*x.v, "@"); ok {
						b, err := dskReadFile(p)
						if err != nil {
							return err
						}
						*x.v = string(b)
					}
					*x.dst, change = x.v, true
				}
				if change {
					if r, err = s.EditReport(cmd.Context(), r.ID, e, grdActor()); err != nil {
						return err
					}
				}
				v, err := s.View(cmd.Context(), r.ID)
				if err != nil {
					return err
				}
				v.Report = dskPublic(v.Report)
				return app.Print(v, func(w io.Writer) { dskPrintView(w, v) })
			}
			if slices.ContainsFunc(edits, cmd.Flags().Changed) {
				return dskPerson(app, "change a draft", show)(cmd, args)
			}
			return dskRun(app, show)(cmd, args)
		}}
	df := draft.Flags()
	df.StringVar(&title, "title", "", "new title")
	df.StringVar(&summary, "summary", "", "new summary")
	df.StringVar(&impact, "impact", "", "new impact")
	df.StringVar(&steps, "steps", "", "new steps")
	df.StringVar(&fixText, "fix", "", "new text about the fix")
	df.StringVar(&severity, "severity", "", "low, medium, high or critical")
	df.StringVar(&vector, "cvss", "", "CVSS 4.0 vector")
	df.StringVar(&channel, "channel", "", "how it is sent: api, advisory, email or form")
	df.VisitAll(func(f *pflag.Flag) { edits = append(edits, f.Name) })

	var reason string
	withReason := func(use, short, what, say string, args cobra.PositionalArgs, run func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error)) *cobra.Command {
		c := &cobra.Command{Use: use, Short: short, Args: args, RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, what, func(cmd *cobra.Command, s *desk.Service, a []string) error {
				r, err := dskReport(cmd.Context(), s, a[0])
				if err != nil {
					return err
				}
				if r, err = run(cmd.Context(), s, r.ID); err != nil {
					return err
				}
				return dskPrintReport(app, r, say)
			})(cmd, args)
		}}
		c.Flags().StringVar(&reason, "reason", "", "why (kept in the log)")
		return c
	}
	one := cobra.ExactArgs(1)
	drop := withReason("drop <report>", "Do not send this report", "drop a report", "Dropped.", one, func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error) {
		return s.Drop(ctx, id, reason, grdActor())
	})
	restore := withReason("restore <report>", "Take a dropped report back", "restore a report", "It is a draft again.", one, func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error) {
		return s.Restore(ctx, id, grdActor())
	})
	dup := withReason("not-duplicate <report>", "Say why a report is not the duplicate it looks like", "overrule the duplicate check", "Written down.", one, func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error) {
		return s.OverrideDuplicate(ctx, id, reason, grdActor())
	})

	var oc desk.OutcomeEdit
	outcome := &cobra.Command{Use: "outcome <report> <accepted|duplicate|not_applicable|informative|spam>", Short: "Write down what they answered", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "record an answer", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			oc.Outcome = a[1]
			if r, err = s.RecordOutcome(cmd.Context(), r.ID, oc, grdActor()); err != nil {
				return err
			}
			return dskPrintReport(app, r, "Written down.")
		})(cmd, args)
	}}
	outcome.Flags().StringVar(&oc.Note, "note", "", "what they wrote")
	outcome.Flags().StringVar(&oc.Bounty, "bounty", "", "the bounty, for example \"500 USD\"")
	outcome.Flags().StringVar(&oc.CVE, "cve", "", "the CVE number they gave")

	var version, link, date string
	fixed := &cobra.Command{Use: "fixed <report>", Short: "Write down that the fix is out", Args: one, RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "record a fix", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			e := desk.FixEdit{Version: version, URL: link}
			if date != "" {
				if e.At, err = time.Parse(time.DateOnly, date); err != nil {
					return core.Usage("--date has the form 2027-01-31")
				}
			}
			if r, err = s.RecordFix(cmd.Context(), r.ID, e, grdActor()); err != nil {
				return err
			}
			return dskPrintReport(app, r, "Written down. The page may be published now: kestiro disclose publish "+r.ID)
		})(cmd, args)
	}}
	fixed.Flags().StringVar(&version, "version", "", "first version with the fix")
	fixed.Flags().StringVar(&link, "url", "", "page of the release or advisory")
	fixed.Flags().StringVar(&date, "date", "", "day of the fix (default: today)")

	var until string
	extend := withReason("extend <report>", "Give the maintainers more time", "move a disclosure date", "The date was moved.", one, func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error) {
		t, err := time.Parse(time.DateOnly, until)
		if err != nil {
			return nil, core.Usage("give the new date: --until 2027-01-31")
		}
		return s.Extend(ctx, id, t, reason, grdActor())
	})
	extend.Flags().StringVar(&until, "until", "", "the new date")

	var reference, subLink string
	submitted := &cobra.Command{Use: "submitted <report>", Short: "Write down that you submitted a prepared report yourself", Args: one, RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "record a submission", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			if r, err = s.Submitted(cmd.Context(), r.ID, reference, subLink, grdActor()); err != nil {
				return err
			}
			return dskPrintReport(app, r, "Written down. The disclosure date runs from today.")
		})(cmd, args)
	}}
	submitted.Flags().StringVar(&reference, "reference", "", "the number they gave the report")
	submitted.Flags().StringVar(&subLink, "url", "", "the page of the report")
	notSubmitted := withReason("not-submitted <report>", "Write down that you did not submit a prepared report", "record a submission", "It is a draft again.", one, func(ctx context.Context, s *desk.Service, id string) (*desk.Report, error) {
		return s.NotSubmitted(ctx, id, grdActor())
	})
	answer := &cobra.Command{Use: "answer <report>", Short: "Ask the platform how a sent report stands (reads only)", Args: one, RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, a []string) error {
			r, err := dskReport(cmd.Context(), s, a[0])
			if err != nil {
				return err
			}
			if r, err = s.ReadAnswer(cmd.Context(), r.ID, grdActor()); err != nil {
				return err
			}
			return dskPrintReport(app, r, "")
		})(cmd, args)
	}}
	return []*cobra.Command{list, draft, drop, restore, dup, outcome, fixed, extend, submitted, notSubmitted, answer}
}

func newDiscloseSettingsCmds(app *App) []*cobra.Command {
	var reason string
	pause := &cobra.Command{Use: "pause [platform]", Short: "Stop drafting and sending, for one platform or all", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "pause disclosure", func(cmd *cobra.Command, s *desk.Service, a []string) error {
			var pl desk.Platform
			if len(a) == 1 {
				var err error
				if pl, err = dskPlatform(a[0]); err != nil {
					return err
				}
			}
			p, err := s.PauseBy(cmd.Context(), pl, reason, grdActor())
			if err != nil {
				return err
			}
			return app.Print(p, func(w io.Writer) { fmt.Fprintf(w, "Paused (%s): %s\n", p.About(), p.Reason) })
		})(cmd, args)
	}}
	pause.Flags().StringVar(&reason, "reason", "", "why")
	var why string
	resume := &cobra.Command{Use: "resume <pause>", Short: "End a pause", Args: cobra.ExactArgs(1),
		Long: `Ends a pause. A pause that Kestiro started because too few reports were accepted holds for at least 24 hours,
and ending it needs a reason and your passphrase.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "end a pause", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				var p *desk.Pause
				if err := dskClick(cmd, app, func(c desk.Click) error {
					var err error
					p, err = s.Lift(cmd.Context(), a[0], why, c.ApprovalID, c.By)
					return err
				}); err != nil {
					return err
				}
				return app.Print(p, func(w io.Writer) { fmt.Fprintf(w, "The pause of %s is over.\n", strings.ToLower(p.About())) })
			})(cmd, args)
		}}
	resume.Flags().StringVar(&why, "reason", "", "what changed")
	limit := &cobra.Command{Use: "limit <platform> <number>", Short: "Send fewer reports a day to a platform", Args: cobra.ExactArgs(2),
		Long: "The limit starts at 3 a day and rises only when enough reports were accepted. Here it can be lowered, and raised again up to what was earned. 0 sends nothing there.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "change a limit", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				pl, err := dskPlatform(a[0])
				if err != nil {
					return err
				}
				var n int
				if _, err := fmt.Sscanf(a[1], "%d", &n); err != nil {
					return core.Usage("%q is not a number", a[1])
				}
				c, err := s.SetCap(cmd.Context(), pl, n, grdActor())
				if err != nil {
					return err
				}
				return app.Print(c, func(w io.Writer) {
					fmt.Fprintf(w, "%s: at most %s a day, %d sent in the last 24 hours. %s\n", desk.PlatformName(pl), dskCount(c.Limit, "report", "reports"), c.Used, c.Next)
				})
			})(cmd, args)
		}}
	connect := &cobra.Command{Use: "connect <platform>", Short: "Store your key for a platform (typed, never shown)", Args: cobra.ExactArgs(1),
		Long: `Stores your own key in the system keychain. HackerOne needs identifier:token, Intigriti and YesWeHack a token,
GitHub a fine-grained token that may write repository security advisories.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "store a key", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				pl, err := dskPlatform(a[0])
				if err != nil {
					return err
				}
				name := desk.KeyName(pl)
				if name == "" {
					return core.Usage("%s has no interface that Kestiro uses, so it needs no key", desk.PlatformName(pl))
				}
				cfg, err := loadUserConfig(app)
				if err != nil {
					return err
				}
				ks, err := openKeyStore(cmd.Context(), cfg)
				if err != nil {
					return err
				}
				secret, err := readSecret(cmd, "Key for "+desk.PlatformName(pl)+" (it is not shown): ")
				if err != nil {
					return err
				}
				if secret = strings.TrimSpace(secret); secret == "" {
					return core.Usage("no key was given")
				}
				if err := ks.Set(name, secret); err != nil {
					return err
				}
				return app.Print(map[string]any{"connected": pl}, func(w io.Writer) { fmt.Fprintf(w, "%s is connected.\n", desk.PlatformName(pl)) })
			})(cmd, args)
		}}
	mail := &cobra.Command{Use: "mail <channel|off>", Short: "Choose the mail channel for reports to vendors", Args: cobra.ExactArgs(1),
		Long: "Without a mail channel, a report to a vendor is written to a file that you send from your own mail program.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "choose the mail channel", func(cmd *cobra.Command, s *desk.Service, a []string) error {
				id := a[0]
				if id == "off" {
					id = ""
				}
				if err := s.SetMailChannel(cmd.Context(), id, grdActor()); err != nil {
					return err
				}
				return app.Print(map[string]any{"mail_channel": id}, func(w io.Writer) { fmt.Fprintln(w, "Saved.") })
			})(cmd, args)
		}}
	var check bool
	log := &cobra.Command{Use: "log [report]", Short: "What was done, by whom, in a log that shows any change", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, a []string) error {
			id := ""
			if len(a) == 1 {
				id = a[0]
			}
			es, err := s.Log(cmd.Context(), id, 200)
			if err != nil {
				return err
			}
			n, broken, err := s.CheckLog(cmd.Context())
			if err != nil {
				return err
			}
			if err := app.Print(map[string]any{"entries": es, "checked": n, "broken_at": broken}, func(w io.Writer) {
				for _, e := range es {
					fmt.Fprintf(w, "%s  %s  %s  %s\n", e.At.Local().Format("2006-01-02 15:04"), e.Actor, strings.ReplaceAll(e.Kind, "_", " "), e.Subject)
				}
				if broken == 0 {
					fmt.Fprintf(w, "All %d entries are unchanged.\n", n)
				} else {
					fmt.Fprintf(w, "Entry %d was changed or removed after it was written.\n", broken)
				}
			}); err != nil {
				return err
			}
			if check && broken != 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("the log was changed")}
			}
			return nil
		})(cmd, args)
	}}
	log.Flags().BoolVar(&check, "check", false, "exit with 1 when an entry was changed")
	return []*cobra.Command{pause, resume, limit, connect, mail, log}
}

func dskKeys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }
