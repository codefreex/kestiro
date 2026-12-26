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
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/router"
)

// kestiro disclose: programmes, permission, research and drafts. What leaves
// this computer (a report, a CVE request, a fix, a public page) is in
// cmd_disclose_send.go and always needs the person at the terminal.

// dskRun opens the service for one command.
func dskRun(app *App, f func(cmd *cobra.Command, s *desk.Service, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd.SetContext(ctx)
		s, err := dskOpen(ctx, app, func(format string, a ...any) { app.Debugf(format, a...) })
		if err != nil {
			return err
		}
		defer s.Close()
		return dskErr(f(cmd, s, args))
	}
}

// dskPerson is dskRun for what only a person may do.
func dskPerson(app *App, what string, f func(cmd *cobra.Command, s *desk.Service, args []string) error) func(*cobra.Command, []string) error {
	return dskRun(app, func(cmd *cobra.Command, s *desk.Service, args []string) error {
		if !grdInteractive() {
			s.Refused(cmd.Context(), "a program without a terminal", what, "it needs a person at an interactive terminal")
			return core.Refused("to %s needs a person at an interactive terminal. No job, agent or script can do it", what)
		}
		return f(cmd, s, args)
	})
}

func dskErr(err error) error {
	if errors.Is(err, desk.ErrNotFound) {
		return core.Usage("there is nothing with this id; see kestiro disclose list and kestiro disclose programs")
	}
	return err
}

// dskReport finds a report by its id or the unique start of it.
func dskReport(ctx context.Context, s *desk.Service, ref string) (*desk.Report, error) {
	r, err := s.Report(ctx, ref)
	if !errors.Is(err, desk.ErrNotFound) {
		return r, err
	}
	all, err := s.Reports(ctx, desk.ReportFilter{})
	if err != nil {
		return nil, err
	}
	var hit *desk.Report
	for i := range all {
		if id := all[i].ID; len(ref) >= 4 && (strings.HasPrefix(id, ref) || strings.HasPrefix(strings.TrimPrefix(id, "rpt_"), ref)) {
			if hit != nil {
				return nil, core.Usage("%s matches more than one report", ref)
			}
			hit = &all[i]
		}
	}
	if hit == nil {
		return nil, desk.ErrNotFound
	}
	return hit, nil
}

func newDiscloseCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "disclose",
		Short: "Research open-source projects and report flaws responsibly",
		Long: `Kestiro looks for flaws in open-source projects and in systems whose bug bounty programme allows it, proves
them, writes the report and a tested fix, and keeps the disclosure dates.

Nothing is ever sent, published or requested on its own. Each report, CVE request, offered fix and public
page is one confirmed step by a person who has read it. There is no flag, job or API token for it.

Your own projects are never part of this: their findings cannot be read here.`,
		Example: `  kestiro disclose on
  kestiro disclose research https://github.com/owner/project
  kestiro disclose list
  kestiro disclose send rpt_01k`,
		Args: cobra.NoArgs,
	}
	status := &cobra.Command{Use: "status", Short: "Show reports, disclosure dates, limits and pauses", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, _ []string) error { return dskStatus(cmd, app, s) })(cmd, args)
	}}
	toggle := func(on bool, use, short string) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "turn disclosure on or off", func(cmd *cobra.Command, s *desk.Service, _ []string) error {
				if err := s.SetOn(cmd.Context(), on, grdActor()); err != nil {
					return err
				}
				return app.Print(map[string]any{"on": on}, func(w io.Writer) {
					if on {
						fmt.Fprintln(w, "Disclosure is on. Nothing leaves this computer without your confirmation.")
					} else {
						fmt.Fprintln(w, "Disclosure is off. Reports and dates are kept.")
					}
				})
			})(cmd, args)
		}}
	}
	cmd.AddCommand(status, toggle(true, "on", "Turn disclosure on"), toggle(false, "off", "Turn disclosure off"),
		newDiscloseProgramsCmd(app), newDiscloseCheckCmd(app), newDiscloseResearchCmd(app), newDiscloseTestCmd(app), newDiscloseCopiesCmd(app))
	cmd.AddCommand(newDiscloseReportCmds(app)...)
	cmd.AddCommand(newDiscloseSettingsCmds(app)...)
	cmd.AddCommand(newDiscloseSendCmds(app)...)
	return cmd
}

func dskStatus(cmd *cobra.Command, app *App, s *desk.Service) error {
	o, err := s.Overview(cmd.Context())
	if err != nil {
		return err
	}
	return app.Print(o, func(w io.Writer) {
		if !o.On {
			fmt.Fprintln(w, "Disclosure is off. Turn it on with: kestiro disclose on")
		}
		if o.Stopped != "" {
			fmt.Fprintf(w, "Stop agents is on (%s), so nothing runs here.\n", o.Stopped)
		}
		fmt.Fprintf(w, "%s. Reports: %d to read, %d ready to send, %d to submit by you, %d sent, %d answered.\n", dskCount(o.Programmes, "programme", "programmes"),
			o.Reports[desk.ReportReview], o.Reports[desk.ReportReady], o.Reports[desk.ReportHanded], o.Reports[desk.ReportSent], o.Reports[desk.ReportClosed])
		if o.Changed > 0 {
			fmt.Fprintf(w, "%s changed the rules or scope. Look at the change before anything runs there: kestiro disclose programs\n", dskCount(o.Changed, "programme", "programmes"))
		}
		if a := o.Acceptance; a.Enough {
			fmt.Fprintf(w, "Accepted in the last %d days: %d of %d (%.0f percent).\n", desk.BrakeDays, a.Accepted, a.Counted, a.Rate*100)
		}
		for _, p := range o.Pauses {
			if p.LiftedAt == nil {
				fmt.Fprintf(w, "Paused (%s): %s. End it with: kestiro disclose resume %s --reason \"...\"\n", p.About(), p.Reason, p.ID)
			}
		}
		for _, d := range o.Next {
			when := fmt.Sprintf("in %s", dskCount(d.Days, "day", "days"))
			if d.Days < 0 {
				when = "passed"
			}
			fmt.Fprintf(w, "  %s  %s (%s)  %s\n", d.At.Format("2006-01-02"), when, d.Report, d.Title)
		}
	})
}

func dskCount(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// --- programmes ------------------------------------------------------------------

// dskPrograms is the list kestiro disclose programs prints.
type dskPrograms struct {
	Programs []desk.Program `json:"programs"`
}

func newDiscloseProgramsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "programs", Aliases: []string{"programmes"}, Short: "Bug bounty programmes, vendors and maintainers, with their rules", Args: cobra.NoArgs,
		Long: `A programme is the written permission of someone else: what is in scope, whether automated tools are allowed,
which safe harbour protects the tester, and whether results may be published. What a programme does not say
counts as no.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskRun(app, func(cmd *cobra.Command, s *desk.Service, _ []string) error {
				ps, err := s.Programs(cmd.Context())
				if err != nil {
					return err
				}
				return app.Print(dskPrograms{Programs: ps}, func(w io.Writer) {
					if len(ps) == 0 {
						fmt.Fprintln(w, "No programme yet. Add one with: kestiro disclose programs import hackerone <handle>")
					}
					for i := range ps {
						dskProgramLine(w, &ps[i])
					}
				})
			})(cmd, args)
		}}
	show := &cobra.Command{Use: "show <programme>", Short: "Show the rules and scope of a programme", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, args []string) error {
			p, err := s.Program(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return dskPrintProgram(app, p)
		})(cmd, args)
	}}

	var file, host string
	imp := &cobra.Command{Use: "import [platform] [handle]", Short: "Read a programme with its scope", Args: cobra.MaximumNArgs(2),
		Long: `Reads a programme from HackerOne, Intigriti or YesWeHack with your own key (kestiro disclose connect), from a
file (the scope export of HackerOne, the brief of Bugcrowd, or a YAML file for any other), or from the
security.txt of a website. Platforms: hackerone, bugcrowd, intigriti, yeswehack, huntr, immunefi, hackenproof, github, vendor.`,
		Example: `  kestiro disclose programs import hackerone acme
  kestiro disclose programs import bugcrowd acme --file brief.json
  kestiro disclose programs import --security-txt example.com`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "add a programme", func(cmd *cobra.Command, s *desk.Service, args []string) error {
				var p *desk.Program
				var err error
				switch {
				case host != "" && len(args) == 0 && file == "":
					p, err = s.ImportSecurityTxt(cmd.Context(), host, grdActor())
				case len(args) == 0 && file == "":
					return core.Usage("give a platform, for example: kestiro disclose programs import hackerone acme")
				default:
					var pl desk.Platform // a file can name its own
					if len(args) > 0 {
						var perr error
						if pl, perr = dskPlatform(args[0]); perr != nil {
							return perr
						}
					}
					handle := ""
					if len(args) == 2 {
						handle = args[1]
					}
					if file == "" {
						p, err = s.ImportFromPlatform(cmd.Context(), pl, handle, grdActor())
						break
					}
					b, rerr := dskReadFile(file)
					if rerr != nil {
						return rerr
					}
					p, err = s.ImportFromFile(cmd.Context(), pl, handle, b, grdActor())
				}
				if err != nil {
					return err
				}
				return dskPrintProgram(app, p)
			})(cmd, args)
		}}
	imp.Flags().StringVar(&file, "file", "", "read the scope from this file")
	imp.Flags().StringVar(&host, "security-txt", "", "read the security.txt of this website")

	var automation, autoQuote, aiReports, aiQuote, publish, pubQuote, harbour, harbourQuote, agent string
	var rate float64
	rules := &cobra.Command{Use: "rules <programme>", Short: "Write down what a programme allows", Args: cobra.ExactArgs(1),
		Long: `Write down what the programme's policy says. A yes needs the sentence that says it (--quote and the like), copied
from the policy. Changing a rule takes back a permission that was confirmed before.`,
		Example: `  kestiro disclose programs rules acme --automation yes --quote "Automated scanning is welcome."
  kestiro disclose programs rules acme --safe-harbour full --safe-harbour-quote "We will not pursue legal action." --rate 5`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "change the rules of a programme", func(cmd *cobra.Command, s *desk.Service, args []string) error {
				var e desk.RulesEdit
				rule := func(flag, answer, quote string) *desk.Rule {
					if !cmd.Flags().Changed(flag) {
						return nil
					}
					return &desk.Rule{Answer: desk.Answer(strings.ToLower(answer)), Quote: quote}
				}
				e.Automation, e.AIReports, e.Publish = rule("automation", automation, autoQuote), rule("ai-reports", aiReports, aiQuote), rule("publish", publish, pubQuote)
				for flag, x := range map[string]struct {
					dst **string
					v   *string
				}{"safe-harbour": {&e.SafeHarbour, &harbour}, "safe-harbour-quote": {&e.SafeHarbourQuote, &harbourQuote}, "user-agent": {&e.UserAgent, &agent}} {
					if cmd.Flags().Changed(flag) {
						*x.dst = x.v
					}
				}
				if cmd.Flags().Changed("rate") {
					e.RatePerSecond = &rate
				}
				p, err := s.SetRules(cmd.Context(), args[0], e, grdActor())
				if err != nil {
					return err
				}
				return dskPrintProgram(app, p)
			})(cmd, args)
		}}
	f := rules.Flags()
	f.StringVar(&automation, "automation", "", "automated tools: yes, no or unknown")
	f.StringVar(&autoQuote, "quote", "", "the sentence of the policy about automated tools")
	f.StringVar(&aiReports, "ai-reports", "", "reports written with AI help: yes, no or unknown")
	f.StringVar(&aiQuote, "ai-reports-quote", "", "the sentence about AI help")
	f.StringVar(&publish, "publish", "", "publishing after the fix: yes, no or unknown")
	f.StringVar(&pubQuote, "publish-quote", "", "the sentence about publishing")
	f.StringVar(&harbour, "safe-harbour", "", "safe harbour: full, partial or none")
	f.StringVar(&harbourQuote, "safe-harbour-quote", "", "the safe-harbour clause")
	f.Float64Var(&rate, "rate", 0, "requests per second the programme allows")
	f.StringVar(&agent, "user-agent", "", "the identification the programme asks for")

	var quote, clause string
	var days int
	allow := &cobra.Command{Use: "allow <programme>", Short: "Confirm that a programme allows live tests with Kestiro", Args: cobra.ExactArgs(1),
		Long: `Confirms, with your passphrase, that you read the policy and that it allows automated tests inside its scope. The
confirmation holds for the scope and rules as they are now, and for at most 90 days. Kestiro reads the
scope again every day and stops when it changed.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "confirm a permission", func(cmd *cobra.Command, s *desk.Service, args []string) error {
				p, err := s.Program(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				if quote == "" {
					quote = p.Rules.Automation.Quote
				}
				if clause == "" {
					clause = p.Rules.SafeHarbourQuote
				}
				fmt.Fprintf(app.Err, "%s\nAutomated tools: %s\nSafe harbour: %s\nIn scope: %s\n", p.Name, quote, clause, dskScopeText(p, true))
				var out *desk.Program
				if err := dskClick(cmd, app, func(c desk.Click) error {
					out, err = s.Authorize(cmd.Context(), args[0], desk.AuthorizeRequest{Quote: quote, SafeHarbour: clause, Days: days}, c.ApprovalID, c.By)
					return err
				}); err != nil {
					return err
				}
				return dskPrintProgram(app, out)
			})(cmd, args)
		}}
	allow.Flags().StringVar(&quote, "quote", "", "the sentence that allows automated tools (default: the one written down)")
	allow.Flags().StringVar(&clause, "safe-harbour", "", "the safe-harbour clause (default: the one written down)")
	allow.Flags().IntVar(&days, "days", 30, "how long the confirmation holds (at most 90)")

	simple := func(use, short, what string, run func(ctx context.Context, s *desk.Service, id string) (*desk.Program, error)) *cobra.Command {
		return &cobra.Command{Use: use + " <programme>", Short: short, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, what, func(cmd *cobra.Command, s *desk.Service, args []string) error {
				p, err := run(cmd.Context(), s, args[0])
				if err != nil {
					return err
				}
				return dskPrintProgram(app, p)
			})(cmd, args)
		}}
	}
	remove := &cobra.Command{Use: "remove <programme>", Short: "Remove a programme", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "remove a programme", func(cmd *cobra.Command, s *desk.Service, args []string) error {
			if err := s.RemoveProgram(cmd.Context(), args[0], grdActor()); err != nil {
				return err
			}
			return app.Print(map[string]any{"removed": args[0]}, func(w io.Writer) { fmt.Fprintln(w, "Removed.") })
		})(cmd, args)
	}}
	cmd.AddCommand(show, imp, rules, allow, remove,
		simple("revoke", "Take the confirmed permission back", "take a permission back", func(ctx context.Context, s *desk.Service, id string) (*desk.Program, error) {
			return s.Revoke(ctx, id, grdActor())
		}),
		simple("accept", "Accept a change of rules or scope after reading it", "accept a change", func(ctx context.Context, s *desk.Service, id string) (*desk.Program, error) {
			return s.AcceptChange(ctx, id, grdActor())
		}),
		simple("sync", "Read rules and scope again now", "read a programme again", func(ctx context.Context, s *desk.Service, id string) (*desk.Program, error) {
			p, err := s.Program(ctx, id)
			if err != nil {
				return nil, err
			}
			if p.Source == desk.ImportHand || p.Source == desk.ImportFile {
				if err := dskType("You entered this programme by hand. Open its page and compare it. Type SAME if rules and scope have not changed: ", "SAME", app); err != nil {
					return nil, err
				}
				return s.Recheck(ctx, id, grdActor())
			}
			return s.Sync(ctx, id, grdActor())
		}))
	return cmd
}

func dskReadFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, core.Usage("%s cannot be read: %v", path, err)
	}
	if fi.Size() > 8<<20 {
		return nil, core.Usage("%s is larger than 8 MB", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, core.Usage("%s cannot be read: %v", path, err)
	}
	return b, nil
}

func dskProgramLine(w io.Writer, p *desk.Program) {
	live := "no live tests"
	if until, ok := p.TestUntil(time.Now()); ok {
		live = "live tests until " + until.Format("2006-01-02")
	}
	note, auto := "", p.Rules.Automation.Text()
	if p.Change != nil {
		note = ", changed: look at it first"
	}
	if p.Rules.Automation.Answer != desk.Yes && p.Rules.Automation.Answer != desk.No {
		auto += " (counts as no)"
	}
	fmt.Fprintf(w, "%s  %s (%s)  %s, automated tools: %s, %s%s\n", p.ID, p.Name, desk.PlatformName(p.Platform), p.State, auto, live, note)
}

func dskScopeText(p *desk.Program, in bool) string {
	var v []string
	for _, i := range p.Scope {
		if i.InScope == in {
			v = append(v, i.Value)
		}
	}
	if len(v) == 0 {
		return "nothing"
	}
	if len(v) > 20 {
		return strings.Join(v[:20], ", ") + fmt.Sprintf(" and %d more", len(v)-20)
	}
	return strings.Join(v, ", ")
}

func dskPrintProgram(app *App, p *desk.Program) error {
	return app.Print(p, func(w io.Writer) {
		dskProgramLine(w, p)
		fmt.Fprintf(w, "  In scope: %s\n  Out of scope: %s\n", dskScopeText(p, true), dskScopeText(p, false))
		fmt.Fprintf(w, "  Safe harbour: %s. Reports with AI help: %s. Publishing: %s.\n", p.Rules.SafeHarbour, p.Rules.AIReports.Text(), p.Rules.Publish.Text())
		if p.Change != nil {
			for _, x := range p.Change.Added {
				fmt.Fprintf(w, "  Added: %s\n", x.Value)
			}
			for _, x := range p.Change.Removed {
				fmt.Fprintf(w, "  Removed: %s\n", x.Value)
			}
			for _, x := range p.Change.Rules {
				fmt.Fprintf(w, "  Rules: %s\n", x)
			}
			fmt.Fprintf(w, "  After reading it: kestiro disclose programs accept %s\n", p.ID)
		}
	})
}

func newDiscloseCheckCmd(app *App) *cobra.Command {
	return &cobra.Command{Use: "check <programme> <address>", Short: "Ask whether an address may be tested", Args: cobra.ExactArgs(2),
		Long: "Answers from the written permission of the programme and sends nothing to the address. Exit code 3 means no.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskRun(app, func(cmd *cobra.Command, s *desk.Service, args []string) error {
				a, err := s.ExplainTarget(cmd.Context(), args[0], args[1])
				if err != nil {
					return err
				}
				if err := app.Print(a, func(w io.Writer) {
					if a.Allowed {
						fmt.Fprintln(w, "Allowed. "+a.Why)
					} else {
						fmt.Fprintln(w, "Not allowed: "+a.Why)
					}
				}); err != nil || a.Allowed {
					return err
				}
				return &core.ExitError{Code: core.ExitRefused, Err: errors.New("this address may not be tested")}
			})(cmd, args)
		}}
}

// --- research --------------------------------------------------------------------

func newDiscloseResearchCmd(app *App) *cobra.Command {
	var r desk.ResearchRequest
	var plan bool
	cmd := &cobra.Command{Use: "research <repository>", Short: "Look for flaws in an open-source project, on a local copy", Args: cobra.ExactArgs(1),
		Long: `Copies the project to this computer, scans it, reproduces what it finds and writes a fix with a test. Only flaws
with a signed proof and a confidence of at least 0.85 become a draft. Nothing is sent to anyone, and the
project's servers are not touched. It uses your model within --budget. Use --plan to see the cost estimate
without copying the project or sending anything.`,
		Example: "  kestiro disclose research https://github.com/owner/project --max 3\n  kestiro disclose research https://github.com/owner/project --plan",
		RunE: func(cmd *cobra.Command, args []string) error {
			if plan {
				return discloseResearchPlan(cmd, app, r.MaxProve)
			}
			return dskPerson(app, "start research", func(cmd *cobra.Command, s *desk.Service, args []string) error {
				r.Repo = args[0]
				c, err := s.StartResearch(cmd.Context(), r, grdActor())
				if err != nil {
					return err
				}
				e := &dskEngine{app: app, svc: s}
				if cmd.Flags().Changed("budget") {
					e.budgetUSD = &app.BudgetUSD
				}
				c, err = s.RunResearch(cmd.Context(), c.ID, e, func(c desk.Copy) { app.Infof("%s", dskCopyText(&c)) })
				if err != nil {
					return err
				}
				return dskPrintCopy(app, c)
			})(cmd, args)
		}}
	cmd.Flags().StringVar(&r.Ref, "ref", "", "branch or tag (default: the main branch)")
	cmd.Flags().StringVar(&r.ProgramID, "program", "", "report through this programme instead of to the maintainers")
	cmd.Flags().IntVar(&r.MaxProve, "max", 0, "reproduce at most this many findings, the worst first (default 10, up to 100)")
	cmd.Flags().BoolVar(&plan, "plan", false, "show the cost estimate and send nothing")
	return cmd
}

// discloseResearchPlan prices the model calls of one research run and sends nothing.
func discloseResearchPlan(cmd *cobra.Command, app *App, maxProve int) error {
	rt, err := newModelRuntime(cmd, app, "verify")
	if err != nil {
		return err
	}
	n := maxProve
	if n <= 0 {
		n = 10
	}
	if n > 100 {
		return core.Usage("--max must be between 1 and 100")
	}
	req := router.Request{
		Task: "verify", Model: app.Model, Scope: rt.Scope, MaxTokens: 6000,
		Messages: []router.Message{{Role: router.RoleUser, Content: "reproduce a finding and write a fix"}},
	}
	p, err := rt.Router.Plan(cmd.Context(), req, n*4+2)
	if err != nil {
		return err
	}
	p.Notes = append(p.Notes, "The estimate covers reproducing and fixing up to the --max findings, plus wording the drafts. A scan review can add more.")
	return printCostPlan(app, p)
}

func newDiscloseTestCmd(app *App) *cobra.Command {
	return &cobra.Command{Use: "test <programme> <address>", Short: "Test a live system that a programme allows", Args: cobra.ExactArgs(2),
		Long: `Runs harmless checks (reading only) against one address inside the scope of a programme whose permission you
confirmed. The scope is checked before the first request and for each one after it, the programme's speed
limit is kept, and each request names Kestiro.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return dskPerson(app, "start a live test", func(cmd *cobra.Command, s *desk.Service, args []string) error {
				t, err := newDskLive(s)
				if err != nil {
					return err
				}
				c, err := s.RunLive(cmd.Context(), args[0], args[1], t, grdActor(), func(c desk.Copy) { app.Infof("%s", dskCopyText(&c)) })
				if err != nil {
					return err
				}
				return dskPrintCopy(app, c)
			})(cmd, args)
		}}
}

func dskCopyText(c *desk.Copy) string {
	what := c.Key
	if c.Note != "" {
		return what + ": " + c.Note
	}
	return what + ": " + c.State
}

func dskPrintCopy(app *App, c *desk.Copy) error {
	return app.Print(c, func(w io.Writer) {
		fmt.Fprintf(w, "%s: %s to look at, %d reproduced, %s.\n", c.Key, dskCount(c.Found, "finding", "findings"), c.Proven, dskCount(len(c.Reports), "draft", "drafts"))
		for _, id := range c.Reports {
			fmt.Fprintf(w, "  Read it: kestiro disclose draft %s\n", id)
		}
		for _, h := range c.Held {
			fmt.Fprintf(w, "  Held back: %s. %s\n", h.Title, h.Why)
		}
		if c.NotTried > 0 && c.MaxProve < desk.MostProve {
			fmt.Fprintf(w, "  To try more than %d, run it again with a higher --max (up to %d).\n", c.MaxProve, desk.MostProve)
		}
	})
}

func newDiscloseCopiesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{Use: "copies", Short: "Projects and systems that were looked at", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		return dskRun(app, func(cmd *cobra.Command, s *desk.Service, _ []string) error {
			cs, err := s.Copies(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"copies": cs}, func(w io.Writer) {
				if len(cs) == 0 {
					fmt.Fprintln(w, "Nothing was looked at yet. Start with: kestiro disclose research <repository>")
				}
				for i := range cs {
					c := &cs[i]
					rest := ""
					if c.NotTried > 0 {
						rest = fmt.Sprintf(", %d not tried", c.NotTried)
					}
					fmt.Fprintf(w, "%s  %s  %s, %s, %d reproduced%s, %s\n", c.ID, dskCopyText(c), c.CreatedAt.Local().Format(time.DateOnly), dskCount(c.Found, "finding", "findings"), c.Proven, rest, dskCount(len(c.Reports), "draft", "drafts"))
				}
			})
		})(cmd, args)
	}}
	cmd.AddCommand(&cobra.Command{Use: "remove <copy>", Short: "Delete the local copy of a project; reports stay", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return dskPerson(app, "remove a copy", func(cmd *cobra.Command, s *desk.Service, args []string) error {
			if err := s.RemoveCopy(cmd.Context(), args[0], grdActor()); err != nil {
				return err
			}
			return app.Print(map[string]any{"removed": args[0]}, func(w io.Writer) { fmt.Fprintln(w, "Removed. Reports and proofs are kept.") })
		})(cmd, args)
	}})
	return cmd
}

func dskPlatform(v string) (desk.Platform, error) {
	p, ok := desk.ParsePlatform(v)
	if !ok {
		return "", core.Usage("unknown platform %q (use hackerone, bugcrowd, intigriti, yeswehack, huntr, immunefi, hackenproof, github or vendor)", v)
	}
	return p, nil
}
