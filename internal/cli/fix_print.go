// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
)

func fixPrint(w io.Writer, r *fix.Result) {
	fmt.Fprintf(w, "%s  %s\n", r.ID, r.Text)
	fmt.Fprintf(w, "  %s\n", r.Title)
	if r.RootCause != nil {
		fmt.Fprintf(w, "  Root cause: %s\n", r.RootCause.Cause)
	}
	if r.Regression != nil {
		how := "new test"
		if r.Regression.Reused {
			how = "test from the signed proof"
		}
		fmt.Fprintf(w, "  Regression test: %s (%s, fails before the fix)\n", r.Regression.Path, how)
		if r.Regression.GoesThrough != "" {
			fmt.Fprintf(w, "    It goes through %s.\n", r.Regression.GoesThrough)
		}
	}
	switch {
	case r.Fixer != "":
		fmt.Fprintf(w, "  Written by %s (model family: %s), reviewed by %s (model family: %s)\n", r.Fixer, r.FixerFamily, r.Verifier, r.VerifierFamily)
	case r.Verifier != "":
		fmt.Fprintf(w, "  Worked out by Kestiro, reviewed by %s\n", r.Verifier)
	}
	usable := 0
	for _, c := range r.Candidates {
		if c.Usable() {
			usable++
		}
	}
	fmt.Fprintf(w, "  Candidates: %d tried, %d passed every check\n", len(r.Candidates), usable)
	for _, c := range r.Candidates {
		state := "not used"
		switch {
		case c.N == r.Winner:
			state = "used"
		case c.Discarded != "":
			state = fndTrunc(c.Discarded, 700)
		}
		detail := ""
		if c.TestsPassed {
			detail = " (" + fix.LinesText(c.DiffSize()) + " changed"
			if c.Review != nil {
				detail += fmt.Sprintf(", review %.0f in 100", c.Review.Score*100)
			}
			detail += ")"
		}
		if c.Summary != "" {
			detail += ": " + fndTrunc(c.Summary, 90)
		}
		fmt.Fprintf(w, "    %d. %s%s\n", c.N, state, detail)
		if c.N == r.Winner {
			fixPrintStops(w, c)
		}
		if c.N == r.Winner || c.Tests != nil && c.Tests.Failed > 0 {
			fixPrintChecks(w, r, c)
		}
	}
	if r.Outcome == fix.OutcomeReady {
		if r.Shown != "" {
			fmt.Fprintf(w, "  How it was shown: %s\n", fix.ShownText(r.Shown))
		}
		fmt.Fprintf(w, "  Branch: %s (commit %s)\n", r.Branch, fndShort(r.Commit))
		if r.PR != nil {
			fmt.Fprintf(w, "  %s\n", fixPullLine(*r.PR))
		} else {
			fmt.Fprintf(w, "  No pull request was opened. Open one with kestiro fix open %s, or push the branch with: git push %s %s\n", r.ID, orWord(r.Remote, "origin"), r.Branch)
		}
		if r.Proof != "" {
			fmt.Fprintf(w, "  Proof: %s\n", r.Proof)
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  Note: %s\n", n)
	}
	if r.Models.CostUSD > 0 {
		fmt.Fprintf(w, "  Model cost: $%.4f\n", r.Models.CostUSD)
	}
}

// fixPrintStops lists what worked before and does not any more.
func fixPrintStops(w io.Writer, c *fix.Candidate) {
	if c.Review == nil || len(c.Review.StopsWorking) == 0 {
		return
	}
	fmt.Fprintln(w, "       What changes for your users, according to the review:")
	for _, s := range c.Review.StopsWorking {
		fmt.Fprintf(w, "         %s\n", s)
	}
}

func fixPullLine(p fix.PRInfo) string {
	d := ""
	if p.Draft {
		d = ", draft"
	}
	what := p.Host.Request()
	return fmt.Sprintf("%s%s: %s (#%d%s)", strings.ToUpper(what[:1]), what[1:], p.URL, p.Number, d)
}

// fixPrintChecks prints what the project's own checks said about a candidate.
func fixPrintChecks(w io.Writer, r *fix.Result, c *fix.Candidate) {
	if c.Tests != nil {
		line := c.Tests.String()
		if r.TestsBefore != nil {
			line += " (before the change: " + r.TestsBefore.String() + ")"
		}
		fmt.Fprintf(w, "       Tests: %s\n", line)
		shown := 0
		for _, t := range c.Tests.Cases {
			if t.Status == fix.CaseFailed && shown < 5 {
				shown++
				fmt.Fprintf(w, "         failed: %s\n", t.Name)
			}
		}
	}
	for _, l := range c.Linters {
		switch {
		case l.State == fix.LintMissing:
			fmt.Fprintf(w, "       %s: not installed where the tests ran\n", l.Tool)
		case l.State == fix.LintFailed && len(l.New) > 0:
			fmt.Fprintf(w, "       %s: a new problem: %s\n", l.Tool, fndTrunc(l.New[0], 120))
		case l.Formatted:
			fmt.Fprintf(w, "       %s: %s, put into your project's style\n", l.Tool, l.State)
		default:
			fmt.Fprintf(w, "       %s: %s\n", l.Tool, l.State)
		}
	}
	for _, f := range c.FileChecks {
		line := f.State
		if f.Detail != "" {
			line += ": " + fndTrunc(f.Detail, 120)
		}
		fmt.Fprintf(w, "       %s on %s: %s\n", f.Tool, f.Target, line)
	}
	if u := c.Upgrade; u != nil {
		if len(u.Moved) > 0 {
			var l []string
			for i, m := range u.Moved {
				if i == 8 {
					l = append(l, fmt.Sprintf("%d more", len(u.Moved)-i))
					break
				}
				l = append(l, m.Name+" "+orWord(m.To, "(removed)"))
			}
			fmt.Fprintf(w, "       The lock file also moves: %s\n", strings.Join(l, ", "))
		}
		switch n := u.Notes; {
		case n == nil:
		case len(n.Releases) == 0:
			fmt.Fprintf(w, "       Release notes: %s\n", n.Note)
		case len(n.Breaking) == 0:
			fmt.Fprintf(w, "       Release notes name no breaking change: %s\n", n.URL)
		default:
			fmt.Fprintf(w, "       Breaking changes in the release notes (%s):\n", n.URL)
			for _, b := range n.Breaking {
				fmt.Fprintf(w, "         %s\n", fndTrunc(b, 140))
			}
		}
	}
	if c.Unreviewed {
		fmt.Fprintln(w, "       No model is connected, so no model reviewed this change.")
	}
}

func fixPrintList(w io.Writer, list []*deliver.Record) {
	if len(list) == 0 {
		fmt.Fprintln(w, "No fixes yet. Make one with kestiro fix <finding>.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING\tSTATE\tPULL REQUEST\tCHECKS\tAFTER THE DEPLOY\tSTARTED\tTITLE")
	for _, r := range list {
		pull, checks, prod := "-", "-", "-"
		if r.Pull != nil {
			pull = r.Pull.URL
			if r.Pull.Checks != nil {
				checks = r.Pull.Checks.State
			}
		}
		if r.Production != nil {
			prod = r.Production.Text
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.FindingID, r.Status.Label(), pull, checks, fndTrunc(prod, 40), r.CreatedAt.Local().Format("2 Jan 15:04"), fndTrunc(r.FindingTitle, 50))
	}
	tw.Flush()
}

func fixPrintRecord(w io.Writer, r *deliver.Record, hist []deliver.Event) {
	fmt.Fprintf(w, "%s  %s\n  %s\n", r.FindingID, r.Status.Label(), r.FindingTitle)
	if r.Error != "" {
		fmt.Fprintf(w, "  %s\n", r.Error)
	}
	if len(hist) > 0 && len(r.Steps) > 0 { // without a history only where it stands now
		fmt.Fprintln(w, "  Steps:")
		for _, s := range r.Steps {
			took := ""
			if s.EndedAt != nil {
				took = "  " + s.EndedAt.Sub(s.StartedAt).Round(time.Second).String()
			}
			fmt.Fprintf(w, "    %-8s %s%s\n", s.State, s.Title, took)
			if s.Tests != nil {
				fmt.Fprintf(w, "             %s\n", s.Tests)
			} else if s.Detail != "" {
				fmt.Fprintf(w, "             %s\n", fndTrunc(s.Detail, 160))
			}
		}
	}
	if c := r.Winner(); c != nil {
		fmt.Fprintf(w, "  Used: %s\n", c.Summary)
		fixPrintStops(w, c)
		fixPrintChecks(w, r.Result, c)
		fmt.Fprintf(w, "  How it was shown: %s\n", fix.ShownText(r.Result.Shown))
		fmt.Fprintf(w, "  Branch: %s (commit %s)\n", r.Result.Branch, fndShort(r.Result.Commit))
	}
	if p := r.Pull; p != nil {
		fmt.Fprintf(w, "  %s, %s\n", fixPullLine(p.PRInfo), p.State)
		if p.Checks != nil && p.Checks.State != codehost.CheckNone {
			fmt.Fprintf(w, "  Checks on %s: %s\n", p.Host.Name(), p.Checks.State)
		}
		if p.Blocked != "" {
			fmt.Fprintf(w, "  %s does not allow the merge now: %s\n", p.Host.Name(), p.Blocked)
		}
	}
	if m := r.Merge; m != nil {
		fmt.Fprintf(w, "  Merging: %s\n", m.Text)
		if r.Status == deliver.StatusOpened {
			for _, c := range m.Conditions {
				mark := "no "
				switch {
				case c.OK:
					mark = "yes"
				case c.Wait:
					mark = "..."
				}
				line := c.Text
				if !c.OK && c.Detail != "" {
					line += " (" + c.Detail + ")"
				}
				fmt.Fprintf(w, "    %s %s\n", mark, line)
			}
		}
	}
	if u := r.Undo; u != nil {
		fmt.Fprintf(w, "  Undone by %s: %s\n", u.By, u.Text)
		if u.Pull != nil {
			fmt.Fprintf(w, "    %s, %s\n", u.Pull.URL, u.Pull.State)
		}
	}
	if p := r.Production; p != nil {
		fmt.Fprintf(w, "  After the deploy: %s (%s)\n", p.Text, p.At.Local().Format("2 Jan 15:04"))
	}
	if len(hist) > 0 {
		fmt.Fprintln(w, "  History:")
		for _, e := range hist {
			fmt.Fprintf(w, "    %s  %s: %s\n", e.At.Local().Format("2 Jan 15:04"), e.Actor, e.Text)
		}
	}
}
