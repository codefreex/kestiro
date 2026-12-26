// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/redact"
)

// PRTitle is the pull request title: "[Kestiro] Fix KST-12: <title>".
func PRTitle(f *findings.Finding) string {
	t := strings.Join(strings.Fields(f.Title), " ")
	if r := []rune(t); len(r) > 90 {
		// Cut on characters, not bytes, so the title stays valid UTF-8.
		t = string(r[:87]) + "..."
	}
	return github.TitlePrefix + "Fix " + f.ID + ": " + t
}

// PRSections are the four headings every fix explanation has (FIX-015).
var PRSections = []string{"## What was wrong", "## How it could be exploited", "## What changed", "## How it was tested"}

// PRUsers is the heading over what worked before the change and does not any
// more, as far as the review could tell.
const PRUsers = "## What changes for your users"

// usersText is what the review says about uses that stop working. It is empty
// when nobody reviewed the change, so that nothing is promised.
func usersText(win *Candidate) string {
	switch rv := win.Review; {
	case rv == nil:
		return ""
	case len(rv.StopsWorking) == 0:
		return "The review found nothing that worked before and stops working now.\n"
	default:
		var b strings.Builder
		b.WriteString("According to the review, this worked before and will not work any more. Check that nobody needs it:\n\n")
		for _, s := range rv.StopsWorking {
			fmt.Fprintf(&b, "- %s\n", oneParagraph(s))
		}
		return b.String()
	}
}

// LinesText is "1 line" or "3 lines".
func LinesText(n int) string { return plural(n, "line") }

// PRBody explains the fix in plain language: what was wrong, how it could
// be exploited, what changed and how it was tested, then the proof and the
// "Found and fixed by Kestiro" footer.
func PRBody(r *Result, f *findings.Finding, win *Candidate) string {
	var b strings.Builder
	where := f.Location.File
	if f.Location.StartLine > 0 {
		where = fmt.Sprintf("%s line %d", f.Location.File, f.Location.StartLine)
	}
	b.WriteString(PRSections[0] + "\n\n")
	cause := f.Description
	if r.RootCause != nil && r.RootCause.Cause != "" {
		cause = r.RootCause.Cause
	}
	fmt.Fprintf(&b, "**%s** (%s, %s severity) in `%s`.\n\n%s\n\n", f.Title, f.ID, f.Severity, where, oneParagraph(cause))
	if f.Source != "" && f.Source != findings.SystemActor {
		fmt.Fprintf(&b, "Reported by %s.\n\n", f.Source)
	}

	b.WriteString(PRSections[1] + "\n\n")
	exploit := ""
	if r.RootCause != nil {
		exploit = r.RootCause.Exploit
	}
	if strings.TrimSpace(exploit) == "" {
		exploit = "An attacker who can reach this code could use the flaw described above. The exact path depends on how the code is called."
	}
	b.WriteString(oneParagraph(exploit) + "\n\n")

	b.WriteString(PRSections[2] + "\n\n")
	b.WriteString(oneParagraph(win.Summary) + "\n\n")
	if len(win.Files) > 0 {
		head := "Files"
		if len(win.Files) == 1 {
			head = "File"
		}
		fmt.Fprintf(&b, "%s: `%s` (%s added, %d removed).\n", head, strings.Join(win.Files, "`, `"), LinesText(win.Added), win.Deleted)
	}
	if win.Breaking && (win.Upgrade == nil || win.Upgrade.Notes == nil) {
		b.WriteString("\nThis upgrade can change how the package works. Read the package's changelog before merging.\n")
	}
	if win.Upgrade != nil {
		b.WriteString(win.Upgrade.notesText())
	}
	b.WriteString("\n")

	if s := usersText(win); s != "" {
		b.WriteString(PRUsers + "\n\n" + s + "\n")
	}

	b.WriteString(PRSections[3] + "\n\n")
	if win.Shown == ShownByNothing {
		b.WriteString("**No failing test shows that this change removes the flaw.** Please check it with extra care. Kestiro never merges a fix like this on its own.\n\n")
	}
	if rt := r.Regression; rt != nil {
		if win.RegressionPassed != nil && *win.RegressionPassed {
			fmt.Fprintf(&b, "- A new test, `%s`, failed before this change and passes after it.", rt.Path)
			if rt.GoesThrough != "" {
				fmt.Fprintf(&b, " It goes through %s of the old code.", rt.GoesThrough)
			}
			b.WriteString("\n")
		}
	} else if win.Shown == ShownByCheck {
		b.WriteString("- No new test was added: Kestiro checks a change like this by looking for the flaw again.\n")
	} else {
		b.WriteString("- No test that reproduces the flaw could be written, so there is no new regression test.\n")
	}
	if win.ProofGone != nil && *win.ProofGone {
		b.WriteString("- The flaw no longer shows up when Kestiro checks it again.\n")
	}
	if win.StillReported {
		b.WriteString("- **" + stillReported + "**\n")
	}
	if win.BuildPassed != nil {
		fmt.Fprintf(&b, "- The build (`%s`) succeeds.\n", r.BuildCmd)
	}
	switch {
	case r.NoTests && r.TestCmd == "":
		b.WriteString("- This project has no tests, so no test says anything about this change.\n")
	case r.NoTests:
		fmt.Fprintf(&b, "- The project's test command (`%s`) ran no tests, so it says nothing about this change.\n", r.TestCmd)
	default:
		fmt.Fprintf(&b, "- The project's tests (`%s`) pass", r.TestCmd)
		if r.Isolation != "" {
			fmt.Fprintf(&b, " in isolation (%s)", r.Isolation)
		}
		if win.Tests != nil {
			b.WriteString(": " + win.Tests.String())
			if r.TestsBefore != nil {
				b.WriteString(" (before the change: " + r.TestsBefore.String() + ")")
			}
		}
		b.WriteString(".\n")
	}
	b.WriteString(lintText(win.Linters))
	for _, fc := range win.FileChecks {
		switch {
		case fc.State == FilePassed && fc.Detail != "":
			fmt.Fprintf(&b, "- `%s` on `%s`: %s.\n", fc.Tool, fc.Target, lowerFirst(oneParagraph(fc.Detail)))
		case fc.State == FilePassed:
			fmt.Fprintf(&b, "- `%s` accepts `%s`.\n", fc.Tool, fc.Target)
		case fc.State == FileSkipped:
			fmt.Fprintf(&b, "- `%s` did not check `%s`: %s.\n", fc.Tool, fc.Target, strings.TrimSuffix(oneParagraph(fc.Detail), "."))
		}
	}
	if win.Valid != nil && *win.Valid {
		b.WriteString("- The changed settings files still parse.\n")
	}
	if rv := win.Review; rv != nil {
		fmt.Fprintf(&b, "- %s (%s) reviewed the change: score %.0f in 100, %s.", reviewer(r), rv.Model, rv.Score*100, verdictText(rv.Verdict))
		if rv.Notes != "" {
			b.WriteString(" " + oneParagraph(rv.Notes))
		}
		b.WriteString("\n")
	}
	if win.Unreviewed {
		b.WriteString("- **" + unreviewed + ".** Please read the release notes above.\n")
	}
	if n := len(r.Candidates); n > 1 {
		fmt.Fprintf(&b, "- %d candidate fixes were tried; this one ranked first.\n\n", n)
		b.WriteString("| Candidate | Tests | Flaw gone | Lines changed | Review score | Result |\n|---|---|---|---|---|---|\n")
		for _, c := range r.Candidates {
			res := "used"
			if c.N != win.N {
				res = "not used"
				if c.Discarded != "" {
					res = c.Discarded
				}
			}
			fmt.Fprintf(&b, "| %d | %s | %s | %d | %s | %s |\n", c.N, testsText(r, c), triText(c.ProofGone), c.DiffSize(), reviewScore(c.Review), strings.ReplaceAll(cutLine(res, 160), "|", "/"))
		}
	}
	b.WriteString("\n## Proof\n\n")
	if r.ProofKey != "" {
		fmt.Fprintf(&b, "A signed evidence file with the diff, test results and review is stored with the Kestiro project (signing key %s).\n", short(r.ProofKey))
	}
	b.WriteString("Nothing was merged. Please review the change before it is merged.\n")
	b.WriteString("\n---\n" + github.BodyFooter + "\n")
	return redact.String(b.String())
}

// lintText says what the project's own linters and formatters did.
func lintText(ls []LintResult) string {
	var clean, missing []string
	var b strings.Builder
	for _, l := range ls {
		switch l.State {
		case LintPassed:
			clean = append(clean, l.Tool)
		case LintMissing:
			missing = append(missing, l.Tool)
		}
	}
	if len(clean) > 0 {
		fmt.Fprintf(&b, "- Your linters report nothing new: %s.\n", strings.Join(clean, ", "))
	}
	for _, l := range ls {
		if l.State == LintFailed {
			fmt.Fprintf(&b, "- **%s reports a new problem**", l.Tool)
			if len(l.New) > 0 {
				fmt.Fprintf(&b, ": `%s`", strings.ReplaceAll(l.New[0], "`", "'"))
			}
			b.WriteString("\n")
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(&b, "- Not installed where the tests ran, so not checked: %s.\n", strings.Join(missing, ", "))
	}
	return b.String()
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func oneParagraph(s string) string {
	return strings.Join(strings.Fields(redact.String(s)), " ")
}

func reviewer(r *Result) string {
	if r.FixerFamily == "" {
		return "A model"
	}
	return "A second model from a different family"
}

func verdictText(v string) string {
	if v == "approve" {
		return "approved"
	}
	return "not approved"
}

func testsText(r *Result, c *Candidate) string {
	if r.NoTests && c.TestsPassed {
		return "none"
	}
	if !c.TestsPassed && c.Tests == nil && c.TestLog == "" {
		return "not run" // it was discarded before its tests
	}
	return yesNo(c.TestsPassed)
}

func yesNo(b bool) string {
	if b {
		return "pass"
	}
	return "fail"
}

func triText(b *bool) string {
	switch {
	case b == nil:
		return "not checked"
	case *b:
		return "yes"
	}
	return "no"
}

func reviewScore(r *Review) string {
	if r == nil {
		return "-"
	}
	return fmt.Sprintf("%.0f in 100", r.Score*100)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
