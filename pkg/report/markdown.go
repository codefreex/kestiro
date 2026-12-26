// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/codefreex/kestiro/pkg/findings"
)

// mdInline escapes text for use inside a Markdown paragraph or table cell.
func mdInline(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	r := strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "#", `\#`)
	return r.Replace(s)
}

// mdCode wraps s in an inline code span that survives backticks inside.
func mdCode(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	pad := ""
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		pad = " "
	}
	return fence + pad + s + pad + fence
}

// mdBlock writes s as a fenced code block.
func mdBlock(w io.Writer, s string) {
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	fmt.Fprintf(w, "%s\n%s\n%s\n\n", fence, strings.TrimRight(s, "\n"), fence)
}

// mdText writes free text as paragraphs, escaping Markdown and HTML so a
// finding description cannot inject markup into the report.
func mdText(w io.Writer, s string) {
	for _, para := range strings.Split(strings.TrimSpace(s), "\n\n") {
		var lines []string
		for _, l := range strings.Split(para, "\n") {
			lines = append(lines, mdInline(strings.TrimSpace(l)))
		}
		fmt.Fprintf(w, "%s\n\n", strings.Join(lines, "  \n"))
	}
}

func writeMarkdown(out io.Writer, r *Report) error {
	w := bufio.NewWriter(out)
	sum := Summarize(r.Findings)
	fmt.Fprintf(w, "# %s\n\n", mdInline(r.title()))
	if r.SampleData {
		fmt.Fprintf(w, "> **Sample data.** These findings are examples, not results from your code.\n\n")
	}
	meta := []string{stamp(r.generated())}
	if r.Project != nil {
		meta = append(meta, "Project "+mdInline(r.Project.Name))
	}
	if r.Filters != "" {
		meta = append(meta, "Showing "+mdInline(r.Filters))
	}
	fmt.Fprintf(w, "%s\n\n", strings.Join(meta, " · "))
	if sl := scanLine(r.Scan); sl != "" {
		fmt.Fprintf(w, "%s\n\n", mdInline(sl))
	}

	fmt.Fprintf(w, "## Summary\n\n")
	fmt.Fprintf(w, "- **Still open:** %d (%d critical or high)\n", sum.Active, sum.ActiveCritHigh)
	fmt.Fprintf(w, "- **Confirmed (proof attached):** %d\n", sum.Confirmed)
	fmt.Fprintf(w, "- **Fixed:** %d · **Risk accepted:** %d · **Not reproduced:** %d\n\n",
		sum.ByStatus["fixed"], sum.ByStatus["accepted"], sum.ByStatus["not_reproduced"])
	fmt.Fprintf(w, "| Severity | Open | Being fixed | Fixed | Risk accepted | Not reproduced |\n")
	fmt.Fprintf(w, "| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, sev := range Severities {
		m := sum.Matrix[sev]
		fmt.Fprintf(w, "| %s | %d | %d | %d | %d | %d |\n", findings.SeverityText(sev),
			m["open"], m["fixing"], m["fixed"], m["accepted"], m["not_reproduced"])
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "## Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "No findings match this report.\n\n")
	} else {
		fmt.Fprintf(w, "| ID | Severity | Proof | Status | Title | Where |\n")
		fmt.Fprintf(w, "| --- | --- | --- | --- | --- | --- |\n")
		for i := range r.Findings {
			f := &r.Findings[i]
			where := location(f)
			if where != "" {
				// GFM ends a table cell at "|" even inside a code span.
				where = strings.ReplaceAll(mdCode(where), "|", `\|`)
			}
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", f.ID, findings.SeverityText(f.Severity),
				findings.LabelShort(f.Label), findings.StatusText(f.Status), mdInline(f.Title), where)
		}
		fmt.Fprintln(w)
		for i := range r.Findings {
			writeMarkdownFinding(w, &r.Findings[i])
		}
	}
	fmt.Fprintf(w, "---\n\n_%s_\n", Footer(r.version()))
	return w.Flush()
}

func writeMarkdownFinding(w io.Writer, f *findings.Finding) {
	fmt.Fprintf(w, "### %s · %s\n\n", f.ID, mdInline(f.Title))
	fmt.Fprintf(w, "- **Severity:** %s\n", findings.SeverityText(f.Severity))
	fmt.Fprintf(w, "- **Proof:** %s\n", findings.LabelText(f.Label))
	fmt.Fprintf(w, "- **Status:** %s\n", findings.StatusText(f.Status))
	if where := location(f); where != "" {
		fmt.Fprintf(w, "- **Where:** %s\n", mdCode(where))
	}
	if f.RuleID != "" || f.CWE != "" {
		parts := []string{}
		if f.RuleID != "" {
			parts = append(parts, mdCode(f.RuleID))
		}
		if f.CWE != "" {
			parts = append(parts, f.CWE)
		}
		fmt.Fprintf(w, "- **Rule:** %s\n", strings.Join(parts, " · "))
	}
	cv := findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity)
	fmt.Fprintf(w, "- **CVSS 4.0:** %.1f, %s", cv.Score, mdCode(cv.Vector))
	if n := cv.Note(); n != "" {
		fmt.Fprintf(w, " (%s)", n)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **Context score:** %.1f / 10\n", f.ContextScore)
	if f.Source != "" && f.Source != findings.SystemActor {
		fmt.Fprintf(w, "- **Reported by:** %s\n", mdInline(f.Source))
	}
	fmt.Fprintf(w, "- **First seen:** %s · **Last seen:** %s\n", day(f.FirstSeen), day(f.LastSeen))
	if a := acceptanceLine(f.Acceptance); a != "" {
		fmt.Fprintf(w, "- **Risk accepted:** %s\n", mdInline(a))
	}
	fmt.Fprintln(w)
	if f.Description != "" {
		mdText(w, f.Description)
	}
	if f.Location.Snippet != "" {
		mdBlock(w, f.Location.Snippet)
	}
	if steps := f.Trace(); len(steps) > 0 {
		fmt.Fprintf(w, "**Step by step**\n\n")
		for i, st := range steps {
			line := mdInline(st.Text)
			if at := st.Where(); at != "" {
				if line != "" {
					line += " · "
				}
				line += mdCode(at)
			}
			fmt.Fprintf(w, "%d. %s\n", i+1, line)
		}
		fmt.Fprintln(w)
	}
	if f.Remediation != "" {
		fmt.Fprintf(w, "**How to fix**\n\n")
		mdText(w, f.Remediation)
	}
	if len(f.References) > 0 {
		fmt.Fprintf(w, "**References**\n\n")
		for _, ref := range f.References {
			if (strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://")) && !strings.ContainsAny(ref, " \t\n<>") {
				fmt.Fprintf(w, "- <%s>\n", ref)
			} else {
				fmt.Fprintf(w, "- %s\n", mdInline(ref))
			}
		}
		fmt.Fprintln(w)
	}
}
