// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"fmt"
	"strings"
)

// CleanText makes text from a scanner or an import file safe to store and to
// print. Findings are read back into terminals, Markdown and CSV files, so
// a title such as "\x1b]8;;evil\x07click" must not reach them as control
// sequences.
//
//   - C0 and C1 control characters and DEL become U+FFFD, except tab and,
//     when multiline is true, line feeds (CR LF and lone CR become LF).
//   - Bidirectional override and isolate characters (the "Trojan Source"
//     trick) are shown as <U+202E> and so on, so they stay visible as
//     evidence instead of silently reordering what a reader sees.
//
// When multiline is false, line breaks become single spaces.
func CleanText(s string, multiline bool) string {
	if s == "" {
		return s
	}
	clean := true
	for _, r := range s {
		if needsCleaning(r, multiline) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			if multiline {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case r == '\t':
			b.WriteRune(r)
		case isBidiControl(r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			b.WriteRune('\uFFFD')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func needsCleaning(r rune, multiline bool) bool {
	switch {
	case r == '\t':
		return false
	case r == '\n':
		return !multiline
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
		return true
	}
	return isBidiControl(r)
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

// cleanInput applies CleanText to every free-text field of a finding.
func cleanInput(in *Input) {
	in.Title = CleanText(in.Title, false)
	in.Description = CleanText(in.Description, true)
	in.Remediation = CleanText(in.Remediation, true)
	in.BusinessImpact = CleanText(in.BusinessImpact, true)
	in.Location.Snippet = CleanText(in.Location.Snippet, true)
	in.Location.File = CleanText(in.Location.File, false)
	in.RuleID = CleanText(in.RuleID, false)
	in.Kind = CleanText(in.Kind, false)
	in.CWE = CleanText(in.CWE, false)
	in.Source = CleanText(in.Source, false)
	in.EvidenceRef = CleanText(in.EvidenceRef, false)
	in.CVSSVector = CleanText(in.CVSSVector, false)
	if len(in.References) > 0 {
		refs := make([]string, 0, len(in.References))
		for _, r := range in.References {
			if r = strings.TrimSpace(CleanText(r, false)); r != "" {
				refs = append(refs, r)
			}
		}
		in.References = refs
	}
	if a := in.Acceptance; a != nil {
		c := *a
		c.Reason = CleanText(c.Reason, false)
		c.Approver = CleanText(c.Approver, false)
		c.AcceptedBy = CleanText(c.AcceptedBy, false)
		in.Acceptance = &c
	}
}
