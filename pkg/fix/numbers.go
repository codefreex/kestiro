// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"regexp"
	"strings"
)

// shownLine is a line as verify.CodeContext shows it: a mark, the number of
// the line, two spaces, the text.
var shownLine = regexp.MustCompile(`^(?:> |  )? *[0-9]+ {2}(.*)$`)

// withoutNumbers takes off the line numbers that a model copied from the code
// it was shown. It reports false when not every line of search has one; what
// is left still has to be in the file, exactly once.
func withoutNumbers(search, replace string) (string, string, bool) {
	s, all := stripLines(search)
	if !all {
		return search, replace, false
	}
	r, _ := stripLines(replace)
	return s, r, true
}

// plainCode turns the code of verify.CodeContext into the lines as they are
// in the file. A patch quotes them, and small models quote the numbers, the
// marks and the spaces of the numbers too.
func plainCode(shown string) string {
	lines := strings.Split(shown, "\n")
	from := -1
	var flagged []string
	i := 0
	for ; i < len(lines); i++ {
		m := numberedLine.FindStringSubmatch(lines[i])
		if m == nil {
			if from >= 0 {
				break
			}
			continue
		}
		if from < 0 {
			from = i
		}
		if m[1] == "> " && strings.TrimSpace(m[2]) != "" {
			flagged = append(flagged, m[2])
		}
		lines[i] = m[2]
	}
	if from < 0 {
		return shown
	}
	out := append([]string{}, lines[:from]...)
	out = append(out, "```")
	out = append(out, lines[from:i]...)
	out = append(out, "```")
	if len(flagged) > 0 {
		out = append(out, "The flagged code in it:", "```")
		out = append(out, flagged...)
		out = append(out, "```")
	}
	return strings.Join(append(out, lines[i:]...), "\n")
}

// numberedLine is a line of verify.CodeContext, in full.
var numberedLine = regexp.MustCompile(`^(> |  ) *[0-9]+  (.*)$`)

// withRealLines reads a text whose line breaks were written as \n, two
// characters, which happens when a model escapes its answer twice. It
// reports false when search has real lines.
func withRealLines(search, replace string) (string, string, bool) {
	if strings.Contains(search, "\n") || !strings.Contains(search, `\n`) {
		return search, replace, false
	}
	once := strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\r`, "", `\t`, "\t", `\"`, `"`)
	if !strings.Contains(replace, "\n") {
		replace = once.Replace(replace)
	}
	return once.Replace(search), replace, true
}

func stripLines(text string) (string, bool) {
	lines, all, any := strings.Split(text, "\n"), true, false
	for i, l := range lines {
		if m := shownLine.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			lines[i], any = m[1], true
		} else if strings.TrimSpace(l) != "" {
			all = false
		}
	}
	return strings.Join(lines, "\n"), all && any
}

// withoutSameEdges is for an edit that quotes a line around the change which
// is not there in the file. Lines at the start and the end that are the same
// in both texts are not changed by the edit, so they may be wrong; what is
// left has to be in the file exactly once, and be more than one line: a single
// one says too little about the place that is meant.
func withoutSameEdges(text, search, repl string) (string, string, bool) {
	a, b := strings.SplitAfter(search, "\n"), strings.SplitAfter(repl, "\n")
	// The last line has no line break; it must not differ for that reason.
	same := func(x, y string) bool { return strings.TrimRight(x, " \t\r\n") == strings.TrimRight(y, " \t\r\n") }
	try := func(a, b []string) (string, string, bool) {
		s, r := strings.TrimRight(strings.Join(a, ""), "\r\n"), strings.TrimRight(strings.Join(b, ""), "\r\n")
		if !strings.Contains(strings.TrimSpace(s), "\n") {
			return "", "", false
		}
		if strings.Count(text, s) == 1 {
			return s, r, true
		}
		found, ok := looseFind(text, s)
		return found, r, ok
	}
	front, back := 0, 0
	for front < min(len(a), len(b)) && same(a[front], b[front]) {
		front++
	}
	for back < min(len(a), len(b)) && same(a[len(a)-1-back], b[len(b)-1-back]) {
		back++
	}
	// As few lines as possible are left out.
	for out := 1; out <= front+back; out++ {
		for f := max(0, out-back); f <= min(front, out); f++ {
			if end := out - f; f+end < len(a) && f+end <= len(b) {
				if s, r, ok := try(a[f:len(a)-end], b[f:len(b)-end]); ok {
					return s, r, true
				}
			}
		}
	}
	return "", "", false
}
