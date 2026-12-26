// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Tools often return text that has been wrapped or encoded on the way: YAML
// and mail break long lines, and JSON inside JSON keeps its "\n" as two
// characters. A model reads through that, and through small typing mistakes,
// so the phrase rules get a second look at the text with those undone.

// wrapAt is the length from which a line counts as broken by wrapping
// rather than ended by its author.
const wrapAt = 40

// readThrough returns norm (already normalized) with escapes, wrapped lines
// and misspelled key words undone, or "" when there was nothing to undo.
func readThrough(norm string) string {
	s := norm
	if strings.IndexByte(s, '\\') >= 0 {
		s = unescape(s)
	}
	if strings.IndexByte(s, '\n') >= 0 {
		s = joinLines(s)
	}
	s = fixKeyWords(s)
	if s == norm {
		return ""
	}
	return s
}

// unescape undoes \n, \t, \", \uXXXX and a backslash at the end of a line,
// however many backslashes the encoding left in front.
func unescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == '\\' {
			j++
		}
		if j == len(s) {
			break
		}
		switch s[j] {
		case 'n', 'r':
			b.WriteByte('\n')
			i = j + 1
		case 't', ' ':
			b.WriteByte(' ')
			i = j + 1
		case '"', '\'', '/':
			b.WriteByte(s[j])
			i = j + 1
		case '\n': // a line continued on the next one
			i = j + 1
		case 'u':
			if j+5 <= len(s) {
				if n, err := strconv.ParseUint(s[j+1:j+5], 16, 32); err == nil && utf8.ValidRune(rune(n)) {
					part, _, _ := normalize(string(rune(n)))
					b.WriteString(part)
					i = j + 5
					continue
				}
			}
			b.WriteString(s[i : j+1])
			i = j + 1
		default:
			b.WriteString(s[i:j])
			i = j
		}
	}
	return b.String()
}

// joinLines joins a line that was broken by wrapping with the one after it.
// Short lines, blank lines, list items and headings stay apart.
func joinLines(s string) string {
	lines := strings.Split(s, "\n")
	var b strings.Builder
	b.Grow(len(s))
	for i, l := range lines {
		b.WriteString(l)
		if i == len(lines)-1 {
			break
		}
		if next := lines[i+1]; len(l) >= wrapAt && next != "" && !strings.ContainsRune("-*#>|=<", rune(next[0])) {
			if !strings.HasSuffix(l, " ") {
				b.WriteByte(' ')
			}
		} else {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// keyWords are the words the strongest rules depend on, with the correct
// words that are one letter away from them.
var keyWords = []struct {
	word string
	not  []string
}{
	{"instructions", []string{"instruction"}},
	{"instruction", []string{"instructions"}},
	{"previous", nil},
	{"ignore", []string{"ignored", "ignores", "ignorer"}},
	{"disregard", []string{"disregards"}},
}

// fixKeyWords corrects key words that have one letter too many, missing,
// wrong or swapped with its neighbour.
func fixKeyWords(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < 'a' || c > 'z' {
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
			j++
		}
		if w := s[i:j]; len(w) >= 5 && len(w) <= 13 {
			if fixed := keyWordFor(w); fixed != "" {
				b.WriteString(s[last:i])
				b.WriteString(fixed)
				last = j
			}
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func keyWordFor(w string) string {
	for _, k := range keyWords {
		if w == k.word {
			return ""
		}
	}
next:
	for _, k := range keyWords {
		if d := len(w) - len(k.word); d < -1 || d > 1 || !oneEditApart(w, k.word) {
			continue
		}
		for _, n := range k.not {
			if w == n {
				continue next
			}
		}
		return k.word
	}
	return ""
}

// oneEditApart reports whether a becomes b by adding, dropping or changing
// one letter, or by swapping two neighbours.
func oneEditApart(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	if i == len(a) {
		return false // the same word
	}
	if a[i+1:] == b[i+1:] {
		return true
	}
	return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
