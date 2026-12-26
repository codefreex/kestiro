// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// stripComments blanks comments (keeping newlines and string contents) so
// line numbers stay the same and commented-out code is not reported.
func stripComments(lang Lang, src string) string {
	out, _ := stripCommentsMask(lang, src)
	return out
}

// stripCommentsMask also reports which bytes are inside string literals
// (quotes themselves excluded). The mask is nil for languages without
// string tracking.
func stripCommentsMask(lang Lang, src string) (string, []bool) {
	var lineC []string
	blockS, blockE := "", ""
	multiLineQuotes := false
	triple := false
	backtick := false
	singleQuote := true
	switch lang {
	case LangJS:
		lineC, blockS, blockE, backtick = []string{"//"}, "/*", "*/", true
	case LangGo:
		lineC, blockS, blockE, backtick = []string{"//"}, "/*", "*/", true
	case LangJava, LangCSharp, LangC, LangCPP:
		lineC, blockS, blockE = []string{"//"}, "/*", "*/"
	case LangKotlin:
		lineC, blockS, blockE, triple = []string{"//"}, "/*", "*/", true
	case LangRust:
		// A single quote in Rust is a lifetime ('a) unless it closes a
		// character literal ('"', '\n'); those are handled below. Rust
		// strings may span lines.
		lineC, blockS, blockE, singleQuote, multiLineQuotes = []string{"//"}, "/*", "*/", false, true
	case LangPHP:
		lineC, blockS, blockE, multiLineQuotes = []string{"//", "#"}, "/*", "*/", true
	case LangPython:
		lineC, triple = []string{"#"}, true
	case LangRuby:
		lineC, blockS, blockE, multiLineQuotes = []string{"#"}, "\n=begin", "\n=end", true
	case LangHTML, LangLiquid:
		out := src
		if lang == LangHTML || lang == LangLiquid {
			out = blankHTMLComments(src)
		}
		return out, nil
	default:
		return src, nil
	}
	b := []byte(src)
	out := make([]byte, len(b))
	copy(out, b)
	mask := make([]bool, len(b))
	const (
		normal = iota
		inLine
		inBlock
		inStr
		inRaw // raw or verbatim string: no backslash escapes, may span lines
	)
	state := normal
	var quote string
	// rawEnd closes an inRaw string; dblQuote means "" inside it is an
	// escaped quote (C# verbatim strings).
	var rawEnd string
	var dblQuote bool
	blank := func(i, n int) {
		for k := i; k < i+n && k < len(out); k++ {
			if out[k] != '\n' && out[k] != '\r' {
				out[k] = ' '
			}
		}
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch state {
		case normal:
			if blockS != "" && strings.HasPrefix(src[i:], blockS) {
				state = inBlock
				start := i
				if blockS[0] == '\n' {
					start++
				}
				blank(start, len(blockS)-(start-i))
				i += len(blockS) - 1
				continue
			}
			matched := false
			for _, lc := range lineC {
				if strings.HasPrefix(src[i:], lc) {
					// "#{" in Ruby is interpolation only inside strings; a
					// PHP "#[" attribute is harmless to blank.
					state = inLine
					blank(i, len(lc))
					i += len(lc) - 1
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			if end, skip, dbl, ok := rawStringStart(lang, src, i); ok {
				state, rawEnd, dblQuote = inRaw, end, dbl
				i += skip - 1
				continue
			}
			if lang == LangRust && c == '\'' {
				// A character literal is masked like a string; a lifetime
				// is left alone.
				if n := rustCharLen(src, i); n > 0 {
					for k := i + 1; k < i+n-1; k++ {
						mask[k] = true
					}
					i += n - 1
				}
				continue
			}
			if triple && (strings.HasPrefix(src[i:], `"""`) || strings.HasPrefix(src[i:], `'''`)) {
				state, quote = inStr, src[i:i+3]
				i += 2
				continue
			}
			if c == '"' || (singleQuote && c == '\'') || (backtick && c == '`') {
				state, quote = inStr, string(c)
			}
		case inLine:
			if c == '\n' {
				state = normal
				continue
			}
			blank(i, 1)
		case inBlock:
			if strings.HasPrefix(src[i:], blockE) {
				n := len(blockE)
				start := i
				if blockE[0] == '\n' {
					start++
					n--
				}
				blank(start, n)
				i += len(blockE) - 1
				state = normal
				continue
			}
			blank(i, 1)
		case inRaw:
			if dblQuote && strings.HasPrefix(src[i:], `""`) {
				mask[i], mask[i+1] = true, true
				i++
				continue
			}
			if strings.HasPrefix(src[i:], rawEnd) {
				state = normal
				i += len(rawEnd) - 1
				continue
			}
			mask[i] = true
		case inStr:
			if len(quote) == 3 {
				if strings.HasPrefix(src[i:], quote) {
					state = normal
					i += 2
				} else {
					mask[i] = true
					if c == '\\' && i+1 < len(b) {
						i++
						mask[i] = true
					}
				}
				continue
			}
			if c == '\\' && quote != "`" {
				mask[i] = true
				if i+1 < len(b) {
					i++
					mask[i] = true
				}
				continue
			}
			if c == '\n' && quote != "`" && !multiLineQuotes {
				state = normal // unterminated string: recover at end of line
				continue
			}
			if string(c) == quote {
				state = normal
				continue
			}
			mask[i] = true
		}
	}
	return string(out), mask
}

// taintView blanks the inside of string literals, keeping interpolated
// parts (${x}, #{x}, f-string {x}, PHP $x and {$x}), so taint checks do not
// match words that only appear in text.
func taintView(lang Lang, text string, mask []bool) string {
	if mask == nil {
		return text
	}
	b := []byte(text)
	depth := 0
	// C and C++ have no string interpolation: braces in their strings
	// (JSON, format templates) are plain text.
	interp := lang != LangC && lang != LangCPP
	for i := 0; i < len(b); i++ {
		if !mask[i] {
			depth = 0
			continue
		}
		c := b[i]
		switch {
		case c == '\n':
			continue // keep line numbers
		case !interp:
		case c == '{':
			depth++
			continue
		case c == '}' && depth > 0:
			depth--
			continue
		case depth > 0:
			continue
		case lang == LangPHP && c == '$' && i+1 < len(b) && (isIdentStart(b[i+1])):
			for i+1 < len(b) && mask[i+1] && isIdentChar(b[i+1]) {
				i++
			}
			continue
		case lang == LangKotlin && c == '$' && !escapedAt(text, i) && i+1 < len(b) && mask[i+1] && isIdentStart(b[i+1]):
			// Kotlin "$name" template: keep the name, drop the $ so the
			// variable is found like any other use.
			b[i] = ' '
			for i+1 < len(b) && mask[i+1] && isIdentChar(b[i+1]) {
				i++
			}
			continue
		}
		b[i] = ' '
	}
	return string(b)
}

// escapedAt reports whether the byte at i follows an odd number of
// backslashes (in "\\$x" the backslash is escaped and $x is a template).
func escapedAt(s string, i int) bool {
	n := 0
	for k := i - 1; k >= 0 && s[k] == '\\'; k-- {
		n++
	}
	return n%2 == 1
}

// rawStringStart recognises string literals without backslash escapes at
// offset i: C# verbatim (@"..", @$"..; $@" is seen at its @) and raw
// ("""..."""), Rust raw (r"..", r#".."#, br".."), and C++ raw
// (R"delim(..)delim"). It returns the closing text, how many bytes the
// opening takes, and whether "" is an escaped quote inside.
func rawStringStart(lang Lang, src string, i int) (end string, skip int, dbl bool, ok bool) {
	prevIdent := i > 0 && isIdentChar(src[i-1])
	switch lang {
	case LangCSharp:
		switch {
		case strings.HasPrefix(src[i:], `@"`):
			return `"`, 2, true, true
		case strings.HasPrefix(src[i:], `@$"`):
			return `"`, 3, true, true
		case strings.HasPrefix(src[i:], `"""`):
			n := 3
			for i+n < len(src) && src[i+n] == '"' {
				n++
			}
			return strings.Repeat(`"`, n), n, false, true
		}
	case LangRust:
		if prevIdent {
			return "", 0, false, false
		}
		j := i
		if src[j] == 'b' && j+1 < len(src) && src[j+1] == 'r' {
			j++
		}
		if src[j] != 'r' {
			return "", 0, false, false
		}
		k := j + 1
		for k < len(src) && src[k] == '#' {
			k++
		}
		if k < len(src) && src[k] == '"' {
			return `"` + src[j+1:k], k - i + 1, false, true
		}
	case LangCPP:
		if src[i] != 'R' || i+1 >= len(src) || src[i+1] != '"' {
			return "", 0, false, false
		}
		// Allowed encoding prefixes before R: u8, u, U, L.
		if prevIdent {
			s := i - 1
			for s > 0 && isIdentChar(src[s-1]) {
				s--
			}
			switch src[s:i] {
			case "u8", "u", "U", "L":
			default:
				return "", 0, false, false
			}
		}
		rest := src[i+2:]
		open := strings.IndexByte(rest[:min(len(rest), 17)], '(')
		if open < 0 {
			return "", 0, false, false
		}
		delim := rest[:open]
		if strings.ContainsAny(delim, " )\\\t\n\"") {
			return "", 0, false, false
		}
		return ")" + delim + `"`, 2 + open + 1, false, true
	}
	return "", 0, false, false
}

// rustCharLen returns the length of the Rust character literal starting
// at the quote at i ('a', '"', '\n', '\u{1F600}'), or 0 for a lifetime.
func rustCharLen(src string, i int) int {
	if i+2 >= len(src) {
		return 0
	}
	if src[i+1] == '\\' {
		for k := i + 3; k < len(src) && k <= i+12; k++ {
			switch src[k] {
			case '\'':
				return k - i + 1
			case '\n':
				return 0
			}
		}
		return 0
	}
	_, size := utf8.DecodeRuneInString(src[i+1:])
	if src[i+1] != '\n' && i+1+size < len(src) && src[i+1+size] == '\'' {
		return size + 2
	}
	return 0
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentChar(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// blankHTMLComments removes <!-- --> comments, keeping newlines.
func blankHTMLComments(src string) string {
	b := []byte(src)
	for {
		i := strings.Index(string(b), "<!--")
		if i < 0 {
			break
		}
		j := strings.Index(string(b[i:]), "-->")
		end := len(b)
		if j >= 0 {
			end = i + j + 3
		}
		for k := i; k < end; k++ {
			if b[k] != '\n' {
				b[k] = ' '
			}
		}
	}
	return string(b)
}

// asciiLower lower-cases ASCII letters only, so the result has exactly the
// same byte offsets as s. strings.ToLower can change the length of text
// holding some non-ASCII letters (for example the Kelvin sign), which would
// break offset arithmetic shared between the two forms.
func asciiLower(s string) string {
	i := 0
	for i < len(s) && (s[i] < 'A' || s[i] > 'Z') {
		i++
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// entropy is the Shannon entropy in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / n
		h -= p * math.Log2(p)
	}
	return h
}

// lineIndex maps byte offsets to 1-based line numbers.
type lineIndex []int

func newLineIndex(s string) lineIndex {
	idx := lineIndex{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

func (li lineIndex) line(off int) int {
	return sort.Search(len(li), func(i int) bool { return li[i] > off })
}

// lineText returns line n (1-based) of s.
func lineText(s string, li lineIndex, n int) string {
	if n < 1 || n > len(li) {
		return ""
	}
	start := li[n-1]
	end := len(s)
	if n < len(li) {
		end = li[n] - 1
	}
	return strings.TrimRight(s[start:end], "\r")
}

// placeholderWords mark example values that are not real secrets.
var placeholderWords = []string{
	"example", "xxxx", "your_", "your-", "yourkey", "<your", "changeme", "change_me", "dummy", "placeholder",
	"sample", "fake", "redacted", "insert", "replace", "todo", "fixme", "notreal", "not_real", "secret_here",
	"key_here", "token_here", "test123", "password123", "${", "{{", "%(", "process.env", "os.environ", "getenv",
	"env(", "env[", "*****", "....", "<", "abcdef", "123456", "000000",
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, w := range placeholderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	// One repeated character, e.g. "aaaaaaaaaaaa".
	if len(v) > 0 && strings.Count(v, v[:1]) == len(v) {
		return true
	}
	return false
}
