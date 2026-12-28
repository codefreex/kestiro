// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// text is what Find looks through.
type text struct {
	s string
	// lower is s in lower case, to look for words. Its offsets can differ
	// from those of s.
	lower string
	// ascii is s with only A to Z in lower case, so its offsets are those of s.
	ascii string
	// odd is true when s holds a letter outside ASCII that a pattern takes for
	// a k or an s: the Kelvin sign and the long s.
	odd bool
}

func newText(s string) *text {
	t := &text{s: s, lower: strings.ToLower(s), odd: strings.Contains(s, "\u212a") || strings.Contains(s, "\u017f")}
	t.ascii = t.lower
	if strings.IndexFunc(s, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		b := []byte(s)
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				b[i] = c + 'a' - 'A'
			}
		}
		t.ascii = string(b)
	}
	return t
}

// search is a pattern and where in a text it can match. Running a pattern over
// a whole text is slow, and most of a text is of no interest to it. all finds
// exactly what re.FindAllStringSubmatchIndex finds in the whole text.
type search struct {
	re *regexp.Regexp

	// pieces is set for a pattern that is looked for between the bytes it never
	// holds, in pieces with enough digits and with the word.
	pieces *Pieces
	digits int
	word   string

	// starts are the words, by their first letter and in lower case, that a
	// match begins with.
	starts *[26][]string
	// first is the pattern at the start of a text, later one byte after it.
	first, later *regexp.Regexp
}

// anywhere is a pattern that begins with fixed characters. For these the
// regexp package itself skips to where they stand.
func anywhere(pattern string) *search { return &search{re: regexp.MustCompile(pattern)} }

// within is a pattern whose matches only hold some characters, have at least so
// many digits, and hold a word (any when empty).
func within(pattern string, digits int, word string) *search {
	re := regexp.MustCompile(pattern)
	return &search{re: re, pieces: NewPieces(re), digits: digits, word: word}
}

// starting is a pattern whose matches begin with one of these words.
func starting(pattern string, words ...string) *search {
	p := &search{
		re:     regexp.MustCompile(pattern),
		starts: new([26][]string),
		first:  regexp.MustCompile(`^(?:` + pattern + `)`),
		later:  regexp.MustCompile(`^(?s:.)(?:` + pattern + `)`),
	}
	for _, w := range words {
		p.starts[w[0]-'a'] = append(p.starts[w[0]-'a'], w)
	}
	return p
}

func (p *search) all(t *text) [][]int {
	switch {
	case p.pieces != nil:
		return p.pieces.FindAll(t.s, p.digits, p.word)
	case p.starts != nil && !t.odd:
		return p.words(t)
	}
	return p.re.FindAllStringSubmatchIndex(t.s, -1)
}

// words tries the pattern at every word that it can begin with.
func (p *search) words(t *text) [][]int {
	var out [][]int
	for i := 0; i < len(t.s); {
		if !p.beginsAt(t, i) {
			i++
			continue
		}
		var loc []int
		if i == 0 {
			loc = p.first.FindStringSubmatchIndex(t.s)
		} else if loc = p.later.FindStringSubmatchIndex(t.s[i-1:]); loc != nil {
			loc = moved(loc, i-1)
			loc[0] = i
		}
		if loc == nil {
			i++
			continue
		}
		out = append(out, loc)
		i = loc[1]
	}
	return out
}

func (p *search) beginsAt(t *text, i int) bool {
	c := t.ascii[i]
	if c < 'a' || c > 'z' {
		return false
	}
	for _, w := range p.starts[c-'a'] {
		if strings.HasPrefix(t.ascii[i:], w) {
			return true
		}
	}
	return false
}
