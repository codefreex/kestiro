// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
)

// prefilter is the literal text a pattern needs. A file that contains none
// of the needles cannot match, so the (slower) regular expression is skipped.
type prefilter struct {
	needles []string // any one must be present
	fold    bool     // compare in lower case
	// run is the least length of the unbroken text a match needs: a file
	// without such a run cannot match either.
	run int
	// before and after say how far a match reaches around the needle.
	before, after span
	lowered       []string // the needles in lower case
	// near is used instead for finding where to look.
	near *prefilter
	// pieces finds where to look when no needle says it, for a pattern that
	// holds no space.
	pieces *redact.Pieces
}

// newPrefilter derives needles from a pattern. It returns nil when the
// pattern has no required literal of at least three characters.
func newPrefilter(re *regexp.Regexp) *prefilter {
	p, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return nil
	}
	p = p.Simplify()
	lits, fold := requiredLiterals(p)
	if len(lits) == 0 {
		return nil
	}
	pf := &prefilter{fold: fold}
	pf.before, pf.after = reach(p)
	for _, l := range lits {
		if fold {
			l = asciiLower(l)
		}
		pf.needles = append(pf.needles, l)
	}
	return pf.ready()
}

// ready returns pf with everything filled in that a check needs.
func (pf *prefilter) ready() *prefilter {
	c := *pf
	c.lowered = make([]string, len(c.needles))
	for i, n := range c.needles {
		c.lowered[i] = asciiLower(n)
	}
	return &c
}

// requiredLiterals returns literals of which at least one occurs in every
// match. fold is true when any of them is case-insensitive.
func requiredLiterals(p *syntax.Regexp) ([]string, bool) {
	switch p.Op {
	case syntax.OpLiteral:
		if len(p.Rune) >= 3 {
			return []string{string(p.Rune)}, p.Flags&syntax.FoldCase != 0
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(p.Sub[0])
	case syntax.OpRepeat:
		if p.Min >= 1 {
			return requiredLiterals(p.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		bestFold := false
		bestLen := 0
		for _, s := range p.Sub {
			lits, fold := requiredLiterals(s)
			if len(lits) == 0 {
				continue
			}
			// Prefer the set whose shortest needle is longest.
			short := len(lits[0])
			for _, l := range lits {
				short = min(short, len(l))
			}
			if short > bestLen {
				best, bestFold, bestLen = lits, fold, short
			}
		}
		return best, bestFold
	case syntax.OpAlternate:
		var all []string
		anyFold := false
		for _, s := range p.Sub {
			lits, fold := requiredLiterals(s)
			if len(lits) == 0 {
				return nil, false // a branch without a literal: no filter
			}
			all = append(all, lits...)
			anyFold = anyFold || fold
		}
		return all, anyFold
	}
	return nil, false
}

// textIndex holds a file in both cases for prefilter checks. lower is
// ASCII-lower-cased so its byte offsets match text.
type textIndex struct {
	text  string
	lower string
	// longest is the longest unbroken run in the text, counted once.
	longest int
	counted bool
	// three marks which groups of three letters occur in lower, so most
	// needles are ruled out without a search.
	three *[1 << 10]uint64
	// ends are the offsets of the line ends, counted once.
	ends []int
}

// lineEnds are the offsets of all line ends in the text.
func (t *textIndex) lineEnds() []int {
	if t.ends == nil {
		t.ends = make([]int, 0, 1+strings.Count(t.text, "\n"))
		for i := 0; i < len(t.text); i++ {
			if t.text[i] == '\n' {
				t.ends = append(t.ends, i)
			}
		}
	}
	return t.ends
}

func threeAt(s string, i int) uint16 {
	return uint16(uint32(s[i])*7919 ^ uint32(s[i+1])*263 ^ uint32(s[i+2]))
}

// has reports whether needle, in lower case, may be in the text.
func (t *textIndex) has(needle string) bool {
	if t.three == nil {
		t.three = new([1 << 10]uint64)
		s := t.lowered()
		for i := 0; i+3 <= len(s); i++ {
			h := threeAt(s, i)
			t.three[h>>6] |= 1 << (h & 63)
		}
	}
	for i := 0; i+3 <= len(needle); i++ {
		if h := threeAt(needle, i); t.three[h>>6]&(1<<(h&63)) == 0 {
			return false
		}
	}
	return true
}

// longestRun is the length of the longest run without white space, quotes
// and brackets.
func (t *textIndex) longestRun() int {
	if !t.counted {
		t.counted = true
		run := 0
		for i := 0; i < len(t.text); i++ {
			switch t.text[i] {
			case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', '(', ')', '[', ']', '{', '}', ',', ';':
				run = 0
				continue
			}
			run++
			t.longest = max(t.longest, run)
		}
	}
	return t.longest
}

func newTextIndex(s string) *textIndex { return &textIndex{text: s} }

func (t *textIndex) lowered() string {
	if t.lower == "" && t.text != "" {
		t.lower = asciiLower(t.text)
	}
	return t.lower
}

// may reports whether the pattern could match the text.
func (t *textIndex) may(pf *prefilter) bool {
	if pf == nil {
		return true
	}
	if pf.run > 0 && t.longestRun() < pf.run {
		return false
	}
	if len(pf.needles) == 0 {
		return true
	}
	hay := t.text
	if pf.fold {
		hay = t.lowered()
	}
	if len(pf.lowered) != len(pf.needles) { // made by hand
		pf = pf.ready()
	}
	for i, n := range pf.needles {
		if t.has(pf.lowered[i]) && strings.Contains(hay, n) {
			return true
		}
	}
	return false
}
