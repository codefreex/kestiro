// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pieces runs a pattern only on the parts of a text that it can match in. No
// match goes over a byte that the pattern never holds, so the text is cut at
// those bytes and pieces that are too short are left out. It finds exactly what
// the pattern finds in the whole text. A match must hold at least one byte.
type Pieces struct {
	re    *regexp.Regexp
	holds [256]bool
	least int
}

// NewPieces prepares a pattern.
func NewPieces(re *regexp.Regexp) *Pieces {
	p := &Pieces{re: re}
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil { // never, because it is the pattern of a Regexp
		for i := range p.holds {
			p.holds[i] = true
		}
		return p
	}
	p.least = p.read(tree)
	return p
}

// Holds reports whether a match can hold the byte c.
func (p *Pieces) Holds(c byte) bool { return p.holds[c] }

// read notes the bytes that a match can hold and returns the least number of
// bytes in it.
func (p *Pieces) read(tree *syntax.Regexp) int {
	switch tree.Op {
	case syntax.OpLiteral:
		for _, r := range tree.Rune {
			p.add(r, r)
			for f := unicode.SimpleFold(r); tree.Flags&syntax.FoldCase != 0 && f != r; f = unicode.SimpleFold(f) {
				p.add(f, f)
			}
		}
		return len(tree.Rune)
	case syntax.OpCharClass:
		for i := 0; i+1 < len(tree.Rune); i += 2 {
			p.add(tree.Rune[i], tree.Rune[i+1])
		}
		return 1
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		p.add(0, '\n'-1)
		p.add('\n'+1, unicode.MaxRune)
		if tree.Op == syntax.OpAnyChar {
			p.add('\n', '\n')
		}
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return p.read(tree.Sub[0])
	case syntax.OpStar, syntax.OpQuest:
		p.read(tree.Sub[0])
	case syntax.OpRepeat:
		return tree.Min * p.read(tree.Sub[0])
	case syntax.OpConcat:
		sum := 0
		for _, s := range tree.Sub {
			sum += p.read(s)
		}
		return sum
	case syntax.OpAlternate:
		least := p.read(tree.Sub[0])
		for _, s := range tree.Sub[1:] {
			least = min(least, p.read(s))
		}
		return least
	}
	return 0
}

func (p *Pieces) add(from, to rune) {
	for r := from; r <= min(to, utf8.RuneSelf-1); r++ {
		p.holds[r] = true
	}
	if to >= utf8.RuneSelf {
		for c := utf8.RuneSelf; c < len(p.holds); c++ {
			p.holds[c] = true
		}
	}
}

// FindAll is FindAllStringSubmatchIndex of the pattern, for a pattern whose
// matches all have at least so many digits and hold word.
func (p *Pieces) FindAll(s string, digits int, word string) [][]int {
	var out [][]int
	for i := 0; i < len(s); i++ {
		from, n := i, 0
		for i < len(s) && p.holds[s[i]] {
			if isDigit(s[i]) {
				n++
			}
			i++
		}
		if i-from < p.least || i == from || n < digits || !strings.Contains(s[from:i], word) {
			continue
		}
		// \b looks at the byte before and the byte after.
		from = max(0, from-1)
		for _, loc := range p.re.FindAllStringSubmatchIndex(s[from:min(i+1, len(s))], -1) {
			out = append(out, moved(loc, from))
		}
	}
	return out
}

// moved adds by to the offsets of a match.
func moved(loc []int, by int) []int {
	for k := range loc {
		if loc[k] >= 0 {
			loc[k] += by
		}
	}
	return loc
}
