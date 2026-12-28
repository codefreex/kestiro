// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// Most files hold a needle of some pattern ("token", "secret", "api") and a
// match only next to a few of them. So the regular expression runs on the
// text around each needle, not on the whole file. How far a match can reach
// follows from the pattern itself.

// span is how much text a part of a pattern can cover.
type span struct {
	bytes int
	// lines is how many line ends it can cover.
	lines int
	// open means no limit inside a line ([^\n]*).
	open bool
	// any means no limit at all.
	any bool
}

func (a span) plus(b span) span {
	return span{a.bytes + b.bytes, a.lines + b.lines, a.open || b.open, a.any || b.any || a.bytes+b.bytes > 1<<16}
}

func (a span) or(b span) span {
	return span{max(a.bytes, b.bytes), max(a.lines, b.lines), a.open || b.open, a.any || b.any}
}

// again is the span of one or more repeats without a limit.
func (a span) again(sub *syntax.Regexp) span {
	switch {
	case a.lines == 0:
		return span{bytes: a.bytes, open: true, any: a.any}
	case onlySpace(sub): // \s*
		return span{bytes: 256, lines: 8}
	}
	return span{any: true}
}

func onlySpace(p *syntax.Regexp) bool {
	if p.Op != syntax.OpCharClass {
		return false
	}
	for i := 0; i+1 < len(p.Rune); i += 2 {
		if p.Rune[i+1]-p.Rune[i] > 8 || !unicode.IsSpace(p.Rune[i]) || !unicode.IsSpace(p.Rune[i+1]) {
			return false
		}
	}
	return true
}

func spanOf(p *syntax.Regexp) span {
	switch p.Op {
	case syntax.OpLiteral:
		s := span{bytes: 4 * len(p.Rune)}
		for _, r := range p.Rune {
			if r == '\n' {
				s.lines++
			}
		}
		return s
	case syntax.OpCharClass:
		s := span{bytes: 4}
		for i := 0; i+1 < len(p.Rune); i += 2 {
			if p.Rune[i] <= '\n' && p.Rune[i+1] >= '\n' {
				s.lines = 1
			}
		}
		return s
	case syntax.OpAnyCharNotNL:
		return span{bytes: 4}
	case syntax.OpAnyChar:
		return span{bytes: 4, lines: 1}
	case syntax.OpCapture, syntax.OpQuest:
		return spanOf(p.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		return spanOf(p.Sub[0]).again(p.Sub[0])
	case syntax.OpRepeat:
		one := spanOf(p.Sub[0])
		if p.Max < 0 {
			return one.again(p.Sub[0])
		}
		s := span{open: one.open, any: one.any}
		for range p.Max {
			s = s.plus(one)
		}
		return s
	case syntax.OpConcat:
		var s span
		for _, x := range p.Sub {
			s = s.plus(spanOf(x))
		}
		return s
	case syntax.OpAlternate:
		var s span
		for _, x := range p.Sub {
			s = s.or(spanOf(x))
		}
		return s
	}
	return span{}
}

// reach is how far a match can go before and after its needle. It follows
// the choices of requiredLiterals.
func reach(p *syntax.Regexp) (before, after span) {
	switch p.Op {
	case syntax.OpCapture:
		return reach(p.Sub[0])
	case syntax.OpPlus, syntax.OpRepeat:
		b, a := reach(p.Sub[0])
		more := spanOf(p)
		return b.plus(more), a.plus(more)
	case syntax.OpConcat:
		best, at := 0, -1
		for i, s := range p.Sub {
			lits, _ := requiredLiterals(s)
			if len(lits) == 0 {
				continue
			}
			short := len(lits[0])
			for _, l := range lits {
				short = min(short, len(l))
			}
			if short > best {
				best, at = short, i
			}
		}
		if at < 0 {
			return span{any: true}, span{any: true}
		}
		before, after = reach(p.Sub[at])
		for i, s := range p.Sub {
			if i < at {
				before = before.plus(spanOf(s))
			} else if i > at {
				after = after.plus(spanOf(s))
			}
		}
		return before, after
	case syntax.OpAlternate:
		for _, s := range p.Sub {
			b, a := reach(s)
			before, after = before.or(b), after.or(a)
		}
		return before, after
	}
	return span{}, span{}
}

// back is the first position a match can start at when its needle is at i.
func (t *textIndex) back(s span, i int) int {
	i = max(0, i-s.bytes-2)
	if s.open && i > 0 {
		ends := t.lineEnds()
		k := sort.SearchInts(ends, i) - 1 - s.lines
		if k < 0 {
			return 0
		}
		i = ends[k]
	}
	return i
}

func (t *textIndex) ahead(s span, i int) int {
	i = min(len(t.text), i+s.bytes+2)
	if s.open && i < len(t.text) {
		ends := t.lineEnds()
		k := sort.SearchInts(ends, i) + s.lines
		if k >= len(ends) {
			return len(t.text)
		}
		i = ends[k] + 1
	}
	return i
}

// find is re.FindAllStringSubmatchIndex on the text around the needles of
// pf, which is what re was made into.
func (t *textIndex) find(re *regexp.Regexp, pf *prefilter) [][]int {
	all := func() [][]int { return re.FindAllStringSubmatchIndex(t.text, -1) }
	if pf != nil && pf.pieces != nil {
		pieces := pf.pieces
		all = func() [][]int { return pieces.FindAll(t.text, 0, "") }
	}
	if pf != nil && pf.near != nil {
		pf = pf.near
	}
	if pf == nil || len(pf.needles) == 0 || pf.before.any || pf.after.any || len(t.text) < 2048 {
		return all()
	}
	hay := t.text
	if pf.fold {
		hay = t.lowered()
	}
	type window struct{ from, to int }
	var ws []window
	for _, n := range pf.needles {
		for at := 0; ; {
			i := strings.Index(hay[at:], n)
			if i < 0 {
				break
			}
			at += i
			w := window{t.back(pf.before, at), t.ahead(pf.after, at+len(n))}
			at += len(n)
			if k := len(ws) - 1; k >= 0 && w.from <= ws[k].to && w.from >= ws[k].from {
				ws[k].to = max(ws[k].to, w.to)
				continue
			}
			ws = append(ws, w)
			if len(ws) > 4000 {
				return all()
			}
		}
	}
	slices.SortFunc(ws, func(a, b window) int { return a.from - b.from })
	var out [][]int
	for i := 0; i < len(ws); {
		w := ws[i]
		for i++; i < len(ws) && ws[i].from <= w.to; i++ {
			w.to = max(w.to, ws[i].to)
		}
		for _, loc := range re.FindAllStringSubmatchIndex(t.text[w.from:w.to], -1) {
			if loc[0] == 0 && w.from > 0 || loc[1] == w.to-w.from && w.to < len(t.text) {
				// It touches the edge, so what lies behind could matter.
				return all()
			}
			for k := range loc {
				if loc[k] >= 0 {
					loc[k] += w.from
				}
			}
			out = append(out, loc)
		}
	}
	return out
}

// perFile runs one check on many files at the same time and keeps the order
// of the results.
func perFile[T any](files []T, check func(T) []Hit) []Hit {
	out := make([][]Hit, len(files))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(len(files), max(1, min(8, runtime.GOMAXPROCS(0)))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				out[i] = check(files[i])
			}
		}()
	}
	for i := range files {
		next <- i
	}
	close(next)
	wg.Wait()
	return slices.Concat(out...)
}
