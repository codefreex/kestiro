// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// A person can go on working in a file the agent changed. Taking the agent's
// lines out must not take the person's lines with them, so both sets of
// changes are combined, as version control does it. When they touch the same
// lines, nothing is guessed: that is a conflict for a person.

// maxMerge is the largest file that is combined, and maxMergeEdits how many
// lines may differ.
const (
	maxMerge      = 2 << 20
	maxMergeEdits = 4000
)

// Merge combines the content from before the agent with what somebody changed
// after it.
func (f *Folder) Merge(ctx context.Context, _, _, field string, agent, current, original any) (any, bool) {
	if field != "content" {
		return nil, false
	}
	read := func(v any) (string, bool) {
		id, _ := v.(string)
		r, err := f.l.openCopy(id)
		if err != nil {
			return "", false
		}
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, maxMerge+1))
		if err != nil || len(b) > maxMerge || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
			return "", false
		}
		return string(b), true
	}
	base, ok1 := read(agent)
	mine, ok2 := read(current)
	theirs, ok3 := read(original)
	if !ok1 || !ok2 || !ok3 {
		return nil, false
	}
	out, ok := merge3(base, mine, theirs)
	if !ok {
		return nil, false
	}
	content, _, err := f.l.keepCopy(ctx, strings.NewReader(out))
	if err != nil {
		return nil, false
	}
	return content, true
}

type hunk struct {
	from, to int // lines of the base that are replaced
	lines    []string
}

// merge3 applies the changes base -> a and base -> b together.
func merge3(base, a, b string) (string, bool) {
	x := strings.SplitAfter(base, "\n")
	ha, ok1 := hunks(x, strings.SplitAfter(a, "\n"))
	hb, ok2 := hunks(x, strings.SplitAfter(b, "\n"))
	if !ok1 || !ok2 {
		return "", false
	}
	var out strings.Builder
	at := 0
	put := func(h hunk) {
		for _, l := range x[at:h.from] {
			out.WriteString(l)
		}
		for _, l := range h.lines {
			out.WriteString(l)
		}
		at = h.to
	}
	for len(ha) > 0 || len(hb) > 0 {
		switch {
		case len(hb) == 0:
			put(ha[0])
			ha = ha[1:]
		case len(ha) == 0:
			put(hb[0])
			hb = hb[1:]
		case ha[0].from == hb[0].from && ha[0].to == hb[0].to && slices.Equal(ha[0].lines, hb[0].lines):
			put(ha[0]) // the same change on both sides
			ha, hb = ha[1:], hb[1:]
		case ha[0].to < hb[0].from:
			put(ha[0])
			ha = ha[1:]
		case hb[0].to < ha[0].from:
			put(hb[0])
			hb = hb[1:]
		default: // the same lines, or lines next to each other
			return "", false
		}
	}
	for _, l := range x[at:] {
		out.WriteString(l)
	}
	return out.String(), true
}

// hunks are the changes that lead from x to y (Myers' algorithm).
func hunks(x, y []string) ([]hunk, bool) {
	pre := 0
	for pre < len(x) && pre < len(y) && x[pre] == y[pre] {
		pre++
	}
	end := 0
	for end < len(x)-pre && end < len(y)-pre && x[len(x)-1-end] == y[len(y)-1-end] {
		end++
	}
	a, b := x[pre:len(x)-end], y[pre:len(y)-end]
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil, true
	}
	limit := min(n+m, maxMergeEdits)
	v := make([]int, 2*limit+3)
	off := limit + 1
	var trace [][]int
	found := -1
	for d := 0; d <= limit && found < 0; d++ {
		trace = append(trace, slices.Clone(v[off-d-1:off+d+2]))
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || k != d && v[off+k-1] < v[off+k+1] {
				i = v[off+k+1]
			} else {
				i = v[off+k-1] + 1
			}
			for i < n && i-k < m && a[i] == b[i-k] {
				i++
			}
			v[off+k] = i
			if i >= n && i-k >= m {
				found = d
				break
			}
		}
	}
	if found < 0 {
		return nil, false
	}
	type edit struct{ i, j, di, dj int }
	var edits []edit
	i, j := n, m
	for d := found; d > 0; d-- {
		t := trace[d] // the state before step d, from diagonal -d-1
		get := func(k int) int { return t[k+d+1] }
		k := i - j
		pk := k - 1
		if k == -d || k != d && get(k-1) < get(k+1) {
			pk = k + 1
		}
		pi := get(pk)
		pj := pi - pk
		if pk == k+1 {
			edits = append(edits, edit{pi, pj, 0, 1})
		} else {
			edits = append(edits, edit{pi, pj, 1, 0})
		}
		i, j = pi, pj
	}
	slices.Reverse(edits)
	var out []hunk
	for _, e := range edits {
		from, to := pre+e.i, pre+e.i+e.di
		if len(out) == 0 || out[len(out)-1].to < from {
			out = append(out, hunk{from: from, to: from})
		}
		h := &out[len(out)-1]
		h.to = to
		if e.dj == 1 {
			h.lines = append(h.lines, b[e.j])
		}
	}
	return out, true
}
