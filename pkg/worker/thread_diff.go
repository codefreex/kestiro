// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	diffContext = 3
	// maxDiffSteps bounds the search for the smallest difference. Two texts
	// that differ more than this get one block that replaces everything
	// between their common start and end.
	maxDiffSteps = 1000
	noBlob       = "0000000000000000000000000000000000000000"
)

// block is a run of lines a[a0:a1] that became b[b0:b1].
type block struct{ a0, a1, b0, b1 int }

// blobID is git's name for a file content.
func blobID(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func gitMode(executable bool) string {
	if executable {
		return "100755"
	}
	return "100644"
}

func diffHead(path string) string { return "diff --git a/" + path + " b/" + path }

// fileDiff writes the part of a git patch for one file, and counts the added
// and removed lines. before is nil for a new file, after for a deleted one.
func fileDiff(path string, before, after []byte, executable bool) (diff string, added, removed int) {
	var b strings.Builder
	mode := gitMode(executable)
	oldName, newName, oldID, newID := "a/"+path, "b/"+path, noBlob, noBlob
	if strings.Contains(path, " ") {
		// Git ends a name with a space in it with a tab.
		oldName, newName = oldName+"\t", newName+"\t"
	}
	if before != nil {
		oldID = blobID(before)
	}
	if after != nil {
		newID = blobID(after)
	}
	b.WriteString(diffHead(path) + "\n")
	switch {
	case before == nil:
		oldName = "/dev/null"
		fmt.Fprintf(&b, "new file mode %s\nindex %s..%s\n", mode, oldID, newID)
	case after == nil:
		newName = "/dev/null"
		fmt.Fprintf(&b, "deleted file mode %s\nindex %s..%s\n", mode, oldID, newID)
	default:
		fmt.Fprintf(&b, "index %s..%s %s\n", oldID, newID, mode)
	}
	x, y := splitLines(before), splitLines(after)
	blocks := diffBlocks(x, y)
	if len(blocks) == 0 {
		return b.String(), 0, 0
	}
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldName, newName)
	for _, c := range blocks {
		added += c.b1 - c.b0
		removed += c.a1 - c.a0
	}
	for len(blocks) > 0 {
		n := 1
		for n < len(blocks) && blocks[n].a0-blocks[n-1].a1 <= 2*diffContext {
			n++
		}
		writeHunk(&b, x, y, blocks[:n])
		blocks = blocks[n:]
	}
	return b.String(), added, removed
}

func writeHunk(b *strings.Builder, x, y []string, blocks []block) {
	first, last := blocks[0], blocks[len(blocks)-1]
	lead := min(diffContext, first.a0)
	tail := min(diffContext, len(x)-last.a1)
	a0, a1 := first.a0-lead, last.a1+tail
	b0, b1 := first.b0-lead, last.b1+tail
	fmt.Fprintf(b, "@@ -%s +%s @@\n", hunkRange(a0, a1), hunkRange(b0, b1))
	at := a0
	for _, c := range blocks {
		writeLines(b, ' ', x[at:c.a0])
		writeLines(b, '-', x[c.a0:c.a1])
		writeLines(b, '+', y[c.b0:c.b1])
		at = c.a1
	}
	writeLines(b, ' ', x[at:a1])
}

// hunkRange writes lines from..to (from 0) as git counts them: an empty range
// names the line before it.
func hunkRange(from, to int) string {
	n := to - from
	if n > 0 {
		from++
	}
	return fmt.Sprintf("%d,%d", from, n)
}

func writeLines(b *strings.Builder, sign byte, lines []string) {
	for _, l := range lines {
		b.WriteByte(sign)
		b.WriteString(l)
		if !strings.HasSuffix(l, "\n") {
			b.WriteString("\n\\ No newline at end of file\n")
		}
	}
}

// splitLines cuts a text into lines that keep their line end.
func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	lines := strings.SplitAfter(string(b), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// diffBlocks compares two files line by line (Myers' algorithm).
func diffBlocks(x, y []string) []block {
	start := 0
	for start < len(x) && start < len(y) && x[start] == y[start] {
		start++
	}
	endX, endY := len(x), len(y)
	for endX > start && endY > start && x[endX-1] == y[endY-1] {
		endX--
		endY--
	}
	if start == endX && start == endY {
		return nil
	}
	blocks := shortestEdit(x[start:endX], y[start:endY])
	for i := range blocks {
		blocks[i].a0 += start
		blocks[i].a1 += start
		blocks[i].b0 += start
		blocks[i].b1 += start
	}
	return blocks
}

func shortestEdit(x, y []string) []block {
	whole := []block{{0, len(x), 0, len(y)}}
	if len(x) == 0 || len(y) == 0 {
		return whole
	}
	most := min(len(x)+len(y), maxDiffSteps)
	// best[k+most+1] is how far in x a path gets on diagonal k = i - j.
	best := make([]int, 2*most+3)
	var trail [][]int
	for d := 0; d <= most; d++ {
		trail = append(trail, append([]int(nil), best[most+1-d-1:most+1+d+2]...))
		for k := -d; k <= d; k += 2 {
			c := k + most + 1
			i := 0
			if k == -d || (k != d && best[c-1] < best[c+1]) {
				i = best[c+1]
			} else {
				i = best[c-1] + 1
			}
			j := i - k
			for i < len(x) && j < len(y) && x[i] == y[j] {
				i++
				j++
			}
			best[c] = i
			if i >= len(x) && j >= len(y) {
				return blocksFrom(trail, len(x), len(y))
			}
		}
	}
	return whole
}

// blocksFrom walks the paths back from the end. trail[d] holds the state
// before step d for the diagonals -d-1 to d+1.
func blocksFrom(trail [][]int, i, j int) []block {
	var back []block
	for d := len(trail) - 1; d > 0; d-- {
		at := func(k int) int { return trail[d][k+d+1] }
		k := i - j
		before := k - 1
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			before = k + 1
		}
		pi := at(before)
		pj := pi - before
		step := block{pi, pi, pj, pj + 1}
		if before == k-1 {
			step = block{pi, pi + 1, pj, pj}
		}
		if n := len(back); n > 0 && back[n-1].a0 == step.a1 && back[n-1].b0 == step.b1 {
			back[n-1].a0, back[n-1].b0 = step.a0, step.b0
		} else {
			back = append(back, step)
		}
		i, j = pi, pj
	}
	for l, r := 0, len(back)-1; l < r; l, r = l+1, r-1 {
		back[l], back[r] = back[r], back[l]
	}
	return back
}
