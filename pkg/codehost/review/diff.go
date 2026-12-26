// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// PRFile is one entry of GitHub's "list pull request files" answer. Patch is
// empty for binary files and for files too large for GitHub to show.
type PRFile struct {
	Filename         string `json:"filename"`
	Status           string `json:"status"`
	Patch            string `json:"patch,omitempty"`
	PreviousFilename string `json:"previous_filename,omitempty"`
}

// Changes holds, per file, the new-side (RIGHT) line numbers a pull
// request's diff shows: the added lines and the unchanged context lines
// around them. Paths are repository-relative with forward slashes.
type Changes struct {
	files map[string]*fileLines
}

type fileLines struct {
	added map[int]bool
	right map[int]bool
}

func newChanges() *Changes { return &Changes{files: map[string]*fileLines{}} }

func (c *Changes) file(path string) *fileLines {
	f := c.files[path]
	if f == nil {
		f = &fileLines{added: map[int]bool{}, right: map[int]bool{}}
		c.files[path] = f
	}
	return f
}

// HasFile reports whether the diff touches path.
func (c *Changes) HasFile(path string) bool {
	if c == nil {
		return false
	}
	_, ok := c.files[path]
	return ok
}

// Added reports whether line of path was added (or changed) by the diff.
func (c *Changes) Added(path string, line int) bool {
	if c == nil {
		return false
	}
	f := c.files[path]
	return f != nil && f.added[line]
}

// OnRightSide reports whether line of path is shown on the diff's new side
// (added or context), which is where GitHub accepts a RIGHT-side comment.
func (c *Changes) OnRightSide(path string, line int) bool {
	if c == nil {
		return false
	}
	f := c.files[path]
	return f != nil && f.right[line]
}

// Files lists the changed files in order.
func (c *Changes) Files() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.files))
	for p := range c.files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// AddedLines lists the added line numbers of path in order.
func (c *Changes) AddedLines(path string) []int {
	if c == nil || c.files[path] == nil {
		return nil
	}
	var out []int
	for n := range c.files[path].added {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// resolve maps a path from a SARIF file onto a path in the diff: an exact
// match first, then the one diff path that ends with "/"+p (SARIF written
// for a sub-folder, or an absolute path). Empty when there is no single
// match.
func (c *Changes) resolve(p string) string {
	if c == nil || p == "" {
		return ""
	}
	if _, ok := c.files[p]; ok {
		return p
	}
	found := ""
	for fp := range c.files {
		if strings.HasSuffix(fp, "/"+p) || strings.HasSuffix(p, "/"+fp) {
			if found != "" {
				return "" // ambiguous: never guess
			}
			found = fp
		}
	}
	return found
}

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// hunkState walks the lines of one file's hunks.
type hunkState struct {
	lines            *fileLines
	newLine          int
	oldLeft, newLeft int
}

func (h *hunkState) active() bool { return h.oldLeft > 0 || h.newLeft > 0 }

// start reads an "@@ -a,b +c,d @@" header.
func (h *hunkState) start(line string) bool {
	m := hunkHeader.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	count := func(s string) int {
		if s == "" {
			return 1
		}
		n, _ := strconv.Atoi(s)
		return n
	}
	h.oldLeft = count(m[2])
	h.newLine, _ = strconv.Atoi(m[3])
	h.newLeft = count(m[4])
	return true
}

// step reads one line inside a hunk. It returns false (and ends the hunk)
// when the line is not part of a hunk, so the caller reads it as a header.
func (h *hunkState) step(line string) bool {
	if line == "" { // some tools strip the space of empty context lines
		line = " "
	}
	switch line[0] {
	case '+':
		if h.lines != nil {
			h.lines.added[h.newLine] = true
			h.lines.right[h.newLine] = true
		}
		h.newLine++
		h.newLeft--
	case ' ':
		if h.lines != nil {
			h.lines.right[h.newLine] = true
		}
		h.newLine++
		h.newLeft--
		h.oldLeft--
	case '-':
		h.oldLeft--
	case '\\': // "\ No newline at end of file"
	default: // not part of a hunk: stop reading it
		h.oldLeft, h.newLeft = 0, 0
		return false
	}
	return true
}

// ParseUnifiedDiff reads a unified diff (git diff, git format-patch or
// diff -u output) and returns the new-side lines of every file it changes.
// Deleted files have no new side and are left out.
func ParseUnifiedDiff(r io.Reader) (*Changes, error) {
	c := newChanges()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	var h hunkState
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if h.active() && h.step(line) {
			continue
		}
		switch {
		case strings.HasPrefix(line, "diff --git "):
			h = hunkState{}
		case strings.HasPrefix(line, "+++ "):
			p := diffPath(line[4:])
			h = hunkState{}
			if p != "" {
				h.lines = c.file(p)
			}
		case strings.HasPrefix(line, "@@ "):
			h.start(line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read diff: %w", err)
	}
	return c, nil
}

// FromPRFiles builds Changes from GitHub's pull request files list. Removed
// files and files without a patch get no lines.
func FromPRFiles(files []PRFile) *Changes {
	c := newChanges()
	for _, f := range files {
		p := cleanPath(f.Filename)
		if p == "" || f.Status == "removed" {
			continue
		}
		fl := c.file(p)
		h := hunkState{lines: fl}
		for _, line := range strings.Split(f.Patch, "\n") {
			line = strings.TrimSuffix(line, "\r")
			if h.active() && h.step(line) {
				continue
			}
			if strings.HasPrefix(line, "@@ ") {
				h.start(line)
			}
		}
	}
	return c
}

// diffPath reads the path of a "+++ " line: strips a tab-separated
// timestamp, C-style quotes and the b/ (or a/) prefix. /dev/null is "".
func diffPath(s string) string {
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) {
		if u, err := strconv.Unquote(s); err == nil {
			s = u
		}
	}
	if s == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(s, "b/") || strings.HasPrefix(s, "a/") {
		s = s[2:]
	}
	return cleanPath(s)
}

// cleanPath makes a forward-slash path without a leading "./".
func cleanPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return p
}
