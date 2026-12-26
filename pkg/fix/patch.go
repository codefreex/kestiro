// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/verify"
)

// Edit is one change a candidate makes: replace the one place Search
// occurs in Path with Replace. An empty Search creates a new file; Delete
// removes the file.
type Edit struct {
	Path    string `json:"path"`
	Search  string `json:"search"`
	Replace string `json:"replace"`
	Delete  bool   `json:"delete,omitempty"`
}

// Limits on one candidate.
const (
	maxEdits     = 30
	maxFiles     = 12
	maxFileBytes = 2 << 20
)

// ApplyEdits applies edits inside dir. Paths must be clean and relative;
// forbidden paths (the regression test) may not be touched. It returns the
// changed files (forward slashes, relative to dir), sorted.
func ApplyEdits(dir string, edits []Edit, forbidden []string) ([]string, error) {
	if len(edits) == 0 {
		return nil, errors.New("the candidate changes nothing")
	}
	if len(edits) > maxEdits {
		return nil, fmt.Errorf("the candidate has %d edits; at most %d are allowed", len(edits), maxEdits)
	}
	changed := map[string]bool{}
	for i, e := range edits {
		p, err := verify.SafeRel(e.Path)
		if err != nil {
			return nil, fmt.Errorf("edit %d: %v", i+1, err)
		}
		for _, f := range forbidden {
			if strings.EqualFold(p, f) {
				return nil, fmt.Errorf("edit %d changes the regression test %s; a fix must not change its own test", i+1, p)
			}
		}
		// SafeJoin also refuses paths through symbolic links, so a link in
		// the project cannot carry a write outside the worktree.
		full, err := verify.SafeJoin(dir, p)
		if err != nil {
			return nil, fmt.Errorf("edit %d: %v", i+1, err)
		}
		switch {
		case e.Delete:
			if err := os.Remove(full); err != nil {
				return nil, fmt.Errorf("edit %d: cannot delete %s", i+1, p)
			}
		case e.Search == "":
			if _, err := os.Stat(full); err == nil {
				return nil, fmt.Errorf("edit %d: %s already exists; give the text to replace", i+1, p)
			}
			if len(e.Replace) > maxFileBytes {
				return nil, fmt.Errorf("edit %d: new file %s is too large", i+1, p)
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(full, []byte(e.Replace), 0o644); err != nil {
				return nil, err
			}
		default:
			data, err := os.ReadFile(full)
			if err != nil {
				return nil, fmt.Errorf("edit %d: %s does not exist", i+1, p)
			}
			if len(data) > maxFileBytes {
				return nil, fmt.Errorf("edit %d: %s is too large to edit", i+1, p)
			}
			text := string(data)
			search, repl := normalize(e.Search, text), normalize(e.Replace, text)
			n := strings.Count(text, search)
			if n == 0 {
				// Models often drop or add trailing spaces; retry ignoring them.
				if s2, ok := looseFind(text, search); ok {
					search, n = s2, 1
				}
			}
			if n == 0 {
				if s2, r2, ok := withoutNumbers(search, repl); ok {
					search, repl, n = s2, r2, strings.Count(text, s2)
				}
			}
			if n == 0 {
				if s2, r2, ok := withRealLines(e.Search, e.Replace); ok {
					s2, r2 = normalize(s2, text), normalize(r2, text)
					search, repl, n = s2, r2, strings.Count(text, s2)
				}
			}
			if n == 0 {
				if s2, r2, ok := withoutSameEdges(text, search, repl); ok {
					search, repl, n = s2, r2, 1
				}
			}
			switch {
			case n == 0:
				return nil, fmt.Errorf("edit %d: the text to replace was not found in %s", i+1, p)
			case n > 1:
				return nil, fmt.Errorf("edit %d: the text to replace occurs %d times in %s; include more surrounding lines", i+1, n, p)
			}
			st, _ := os.Stat(full)
			if err := os.WriteFile(full, []byte(strings.Replace(text, search, repl, 1)), st.Mode().Perm()); err != nil {
				return nil, err
			}
		}
		changed[p] = true
		if len(changed) > maxFiles {
			return nil, fmt.Errorf("the candidate changes more than %d files", maxFiles)
		}
	}
	out := make([]string, 0, len(changed))
	for p := range changed {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

// normalize gives s the line endings of the file.
func normalize(s, file string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if strings.Contains(file, "\r\n") {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	return s
}

// looseFind finds search in text when lines differ only by trailing
// whitespace, and returns the exact text found. It requires one match.
func looseFind(text, search string) (string, bool) {
	sl := strings.Split(strings.ReplaceAll(search, "\r\n", "\n"), "\n")
	for len(sl) > 0 && strings.TrimSpace(sl[len(sl)-1]) == "" {
		sl = sl[:len(sl)-1]
	}
	if len(sl) == 0 {
		return "", false
	}
	tl := strings.Split(text, "\n")
	found, at := 0, -1
	for i := 0; i+len(sl) <= len(tl); i++ {
		ok := true
		for j := range sl {
			if strings.TrimRight(tl[i+j], " \t\r") != strings.TrimRight(sl[j], " \t\r") {
				ok = false
				break
			}
		}
		if ok {
			found++
			at = i
		}
	}
	if found != 1 {
		return "", false
	}
	return strings.Join(tl[at:at+len(sl)], "\n"), true
}
