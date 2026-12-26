// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"sort"
	"strings"
)

// Candidate is one generated patch and everything learned about it.
type Candidate struct {
	N      int    `json:"n"`
	Source string `json:"source"` // "model" or "upgrade"
	Model  string `json:"model,omitempty"`
	// PromptSHA256 is the prompt that a model wrote it from.
	PromptSHA256 string   `json:"prompt_sha256,omitempty"`
	Summary      string   `json:"summary"`
	Files        []string `json:"files,omitempty"`
	Added        int      `json:"lines_added"`
	Deleted      int      `json:"lines_deleted"`
	Commit       string   `json:"commit,omitempty"`
	// Checks. Nil pointers mean "not run".
	BuildPassed      *bool `json:"build_passed,omitempty"`
	TestsPassed      bool  `json:"tests_passed"`
	RegressionPassed *bool `json:"regression_test_passed,omitempty"`
	ProofGone        *bool `json:"proof_gone,omitempty"`
	// StillReported: no test shows that the flaw is gone, and the rule that
	// found it still reports the same place after the change.
	StillReported bool    `json:"still_reported,omitempty"`
	Valid         *bool   `json:"files_valid,omitempty"`
	Review        *Review `json:"review,omitempty"`
	// Unreviewed: an upgrade that no model reviewed, because none is
	// connected. A person has to look at it.
	Unreviewed bool    `json:"unreviewed,omitempty"`
	StyleScore float64 `json:"style_score"`
	Breaking   bool    `json:"breaking_change,omitempty"`
	// Shown says how the candidate was shown to work: failing_test, own_check
	// or none.
	Shown string `json:"shown_by,omitempty"`
	// Tests is what the project's tests said, and Linters what its linters did.
	Tests      *TestCounts  `json:"tests,omitempty"`
	Linters    []LintResult `json:"linters,omitempty"`
	FileChecks []FileCheck  `json:"file_checks,omitempty"`
	// Upgrade is set for a candidate that only changes a package version.
	Upgrade *Upgrade `json:"upgrade,omitempty"`
	// Discarded says why the candidate cannot be used ("" when usable).
	Discarded string `json:"discarded,omitempty"`
	Rank      int    `json:"rank,omitempty"`
	Diff      string `json:"-"`
	TestLog   string `json:"-"`
}

// DiffSize is the number of changed lines.
func (c *Candidate) DiffSize() int { return c.Added + c.Deleted }

func tri(b *bool) int {
	switch {
	case b == nil:
		return 1
	case *b:
		return 2
	}
	return 0
}

func score(c *Candidate) float64 {
	if c.Review == nil {
		return 0
	}
	return c.Review.Score
}

// Rank orders candidates (FIX-006): usable first, then tests pass, the
// proof no longer reproduces (or at least the rule that found the flaw is
// quiet), the project's linters are content, the smallest diff, the
// reviewer's score, the style match, and finally the candidate number. The order depends only on
// these values, so the same inputs always rank the same way. It sets Rank.
func Rank(cs []*Candidate) []*Candidate {
	out := append([]*Candidate(nil), cs...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Discarded == "") != (b.Discarded == "") {
			return a.Discarded == ""
		}
		if a.TestsPassed != b.TestsPassed {
			return a.TestsPassed
		}
		if tri(a.ProofGone) != tri(b.ProofGone) {
			return tri(a.ProofGone) > tri(b.ProofGone)
		}
		if a.StillReported != b.StillReported {
			return !a.StillReported
		}
		if a.LintClean() != b.LintClean() {
			return a.LintClean()
		}
		if a.DiffSize() != b.DiffSize() {
			return a.DiffSize() < b.DiffSize()
		}
		if score(a) != score(b) {
			return score(a) > score(b)
		}
		if a.StyleScore != b.StyleScore {
			return a.StyleScore > b.StyleScore
		}
		return a.N < b.N
	})
	for i, c := range out {
		c.Rank = i + 1
	}
	return out
}

// Usable reports whether a candidate may become the fix: tests pass, the
// regression test passes when there is one, the proof is gone (or cannot
// be checked), changed files are valid and the reviewer approved.
func (c *Candidate) Usable() bool {
	return c.Discarded == "" && c.TestsPassed && tri(c.RegressionPassed) != 0 && tri(c.ProofGone) != 0 &&
		tri(c.Valid) != 0 && tri(c.BuildPassed) != 0 && (c.Review.Approved() || c.Unreviewed && c.Upgrade != nil)
}

// StyleScore measures how well added lines match the file's indentation
// (tabs or spaces) and avoid trailing whitespace: 1 is a perfect match.
func StyleScore(diff string, original map[string]string) float64 {
	file := ""
	total, good := 0, 0
	for _, l := range strings.Split(diff, "\n") {
		if strings.HasPrefix(l, "+++ ") {
			file = strings.TrimPrefix(strings.TrimPrefix(l, "+++ "), "b/")
			continue
		}
		if !strings.HasPrefix(l, "+") || strings.HasPrefix(l, "++") {
			continue
		}
		line := strings.TrimRight(l[1:], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		total++
		ok := line == strings.TrimRight(line, " \t")
		if ind := leadingIndent(line); ind != 0 {
			if want := dominantIndent(original[file]); want != 0 && ind != want {
				ok = false
			}
		}
		if ok {
			good++
		}
	}
	if total == 0 {
		return 1
	}
	return float64(int(float64(good)/float64(total)*100)) / 100
}

func leadingIndent(l string) byte {
	if l == "" {
		return 0
	}
	if l[0] == '\t' || l[0] == ' ' {
		return l[0]
	}
	return 0
}

func dominantIndent(text string) byte {
	tabs, spaces := 0, 0
	for _, l := range strings.Split(text, "\n") {
		switch leadingIndent(l) {
		case '\t':
			tabs++
		case ' ':
			spaces++
		}
	}
	switch {
	case tabs == 0 && spaces == 0:
		return 0
	case tabs >= spaces:
		return '\t'
	}
	return ' '
}
