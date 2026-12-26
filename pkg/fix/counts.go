// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Test case states.
const (
	CasePassed  = "passed"
	CaseFailed  = "failed"
	CaseSkipped = "skipped"
)

// TestCase is one test as its runner reported it. Some runners name only the
// test file or class; it is one case then.
type TestCase struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// Before is the state of the same test on the unchanged code ("" when it
	// is new or was not reported).
	Before     string `json:"before,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// TestCounts is what a test run said about its tests.
type TestCounts struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
	// Cases are the single tests, when the runner names them.
	Cases []TestCase `json:"cases,omitempty"`
}

// Total is the number of tests.
func (c *TestCounts) Total() int { return c.Passed + c.Failed + c.Skipped }

// String is "41 passed, 1 failed, 2 skipped".
func (c *TestCounts) String() string {
	if c == nil {
		return ""
	}
	s := fmt.Sprintf("%d passed", c.Passed)
	if c.Failed > 0 {
		s += fmt.Sprintf(", %d failed", c.Failed)
	}
	if c.Skipped > 0 {
		s += fmt.Sprintf(", %d skipped", c.Skipped)
	}
	return s
}

// maxCases keeps a stored run small.
const maxCases = 2000

var (
	ansi = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")

	goCase     = regexp.MustCompile(`^\s*--- (PASS|FAIL|SKIP): (\S+) \(([\d.]+)s\)`)
	pyCase     = regexp.MustCompile(`^(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\s+(?:\[\d+\]\s+)?(\S+::.+?|\S+\.py:\d+)(?: - .*)?$`)
	unitCase   = regexp.MustCompile(`^(\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*)$`)
	tickCase   = regexp.MustCompile(`^\s*([✓√✔✕×✖○↓])\s+(.+?)(?:\s+\(?([\d.]+)\s*(ms|s)\)?)?$`)
	tapCase    = regexp.MustCompile(`^\s*(not ok|ok) \d+ - (.+?)(\s+# SKIP.*)?$`)
	cargoCase  = regexp.MustCompile(`^test (\S+)(?: - .+)? \.\.\. (ok|FAILED|ignored)`)
	mavenClass = regexp.MustCompile(`Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+), Time elapsed: ([\d.]+) ?s.*?(?:--? in|in) ([\w.$]+)`)
	gradleCase = regexp.MustCompile(`^([\w.$]+) > (.+?) (PASSED|FAILED|SKIPPED)$`)

	pySum     = regexp.MustCompile(`(?m)^=*\s*((?:\d+ \w+(?:, )?)+) in [\d.]+s`)
	pyPart    = regexp.MustCompile(`(\d+) (passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)`)
	unitSum   = regexp.MustCompile(`(?m)^Ran (\d+) tests? in [\d.]+s`)
	unitBad   = regexp.MustCompile(`(?m)^(?:FAILED|OK) \((.+)\)`)
	unitPart  = regexp.MustCompile(`(failures|errors|skipped|expected failures|unexpected successes)=(\d+)`)
	jestSum   = regexp.MustCompile(`(?m)^\s*Tests:?\s+(.*\d+ (?:passed|failed|skipped|todo).*)$`)
	jestPart  = regexp.MustCompile(`(\d+) (passed|failed|skipped|todo|pending)`)
	mochaPart = regexp.MustCompile(`(?m)^\s*(\d+) (passing|failing|pending)\b`)
	tapSum    = regexp.MustCompile(`(?m)^\s*(?:#|ℹ) (pass|fail|skipped|cancelled|todo) (\d+)\s*$`)
	mavenSum  = regexp.MustCompile(`(?m)Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)\s*$`)
	cargoSum  = regexp.MustCompile(`(?m)^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored`)
	dotnetSum = regexp.MustCompile(`(?m)(?:Passed|Failed)!\s+- Failed:\s+(\d+), Passed:\s+(\d+), Skipped:\s+(\d+)`)
	phpOK     = regexp.MustCompile(`(?m)^OK \((\d+) tests?`)
	phpSum    = regexp.MustCompile(`(?m)^Tests: (\d+), Assertions: \d+(.*)$`)
	phpPart   = regexp.MustCompile(`(Errors|Failures|Skipped|Incomplete): (\d+)`)
	rspecSum  = regexp.MustCompile(`(?m)^(\d+) examples?, (\d+) failures?(?:, (\d+) pending)?`)
	miniSum   = regexp.MustCompile(`(?m)^(\d+) (?:runs|tests), \d+ assertions, (\d+) failures, (\d+) errors, (\d+) skips`)
	ctestSum  = regexp.MustCompile(`(?m)tests passed, (\d+) tests failed out of (\d+)`)
)

// CountTests reads how many tests passed, failed and were skipped from what a
// test runner printed. It returns nil when the output does not say, or was cut
// off so that a count would be wrong.
func CountTests(r sandbox.Result) *TestCounts {
	if r.Truncated {
		return nil
	}
	out := ansi.ReplaceAllString(string(r.Stdout)+"\n"+string(r.Stderr), "")
	out = strings.ReplaceAll(out, "\r\n", "\n")
	cases := readCases(out)
	c := readTotals(out)
	if c == nil {
		if len(cases) == 0 {
			return nil
		}
		c = &TestCounts{}
		for _, k := range cases {
			c.add(k.Status, 1)
		}
	}
	for i := range cases {
		cases[i].Name = clipText(redact.String(cases[i].Name), 300)
	}
	c.Cases = cases[:min(len(cases), maxCases)]
	return c
}

func (c *TestCounts) add(status string, n int) {
	switch status {
	case CasePassed:
		c.Passed += n
	case CaseFailed:
		c.Failed += n
	default:
		c.Skipped += n
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func millis(num, unit string) int64 {
	f, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0
	}
	if unit != "ms" {
		f *= 1000
	}
	return int64(f)
}

func readCases(out string) []TestCase {
	var list []TestCase
	seen := map[string]int{}
	put := func(name, status string, ms int64) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if i, ok := seen[name]; ok {
			// The same name in two packages: the worse result counts.
			if status == CaseFailed {
				list[i].Status = CaseFailed
			}
			return
		}
		seen[name] = len(list)
		list = append(list, TestCase{Name: name, Status: status, DurationMS: ms})
	}
	state := func(s string) string {
		switch s {
		case "PASS", "PASSED", "ok", "✓", "√", "✔", "XFAIL":
			return CasePassed
		case "SKIP", "SKIPPED", "ignored", "○", "↓":
			return CaseSkipped
		}
		if strings.HasPrefix(s, "skipped") {
			return CaseSkipped
		}
		return CaseFailed
	}
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 1000 || l == "" {
			continue
		}
		if m := goCase.FindStringSubmatch(l); m != nil {
			put(m[2], state(m[1]), millis(m[3], "s"))
		} else if m := pyCase.FindStringSubmatch(l); m != nil {
			put(m[2], state(m[1]), 0)
		} else if m := unitCase.FindStringSubmatch(l); m != nil {
			name := m[2]
			if !strings.HasSuffix(name, "."+m[1]) { // before Python 3.11
				name += "." + m[1]
			}
			put(name, state(m[3]), 0)
		} else if m := mavenClass.FindStringSubmatch(l); m != nil {
			st := CasePassed
			if m[2] != "0" || m[3] != "0" {
				st = CaseFailed
			} else if m[1] == m[4] {
				st = CaseSkipped
			}
			put(m[6], st, millis(m[5], "s"))
		} else if m := cargoCase.FindStringSubmatch(l); m != nil {
			put(m[1], state(m[2]), 0)
		} else if m := gradleCase.FindStringSubmatch(l); m != nil {
			put(m[1]+"."+strings.TrimSuffix(m[2], "()"), state(m[3]), 0)
		} else if m := tapCase.FindStringSubmatch(l); m != nil {
			st := state(m[1])
			if m[3] != "" {
				st = CaseSkipped
			}
			put(m[2], st, 0)
		} else if m := tickCase.FindStringSubmatch(l); m != nil {
			put(m[2], state(m[1]), millis(m[3], m[4]))
		}
	}
	return list
}

// readTotals reads the summary lines. A run with several parts (packages,
// modules) has several of them, which are added up.
func readTotals(out string) *TestCounts {
	c := &TestCounts{}
	if all := pySum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			for _, p := range pyPart.FindAllStringSubmatch(m[1], -1) {
				switch p[2] {
				case "passed", "xfailed":
					c.Passed += atoi(p[1])
				case "failed", "error", "errors", "xpassed":
					c.Failed += atoi(p[1])
				case "skipped":
					c.Skipped += atoi(p[1])
				}
			}
		}
		return c
	}
	if all := cargoSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			c.Passed, c.Failed, c.Skipped = c.Passed+atoi(m[1]), c.Failed+atoi(m[2]), c.Skipped+atoi(m[3])
		}
		return c
	}
	if all := dotnetSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			c.Passed, c.Failed, c.Skipped = c.Passed+atoi(m[2]), c.Failed+atoi(m[1]), c.Skipped+atoi(m[3])
		}
		return c
	}
	if all := mavenSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			bad := atoi(m[2]) + atoi(m[3])
			c.Failed, c.Skipped, c.Passed = c.Failed+bad, c.Skipped+atoi(m[4]), c.Passed+max(0, atoi(m[1])-bad-atoi(m[4]))
		}
		return c
	}
	if all := unitSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			c.Passed += atoi(m[1])
		}
		for _, m := range unitBad.FindAllStringSubmatch(out, -1) {
			for _, p := range unitPart.FindAllStringSubmatch(m[1], -1) {
				n := atoi(p[2])
				switch p[1] {
				case "failures", "errors", "unexpected successes":
					c.Failed, c.Passed = c.Failed+n, c.Passed-n
				case "skipped":
					c.Skipped, c.Passed = c.Skipped+n, c.Passed-n
				}
			}
		}
		c.Passed = max(0, c.Passed)
		return c
	}
	if all := rspecSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			bad, wait := atoi(m[2]), atoi(m[3])
			c.Failed, c.Skipped, c.Passed = c.Failed+bad, c.Skipped+wait, c.Passed+max(0, atoi(m[1])-bad-wait)
		}
		return c
	}
	if all := miniSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			bad, skip := atoi(m[2])+atoi(m[3]), atoi(m[4])
			c.Failed, c.Skipped, c.Passed = c.Failed+bad, c.Skipped+skip, c.Passed+max(0, atoi(m[1])-bad-skip)
		}
		return c
	}
	if m := phpOK.FindStringSubmatch(out); m != nil {
		c.Passed = atoi(m[1])
		return c
	}
	if m := phpSum.FindStringSubmatch(out); m != nil {
		for _, p := range phpPart.FindAllStringSubmatch(m[2], -1) {
			if p[1] == "Errors" || p[1] == "Failures" {
				c.Failed += atoi(p[2])
			} else {
				c.Skipped += atoi(p[2])
			}
		}
		c.Passed = max(0, atoi(m[1])-c.Failed-c.Skipped)
		return c
	}
	if all := jestSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			for _, p := range jestPart.FindAllStringSubmatch(m[1], -1) {
				switch p[2] {
				case "passed":
					c.Passed += atoi(p[1])
				case "failed":
					c.Failed += atoi(p[1])
				default:
					c.Skipped += atoi(p[1])
				}
			}
		}
		return c
	}
	if all := tapSum.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			switch m[1] {
			case "pass":
				c.Passed += atoi(m[2])
			case "fail", "cancelled":
				c.Failed += atoi(m[2])
			default:
				c.Skipped += atoi(m[2])
			}
		}
		return c
	}
	if all := mochaPart.FindAllStringSubmatch(out, -1); all != nil {
		for _, m := range all {
			switch m[2] {
			case "passing":
				c.Passed += atoi(m[1])
			case "failing":
				c.Failed += atoi(m[1])
			default:
				c.Skipped += atoi(m[1])
			}
		}
		return c
	}
	if m := ctestSum.FindStringSubmatch(out); m != nil {
		c.Failed, c.Passed = atoi(m[1]), atoi(m[2])-atoi(m[1])
		return c
	}
	return nil
}

// compare fills in how each test did on the unchanged code.
func (c *TestCounts) compare(base *TestCounts) *TestCounts {
	if c == nil || base == nil {
		return c
	}
	was := map[string]string{}
	for _, k := range base.Cases {
		was[k.Name] = k.Status
	}
	for i, k := range c.Cases {
		c.Cases[i].Before = was[k.Name]
	}
	return c
}

// lost are tests that ran on the unchanged code and are gone after a change:
// a fix that takes tests away has not passed them. As long as there are as many
// tests as before, only their names are other ones (some have a port or a date
// in them).
func (c *TestCounts) lost(base *TestCounts) []string {
	if c == nil || base == nil || c.Total() >= base.Total() || len(base.Cases) >= maxCases || len(c.Cases) == 0 {
		return nil
	}
	now := map[string]bool{}
	for _, k := range c.Cases {
		now[k.Name] = true
	}
	var out []string
	for _, k := range base.Cases {
		if k.Status == CasePassed && !now[k.Name] {
			out = append(out, k.Name)
		}
	}
	return out
}
