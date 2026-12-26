// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A labelled project from testdata/corpus: a small application written twice,
// once with a flaw and once without. In the file, lines that start with "-|"
// belong to the flawed one, "+|" to the safe one, and the rest to both.
type labelled struct {
	name, rule, kind string
	flawed, safe     []Input
}

// unseen names the half of the first projects that was put aside. The checks
// were written while looking at the other half only. This one was scored twice
// while it stayed closed: 19 of 36 found at first, 30 of 35 at the end. Then
// the misses were opened and repaired, so today no project is unseen any more,
// and a full score here only says that nothing broke. One project was opened by
// mistake before the second score, so it no longer counted.
//
// The other batches were each written before the checks ran on them, and
// measured once before anything was repaired:
//
//	practice-...  23 of 44
//	later-...     19 of 25
//	raise-...      5 of 16, all about raised privileges, 3 under another name
//	fresh-...     11 of 18
//	last-...      13 of 20 (the two ...-forgotten-return were added later)
//	check-...     28 of 35, then 14 of 16 after the first misses were repaired;
//	              written by somebody who had not seen the checks (the four
//	              check-bearer-... were added later). Of 15 more by the same
//	              hand 11 were found; the 8 that were not here yet were added
//	once-...       2 of 16, about things a user may do only once, self approval
//	              and chosen permissions, before there were checks for them
//	more-...       3 of 16 with the old checks, 8 of 16 with the new ones, which
//	              had not seen these projects
//
// The shape-... projects are small copies of what was missed in open-source
// applications. They were written while those misses were repaired, so they
// were never unseen.
//
// Those first looks, not the full score of today, say what to expect of code
// nobody tuned the checks for.
func (l labelled) unseen() bool {
	for _, batch := range []string{"practice-", "later-", "raise-", "fresh-", "last-", "check-", "once-", "more-", "shape-"} {
		if strings.HasPrefix(l.name, batch) {
			return false
		}
	}
	return l.name != "express-avatar-upload" && sha256.Sum256([]byte(l.name))[0]&1 == 1
}

func (l labelled) framework() string {
	f, _, _ := strings.Cut(l.name, "-")
	return f
}

func loadCorpus(t *testing.T) []labelled {
	t.Helper()
	names, err := filepath.Glob("testdata/corpus/*.txt")
	if err != nil || len(names) == 0 {
		t.Fatalf("no labelled projects: %v", err)
	}
	sort.Strings(names)
	var out []labelled
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, parseLabelled(strings.TrimSuffix(filepath.Base(n), ".txt"), strings.ReplaceAll(string(b), "\r\n", "\n")))
	}
	return out
}

func parseLabelled(name, text string) labelled {
	l := labelled{name: name}
	var file, only string
	var bad, good strings.Builder
	flush := func() {
		if file != "" && only != "safe" {
			l.flawed = append(l.flawed, Input{Path: file, Text: bad.String()})
		}
		if file != "" && only != "flawed" {
			l.safe = append(l.safe, Input{Path: file, Text: good.String()})
		}
		bad.Reset()
		good.Reset()
	}
	for _, line := range strings.SplitAfter(text, "\n") {
		s := strings.TrimSuffix(line, "\n")
		if rest, ok := strings.CutPrefix(s, "-- "); ok && strings.Contains(rest, " --") {
			flush()
			file, only, _ = strings.Cut(rest, " --")
			only = strings.TrimSpace(only)
			continue
		}
		if file == "" {
			if v, ok := strings.CutPrefix(s, "rule: "); ok {
				l.rule = v
			}
			if v, ok := strings.CutPrefix(s, "kind: "); ok {
				l.kind = v
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "-|"); ok {
			bad.WriteString(v)
		} else if v, ok := strings.CutPrefix(line, "+|"); ok {
			good.WriteString(v)
		} else {
			bad.WriteString(line)
			good.WriteString(line)
		}
	}
	flush()
	return l
}

func rulesOf(res *Result) []string {
	var out []string
	for _, f := range res.Findings {
		how := "lead"
		if f.Likely {
			how = "likely"
		}
		out = append(out, f.Rule+" ("+how+", "+f.File+")")
	}
	return out
}

func hasRule(res *Result, rule string) bool {
	for _, f := range res.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

// TestREQ_DET016_FindsSeededLogicFlaws is the acceptance test: at least 60% of
// the flaws in the labelled projects are found. The checks do better than
// that today, and the limits below keep it so.
func TestREQ_DET016_FindsSeededLogicFlaws(t *testing.T) {
	type count struct{ n, found, alarms int }
	all := map[string]*count{}
	add := func(k string, found, alarm bool) {
		c := all[k]
		if c == nil {
			c = &count{}
			all[k] = c
		}
		c.n++
		if found {
			c.found++
		}
		if alarm {
			c.alarms++
		}
	}
	for _, l := range loadCorpus(t) {
		bad := Analyze(context.Background(), l.flawed, Options{})
		good := Analyze(context.Background(), l.safe, Options{})
		found, alarm := hasRule(bad, l.rule), len(good.Findings) > 0
		if bad.Failed+good.Failed > 0 {
			t.Errorf("%s: the analysis stopped on a route", l.name)
		}
		half := "worked with"
		if l.unseen() {
			half = "put aside"
		}
		add("all", found, alarm)
		add(half, found, alarm)
		add("kind "+l.kind, found, alarm)
		if !found {
			t.Logf("not found: %s (%s)", l.name, l.rule)
		}
		if alarm {
			t.Logf("reported in the safe version of %s: %v", l.name, rulesOf(good))
		}
		for _, f := range bad.Findings {
			if f.Title == "" || f.Detail == "" || f.Fix == "" || len(f.Flow) == 0 || f.File == "" || f.Line == 0 {
				t.Errorf("%s: %s says too little: %+v", l.name, f.Rule, f)
			}
		}
	}
	var keys []string
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%-14s %3d of %3d flaws found, %d safe versions with a finding", k, all[k].found, all[k].n, all[k].alarms)
	}
	for _, k := range []string{"kind logic", "kind access"} {
		if c := all[k]; c == nil || c.found*100 < c.n*60 {
			t.Errorf("%s: fewer than 60%% of the flaws were found", k)
		}
	}
	if c := all["all"]; c.found*100 < c.n*90 {
		t.Errorf("%d of %d found, want 90%%", c.found, c.n)
	}
	if c := all["all"]; c.alarms*100 > c.n*3 {
		t.Errorf("%d of %d safe versions have a finding, want at most 3%%", c.alarms, c.n)
	}
}
