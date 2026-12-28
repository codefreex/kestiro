// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

func searches() map[string]*search {
	out := map[string]*search{
		"ipv6": ipv6Re, "phoneIntl": phoneIntl, "phoneNANP": phoneNANP, "phoneZero": phoneZero, "phoneNamed": phoneNamed,
		"ssn": ssnRe, "iban": ibanRe, "nameQuoted": nameQuoted, "nameBare": nameBare, "nameRole": nameRole, "nameTitle": nameTitle,
	}
	for i, r := range rules {
		out[fmt.Sprintf("%s-%d", r.kind, i)] = r.search
	}
	return out
}

// oneMatch makes a text that p matches, or nearly does.
func oneMatch(r *rand.Rand, p *syntax.Regexp, b *strings.Builder) {
	times := func(from, to int) {
		if to < 0 || to > from+4 {
			to = from + 4
		}
		for range from + r.Intn(to-from+1) {
			oneMatch(r, p.Sub[0], b)
		}
	}
	switch p.Op {
	case syntax.OpLiteral:
		for _, c := range p.Rune {
			if p.Flags&syntax.FoldCase != 0 {
				switch {
				case r.Intn(400) == 0 && (c|0x20) == 'k':
					c = '\u212a'
				case r.Intn(400) == 0 && (c|0x20) == 's':
					c = '\u017f'
				case r.Intn(2) == 0 && c < 0x80:
					c = []rune(strings.ToLower(string(c)))[0]
				}
			}
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		i := 2 * r.Intn(len(p.Rune)/2)
		lo, hi := p.Rune[i], p.Rune[i+1]
		b.WriteRune(lo + rune(r.Intn(int(min(hi, lo+200)-lo)+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte("aZ0 -"[r.Intn(5)])
	case syntax.OpCapture:
		oneMatch(r, p.Sub[0], b)
	case syntax.OpStar:
		times(0, -1)
	case syntax.OpPlus:
		times(1, -1)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		times(p.Min, p.Max)
	case syntax.OpConcat:
		for _, s := range p.Sub {
			if r.Intn(200) > 0 {
				oneMatch(r, s, b)
			}
		}
	case syntax.OpAlternate:
		oneMatch(r, p.Sub[r.Intn(len(p.Sub))], b)
	}
}

// mixedText puts matches of every pattern next to and inside each other.
func mixedText(r *rand.Rand, patterns []*syntax.Regexp, parts int) string {
	glue := []string{"", "", " ", "\n", "-", "_", ".", ":", "=", "\"", "'", "a", "Z", "7", "@", "/", "\\", "é", "ñ", "\xff", "\xc3", "  ", " and then ", "\\n", "task-"}
	var b strings.Builder
	for range parts {
		oneMatch(r, patterns[r.Intn(len(patterns))], &b)
		b.WriteString(glue[r.Intn(len(glue))])
	}
	return b.String()
}

func parsed(t *testing.T) []*syntax.Regexp {
	var out []*syntax.Regexp
	for name, p := range searches() {
		re, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, re)
	}
	return out
}

// sameAsPattern checks that every search finds in s what its pattern finds.
func sameAsPattern(t *testing.T, from, s string) (found int) {
	t.Helper()
	in := newText(s)
	for name, p := range searches() {
		got, want := p.all(in), p.re.FindAllStringSubmatchIndex(s, -1)
		if len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Fatalf("%s, %s: found %v, the pattern alone %v in %q", from, name, got, want, s[:min(len(s), 3000)])
		}
		found += len(want)
	}
	return found
}

// TestREQ_INT004_SearchFindsAllThatThePatternsFind: looking only where a
// pattern can match changes nothing in what is found.
func TestREQ_INT004_SearchFindsAllThatThePatternsFind(t *testing.T) {
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	patterns := parsed(t)
	rounds := 1500
	if testing.Short() {
		rounds = 300
	}
	found := 0
	for range rounds {
		found += sameAsPattern(t, fmt.Sprintf("seed %d", seed), mixedText(r, patterns, 1+r.Intn(12)))
	}
	if found < rounds {
		t.Errorf("only %d matches in %d texts", found, rounds)
	}
	// Source files are the texts that Kestiro reads most.
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no files: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sameAsPattern(t, f, string(b))
	}
}

// TestREQ_INT004_EveryPatternIsTried: a match of each pattern is found, so no
// word that a match can begin with is missing from its search.
func TestREQ_INT004_EveryPatternIsTried(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for name, p := range searches() {
		re, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for range 3000 {
			var b strings.Builder
			oneMatch(r, re, &b)
			for _, s := range []string{b.String(), " " + b.String() + " "} {
				got, want := p.all(newText(s)), p.re.FindAllStringSubmatchIndex(s, -1)
				if len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: found %v, the pattern alone %v in %q", name, got, want, s)
				}
				found += len(want)
			}
		}
		if found < 1000 {
			t.Errorf("%s: only %d matches", name, found)
		}
	}
}

// TestFindTimeGrowsWithTheText: text that is made to be slow takes about 16
// times as long when it is 16 times as long, not 256 times.
func TestFindTimeGrowsWithTheText(t *testing.T) {
	took := func(s string) time.Duration {
		best := time.Hour
		for range 3 {
			start := time.Now()
			Find(s, Options{Personal: true, IncludeIPs: true, Own: true})
			best = min(best, time.Since(start))
		}
		return best
	}
	for _, part := range []string{"task-", "ask-sk-", "eyJaaaaaaaa-", "a://a:a", "secret:'", "phone ", "a@a.", "1 ", "-----BEGIN PRIVATE KEY-----"} {
		n := 32_000 / len(part)
		small, large := took(strings.Repeat(part, n)), took(strings.Repeat(part, 16*n))
		if large > 64*max(small, 5*time.Millisecond) {
			t.Errorf("%q: %s for 32 KB and %s for 512 KB", part, small, large)
		}
	}
}
