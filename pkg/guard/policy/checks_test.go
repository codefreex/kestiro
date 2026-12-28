// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"
)

// Settings that cannot do everything a reader may expect say so.
func TestLintSaysWhatAChecksCannotDo(t *testing.T) {
	for doc, want := range map[string]string{
		"limits: {tokens_per_day: 1000}":               "its own tokens are not counted",
		"detect: {unusual_behavior: block}":            "3 days and 50 calls",
		"detect: {unseen_ids: hold}":                   "an id that a person gave",
		"detect: {memory: block}":                      "can only be reported",
		"browser: {allowed_sites: [example.com]}":      "a shell command",
		"browser: {screenshots: withhold}":             "has a picture before Guard sees it",
		"detect: {memory: alert, conflicts: block}":    "",
		"detect: {unseen_ids: off, memory: off}":       "",
		"limits: {usd_per_day: 5}":                     "",
		"browser: {payments: deny, screenshots: show}": "",
	} {
		is := Lint([]byte("version: 1\n" + doc + "\n"))
		if HasErrors(is) || want == "" && len(is) != 0 || want != "" && (len(is) != 1 || !strings.Contains(is[0].Message, want)) {
			t.Errorf("%s: %v", doc, is)
		}
	}
}

func TestSiteOfAnAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com/a":               "example.com",
		"https://evil.test/@example.com":      "evil.test",
		"https://evil.test/?to=a@example.com": "evil.test",
		"https://example.com@evil.test/x":     "evil.test",
		"jane@example.com":                    "example.com",
		"example.com":                         "example.com",
	} {
		if got := SiteOf(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if !SiteIn("docs.example.com", []string{"https://example.com/start"}) || SiteIn("badexample.com", []string{"example.com"}) {
		t.Error("a site is matched wrongly")
	}
}

// Checks start only when a policy asks for them.
func TestChecksAreOffByDefault(t *testing.T) {
	compile := func(doc string) *Set {
		raw := []byte("version: 1\n" + doc)
		p, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Compile(p, raw, "test")
		if err != nil {
			t.Fatal(err)
		}
		return NewSet(c)
	}
	s := compile("mode: monitor\n")
	if s.WatchesBrowser() || s.HasLimits() {
		t.Error("an empty policy watches something")
	}
	for _, d := range []Reaction{DefaultUnusualBehavior, DefaultConflicts, DefaultMemory} {
		if d != ReactOff {
			t.Errorf("a check is %s by default", d)
		}
	}
	if s = compile("rules: [{id: r, when: {any: [{browser.site_in: [example.com]}]}, then: deny}]\n"); !s.WatchesBrowser() {
		t.Error("a rule about the browser needs the page")
	}
	if s = compile("limits: {tokens_per_day: 5}\n"); !s.HasLimits() {
		t.Error("a token limit is a limit")
	}
}

// A site that no address can match would block nothing, or everything,
// without anybody noticing. Such an entry does not sign.
func TestREQ_GRD021_SitesThatMatchNothingAreErrors(t *testing.T) {
	for doc, bad := range map[string]bool{
		`browser: {blocked_sites: ["*"]}`:                              true,
		`browser: {blocked_sites: ["*evil.test"]}`:                     true,
		`browser: {blocked_sites: ["evil.*"]}`:                         true,
		`browser: {blocked_sites: [".evil.test"]}`:                     true,
		`browser: {blocked_sites: ["evil..test"]}`:                     true,
		`browser: {blocked_sites: ["[::1]"]}`:                          true,
		`browser: {allowed_sites: ["exa mple.com"]}`:                   true,
		`browser: {allowed_sites: ["*.*.example.com"]}`:                true,
		`browser: {allowed_sites: []}`:                                 true,
		`rules: [{id: r, when: {browser.site_in: ["*"]}, then: deny}]`: true,
		`browser: {blocked_sites: []}`:                                 false,
		`browser: {blocked_sites: ["*.evil.test", "bücher.example", "my_host", "localhost:3000", "10.0.0.1", "https://a.test/x"]}`: false,
		`rules: [{id: r, when: {browser.site_in: ["*.a.test", "file:"]}, then: deny}]`:                                             false,
	} {
		raw := []byte("version: 1\n" + doc + "\n")
		is := Lint(raw)
		p, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Compile(p, raw, "test")
		if HasErrors(is) != bad || (err != nil) != bad {
			t.Errorf("%s: lint %v, load %v, want an error: %v", doc, is, err, bad)
		}
	}
	if !SiteIn("xn--bcher-kva.example", []string{"bücher.example"}) || !SiteIn("www.bücher.example", []string{"xn--bcher-kva.example"}) {
		t.Error("the two ways to write a site are not the same")
	}
}

func TestLintNamesWhatTheMemoryCheckMisses(t *testing.T) {
	is := Lint([]byte("version: 1\ndetect: {memory: block}\n"))
	if len(is) != 1 || strings.Contains(is[0].Message, "everywhere") || !strings.Contains(is[0].Message, "a shell command") {
		t.Errorf("got %v", is)
	}
}
