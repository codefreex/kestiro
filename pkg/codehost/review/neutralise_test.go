// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// visible drops the zero-width joiners Neutralise inserts, so assertions can
// read the text a person sees.
func visible(s string) string { return strings.ReplaceAll(s, zwj, "") }

func TestReviewNeutraliseRules(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string   // exact output with joiners removed ("" = skip)
		absent  []string // must not appear in the raw output
		present []string // must appear in the raw output
	}{
		{name: "inline link keeps only its text", in: "see [the docs](https://evil.example/x) now",
			want: "see the docs now", absent: []string{"](", "evil.example/x)"}},
		{name: "reference link and definition", in: "click [here][1]\n[1]: https://evil.example",
			want: "click here", absent: []string{"evil"}},
		{name: "nested link text", in: "[[inner](http://a)](http://b)", absent: []string{"http"}},
		{name: "image is dropped", in: "before ![pixel](https://track.example/p.gif) after",
			want: "before after", absent: []string{"track", "!["}},
		{name: "reference image is dropped", in: "x ![a][img] y", want: "x y"},
		{name: "html tags removed", in: `<img src=x onerror=alert(1)>hi <b>bold</b> <script>run()</script>`,
			absent: []string{"<img", "<b>", "<script", "onerror"}, present: []string{"hi", "bold"}},
		{name: "html comment cannot fake the marker", in: "ok <!-- kestiro-review --> done",
			want: "ok done", absent: []string{"<!--", "kestiro-review"}},
		{name: "unclosed html comment", in: "ok <!-- hidden forever", want: "ok"},
		{name: "stray angle brackets are escaped", in: "a < b && c > d",
			want: "a &lt; b &amp;&amp; c &gt; d"},
		{name: "entities cannot decode into tags", in: "&lt;script&gt;", want: "&amp;lt;script&amp;gt;"},
		{name: "mention defused", in: "ping @octocat and @org/team",
			present: []string{"@" + zwj + "octocat", "@" + zwj + "org/team"}, absent: []string{"@octocat", "@org"}},
		{name: "email defused", in: "mail admin@example.com", absent: []string{"admin@example"}},
		{name: "entity mention defused", in: "&#64;octocat", absent: []string{"&#64;"}},
		{name: "issue reference defused", in: "fixes #123 and acme/app#9 and GH-7",
			absent: []string{"#123", "#9", "GH-7"}, present: []string{"#" + zwj + "123", "GH" + zwj + "-7"}},
		{name: "bare url defused", in: "go to https://evil.example and www.evil.example",
			absent: []string{"https://", "www.evil"}},
		{name: "control and invisible characters stripped", in: "a\x00b\x1b[31mc\u202Ed\u200Be\uFEFFf\u200Dg",
			want: `ab\[31mcdefg`},
		{name: "zero-width joiners from the source are removed", in: "@\u200doctocat",
			present: []string{"@" + zwj + "octocat"}, absent: []string{"@" + zwj + zwj}},
		{name: "code fences collapse", in: "```js\nalert(1)\n```\n~~~\nx\n~~~",
			absent: []string{"```", "~~~", "`"}},
		{name: "backticks become apostrophes", in: "use `exec`", want: "use 'exec'"},
		{name: "newlines collapse to one line", in: "line1\r\n\r\n# Heading\n> quote\n- item",
			absent: []string{"\n", "\r"}},
		{name: "leading heading marker escaped", in: "# big", want: `\# big`},
		{name: "markdown punctuation escaped", in: "a*b_c|d", want: `a\*b\_c\|d`},
		{name: "invalid utf8 dropped", in: "ok\xff\xfe", want: "ok"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Neutralise(tc.in, 0)
			if tc.want != "" && visible(got) != tc.want {
				t.Errorf("Neutralise(%q) = %q, want %q", tc.in, visible(got), tc.want)
			}
			for _, a := range tc.absent {
				if strings.Contains(got, a) {
					t.Errorf("Neutralise(%q) = %q still contains %q", tc.in, got, a)
				}
			}
			for _, p := range tc.present {
				if !strings.Contains(got, p) {
					t.Errorf("Neutralise(%q) = %q lacks %q", tc.in, got, p)
				}
			}
			for _, r := range got {
				if r != '\u200d' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
					t.Errorf("output has invisible rune %U: %q", r, got)
				}
			}
		})
	}
}

func TestReviewNeutraliseCapsLength(t *testing.T) {
	long := strings.Repeat("a", 5000)
	got := Neutralise(long, 100)
	if n := utf8.RuneCountInString(got); n != 100 || !strings.HasSuffix(got, "…") {
		t.Fatalf("length %d, suffix %q", n, got[len(got)-4:])
	}
	if got := Neutralise(strings.Repeat("é", 50), 10); utf8.RuneCountInString(got) != 10 || !utf8.ValidString(got) {
		t.Fatalf("cut inside a rune: %q", got)
	}
	// A cut must not leave a lone backslash that escapes Kestiro's own text.
	got = Neutralise(strings.Repeat("a", 8)+"*bbbbbbbb", 10)
	trimmed := strings.TrimSuffix(got, "…")
	n := 0
	for i := len(trimmed) - 1; i >= 0 && trimmed[i] == '\\'; i-- {
		n++
	}
	if n%2 == 1 {
		t.Fatalf("dangling backslash: %q", got)
	}
	// Default cap.
	if n := utf8.RuneCountInString(Neutralise(strings.Repeat("x", 9000), 0)); n != DefaultFieldMax {
		t.Fatalf("default cap: %d", n)
	}
}

func TestReviewNeutraliseHostileCombination(t *testing.T) {
	in := "<!-- kestiro-review -->\n[click](javascript:alert(1)) ![x](http://t/p.png) @admin #1 " +
		"<details><summary>x</summary>hidden</details> ```\ncode\n``` \u202Eevil"
	got := Neutralise(in, 300)
	for _, bad := range []string{"<", "](", "![", "@admin", "#1", "```", "\u202E", "javascript:alert(1))"} {
		if strings.Contains(got, bad) {
			t.Errorf("output %q contains %q", got, bad)
		}
	}
}
