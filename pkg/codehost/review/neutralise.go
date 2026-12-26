// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultFieldMax caps one neutralised text when the caller gives no cap.
const DefaultFieldMax = 1500

// zwj is the zero-width joiner put inside @mentions, #123 references and
// link schemes so GitHub does not turn them into notifications or links.
// Neutralise removes every zero-width character from its input first, so
// the only joiners in the output are the ones it put there.
const zwj = "\u200d"

var (
	htmlComment     = regexp.MustCompile(`(?s)<!--.*?(-->|$)`)
	imageInline     = regexp.MustCompile(`!\[[^\[\]]*\]\((?:[^()]|\([^()]*\))*\)`)
	imageRef        = regexp.MustCompile(`!\[[^\[\]]*\]\[[^\[\]]*\]`)
	linkInline      = regexp.MustCompile(`\[([^\[\]]*)\]\((?:[^()]|\([^()]*\))*\)`)
	linkRef         = regexp.MustCompile(`\[([^\[\]]*)\]\[[^\[\]]*\]`)
	linkDefinition  = regexp.MustCompile(`(?m)^[ \t]{0,3}\[[^\[\]]+\]:[ \t]*\S.*$`)
	htmlTag         = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9:-]*(\s[^<>]*)?/?>|<![^<>]*>|<\?[^<>]*\?>`)
	fenceRun        = regexp.MustCompile("~{3,}")
	issueRef        = regexp.MustCompile(`#(\d)`)
	ghRef           = regexp.MustCompile(`(?i)\b(gh)-(\d)`)
	schemeSep       = regexp.MustCompile(`://`)
	wwwPrefix       = regexp.MustCompile(`(?i)\b(www)\.`)
	markdownEscaper = strings.NewReplacer(
		`\`, `\\`, `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`, `|`, `\|`,
	)
	htmlEscaper = strings.NewReplacer(`&`, `&amp;`, `<`, `&lt;`, `>`, `&gt;`)
)

// Neutralise turns text that came from a scanner, a SARIF file or a model
// into plain text that is safe to place inside a GitHub comment written by
// Kestiro. The result:
//
//   - has no control or invisible formatting characters (bidirectional
//     overrides, zero-width characters);
//   - has no markdown images (dropped) and no markdown links (only the link
//     text stays; reference definitions are dropped);
//   - has no raw HTML (tags and comments are removed, then &, < and > are
//     escaped, so nothing can fake Kestiro's hidden review marker);
//   - cannot notify anyone or link issues: @mentions, e-mail addresses,
//     #123 and GH-123 references and URL schemes get a zero-width joiner;
//   - has no code spans or fences (backticks become apostrophes, ~~~ runs
//     collapse) and markdown punctuation is escaped;
//   - is one line (all whitespace collapses to single spaces);
//   - is at most max characters (runes) long, ending in "…" when cut.
//
// max <= 0 means DefaultFieldMax.
func Neutralise(s string, max int) string {
	if max <= 0 {
		max = DefaultFieldMax
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = stripInvisible(s)

	// Structure first, while the original markup is still intact.
	s = htmlComment.ReplaceAllString(s, " ")
	s = linkDefinition.ReplaceAllString(s, " ")
	for i := 0; i < 8; i++ { // nested brackets unwrap one level per pass
		before := s
		s = imageInline.ReplaceAllString(s, "")
		s = imageRef.ReplaceAllString(s, "")
		s = linkInline.ReplaceAllString(s, "$1")
		s = linkRef.ReplaceAllString(s, "$1")
		if s == before {
			break
		}
	}
	s = htmlTag.ReplaceAllString(s, " ")

	// Code spans and fences.
	s = strings.ReplaceAll(s, "`", "'")
	s = fenceRun.ReplaceAllString(s, "~")

	// One line.
	s = strings.Join(strings.Fields(s), " ")

	// Escaping: HTML first (so entities written by the source cannot decode
	// into tags or mentions), then markdown punctuation.
	s = htmlEscaper.Replace(s)
	s = markdownEscaper.Replace(s)
	if s != "" && strings.ContainsRune("#>-+=", rune(s[0])) {
		s = `\` + s
	}

	// Notifications and automatic links.
	s = strings.ReplaceAll(s, "@", "@"+zwj)
	s = issueRef.ReplaceAllString(s, "#"+zwj+"$1")
	s = ghRef.ReplaceAllString(s, "$1"+zwj+"-$2")
	s = schemeSep.ReplaceAllString(s, ":/"+zwj+"/")
	s = wwwPrefix.ReplaceAllString(s, "$1"+zwj+".")

	return truncateRunes(s, max)
}

// stripInvisible drops control characters (except newline and tab, which
// later collapse to spaces) and Unicode format characters (category Cf:
// bidirectional controls, zero-width characters, the byte-order mark, soft
// hyphens), which can hide or reorder text.
func stripInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		case r == utf8.RuneError:
			return -1
		}
		return r
	}, s)
}

// truncateRunes cuts s to at most max runes, ending in "…" when cut. It
// never leaves a lone trailing backslash that would escape the next
// character of the surrounding comment.
func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	r := []rune(s)[:max-1]
	out := strings.TrimRight(string(r), " ")
	// Count trailing backslashes: an odd number means the last one was
	// cut from its escaped character.
	n := 0
	for i := len(out) - 1; i >= 0 && out[i] == '\\'; i-- {
		n++
	}
	if n%2 == 1 {
		out = out[:len(out)-1]
	}
	return out + "…"
}
