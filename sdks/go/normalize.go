// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// norm is one value in the forms the rules read.
type norm struct {
	decoded string // percent and entity decoded, NUL removed
	lower   string // decoded, lower case, spaces collapsed
	sql     string // lower, with SQL comments turned into spaces
	compact string // lower, without spaces and control characters
	path    string // decoded, lower case, \ as /
	hadNUL  bool
}

func (n *norm) form(name string) string {
	switch name {
	case "sql":
		return n.sql
	case "compact":
		return n.compact
	case "path":
		return n.path
	case "decoded":
		return n.decoded
	}
	return n.lower
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for ; i < len(b); i++ {
				if b[i] >= 'A' && b[i] <= 'Z' {
					b[i] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (r *Rules) normalize(s string) norm {
	s = clip(s, r.Limits.Value)
	d := s
	for i := 0; i < 3; i++ {
		next := r.unescapeEntities(foldOverlong(percentDecode(d)))
		if next == d {
			break
		}
		d = next
	}
	var n norm
	if strings.IndexByte(d, 0) >= 0 || strings.Contains(s, "%00") {
		n.hadNUL = true
		d = strings.ReplaceAll(d, "\x00", "")
	}
	n.decoded = d
	low := asciiLower(d)
	n.lower = collapseSpace(low)
	n.sql = n.lower
	if strings.Contains(n.lower, "/*") {
		n.sql = collapseSpace(stripSQLComments(n.lower))
	}
	n.compact = compact(low)
	n.path = strings.ReplaceAll(low, `\`, "/")
	return n
}

func percentDecode(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 5
					continue
				}
			}
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var overlong = strings.NewReplacer(
	"\xc0\xae", ".", "\xc0\xaf", "/", "\xc1\x9c", `\`, "\xe0\x80\xae", ".", "\xe0\x80\xaf", "/",
	"\uff0e", ".", "\uff0f", "/", "\uff3c", `\`, "\u2215", "/", "\u2216", `\`)

func foldOverlong(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return overlong.Replace(s)
		}
	}
	return s
}

var reEntity = regexp.MustCompile(`&(?:#(\d{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)`)

func (r *Rules) unescapeEntities(s string) string {
	if strings.IndexByte(s, '&') < 0 {
		return s
	}
	return reEntity.ReplaceAllStringFunc(s, func(m string) string {
		g := reEntity.FindStringSubmatch(m)
		var v uint64
		switch {
		case g[1] != "":
			v, _ = strconv.ParseUint(g[1], 10, 32)
		case g[2] != "":
			v, _ = strconv.ParseUint(g[2], 16, 32)
		default:
			if t, ok := r.Entities[asciiLower(g[3])]; ok {
				return t
			}
			return m
		}
		if v > 0x10ffff || v >= 0xd800 && v <= 0xdfff {
			return m
		}
		return string(rune(v))
	})
}

func isSpace(c rune) bool {
	return c == ' ' || c >= '\t' && c <= '\r' || c == 0xa0
}

func collapseSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, c := range s {
		if isSpace(c) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(c)
	}
	return b.String()
}

func compact(s string) string {
	return strings.Map(func(c rune) rune {
		if c <= ' ' || c == 0x7f || c == 0xa0 {
			return -1
		}
		return c
	}, s)
}

// stripSQLComments turns /* ... */ into a space and keeps the body of a
// MySQL /*! ... */ comment, which the database runs.
func stripSQLComments(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "/*")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteByte(' ')
		body, rest, _ := strings.Cut(s[i+2:], "*/")
		if strings.HasPrefix(body, "!") {
			b.WriteString(strings.TrimLeft(body[1:], "0123456789"))
			b.WriteByte(' ')
		}
		s = rest
	}
}
