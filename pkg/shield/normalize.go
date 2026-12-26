// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxDecodeRounds bounds repeated percent-decoding (double and triple
// encoding are common evasion tricks; more rounds than that are not).
const maxDecodeRounds = 3

// maxInspect caps how many bytes of one value the rules look at. Attack
// shapes sit near the start of a value; very long values are truncated so
// one request cannot make inspection slow.
const maxInspect = 16 << 10

// norm is one input value in the forms the rules need.
type norm struct {
	raw     string // as received (after the transport's own decoding)
	decoded string // percent and entity decoded, overlong UTF-8 folded, NUL removed
	lower   string // decoded, lower case, whitespace collapsed
	sql     string // lower with SQL comments turned into spaces
	compact string // lower with every control and space character removed
	hadNUL  bool   // a NUL byte appeared at any stage
}

func normalize(s string) norm {
	if len(s) > maxInspect {
		s = s[:maxInspect]
	}
	n := norm{raw: s}
	d := s
	for i := 0; i < maxDecodeRounds; i++ {
		next := percentDecode(d)
		next = foldOverlong(next)
		if strings.ContainsRune(next, '&') {
			next = html.UnescapeString(next)
		}
		if next == d {
			break
		}
		d = next
	}
	if strings.ContainsRune(d, 0) || strings.Contains(strings.ToLower(s), "%00") {
		n.hadNUL = true
		d = strings.ReplaceAll(d, "\x00", "")
	}
	n.decoded = d
	n.lower = collapseSpace(strings.ToLower(d))
	n.sql = collapseSpace(stripSQLComments(n.lower))
	n.compact = compact(n.lower)
	return n
}

// percentDecode decodes %XX and %uXXXX sequences. Invalid sequences are
// kept as they are (url.QueryUnescape would fail on the whole string).
func percentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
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
		b.WriteByte(c)
	}
	return b.String()
}

// foldOverlong maps the overlong UTF-8 encodings of '.', '/' and '\' that
// old path decoders accepted (for example %c0%ae) to the plain characters,
// and replaces full-width variants with ASCII.
func foldOverlong(s string) string {
	if utf8.ValidString(s) && !strings.ContainsAny(s, "\uff0e\uff0f\uff3c\u2215\u2216") {
		return s
	}
	r := strings.NewReplacer(
		"\xc0\xae", ".", "\xc0\xaf", "/", "\xc1\x9c", `\`, "\xc0\x2e", ".", "\xc0\x2f", "/",
		"\xe0\x80\xae", ".", "\xe0\x80\xaf", "/", "\xf0\x80\x80\xae", ".", "\xf0\x80\x80\xaf", "/",
		"\uff0e", ".", "\uff0f", "/", "\uff3c", `\`, "\u2215", "/", "\u2216", `\`,
	)
	return r.Replace(s)
}

func collapseSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v' || r == 0xa0 {
			if !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// stripSQLComments replaces /* ... */ comments (including MySQL /*! ... */
// version comments, whose body is kept) with a space.
func stripSQLComments(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, "/*")
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		rest := s[i+2:]
		j := strings.Index(rest, "*/")
		body := rest
		if j >= 0 {
			body = rest[:j]
			s = rest[j+2:]
		} else {
			s = ""
		}
		if strings.HasPrefix(body, "!") {
			// MySQL executes /*!50000 select */; keep the body.
			body = strings.TrimLeft(body[1:], "0123456789")
			b.WriteString(" " + body + " ")
		} else {
			b.WriteByte(' ')
		}
		if j < 0 {
			break
		}
	}
	return b.String()
}

func compact(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cleanPath returns the request path in the forms the traversal rules use:
// the escaped path as sent and its decoded form with backslashes as slashes.
func cleanPath(u *url.URL) string {
	p := u.EscapedPath()
	if u.RawPath == "" && u.Path != "" {
		p = u.Path
	}
	return p
}
