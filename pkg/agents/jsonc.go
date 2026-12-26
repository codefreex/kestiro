// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import (
	"bytes"
	"strings"
)

// StripJSONC turns JSON with comments (// and /* */), trailing commas and a
// byte-order mark into plain JSON. Line breaks are kept, so line numbers in
// the result match the original file. Text inside strings is never changed.
func StripJSONC(b []byte) []byte {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var out bytes.Buffer
	out.Grow(len(b))
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out.WriteByte('\n')
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				if b[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			i++
		case c == ',':
			j := i + 1
			for j < len(b) && strings.IndexByte(" \t\r\n", b[j]) >= 0 {
				j++
			}
			// A comment between the comma and the closing bracket still
			// makes it a trailing comma.
			if j+1 < len(b) && b[j] == '/' && (b[j+1] == '/' || b[j+1] == '*') {
				rest := StripJSONC(b[j:])
				k := 0
				for k < len(rest) && strings.IndexByte(" \t\r\n", rest[k]) >= 0 {
					k++
				}
				if k < len(rest) && (rest[k] == '}' || rest[k] == ']') {
					continue
				}
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// HasComments reports whether a JSON file uses comments or trailing commas,
// which a plain JSON rewrite would lose.
func HasComments(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	return !bytes.Equal(bytes.TrimSpace(StripJSONC(b)), bytes.TrimSpace(b))
}

// lineOf returns the 1-based line of byte offset off in b.
func lineOf(b []byte, off int) int {
	if off < 0 || off > len(b) {
		return 0
	}
	return bytes.Count(b[:off], []byte("\n")) + 1
}

// keyLine finds the line where the JSON object key name is written, starting
// the search at byte offset from. It returns 0 when the key is not found.
func keyLine(b []byte, name string, from int) int {
	if from < 0 || from > len(b) {
		from = 0
	}
	needle := []byte(`"` + jsonEscape(name) + `"`)
	for off := from; off < len(b); {
		i := bytes.Index(b[off:], needle)
		if i < 0 {
			return 0
		}
		j := off + i + len(needle)
		for j < len(b) && strings.IndexByte(" \t\r\n", b[j]) >= 0 {
			j++
		}
		if j < len(b) && b[j] == ':' {
			return lineOf(b, off+i)
		}
		off += i + 1
	}
	return 0
}

// keyOffset is keyLine's byte offset version (-1 when not found).
func keyOffset(b []byte, name string) int {
	needle := []byte(`"` + jsonEscape(name) + `"`)
	for off := 0; off < len(b); {
		i := bytes.Index(b[off:], needle)
		if i < 0 {
			return -1
		}
		j := off + i + len(needle)
		for j < len(b) && strings.IndexByte(" \t\r\n", b[j]) >= 0 {
			j++
		}
		if j < len(b) && b[j] == ':' {
			return off + i
		}
		off += i + 1
	}
	return -1
}

func jsonEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}
