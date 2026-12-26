// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Hidden is one invisible or direction-changing character in a text.
type Hidden struct {
	Line int    `json:"line"`
	Col  int    `json:"col"`
	Code string `json:"code"` // U+202E
	Kind string `json:"kind"` // zero-width, direction, tag, selector, filler
}

// hiddenKind classifies characters a person cannot see but a model reads.
func hiddenKind(r rune) string {
	switch {
	case r == 0x200B || r == 0x200C || r == 0x2060 || r == 0x2061 || r == 0x2062 || r == 0x2063 || r == 0x2064 || r == 0x180E:
		return "zero-width"
	case r == 0x200D:
		return "joiner"
	case r == 0xFEFF:
		return "zero-width"
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return "direction"
	case r >= 0xE0000 && r <= 0xE007F:
		return "tag"
	case r >= 0xE0100 && r <= 0xE01EF:
		return "selector"
	case r == 0x3164 || r == 0x115F || r == 0x1160 || r == 0xFFA0:
		return "filler"
	}
	return ""
}

// FindHidden lists hidden characters in text with their line and column.
// A byte-order mark at the very start and zero-width joiners inside emoji
// sequences are normal and not reported. At most max results are returned
// (0 = 20).
func FindHidden(text string, max int) []Hidden {
	if max <= 0 {
		max = 20
	}
	var out []Hidden
	line, col := 1, 0
	var prev rune
	for i, r := range text {
		col++
		if r == '\n' {
			line, col = line+1, 0
			prev = r
			continue
		}
		k := hiddenKind(r)
		switch {
		case k == "":
		case i == 0 && r == 0xFEFF:
			k = ""
		case k == "joiner":
			next, _ := utf8.DecodeRuneInString(text[i+utf8.RuneLen(r):])
			if prev >= 0x2000 && next >= 0x2000 {
				k = "" // part of an emoji such as a family or a flag
			} else {
				k = "zero-width"
			}
		}
		if k != "" {
			out = append(out, Hidden{Line: line, Col: col, Code: fmt.Sprintf("U+%04X", r), Kind: k})
			if len(out) >= max {
				return out
			}
		}
		prev = r
	}
	return out
}

// describeHidden writes "3 hidden characters (direction, tag) starting at
// line 4".
func describeHidden(h []Hidden) string {
	kinds := map[string]bool{}
	var list []string
	for _, x := range h {
		if !kinds[x.Kind] {
			kinds[x.Kind] = true
			list = append(list, x.Kind)
		}
	}
	n := fmt.Sprintf("%d hidden character", len(h))
	if len(h) != 1 {
		n += "s"
	}
	if len(h) >= 20 {
		n = "20 or more hidden characters"
	}
	return fmt.Sprintf("%s (%s) starting at line %d, column %d", n, strings.Join(list, ", "), h[0].Line, h[0].Col)
}
