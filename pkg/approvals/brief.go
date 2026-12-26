// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package approvals

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/codefreex/kestiro/pkg/redact"
)

// A person who approves an action must know what they approve. A title is
// short, so when it leaves something out it says so, the whole action is
// kept with the request, and every place that shows the request says what
// is missing. An agent cannot hide a command behind a long harmless start,
// or behind characters that change how text looks.

// Keys in a request's Data about its title.
const (
	// DataWhole is the whole action, with secrets masked. It stays on this
	// computer unless the person shares what agents send.
	DataWhole = "whole_action"
	// DataLeftOut says in words what the title does not show.
	DataLeftOut = "not_shown"
	// DataCut is set when the title shows only a part of the command, the
	// statement or the values.
	DataCut = "title_cut"
)

// maxWhole bounds the whole action kept with a request.
const maxWhole = 20_000

// Brief is an action as a person reads it before answering.
type Brief struct {
	What    string // the title
	Whole   string // everything, when the title does not show it
	LeftOut string // what the title leaves out, in words
	Cut     bool
}

// Into adds what the title leaves out to a request's data.
func (b Brief) Into(data map[string]any) {
	if b.LeftOut == "" {
		return
	}
	data[DataWhole], data[DataLeftOut] = b.Whole, b.LeftOut
	if b.Cut {
		data[DataCut] = true
	}
}

// BriefText shortens text (a command, a statement) to about n characters.
// It keeps the start and the end, since what matters can stand at either.
func BriefText(prefix, name, text string, n int) Brief {
	text = Readable(redact.String(text))
	short, left := shorten(text, n)
	b := Brief{What: prefix + short}
	if left > 0 {
		b.Cut, b.Whole = true, wholeOf(text)
		b.LeftOut = fmt.Sprintf("%d characters from the middle of the %s", left, name)
	}
	return b
}

// BriefArgs lists the values of a call after prefix, and keeps all of them
// when they do not fit.
func BriefArgs(prefix string, args map[string]any) Brief {
	b := Brief{What: prefix}
	if len(args) == 0 {
		return b
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for i, k := range keys {
		if i == 6 {
			b.Cut = true
			parts = append(parts, fmt.Sprintf("and %d more", len(keys)-i))
			break
		}
		v, left := shorten(Readable(redact.String(encode(args[k], ""))), 60)
		b.Cut = b.Cut || left > 0
		parts = append(parts, Readable(k)+"="+v)
	}
	list, left := shorten(strings.Join(parts, ", "), 360)
	b.What, b.Cut = b.What+" with "+list, b.Cut || left > 0
	if b.Cut {
		b.LeftOut = "some of the values it is called with"
		b.Whole = WholeArgs(args)
	}
	return b
}

// WholeArgs is every value of a call, masked, one per line.
func WholeArgs(args map[string]any) string {
	return wholeOf(Readable(redact.String(encode(args, "  "))))
}

func encode(v any, indent string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	_ = enc.Encode(v)
	return strings.TrimSpace(b.String())
}

func wholeOf(s string) string { return Fit(s, maxWhole) }

// Fit is s in at most about n characters, saying in the middle how much is
// left out.
func Fit(s string, n int) string {
	short, _ := shorten(s, n)
	return short
}

// shorten keeps about n characters of s and says how many it leaves out.
func shorten(s string, n int) (string, int) {
	r := []rune(s)
	if len(r) <= n {
		return s, 0
	}
	tail := n / 3
	left := len(r) - n
	return fmt.Sprintf("%s ... (%d characters not shown) ... %s", string(r[:n-tail]), left, string(r[len(r)-tail:])), left
}

// Readable shows characters that would change how text looks (terminal
// control sequences, writing direction, invisible characters) by their
// code. New lines and tabs stay.
func Readable(s string) string {
	hidden := func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r))
	}
	if !strings.ContainsFunc(s, hidden) {
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	var b strings.Builder
	for _, r := range strings.ReplaceAll(s, "\r\n", "\n") {
		if hidden(r) {
			fmt.Fprintf(&b, "<U+%04X>", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
