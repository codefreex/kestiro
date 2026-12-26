// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/verify"
)

// rangeStyle is how a package manager writes version ranges.
type rangeStyle int

const (
	npmRange rangeStyle = iota
	composerRange
	cargoRange
	poetryRange
	pythonRange // PEP 440
	rubyRange
)

var (
	rangePart  = regexp.MustCompile(`^(\^|~>|~=|~|>=|<=|>|<|===|==|=|!=)?\s*v?([0-9][0-9A-Za-z.+*-]*)$`)
	rangeSplit = regexp.MustCompile(`\s*,\s*|\s+`)
	rangeOps   = regexp.MustCompile(`(\^|~>|~=|~|>=|<=|>|<|===|==|=|!=)\s+`)
)

func segments(v string) int { return len(strings.Split(strings.SplitN(v, "-", 2)[0], ".")) }

func cut(v string, n int) string {
	p := strings.Split(strings.SplitN(v, "-", 2)[0], ".")
	return strings.Join(p[:min(n, len(p))], ".")
}

// raise moves a version range so that it starts at to and keeps its kind: a
// project that accepts later patches still does. It returns the parts, because
// Ruby writes them as several strings. ok is false when the text is not a
// range Kestiro understands (a Git address, a folder, an alias).
func raise(spec, to string, st rangeStyle) (parts []string, ok bool) {
	s := strings.TrimSpace(spec)
	switch strings.ToLower(s) {
	case "", "*", "x", "latest", ">= 0", ">=0":
		return []string{s}, true
	}
	wide := map[rangeStyle]string{npmRange: "^" + to, composerRange: "^" + to, cargoRange: to, poetryRange: "^" + to, pythonRange: ">=" + to, rubyRange: ">= " + to}[st]
	gap := ""
	if st == rubyRange {
		gap = " "
	}
	if strings.Contains(s, "|") {
		for _, alt := range regexp.MustCompile(`\|+`).Split(s, -1) {
			if _, ok := raise(alt, to, st); !ok {
				return nil, false
			}
		}
		return []string{wide}, true
	}
	list := rangeSplit.Split(rangeOps.ReplaceAllString(s, "$1"), -1)
	upper := ""
	for _, p := range list {
		m := rangePart.FindStringSubmatch(p)
		if m == nil {
			return nil, false
		}
		op, v := m[1], m[2]
		if strings.HasPrefix(op, "<") && (verify.CompareVersions(to, v) < 0 || op == "<=" && verify.CompareVersions(to, v) == 0) {
			upper = op + gap + v
		}
		if len(list) > 1 {
			continue
		}
		if strings.ContainsAny(v, "*x") {
			if st == pythonRange {
				return []string{"~=" + to}, true
			}
			return []string{wide}, true
		}
		switch op {
		case "":
			return []string{to}, true
		case "^", "=", "==", "===":
			return []string{op + gap + to}, true
		case ">=", ">":
			return []string{">=" + gap + to}, true
		case "~":
			if st == composerRange && segments(v) < 3 {
				return []string{"^" + to}, true
			}
			return []string{"~" + to}, true
		case "~=", "~>":
			if segments(v) >= segments(to) {
				return []string{op + gap + to}, true
			}
			return []string{op + gap + cut(to, segments(v)), ">=" + gap + to}, true
		}
	}
	if upper == "" {
		return []string{wide}, true
	}
	return []string{">=" + gap + to, upper}, true
}

// raised is raise for the package managers that write one string.
func raised(spec, to string, st rangeStyle) (string, bool) {
	p, ok := raise(spec, to, st)
	sep := ","
	if st == npmRange {
		sep = " "
	}
	return strings.Join(p, sep), ok
}

// exactly is a range that only allows one version.
func exactly(to string, st rangeStyle) string {
	switch st {
	case cargoRange:
		return "=" + to
	case pythonRange:
		return "==" + to
	}
	return to
}

// insertJSON puts "key": "value" at the start of the object at path, and makes
// the objects that are missing. The rest of the text stays as it is.
func insertJSON(text string, at []string, key, value string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(text))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", false
	}
	pos, depth, more := int(dec.InputOffset()), 0, dec.More()
	for len(at) > 0 && more {
		found := false
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return "", false
			}
			if t == at[0] {
				if v, err := dec.Token(); err != nil || v != json.Delim('{') {
					return "", false
				}
				found = true
				break
			}
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return "", false
			}
		}
		if !found {
			break
		}
		at, depth, pos, more = at[1:], depth+1, int(dec.InputOffset()), dec.More()
	}
	unit := "  "
	if m := regexp.MustCompile(`\{\r?\n([ \t]+)"`).FindStringSubmatch(text); m != nil {
		unit = m[1]
	}
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	var b strings.Builder
	quote := func(s string) string {
		j, _ := json.Marshal(s)
		return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(j))
	}
	for i, o := range at {
		b.WriteString(nl + strings.Repeat(unit, depth+1+i) + quote(o) + ": {")
	}
	b.WriteString(nl + strings.Repeat(unit, depth+1+len(at)) + quote(key) + ": " + quote(value))
	for i := len(at); i > 0; i-- {
		b.WriteString(nl + strings.Repeat(unit, depth+i) + "}")
	}
	if more {
		b.WriteString(",")
	} else {
		b.WriteString(nl + strings.Repeat(unit, depth))
	}
	return text[:pos] + b.String() + text[pos:], true
}
