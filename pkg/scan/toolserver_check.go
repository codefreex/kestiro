// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan/flow"
)

// A tool that checks its path or address before it opens it is less serious.
// This file tells such a check from a function that is only named like one.

var argumentCheckRe = regexp.MustCompile(`(?i)\b((?:\w+\.)*(?:_?(?:validate|check|ensure|assert|verify|resolve_?safe|safe|sanitize|restrict|is_?(?:safe|allowed|inside|within|valid|under)|require)\w*(?:path|dir|file|repo|root|url|uri|host|address|allowed|inside|within)\w*|is_relative_to|commonpath|isPathWithin\w*|isPathInside))\s*\(`)

var (
	declaredBefore = regexp.MustCompile(`\b(?:def|func|fun|function\s*\*?)\s*(?:\([^()\n]*\)\s*)?$`)
	declaredAfter  = regexp.MustCompile(`^\)\s*(?::\s*[\w$][^;{}()]*|throws\s[^;{}()]*)?(?:\{|=>)`)

	// A check decides something, or makes a safe value of a bad one.
	decidesRe = regexp.MustCompile(`\b(?:if|elif|unless|when|switch|raise|throw|assert|panic|reject|abort)\b|\s\?\s|(?i:starts_?with|has_?prefix|relative_?to|path\.relative|common(?:path|prefix)|base_?name|secure_?filename|is_?local|\.includes|\.contains|allow|permit)`)

	callRe      = regexp.MustCompile(`(#?[\w$]+)\s*\(`)
	otherNameRe = regexp.MustCompile(`([\w$]+)\s+as\s+([\w$]+)`)
	assignedRe  = regexp.MustCompile(`(?m)([\w$]+)[ \t]*(?::=|=)[ \t]*((?:[\w$]+\.)*[\w$]+)[ \t]*;?[ \t]*\r?$`)
	jsPairRe    = regexp.MustCompile(`([\w$]+)\s*:\s*([\w$]+)\s*[,}]`)
	jsModuleRe  = regexp.MustCompile(`\bimport\s+([\w$]+)\s*(?:,[^;'"]*)?from\s*['"]([^'"\n]+)['"]|([\w$]+)\s*=\s*require\(\s*['"]([^'"\n]+)['"]\s*\)`)
	jsExportRe  = regexp.MustCompile(`(?:\bexport\s+default|\bmodule\.exports\s*=)\s+(?:async\s+)?(?:function\b\s*\*?\s*)?([\w$]*)`)
)

// lineSpan is a range of lines, both ends included.
type lineSpan struct{ from, to int }

// toolFunc is a function in a file.
type toolFunc struct {
	rel string
	flow.Func
}

// key names a function like a step of the data-flow engine does.
func (f toolFunc) key() string { return f.rel + ":" + itoa(f.Start) + " " + f.Name }

// toolSource is the text of a file without comments.
type toolSource struct {
	code     string
	inString []bool
	at       []int // where each line begins, from line 1 on
}

func (s *toolSource) lines() int { return len(s.at) - 2 }

func (s *toolSource) span(p lineSpan) (int, int) {
	to := min(max(p.to, p.from), s.lines())
	return s.at[min(p.from, to)], s.at[to+1]
}

// toolCode is the code that the arguments of the tools were followed through.
type toolCode struct {
	langs map[string]Lang
	texts map[string]string
	funcs map[string][]flow.Func
	files map[string]*toolSource
	// opens are the functions through which an argument reaches the line that
	// opens a path or an address. Such a function is no check.
	opens map[string]bool
	onWay map[string]bool // those of the finding that is looked at

	named map[Lang]map[string][]toolFunc // the functions by name
	alias map[string][]string            // other names for them
	bound map[string][]string            // names for a whole module, with its path
}

func newToolCode(in []flow.Input, tools []*toolFile, files []File, res *flow.Result) *toolCode {
	c := &toolCode{langs: map[string]Lang{}, texts: map[string]string{}, funcs: res.Funcs, files: map[string]*toolSource{}, opens: map[string]bool{}}
	for _, f := range files {
		c.langs[f.Rel] = f.Lang
	}
	for _, i := range in {
		c.texts[i.Path] = i.Text
	}
	for _, t := range tools {
		c.texts[t.rel] = t.original
	}
	for _, f := range res.Findings {
		if f.Sink != flow.Path && f.Sink != flow.SSRF {
			continue
		}
		s := c.source(f.File)
		if from, to := s.span(lineSpan{f.Line, f.Line}); f.Sink == flow.Path && onlyLooks(s.code[from:to]) {
			continue // a check looks at the file too
		}
		for _, g := range c.way(f) {
			c.opens[g.key()] = true
		}
	}
	return c
}

func (c *toolCode) source(rel string) *toolSource {
	s := c.files[rel]
	if s == nil {
		s = &toolSource{at: []int{0, 0}}
		s.code, s.inString = stripCommentsMask(c.langs[rel], c.texts[rel])
		for i := range len(s.code) {
			if s.code[i] == '\n' {
				s.at = append(s.at, i+1)
			}
		}
		s.at = append(s.at, len(s.code))
		c.files[rel] = s
	}
	return s
}

// around is the innermost function around a line.
func (c *toolCode) around(rel string, line int) (toolFunc, bool) {
	best, ok := flow.Func{}, false
	for _, g := range c.funcs[rel] {
		if g.Start <= line && line <= g.End && (!ok || g.End-g.Start <= best.End-best.Start) {
			best, ok = g, true
		}
	}
	return toolFunc{rel, best}, ok
}

// way are the functions from the tool of a finding to its line.
func (c *toolCode) way(f flow.Finding) []toolFunc {
	var out []toolFunc
	for _, s := range f.Steps {
		for rel, fns := range c.funcs {
			if strings.HasPrefix(s, rel+":") {
				for _, g := range fns {
					if h := (toolFunc{rel, g}); h.key() == s {
						out = append(out, h)
					}
				}
			}
		}
	}
	if g, ok := c.around(f.File, f.Line); ok {
		out = append(out, g)
	}
	return out
}

// foldName ignores the case of the first letter: the engine writes the
// methods of C# with a small one.
func foldName(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func (c *toolCode) index() {
	if c.named != nil {
		return
	}
	c.named, c.alias, c.bound = map[Lang]map[string][]toolFunc{}, map[string][]string{}, map[string][]string{}
	other := func(name, of string) {
		name, of = foldName(name), foldName(of[strings.LastIndexByte(of, '.')+1:])
		if name != of && !slices.Contains(c.alias[name], of) {
			c.alias[name] = append(c.alias[name], of)
		}
	}
	for rel, fns := range c.funcs {
		l := c.langs[rel]
		if c.named[l] == nil {
			c.named[l] = map[string][]toolFunc{}
		}
		for _, g := range fns {
			n := foldName(g.Name)
			c.named[l][n] = append(c.named[l][n], toolFunc{rel, g})
		}
	}
	for rel, text := range c.texts {
		l := c.langs[rel]
		if l != LangJava && l != LangCSharp {
			for _, m := range otherNameRe.FindAllStringSubmatch(text, -1) {
				other(m[2], m[1])
			}
			for _, m := range assignedRe.FindAllStringSubmatch(text, -1) {
				other(m[1], m[2])
			}
		}
		if l != LangJS {
			continue
		}
		for _, m := range jsPairRe.FindAllStringSubmatch(text, -1) { // { load: safeLoad } renames both ways
			other(m[2], m[1])
			other(m[1], m[2])
		}
		for _, m := range jsModuleRe.FindAllStringSubmatch(text, -1) {
			n := foldName(m[1] + m[3])
			c.bound[n] = append(c.bound[n], moduleName(m[2]+m[4]))
		}
	}
}

// moduleName is the last part of the path of a module, without its ending.
func moduleName(p string) string {
	dir, base := path.Split(p)
	if base = strings.TrimSuffix(base, path.Ext(base)); base == "index" && dir != "" {
		return path.Base(dir)
	}
	return base
}

// defined are the functions of the project that a call can mean.
func (c *toolCode) defined(l Lang, call string) []toolFunc {
	c.index()
	var out []toolFunc
	names := []string{foldName(call[strings.LastIndexByte(call, '.')+1:])}
	for i := 0; i < len(names) && i < 50; i++ {
		out = append(out, c.named[l][names[i]]...)
		for _, n := range c.alias[names[i]] {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	if l != LangJS {
		return out
	}
	for _, n := range names {
		for _, mod := range c.bound[n] {
			for rel, fns := range c.funcs {
				if moduleName(rel) != mod {
					continue
				}
				exported := []string{"default"}
				for _, m := range jsExportRe.FindAllStringSubmatch(c.texts[rel], -1) {
					exported = append(exported, m[1])
				}
				for _, g := range fns {
					if g.Name != "" && slices.Contains(exported, g.Name) {
						out = append(out, toolFunc{rel, g})
					}
				}
			}
		}
	}
	return out
}

// checks says whether a call with the name of a check can be one. When the
// project holds the function, its body must decide something and must not be
// what opens the path or the address.
func (c *toolCode) checks(l Lang, call string, seen map[string]bool) bool {
	defs := c.defined(l, call)
	for _, d := range defs {
		if c.opens[d.key()] || c.onWay[d.key()] {
			return false
		}
	}
	for _, d := range defs {
		if seen[d.key()] {
			continue
		}
		seen[d.key()] = true
		s := c.source(d.rel)
		from, to := s.span(lineSpan{d.Start, d.End})
		for _, m := range decidesRe.FindAllStringIndex(s.code[from:to], -1) {
			if at := from + m[0]; (s.inString == nil || !s.inString[at]) && !c.names(d, from, at) {
				return true
			}
		}
		if c.checkIn(d.rel, lineSpan{d.Start, d.End}, seen) != "" {
			return true
		}
	}
	return len(defs) == 0
}

// names says whether a place is in the name of the function that begins at
// from: a name like allowed_path decides nothing.
func (c *toolCode) names(g toolFunc, from, at int) bool {
	if g.Name == "" {
		return false
	}
	i := strings.Index(c.source(g.rel).code[from:], g.Name[1:])
	return i >= 0 && from+i-1 <= at && at < from+i+len(g.Name)
}

// checkIn is the name of the first check that a piece of code calls, or "".
// Only calls count: not the name of a function where it is declared, not a
// comment and not a text.
func (c *toolCode) checkIn(rel string, p lineSpan, seen map[string]bool) string {
	s, l := c.source(rel), c.langs[rel]
	from, to := s.span(p)
	for _, m := range argumentCheckRe.FindAllStringSubmatchIndex(s.code[from:to], -1) {
		name, open := s.code[from+m[2]:from+m[3]], from+m[1]-1
		if s.inString != nil && s.inString[from+m[2]] || declaredBefore.MatchString(s.code[max(from, from+m[2]-200):from+m[2]]) {
			continue
		}
		if l != LangPython && l != LangGo {
			if end := closeAt(s.code, open); end > 0 && declaredAfter.MatchString(s.code[end:min(len(s.code), end+300)]) {
				continue
			}
		}
		if c.checks(l, name, seen) {
			return name
		}
	}
	return ""
}

// argumentCheck is the name of a function that looks like a check of a path
// or address and that is called on the way of a finding: in the tool itself,
// in the functions that hand its argument on, in whatever file they are, and
// in the functions beside them that these use.
func (c *toolCode) argumentCheck(t *toolFile, f flow.Finding) string {
	start := t.toolAt(f.SourceLine)
	if start == 0 {
		return ""
	}
	s := c.source(t.rel)
	last := min(s.lines(), start+400)
	for _, n := range t.starts {
		if n > f.SourceLine && n <= last {
			last = n - 1
		}
	}

	// The lines of the tool.
	tool := lineSpan{start, last}
	own, ok := c.around(t.rel, f.SourceLine)
	if ok && own.Start >= start {
		tool.to = min(last, own.End)
	} else if open := map[Lang]byte{LangJS: '(', LangGo: '{'}[t.lang]; open != 0 { // a function without a name
		if i := strings.IndexByte(s.code[s.at[start]:], open); i >= 0 {
			if end := closeAt(s.code, s.at[start]+i); end > 0 {
				if to := 1 + strings.Count(s.code[:end], "\n"); to >= f.SourceLine {
					tool.to = min(last, to)
				}
			}
		}
	}

	type part struct {
		rel string
		lineSpan
	}
	parts, have := []part{{t.rel, tool}}, map[string]bool{}
	add := func(g toolFunc) {
		if (g.rel != t.rel || g.Start < start || g.Start > tool.to) && !have[g.key()] {
			have[g.key()] = true
			parts = append(parts, part{g.rel, lineSpan{g.Start, g.End}})
		}
	}
	c.onWay = map[string]bool{own.key(): ok}
	for _, g := range c.way(f) {
		c.onWay[g.key()] = true
		add(g)
	}
	// The functions beside them that they use; in the file of the tool only
	// those below it that belong to it.
	for i := 0; i < len(parts); i++ {
		p := parts[i]
		src := c.source(p.rel)
		from, to := src.span(p.lineSpan)
		calls := map[string]bool{}
		for _, m := range callRe.FindAllStringSubmatch(src.code[from:to], -1) {
			calls[foldName(m[1])] = true
		}
		for _, g := range c.funcs[p.rel] {
			h := toolFunc{p.rel, g}
			if have[h.key()] || p.rel == t.rel && (g.Start <= tool.to || g.End > last) {
				continue
			}
			if calls[foldName(g.Name)] {
				add(h)
			}
		}
	}
	for _, p := range parts {
		if name := c.checkIn(p.rel, p.lineSpan, map[string]bool{}); name != "" {
			return name
		}
	}
	return ""
}
