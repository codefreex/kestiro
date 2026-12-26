// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"regexp"
	"strings"
)

// Advisories rarely list the vulnerable functions in a field of their own,
// but most name them in the text. Names found there are only looked for as
// calls that lead to the package, so a wrong one finds nothing.

var (
	codeSpanRe  = regexp.MustCompile("`([^`\n]{2,80})`")
	callNameRe  = regexp.MustCompile(`(?:^|[^\w.$:#\\/-])((?:[A-Za-z_$][\w$]*(?:\.|::|#|->|\\))*[A-Za-z_$][\w$]*)\((?:[^()\n]{0,40})\)`)
	wordFuncRe  = regexp.MustCompile("(?:^|[\\s(])[`'\"]?((?:[A-Za-z_$][\\w$]*(?:\\.|::|#|->))*[A-Za-z_$][\\w$]*)[`'\"]? (?:function|method|class|constructor|helper|filter)\\b")
	funcWordRe  = regexp.MustCompile("\\b(?:function|method|class|constructor)s? [`'\"]?((?:[A-Za-z_$][\\w$]*(?:\\.|::|#|->))*[A-Za-z_$][\\w$]*)[`'\"]?(?:$|[\\s,;)]|\\.(?:\\s|$))")
	symbolRe    = regexp.MustCompile(`^(?:[A-Za-z_$][\w$]*(?:\.|::|#|->|\\))*[A-Za-z_$][\w$]*$`)
	fenceRe     = regexp.MustCompile("(?s)```.*?```")
	hasUpperRe  = regexp.MustCompile(`[a-z][A-Z]|_|^[A-Z][a-z]+[A-Z]`)
	sepReplacer = strings.NewReplacer("::", ".", "#", ".", "->", ".", `\`, ".")
)

// plainWords are English or language words that the patterns above catch and
// that are never the name of a package's own function.
var plainWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`the a an this that these those is are was were be of in on for from with without via and or not no
		each every any all its their our your which when where while some such same other new default specific given following
		affected vulnerable dangerous accessible ordinary serialized template bodyless constant malicious built-in builtin
		internal public private static async anonymous callback custom generic normal regular single main first second
		function method class constructor object string number array map true false null none nil undefined self
		console.log json.stringify json.parse object.assign object.create object.keys object.prototype array.isarray string.replace
		date.now math.random settimeout setinterval process.exit buffer.alloc buffer.from buffer.concat promise.all regexp
		tostring valueof hasownproperty print len str int range isinstance getattr setattr alert eval exec if for while return
		require import typeof sizeof main test printf malloc free memcpy system fs.readfile fs.writefile child_process.exec os.system`) {
		m[w] = true
	}
	return m
}()

// NamedFunctions reads the functions an advisory names in its text. strong
// holds the names in the summary, which say what the flaw is in; the rest of
// the text also names helpers, examples and safe alternatives.
func NamedFunctions(summary, details string) (strong, all []string) {
	add := func(list []string, s string) []string {
		s = strings.Trim(strings.TrimSpace(s), "`'\"$.")
		low := strings.ToLower(sepReplacer.Replace(s))
		if len(s) < 3 || len(s) > 80 || plainWords[low] || !symbolRe.MatchString(s) {
			return list
		}
		return appendUnique(list, sepReplacer.Replace(s))
	}
	scan := func(text string, list []string) []string {
		for _, m := range callNameRe.FindAllStringSubmatch(text, -1) {
			list = add(list, m[1])
		}
		for _, re := range []*regexp.Regexp{wordFuncRe, funcWordRe} {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				// A plain lower-case word is a name only when it is marked as code.
				if hasUpperRe.MatchString(m[1]) || strings.ContainsAny(m[1], ".:#") || strings.Contains(m[0], "`") {
					list = add(list, m[1])
				}
			}
		}
		return list
	}
	spans := func(text string, list []string) []string {
		for _, m := range codeSpanRe.FindAllStringSubmatch(text, -1) {
			s := m[1]
			if i := strings.IndexByte(s, '('); i > 0 {
				s = s[:i]
			}
			if hasUpperRe.MatchString(s) || strings.ContainsAny(s, ".:#") || strings.Contains(m[1], "(") {
				list = add(list, s)
			}
		}
		return list
	}
	strong = spans(summary, scan(summary, nil))
	body := fenceRe.ReplaceAllString(details, " ") // examples and exploits
	all = append([]string{}, strong...)
	for _, s := range spans(body, scan(body, nil)) {
		if len(all) >= 24 {
			break
		}
		all = appendUnique(all, s)
	}
	return strong, all
}
