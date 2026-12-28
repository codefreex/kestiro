// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// The code engine is pattern based with intra-file taint tracking: a
// variable assigned from untrusted input (request data, model output, or
// browser URL data) is tainted, taint flows through further assignments, a
// sanitizer stops it, and a rule fires when a dangerous call receives a
// tainted value. It does not follow calls across functions or files, so its
// findings are leads until the model review or a reproduction confirms them.
// Languages the data-flow engine reads (flowrules.go) are also followed
// through calls into other functions and files.

type taintMode int

const (
	taintNone     taintMode = iota // fire on the pattern alone
	taintRequired                  // fire only with untrusted input
	taintRaises                    // fire always; untrusted input raises severity
)

type srcSet int

const (
	srcRequest srcSet = 1 << iota
	srcLLM
	srcDOM
)

type sinkPat struct {
	re *regexp.Regexp
	pf *prefilter
	// also must all match the statement too.
	also []*regexp.Regexp
	// fileNeeds must match somewhere in the file.
	fileNeeds *regexp.Regexp
	// strip removes harmless text from the statement before also and not
	// are checked (for example $wpdb->prefix).
	strip *regexp.Regexp
	// wholeLine checks also against the whole line, not just the text
	// from the sink onwards.
	wholeLine bool
}

type codeRule struct {
	rule  *Rule
	lang  Lang
	sinks []sinkPat
	taint taintMode
	src   srcSet
	// not skips a match when it matches the statement (sanitizer, safe form).
	not *regexp.Regexp
	// weak is the severity used by taintRaises when no untrusted input is seen.
	weak core.Severity
	// afterMatch takes the statement from the end of the sink match.
	afterMatch bool
	// window > 0 looks at the next lines; -1 means the whole file.
	window int
	// missing: fire only when this is absent from the window.
	missing *regexp.Regexp
	// present: fire regardless of missing when this is in the window.
	present *regexp.Regexp
	// fileNot skips the whole file when it matches.
	fileNot *regexp.Regexp
	// allowBuilt runs the rule on non-minified build output (browser code).
	allowBuilt bool
	// cut ends the statement at its first match (for example one object).
	cut *regexp.Regexp
	// inString lets the sink match inside a string literal (header names).
	inString bool
}

var codeRules []*codeRule

func addCode(crs ...*codeRule) {
	for _, c := range crs {
		if c.rule.Languages == nil {
			c.rule.Languages = []Lang{c.lang}
		}
		if RuleByID(c.rule.ID) == nil {
			register(c.rule)
		}
		for i := range c.sinks {
			c.sinks[i].pf = newPrefilter(c.sinks[i].re)
		}
		codeRules = append(codeRules, c)
	}
}

// Source patterns per language.
var requestSources = map[Lang]*regexp.Regexp{
	LangJS:     regexp.MustCompile(`\b(?:req|request)\.(?:query|body|params|headers|cookies|files|originalUrl|url|param\(|get\(|header\()|\bctx\.(?:query|params|request\.(?:body|query)|req\.body)\b|\bevent\.(?:body|queryStringParameters|pathParameters|multiValueQueryStringParameters)\b|\bsearchParams\.get\(|\bformData\.get\(|\bc\.req\.(?:query|param|json|header|parseBody)\(`),
	LangPython: regexp.MustCompile(`\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|FILES|COOKIES|META|body|query_params|path_params|get_json\(|get_data\(|stream)`),
	LangGo:     regexp.MustCompile(`\b(?:r|req|request)\.(?:URL\.Query\(\)|URL\.Path|URL\.RawQuery|FormValue\(|PostFormValue\(|Form\b|PostForm\b|Header\.Get\(|Body\b|Cookie\(|PathValue\()|\b(?:c|ctx)\.(?:Query|Param|PostForm|FormValue|QueryParam|Params|GetHeader|DefaultQuery|DefaultPostForm|Bind\w*|ShouldBind\w*|BodyParser)\(|\bmux\.Vars\(|\bchi\.URLParam\(`),
	LangPHP:    regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\[\s*['"](?:HTTP_\w+|REQUEST_URI|QUERY_STRING|PATH_INFO|PHP_SELF)['"]|\$request->(?:input|get|query|post|all|route|header|cookie|json)\(|\bRequest::(?:input|get|query|all)\(|\brequest\(\s*['"]|php://input`),
	LangJava:   regexp.MustCompile(`\b(?:request|req|httpRequest|servletRequest|httpServletRequest)\.(?:getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getQueryString|getRequestURI|getRequestURL|getCookies|getInputStream|getReader|getPathInfo)\(`),
	LangRuby:   regexp.MustCompile(`\bparams\b|\brequest\.(?:params|body|headers|query_string|path|url|referer|cookies|raw_post)\b|\bcookies\[`),
}

var llmSources = map[Lang]*regexp.Regexp{
	LangJS:     regexp.MustCompile(`\.chat\.completions\.create\(|\.messages\.create\(|\.responses\.create\(|\bgenerateText\(|\bstreamText\(|\bgenerateObject\(|\.choices\[0\]|\.output_text\b|\.content\[0\]\.text|\bcompletion\.(?:choices|content|text)\b|\b(?:llm|model|chain|agent)\.(?:invoke|call|predict|run|generateContent)\(|\bollama\.(?:chat|generate)\(`),
	LangPython: regexp.MustCompile(`\.chat\.completions\.create\(|\.messages\.create\(|\.responses\.create\(|\bChatCompletion\.create\(|\.choices\[0\]|\.output_text\b|\.content\[0\]\.text|\blitellm\.completion\(|\b(?:llm|chain|agent|model|chat)\.(?:invoke|predict|run|generate|generate_content)\(|\bollama\.(?:chat|generate)\(`),
	LangGo:     regexp.MustCompile(`\.CreateChatCompletion\(|\.Messages\.New\(|\.Choices\[0\]\.Message\.Content|\.Content\[0\]\.Text|\.GenerateContent\(`),
	LangPHP:    regexp.MustCompile(`->chat\(\)->create\(|\['choices'\]\[0\]|->choices\[0\]`),
	LangJava:   regexp.MustCompile(`\.chat\(\)\.completions\(\)\.create\(|getChoices\(\)\.get\(0\)|\.generate\(`),
	LangRuby:   regexp.MustCompile(`\.chat\(parameters:|dig\("choices", 0`),
}

// paramSources mark variables filled with untrusted data by something
// other than an assignment: framework-bound handler parameters and C
// out-parameters. Group 1 is the variable name. Filled in per language.
var paramSources = map[Lang][]*regexp.Regexp{}

var domSources = regexp.MustCompile(`\b(?:window\.|document\.)?location\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|referrer|baseURI)\b|\bwindow\.name\b|\bURLSearchParams\(|\bsearchParams\.get\(|\b(?:event|e|evt|msg|message)\.data\b`)

// Assignment patterns: group 1 is the left side, group 2 the right side.
var assignRes = map[Lang][]*regexp.Regexp{
	LangJS: {
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=\s*([^=>].*)$`),
		regexp.MustCompile(`^\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*\+?=\s*([^=].*)$`),
	},
	LangPython: {
		regexp.MustCompile(`^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::\s*[^=]+)?\+?=\s*([^=].*)$`),
		regexp.MustCompile(`^\s*for\s+([A-Za-z_][\w, ]*)\s+in\s+(.+):`),
		regexp.MustCompile(`^\s*with\s+(.+)\s+as\s+([A-Za-z_]\w*)`),
	},
	LangGo: {
		regexp.MustCompile(`^\s*(?:var\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?:[\w.\[\]*]+\s*)?:?\+?=\s*([^=].*)$`),
	},
	LangPHP: {
		regexp.MustCompile(`^\s*\$(\w+)\s*(?:\.=|\+=|=)\s*([^=].*)$`),
		regexp.MustCompile(`foreach\s*\((.+?)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)\s*\)`),
	},
	LangJava: {
		regexp.MustCompile(`^\s*(?:final\s+)?(?:[\w.<>\[\],? ]+\s+)?(\w+)\s*\+?=\s*([^=].*)$`),
	},
	LangRuby: {
		regexp.MustCompile(`^\s*(@{0,2}\w+)\s*(?:\|\||\+)?=\s*([^=~].*)$`),
	},
}

// swapped marks patterns whose groups are (right, left).
var swappedAssign = map[*regexp.Regexp]bool{}

func init() {
	swappedAssign[assignRes[LangPython][2]] = true
	swappedAssign[assignRes[LangPHP][1]] = true
}

// sanitizers stop taint: numeric parsing, escaping, base names, quoting.
var sanitizerRe = regexp.MustCompile(`(?i)\b(?:atoi|parseint|parsefloat|parseuint|parsebool|number|int|float|intval|floatval|boolval|integer\.parseint|long\.parselong|uuid\.parse|to_i|to_f|escape\w*|quote\w*|sanitize\w*|basename|secure_filename|getfilename|file_name|filename|filepath\.base|path\.base|html\.escape|htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|shlex\.quote|encodeuricomponent|dompurify|bleach|validator|isdigit|isnumeric|ctype_digit|abs)\s*\(`)

// taintSet is the tainted variables of one file and where they came from.
// Taint is kept per function ("scope"): a variable named like one that
// holds request data in another function is not tainted by it.
type taintSet struct {
	vars  map[string]int         // name -> first line it was tainted on (any scope)
	at    map[string]map[int]int // name -> scope -> line it was tainted on
	scope []int                  // scope of each line (nil: the whole file is one scope)
	re    *regexp.Regexp
	php   bool
}

func (t *taintSet) scopeOf(i int) int {
	if len(t.scope) == 0 || i < 0 {
		return 0
	}
	if i >= len(t.scope) {
		return t.scope[len(t.scope)-1]
	}
	return t.scope[i]
}

// add taints name from line i (0-based). It reports whether that is new.
func (t *taintSet) add(name string, i int) bool {
	if t.at == nil {
		t.at = map[string]map[int]int{}
	}
	sc := t.scopeOf(i)
	if t.at[name] == nil {
		t.at[name] = map[int]int{}
	}
	if _, ok := t.at[name][sc]; ok {
		return false
	}
	t.at[name][sc] = i + 1
	if _, ok := t.vars[name]; !ok {
		t.vars[name] = i + 1
	}
	return true
}

func (t *taintSet) build() {
	if len(t.vars) == 0 {
		t.re = nil
		return
	}
	names := make([]string, 0, len(t.vars))
	for n := range t.vars {
		names = append(names, regexp.QuoteMeta(n))
	}
	sort.Strings(names)
	if t.php {
		t.re = regexp.MustCompile(`\$(` + strings.Join(names, "|") + `)\b`)
	} else {
		t.re = regexp.MustCompile(`(?:^|[^\w$.])(` + strings.Join(names, "|") + `)\b`)
	}
}

// find returns a variable used in s that is tainted in the scope of line i
// (0-based), and the line it was tainted on.
func (t *taintSet) find(s string, i int) (string, int, bool) {
	if t.re == nil {
		return "", 0, false
	}
	sc := t.scopeOf(i)
	for _, m := range t.re.FindAllStringSubmatch(s, -1) {
		if ln, ok := t.at[m[1]][sc]; ok {
			return m[1], ln, true
		}
	}
	return "", 0, false
}

// scopeStart marks lines that begin a new function, per language. Java and
// unknown languages keep one scope per file.
var scopeStart = map[Lang]*regexp.Regexp{
	LangGo:     regexp.MustCompile(`^func\b`),
	LangPython: regexp.MustCompile(`^\s*(?:async\s+)?def\s`),
	LangRuby:   regexp.MustCompile(`^\s*def\s`),
	LangPHP:    regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\w`),
	LangJava:   regexp.MustCompile(`^\s+(?:(?:public|private|protected|static|final|synchronized)\s+)+[\w<>\[\], ?]+\s+\w+\s*\([^;]*$`),
	LangJS:     regexp.MustCompile(`^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\b|^(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>|^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(?:get|post|put|patch|delete|all|use|route|handle|on)\s*\(`),
}

// scopes numbers the functions of a file, line by line.
func scopes(lang Lang, lines []string) []int {
	re := scopeStart[lang]
	if re == nil {
		return nil
	}
	out := make([]int, len(lines))
	cur := 0
	for i, l := range lines {
		if re.MatchString(l) {
			cur++
		}
		out[i] = cur
	}
	return out
}

// untaintedNames are never tainted by an assignment: Go's error and ok
// results of a call that reads request data are not the data itself.
var untaintedNames = map[Lang]map[string]bool{LangGo: {"err": true, "ok": true, "_": true}}

var identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// lhsNames extracts variable names from an assignment's left side.
func lhsNames(lang Lang, lhs string) []string {
	lhs = strings.TrimSpace(lhs)
	if lang == LangJS && (strings.HasPrefix(lhs, "{") || strings.HasPrefix(lhs, "[")) {
		var out []string
		inner := strings.Trim(lhs, "{}[] ")
		for _, part := range strings.Split(inner, ",") {
			part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "..."))
			if i := strings.Index(part, "="); i >= 0 {
				part = part[:i]
			}
			if i := strings.Index(part, ":"); i >= 0 {
				part = part[i+1:]
			}
			if n := identRe.FindString(strings.TrimSpace(part)); n != "" {
				out = append(out, n)
			}
		}
		return out
	}
	var out []string
	for _, part := range strings.Split(lhs, ",") {
		if n := identRe.FindString(strings.TrimSpace(part)); n != "" && n != "_" {
			out = append(out, strings.TrimLeft(n, "@"))
		}
	}
	return out
}

var (
	pyRouteDeco   = regexp.MustCompile(`^\s*@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|api_route|websocket)\(|^\s*@(?:api_view|require_http_methods|app\.\w+)\b`)
	pyDef         = regexp.MustCompile(`^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)`)
	pyParamSource = regexp.MustCompile(`\b(?:Query|Body|Form|Path|Header|Cookie|File)\s*\(`)
	javaParamAnn  = regexp.MustCompile(`@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute)(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]]+\s+(\w+)`)
)

// taintVars finds variables that carry untrusted data in one file.
func taintVars(lang Lang, lines []string, src *regexp.Regexp) *taintSet {
	t := &taintSet{vars: map[string]int{}, php: lang == LangPHP, scope: scopes(lang, lines)}
	if src == nil {
		return t
	}
	// Parameters filled from the request by the framework. They say nothing
	// about answers of language models.
	fromRequest := src == requestSources[lang]
	for i, l := range lines {
		if !fromRequest {
			break
		}
		switch lang {
		case LangPython:
			m := pyDef.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			route := false
			for j := i - 1; j >= 0 && j >= i-4; j-- {
				if strings.TrimSpace(lines[j]) == "" {
					break
				}
				if pyRouteDeco.MatchString(lines[j]) {
					route = true
				}
			}
			params := strings.Split(m[1], ",")
			firstIsRequest := len(params) > 0 && strings.TrimSpace(strings.SplitN(params[0], ":", 2)[0]) == "request"
			for _, p := range params {
				name := strings.TrimSpace(strings.SplitN(strings.SplitN(p, ":", 2)[0], "=", 2)[0])
				name = strings.TrimLeft(name, "*")
				if name == "" || name == "self" || name == "cls" || name == "request" {
					continue
				}
				if route || firstIsRequest || pyParamSource.MatchString(p) {
					t.add(name, i)
				}
			}
		case LangJava:
			for _, m := range javaParamAnn.FindAllStringSubmatch(l, -1) {
				t.add(m[1], i)
			}
		}
		// Parameters bound from the request by the framework, and C
		// buffers filled by read/recv/fgets (group 1 is the variable).
		for _, re := range paramSources[lang] {
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				t.add(m[1], i)
			}
		}
	}
	t.build()
	for pass := 0; pass < 3; pass++ {
		changed := false
		for i, l := range lines {
			for _, re := range assignRes[lang] {
				m := re.FindStringSubmatch(l)
				if m == nil {
					continue
				}
				lhs, rhs := m[1], m[2]
				if swappedAssign[re] {
					lhs, rhs = m[2], m[1]
				}
				if sanitizerRe.MatchString(rhs) {
					continue
				}
				_, _, viaVar := t.find(rhs, i)
				if !src.MatchString(rhs) && !viaVar {
					continue
				}
				for _, n := range lhsNames(lang, lhs) {
					if untaintedNames[lang][n] {
						continue
					}
					if t.add(n, i) {
						changed = true
					}
				}
				break
			}
		}
		if !changed {
			break
		}
		t.build()
	}
	return t
}

// statement returns the text from line i (starting at col) until brackets
// balance, at most 4 more lines.
func statement(lines []string, i, col int) string {
	s := lines[i][col:]
	depth := bracketDepth(s)
	for j := i + 1; depth > 0 && j < len(lines) && j <= i+4; j++ {
		s += "\n" + lines[j]
		depth += bracketDepth(lines[j])
	}
	return s
}

func bracketDepth(s string) int {
	d := 0
	for _, c := range s {
		switch c {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
		}
	}
	return d
}

// codeAnalyzer runs the pattern rules over source files.
func codeAnalyzer(rc *runCtx) []Hit {
	byLang := map[Lang][]*codeRule{}
	for _, c := range codeRules {
		if rc.kinds[c.rule.Kind] {
			byLang[c.lang] = append(byLang[c.lang], c)
		}
	}
	var hits []Hit
	for _, f := range rc.files {
		if rc.ctx.Err() != nil {
			break
		}
		rules := byLang[f.Lang]
		if len(rules) == 0 || f.Test || !rc.reports(f.Rel) {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		minified := isMinified(f.Rel, b)
		if minified {
			continue
		}
		hits = append(hits, runCodeRules(f, string(b), rules)...)
		if f.Lang == LangHTML {
			hits = append(hits, htmlHits(f, string(b), byLang[LangJS])...)
		}
	}
	if rc.kinds[KindCode] {
		found, res := flowHits(rc)
		hits = mergeFlow(hits, found, res)
	}
	return hits
}

func runCodeRules(f File, raw string, rules []*codeRule) []Hit {
	text, strMask := stripCommentsMask(f.Lang, raw)
	lines := strings.Split(text, "\n")
	tview := taintView(f.Lang, text, strMask)
	tlines := strings.Split(tview, "\n")
	lineStart := make([]int, len(lines))
	for i, off := 1, 0; i < len(lines); i++ {
		off += len(lines[i-1]) + 1
		lineStart[i] = off
	}
	insideString := func(line, col int) bool {
		at := lineStart[line] + col
		return strMask != nil && at < len(strMask) && strMask[at]
	}
	rawLines := strings.Split(raw, "\n")
	taints := map[srcSet]*taintSet{}
	taintFor := func(s srcSet) []*taintSet {
		var out []*taintSet
		for _, one := range []srcSet{srcRequest, srcLLM, srcDOM} {
			if s&one == 0 {
				continue
			}
			if t, ok := taints[one]; ok {
				out = append(out, t)
				continue
			}
			var re *regexp.Regexp
			switch one {
			case srcRequest:
				re = requestSources[f.Lang]
			case srcLLM:
				re = llmSources[f.Lang]
			case srcDOM:
				if f.Lang == LangJS || f.Lang == LangHTML {
					re = domSources
				}
			}
			t := taintVars(f.Lang, tlines, re)
			t.build()
			taints[one] = t
			out = append(out, t)
		}
		return out
	}
	sourceRes := func(s srcSet) []*regexp.Regexp {
		var out []*regexp.Regexp
		if s&srcRequest != 0 && requestSources[f.Lang] != nil {
			out = append(out, requestSources[f.Lang])
		}
		if s&srcLLM != 0 && llmSources[f.Lang] != nil {
			out = append(out, llmSources[f.Lang])
		}
		if s&srcDOM != 0 && (f.Lang == LangJS || f.Lang == LangHTML) {
			out = append(out, domSources)
		}
		return out
	}
	idx := newTextIndex(text)
	var hits []Hit
	for _, c := range rules {
		if f.Built && !c.allowBuilt {
			continue
		}
		if c.fileNot != nil && c.fileNot.MatchString(text) {
			continue
		}
		src := c.src
		if src == 0 {
			src = srcRequest
		}
		var sinks []sinkPat
		for _, sp := range c.sinks {
			if idx.may(sp.pf) {
				sinks = append(sinks, sp)
			}
		}
		if len(sinks) == 0 {
			continue
		}
		seenLine := map[int]bool{}
		for i, l := range lines {
			for _, sp := range sinks {
				loc := sp.re.FindStringIndex(l)
				if loc == nil {
					continue
				}
				if sp.fileNeeds != nil && !sp.fileNeeds.MatchString(text) {
					continue
				}
				// Code quoted inside a string (an example, a message, a
				// fixture) is not code that runs.
				if !c.inString && insideString(i, loc[0]) {
					continue
				}
				col := loc[0]
				if c.afterMatch {
					col = loc[1]
				}
				stmt := statement(lines, i, col)
				stmtT := statement(tlines, i, col)
				if c.cut != nil {
					if m := c.cut.FindStringIndex(stmt); m != nil {
						stmt = stmt[:m[0]]
						if m[0] < len(stmtT) {
							stmtT = stmtT[:m[0]]
						}
					}
				}
				prefix := l[max(0, loc[0]-40):loc[0]]
				linePrefix := l[:loc[0]]
				if sp.strip != nil {
					stmt = sp.strip.ReplaceAllString(stmt, "")
					stmtT = sp.strip.ReplaceAllString(stmtT, "")
					prefix = sp.strip.ReplaceAllString(prefix, "")
					linePrefix = sp.strip.ReplaceAllString(linePrefix, "")
				}
				okAlso := true
				for _, a := range sp.also {
					target := stmt
					if sp.wholeLine {
						target = linePrefix + stmt
					}
					if !a.MatchString(target) {
						okAlso = false
						break
					}
				}
				if !okAlso {
					continue
				}
				if c.not != nil && c.not.MatchString(prefix+stmt) {
					continue
				}
				if c.window != 0 {
					var win string
					if c.window < 0 {
						win = text
					} else {
						end := min(len(lines), i+1+c.window)
						win = strings.Join(lines[i:end], "\n")
					}
					if c.missing != nil && c.missing.MatchString(win) && (c.present == nil || !c.present.MatchString(win)) {
						continue
					}
					if c.missing == nil && c.present != nil && !c.present.MatchString(win) {
						continue
					}
				}
				sev := c.rule.Severity
				var flow []string
				if c.taint != taintNone {
					tainted := false
					for _, re := range sourceRes(src) {
						if re.MatchString(stmtT) {
							tainted = true
							flow = []string{f.Rel + ":" + itoa(i+1)}
						}
					}
					if !tainted {
						for _, t := range taintFor(src) {
							if name, from, ok := t.find(stmtT, i); ok {
								tainted = true
								flow = []string{f.Rel + ":" + itoa(from) + " " + name, f.Rel + ":" + itoa(i+1)}
								break
							}
						}
					}
					if !tainted {
						if c.taint == taintRequired {
							continue
						}
						sev = c.weak
						if sev == "" {
							sev = core.SevMedium
						}
					}
				}
				if seenLine[i] {
					continue
				}
				seenLine[i] = true
				snippet := ""
				if i < len(rawLines) {
					snippet = rawLines[i]
				}
				h := Hit{Rule: c.rule, File: f.Rel, Line: i + 1, Snippet: snippet, Severity: sev, DataFlow: flow}
				// Untrusted input (a request, the environment, a socket) reaches
				// this line, so the finding is reachable from where that input
				// enters; the description says so and the context must agree.
				h.Context.Reachable = len(flow) > 0
				if len(flow) == 2 {
					h.Description = c.rule.Description + " Untrusted data reaches this line from line " + strings.SplitN(strings.TrimPrefix(flow[0], f.Rel+":"), " ", 2)[0] + "."
				}
				hits = append(hits, h)
				break
			}
		}
	}
	return hits
}
