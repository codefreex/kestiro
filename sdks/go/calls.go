// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"encoding/base64"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// The kinds of dangerous call the library watches.
const (
	CallSQL         = "sql"
	CallShell       = "shell"
	CallFile        = "file"
	CallWeb         = "web"
	CallDeserialize = "deserialize"
	CallTemplate    = "template"
)

// Calls lists every kind of dangerous call.
var Calls = []string{CallSQL, CallShell, CallFile, CallWeb, CallDeserialize, CallTemplate}

// Call is one dangerous call the app is about to make.
type Call struct {
	Kind string `json:"kind"`
	// Text is the SQL statement, shell command, file path, address,
	// serialized data (or the class it names) or template source.
	Text string `json:"text,omitempty"`
	// Args is set for a program started without a shell.
	Args []string `json:"args,omitempty"`
	// Dialect is the database: postgres, mysql, sqlite, mssql or "".
	Dialect string `json:"dialect,omitempty"`
	// Platform is windows when the shell is cmd.exe.
	Platform string `json:"platform,omitempty"`
	// Format is the serialized form: php, pickle, java, dotnet, node, yaml, json, ruby.
	Format string `json:"format,omitempty"`
	// Resolved holds the addresses the host name resolved to, when known.
	Resolved []string `json:"resolved,omitempty"`
	// AllowHosts are the app's own hosts, which are never an attack.
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

var reBase64 = regexp.MustCompile(`^[A-Za-z0-9+/_-]{8,}={0,2}$`)

// variants lists the forms in which an app may use a request value: as
// sent, trimmed, percent-decoded and decoded from base64.
func variants(v string) []string {
	out := []string{v}
	add := func(s string) {
		if len(s) < 2 {
			return
		}
		for _, o := range out {
			if o == s {
				return
			}
		}
		out = append(out, s)
	}
	add(strings.TrimSpace(v))
	if strings.IndexByte(v, '%') >= 0 {
		add(percentDecode(v))
	}
	if strings.IndexByte(v, '+') >= 0 {
		add(percentDecode(strings.ReplaceAll(v, "+", " ")))
	}
	if reBase64.MatchString(v) {
		t := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(v, "="))
		if b, err := base64.RawStdEncoding.DecodeString(t); err == nil && printable(b) {
			add(string(b))
		}
	}
	return out
}

func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f {
			return false
		}
	}
	return true
}

type finding struct {
	rule    string
	monitor bool
}

// CheckCall reports whether one of the request's values changed the meaning
// of a dangerous call. A hit that may block comes before one that may only
// be recorded.
func (r *Rules) CheckCall(inputs []Input, c Call) *Hit {
	if c.Kind == CallDeserialize {
		if h := r.checkClass(c); h != nil {
			return h
		}
	}
	var weak *Hit
	for i, in := range inputs {
		if i >= r.Limits.Inputs {
			break
		}
		if len(in.Value) < 2 || len(in.Value) > 1<<20 {
			continue
		}
		if c.Kind != CallShell && c.Kind != CallWeb && plain(in.Value) && !reBase64.MatchString(in.Value) {
			continue
		}
		for _, v := range variants(in.Value) {
			f := r.checkValue(v, c)
			if f.rule == "" {
				continue
			}
			rule := r.calls[f.rule]
			if rule == nil {
				continue
			}
			h := &Hit{Rule: rule.ID, Category: rule.Category, Severity: rule.Severity, Title: rule.Title, Call: c.Kind,
				Where: in.Where, Name: in.Name, Sample: clip(v, 200), MonitorOnly: f.monitor || rule.MonitorOnly}
			if !h.MonitorOnly {
				return h
			}
			if weak == nil {
				weak = h
			}
		}
	}
	return weak
}

func (r *Rules) checkValue(v string, c Call) finding {
	switch c.Kind {
	case CallSQL:
		return r.checkSQL(v, c.Text, c.Dialect)
	case CallShell:
		if len(c.Args) > 0 {
			return r.checkProgram(v, c)
		}
		return r.checkShell(v, c.Text, c.Platform)
	case CallFile:
		return r.checkFile(v, c.Text)
	case CallWeb:
		return r.checkWeb(v, c)
	case CallDeserialize:
		return r.checkData(v, c)
	case CallTemplate:
		if strings.Contains(c.Text, v) && r.pat["template_code"].MatchString(v) {
			return finding{rule: "app.template"}
		}
	}
	return finding{}
}

// ---------------------------------------------------------------------------
// SQL

type sqlToken struct {
	start, end int
	kind       byte // s string, q quoted name, w word, n number, c comment, p other
}

func wordChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '@' || c >= 0x80
}

func sqlTokens(s, dialect string) []sqlToken {
	var out []sqlToken
	mysql := dialect == "mysql"
	i, n := 0, len(s)
	quoted := func(q byte, escape bool) int {
		j := i + 1
		for j < n {
			switch {
			case escape && s[j] == '\\':
				j += 2
				continue
			case s[j] == q:
				if j+1 < n && s[j+1] == q {
					j += 2
					continue
				}
				return j + 1
			}
			j++
		}
		return n + 1 // not closed
	}
	for i < n {
		c := s[i]
		if c == ' ' || c >= '\t' && c <= '\r' {
			i++
			continue
		}
		start, kind := i, byte('p')
		switch {
		case c == '\'':
			esc := mysql
			if k := len(out) - 1; k >= 0 && out[k].kind == 'w' && out[k].end == i && (s[i-1] == 'e' || s[i-1] == 'E') && out[k].end-out[k].start == 1 {
				esc = true
			}
			kind, i = 's', quoted('\'', esc)
		case c == '"':
			kind, i = 'q', quoted('"', mysql)
			if mysql {
				kind = 's'
			}
		case c == '`':
			kind, i = 'q', quoted('`', false)
		case c == '[' && dialect == "mssql":
			kind = 'q'
			if j := strings.IndexByte(s[i:], ']'); j >= 0 {
				i += j + 1
			} else {
				i = n + 1
			}
		case c == '-' && i+1 < n && s[i+1] == '-', c == '#' && mysql:
			kind = 'c'
			if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
				i += j
			} else {
				i = n
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			kind = 'c'
			if j := strings.Index(s[i+2:], "*/"); j >= 0 {
				i += j + 4
			} else {
				i = n
			}
		case c == '$' && dialect == "postgres" && dollarTag(s[i:]) != "":
			tag := dollarTag(s[i:])
			kind = 's'
			if j := strings.Index(s[i+len(tag):], tag); j >= 0 {
				i += j + 2*len(tag)
			} else {
				i = n + 1
			}
		case c >= '0' && c <= '9':
			kind = 'n'
			for i < n && (wordChar(s[i]) || s[i] == '.') {
				i++
			}
		case wordChar(c):
			kind = 'w'
			for i < n && wordChar(s[i]) {
				i++
			}
		default:
			i++
		}
		out = append(out, sqlToken{start, i, kind})
	}
	return out
}

func dollarTag(s string) string {
	for j := 1; j < len(s) && j < 32; j++ {
		c := s[j]
		if c == '$' {
			return s[:j+1]
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_') {
			return ""
		}
	}
	return ""
}

var statementWords = map[string]bool{"union": true, "select": true, "insert": true, "update": true, "delete": true,
	"drop": true, "alter": true, "create": true, "truncate": true, "exec": true, "execute": true, "or": true, "and": true,
	"xor": true, "into": true}

// checkSQL finds where the value sits in the statement. A value inside one
// string, name or number is data. A value that spans several tokens became
// part of the statement.
func (r *Rules) checkSQL(v, sql, dialect string) finding {
	lv, ls := asciiLower(v), asciiLower(sql)
	if len(lv) > len(ls) || !strings.Contains(ls, lv) {
		return finding{}
	}
	whole := strings.TrimSpace(lv) == strings.TrimSpace(ls)
	toks := sqlTokens(sql, dialect)
	weak := finding{}
	from := 0
	for k := 0; k < 16; k++ {
		i := strings.Index(ls[from:], lv)
		if i < 0 {
			break
		}
		a := from + i
		b := a + len(lv)
		from = a + 1
		switch r.sqlSpan(ls, toks, a, b) {
		case 2:
			return finding{rule: "app.sql", monitor: whole}
		case 1:
			weak = finding{rule: "app.sql", monitor: true}
		}
	}
	return weak
}

// sqlSpan rates the part [a,b) of a statement: 0 data, 1 unusual, 2 attack.
func (r *Rules) sqlSpan(s string, toks []sqlToken, a, b int) int {
	var in []sqlToken
	for _, t := range toks {
		if t.start < b && t.end > a {
			in = append(in, t)
		}
	}
	if len(in) == 0 {
		return 0
	}
	if len(in) == 1 {
		if in[0].kind == 'c' && a <= in[0].start {
			return 2
		}
		return 0
	}
	crossing, comment, semi, word, statement, call, compare, logic, value, words := false, false, false, false, false, false, false, false, false, 0
	var left, right string
	for i, t := range in {
		text := s[t.start:min(t.end, len(s))]
		inside := t.start >= a && t.end <= b
		switch t.kind {
		case 's', 'q':
			if !inside {
				crossing = true
			} else if t.kind == 's' {
				value = true
			}
		case 'c':
			if t.start >= a {
				comment = true
			} else {
				crossing = true
			}
		case 'w':
			words++
			if r.sets["sql_words"][text] {
				word = true
				if statementWords[text] {
					statement = true
				}
			}
			if i+1 < len(in) && s[in[i+1].start] == '(' && in[i+1].start < b {
				call = true
			}
		case 'n':
			value = true
		case 'p':
			switch text {
			case ";":
				if i+1 < len(in) {
					semi = true
				}
			case "=", "<", ">":
				compare = true
				if i > 0 && i+1 < len(in) {
					left, right = s[in[i-1].start:min(in[i-1].end, len(s))], s[in[i+1].start:min(in[i+1].end, len(s))]
				}
			case "|", "&":
				if i+1 < len(in) && in[i+1].start == t.start+1 && s[in[i+1].start] == text[0] {
					logic = true
				}
			case "+", "*", "/", "%", "-", "^", "!", "~":
				if crossing {
					compare = true
				}
			}
		}
	}
	switch {
	case crossing && (comment || semi || word || call || compare || logic):
		return 2
	case crossing:
		return 1
	case comment || semi || logic:
		return 2
	case word && words == len(in):
		if len(in) <= 2 {
			return 0
		}
		if statement {
			return 2
		}
		return 1
	case word:
		return 2
	case compare && (value || left != "" && left == right):
		return 2
	case compare || call:
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// Shell

var (
	reSafeShell  = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./]+$`)
	reAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	reNestedCmd  = regexp.MustCompile(`(?i)(?:^|[\s"\\/])cmd(?:\.exe)?"?\s+(?:/[a-z:]+\s+)*/[ck]\s+"`)
	reNested     = regexp.MustCompile(`(?:^|[\s;|&/])(?:ba|da|z|k|a)?sh\s+-[a-z]*c\s+(['"])`)
)

// checkShell finds where the value sits in a shell command and whether it
// could start another command there.
func (r *Rules) checkShell(v, cmd, platform string) finding {
	if v == "" || !strings.Contains(cmd, v) {
		return finding{}
	}
	lead := len(cmd) - len(strings.TrimLeft(cmd, " \t\r\n"))
	first := strings.HasPrefix(cmd[lead:], v)
	if reSafeShell.MatchString(v) {
		if first && (len(cmd) == lead+len(v) || strings.IndexByte(" \t\r\n", cmd[lead+len(v)]) >= 0) {
			return finding{rule: "app.shell_whole"}
		}
		return finding{}
	}
	windows := platform == "windows"
	if m := reNested.FindStringSubmatchIndex(cmd); m != nil && !windows {
		// sh -c '...': the quoted part is a command of its own.
		inner := cmd[m[1]:]
		if i := strings.LastIndexByte(inner, cmd[m[2]]); i >= 0 {
			inner = inner[:i]
		}
		if f := r.checkShell(v, inner, platform); f.rule == "app.shell" {
			return f
		}
	}
	if m := reNestedCmd.FindStringIndex(cmd); m != nil && windows {
		// cmd /c "...": the outer quotes only hold the command together.
		inner := cmd[m[1]:]
		if i := strings.LastIndexByte(inner, '"'); i >= 0 {
			inner = inner[:i]
		}
		return r.checkShell(v, inner, platform)
	}
	// state[i] is the quoting before character i: 0 none, 1 in '', 2 in "".
	state := make([]byte, len(cmd))
	escaped := make([]bool, len(cmd))
	q := byte(0)
	for i := 0; i < len(cmd); i++ {
		state[i] = q
		c := cmd[i]
		switch {
		case windows:
			if c == '"' {
				q = 2 - q
			}
		case q == 1:
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			if i+1 < len(cmd) {
				i++
				state[i], escaped[i] = q, true
			}
		case q == 2:
			if c == '"' {
				q = 0
			}
		case c == '\'':
			q = 1
		case c == '"':
			q = 2
		}
	}
	weak := finding{}
	from := 0
	for k := 0; k < 16; k++ {
		i := strings.Index(cmd[from:], v)
		if i < 0 {
			break
		}
		a := from + i
		b := a + len(v)
		from = a + 1
		crossed, bad := false, false
		for j := a; j < b && !bad; j++ {
			if escaped[j] {
				continue
			}
			c := cmd[j]
			var next byte
			if j+1 < len(cmd) {
				next = cmd[j+1]
			}
			switch {
			case state[j] == 1:
				crossed = crossed || c == '\''
			case state[j] == 2:
				crossed = crossed || c == '"'
				bad = !windows && (c == '`' || c == '$' && (next == '(' || next == '{'))
			case c == ';' && !windows, c == '|', c == '&', c == '\n':
				bad = startsCommand(cmd[j+1:])
			case c == '<', c == '>':
				bad = true
			case c == '`' && !windows, c == '$' && !windows && (next == '(' || next == '{'):
				bad = true
			}
		}
		if bad {
			return finding{rule: "app.shell"}
		}
		if state[a] == 0 && r.dangerousOption(v) {
			return finding{rule: "app.program_option"}
		}
		if crossed {
			weak = finding{rule: "app.shell", monitor: true}
		}
	}
	if weak.rule == "" && first {
		return finding{rule: "app.shell_whole"}
	}
	return weak
}

// startsCommand reports whether text after a separator starts a command.
// "a=1&b=2" ends in an assignment, which runs nothing.
func startsCommand(s string) bool {
	s = strings.TrimLeft(s, " \t\r\n;|&")
	if s == "" {
		return false
	}
	w := s
	rest := ""
	if i := strings.IndexAny(s, " \t\r\n;|&"); i >= 0 {
		w, rest = s[:i], strings.TrimLeft(s[i:], " \t")
	}
	if reAssignment.MatchString(w) {
		return rest != "" && strings.IndexByte("\r\n;|&", rest[0]) < 0 || strings.ContainsAny(w, "`(")
	}
	return true
}

func (r *Rules) dangerousOption(v string) bool {
	for _, w := range strings.Fields(asciiLower(v)) {
		if w[0] != '-' {
			continue
		}
		for _, o := range r.Lists["dangerous_options"] {
			if w == o || strings.HasPrefix(w, o+"=") || strings.HasSuffix(o, ".") && strings.HasPrefix(w, o) ||
				strings.HasPrefix(o, "-o") && strings.HasPrefix(w, o) {
				return true
			}
		}
	}
	return false
}

// checkProgram checks a program started with a list of arguments.
func (r *Rules) checkProgram(v string, c Call) finding {
	prog := commandWord(asciiLower(c.Args[0]))
	if r.sets["shells"][prog] {
		for i := 1; i+1 < len(c.Args); i++ {
			f := asciiLower(c.Args[i])
			if prog == "cmd" && (f == "/c" || f == "/k") || prog != "cmd" && len(f) > 1 && f[0] == '-' && f[1] != '-' && strings.IndexByte(f, 'c') > 0 {
				platform := ""
				if prog == "cmd" {
					platform = "windows"
				}
				return r.checkShell(v, strings.Join(c.Args[i+1:], " "), platform)
			}
		}
	}
	if len(v) > 1 && strings.TrimSpace(c.Args[0]) == v {
		return finding{rule: "app.shell_whole"}
	}
	for _, a := range c.Args[1:] {
		if len(a) > 1 && a[0] == '-' && strings.HasPrefix(a, v) && r.dangerousOption(a) {
			return finding{rule: "app.program_option"}
		}
	}
	return finding{}
}

// ---------------------------------------------------------------------------
// Files

// climb resolves the segments of a path. out reports that .. left the
// starting folder; tail is what remains after it.
func climb(p string) (tail string, out bool) {
	var stack []string
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
		case "..":
			if len(stack) == 0 {
				out = true
			} else {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, s)
		}
	}
	return strings.Join(stack, "/"), out
}

func (r *Rules) checkFile(v, path string) finding {
	vn := strings.ReplaceAll(v, `\`, "/")
	pn := strings.ReplaceAll(path, `\`, "/")
	if strings.HasPrefix(asciiLower(vn), "file://") {
		vn = vn[7:]
	}
	if strings.HasPrefix(asciiLower(pn), "file://") {
		pn = pn[7:]
	}
	if len(vn) < 2 || pn == "" {
		return finding{}
	}
	if strings.IndexByte(vn, 0) >= 0 && strings.Contains(pn, vn) {
		return finding{rule: "app.file"}
	}
	endsWith := func(tail string) bool { return pn == tail || strings.HasSuffix(pn, "/"+tail) }
	if tail, out := climb(vn); out && (strings.Contains(pn, vn) || tail != "" && endsWith(tail)) {
		return finding{rule: "app.file"}
	}
	if rel := strings.TrimLeft(vn, "/"); rel != "" && endsWith(rel) && r.sensitiveFile("/"+rel) {
		return finding{rule: "app.file_sensitive"}
	}
	return finding{}
}

func (r *Rules) sensitiveFile(p string) bool {
	for _, q := range r.Request {
		if q.ID == "traversal.sensitive_file" {
			return q.re[0].MatchString(asciiLower(p))
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Outgoing web requests

func hostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_'
}

func (r *Rules) checkWeb(v string, c Call) finding {
	u := strings.TrimSpace(asciiLower(c.Text))
	lv := strings.TrimSpace(asciiLower(v))
	if len(lv) < 2 {
		return finding{}
	}
	if m := reScheme.FindStringSubmatch(u); m != nil && r.sets["dangerous_schemes"][m[1]] {
		if strings.HasPrefix(lv, m[0]) {
			return finding{rule: "app.web_scheme"}
		}
		return finding{}
	}
	host := hostOf(u)
	if host == "" {
		return finding{}
	}
	for _, a := range c.AllowHosts {
		if a = asciiLower(a); a == host || a == hostPort(u) {
			return finding{}
		}
	}
	class := r.hostClass(host)
	for _, ip := range c.Resolved {
		if class != "" {
			break
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			class = addressClass(a)
		}
	}
	if class == "" || !hostFrom(lv, host) {
		return finding{}
	}
	return finding{rule: "app.web"}
}

// hostFrom reports whether the value chose the host: it holds the host as a
// whole name, or an address that means the same one.
func hostFrom(v, host string) bool {
	for from := 0; from < len(v); {
		i := strings.Index(v[from:], host)
		if i < 0 {
			break
		}
		a := from + i
		b := a + len(host)
		if (a == 0 || !hostChar(v[a-1])) && (b == len(v) || !hostChar(v[b])) {
			return true
		}
		from = a + 1
	}
	parse := func(h string) (netip.Addr, bool) {
		h = strings.Trim(h, "[]")
		if a, err := netip.ParseAddr(h); err == nil {
			return a.Unmap(), true
		}
		return looseIPv4(h)
	}
	want, ok := parse(host)
	if !ok {
		return false
	}
	h := v
	if strings.Contains(v, "//") {
		h = hostOf(v[strings.Index(v, "//"):])
	} else {
		h = hostOf("http://" + v)
	}
	got, ok := parse(h)
	return ok && got == want
}

func hostPort(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, `/?#\`); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		u = u[i+1:]
	}
	return u
}

// ---------------------------------------------------------------------------
// Deserialising

// checkClass checks a class a deserialiser is about to create.
func (r *Rules) checkClass(c Call) *Hit {
	hit := false
	switch c.Format {
	case "pickle":
		for _, g := range r.Lists["pickle_globals"] {
			if c.Text == g || strings.HasSuffix(g, ".*") && strings.HasPrefix(c.Text, g[:len(g)-1]) {
				hit = true
			}
		}
	case "java":
		for _, g := range r.Lists["java_classes"] {
			if c.Text == g || strings.HasSuffix(g, ".") && strings.HasPrefix(c.Text, g) {
				hit = true
			}
		}
	case "ruby":
		for _, g := range r.Lists["ruby_classes"] {
			if c.Text == g || strings.HasSuffix(g, "::") && strings.HasPrefix(c.Text, g) {
				hit = true
			}
		}
	case "dotnet":
		hit = r.dotnetType(c.Text)
	}
	if !hit {
		return nil
	}
	rule := r.calls["app.deserialize"]
	return &Hit{Rule: rule.ID, Category: rule.Category, Severity: rule.Severity, Title: rule.Title, Call: c.Kind,
		Sample: clip(c.Text, 200), MonitorOnly: rule.MonitorOnly}
}

func (r *Rules) dotnetType(name string) bool {
	n := asciiLower(strings.TrimSpace(name))
	for _, g := range r.Lists["dotnet_types"] {
		if strings.HasPrefix(n, g) {
			return true
		}
	}
	return false
}

func (r *Rules) checkData(v string, c Call) finding {
	if len(v) < 4 || !strings.Contains(c.Text, v) && !strings.Contains(v, c.Text) {
		return finding{}
	}
	hit := false
	switch c.Format {
	case "php":
		hit = r.pat["php_object"].MatchString(c.Text)
	case "yaml":
		hit = r.pat["yaml_object"].MatchString(asciiLower(c.Text))
	case "node":
		hit = r.pat["node_function"].MatchString(c.Text)
	case "json":
		for _, m := range r.pat["json_type"].FindAllStringSubmatch(c.Text, 50) {
			hit = hit || r.dotnetType(m[1])
		}
	}
	if hit {
		return finding{rule: "app.deserialize"}
	}
	return finding{}
}
