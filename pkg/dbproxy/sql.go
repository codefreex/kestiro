// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Statement is one SQL statement as Guard sees it.
type Statement struct {
	// Text is the statement without the trailing semicolon.
	Text string `json:"text"`
	// Start and End are byte offsets of Text in the query string.
	Start int `json:"-"`
	End   int `json:"-"`
	// Op is the operation policies match with sql.op: select, insert,
	// update, delete, merge, truncate, create, alter, drop, grant, revoke,
	// copy, call, do, begin, commit, rollback, set, explain, ...
	Op string `json:"op"`
	// Class groups operations: read, write, schema, transaction, session.
	Class Class `json:"class"`
	// HasWhere is false for an UPDATE or DELETE that touches every row.
	HasWhere bool `json:"has_where"`
	// Temporary is set for CREATE TEMP TABLE and similar.
	Temporary bool `json:"temporary,omitempty"`
	// Tables are the tables the statement names as its target.
	Tables []string `json:"tables,omitempty"`
	// CopyIn is set for COPY ... FROM STDIN.
	CopyIn bool `json:"copy_in,omitempty"`
	// Begins and Ends say the statement starts or ends a transaction block.
	Begins bool `json:"-"`
	Ends   bool `json:"-"`
	// Prepares is set for PREPARE name AS <statement>: the statement is
	// judged by what it prepares, but running it changes nothing yet.
	Prepares bool `json:"prepares,omitempty"`
	// Functions lists the functions a read calls that are not known to be
	// read-only; such a read is judged as a write.
	Functions []string `json:"functions,omitempty"`
	// SetsKestiro is set when the statement may set a kestiro.* setting
	// (SET, RESET, set_config). Only Kestiro sets those: they carry the
	// agent session that Recovery uses to tell agents' changes from
	// people's, so a client must never forge or clear them.
	SetsKestiro bool `json:"-"`
	// ResetsAll is set for RESET ALL, which clears Kestiro's settings too.
	ResetsAll bool `json:"-"`
	// SetsSearchPath is set when the statement changes search_path, so a
	// later unqualified name may resolve to a user function.
	SetsSearchPath bool `json:"-"`
	// Tag names a schema change the way the server does: "DROP TABLE".
	Tag string `json:"tag,omitempty"`
	// Alone is set for statements that cannot run inside a transaction
	// block, or that may manage transactions themselves (DO, CALL).
	Alone bool `json:"-"`
	// Rows is set when a schema change can lose values, not only structure.
	Rows bool `json:"-"`
	// Renames and Columns map the old to the new names of tables and of
	// columns.
	Renames map[string]string `json:"-"`
	Columns map[string]string `json:"-"`

	// Inner is the text a PREPARE holds; empty on PostgreSQL when it takes
	// parameters.
	Inner string `json:"-"`
	body  int    // where Inner starts in the query string

	// Code is set when the statement calls a function the server does not
	// bring along, so nobody can tell from its text what it does.
	Code bool `json:"-"`

	// The rest is for MySQL and MariaDB.

	// Name is the prepared statement PREPARE and EXECUTE name. Known is
	// false when its text is put together at run time and so cannot be read
	// here.
	Name  string `json:"-"`
	Known bool   `json:"-"`
	// Shown is the text to record and show when it differs from Text,
	// because Text holds a password.
	Shown string `json:"-"`
	// Rereads is set when the statement may change how the server reads the
	// text of the next ones (sql_mode, character set).
	Rereads bool `json:"-"`
}

var saveable = setOf("DROP TABLE", "DROP SCHEMA", "ALTER TABLE", "RENAME TABLE", "TRUNCATE", "DROP INDEX", "CREATE INDEX",
	"DROP TRIGGER", "CREATE TRIGGER", "DROP POLICY", "CREATE POLICY", "ALTER POLICY")

// Saveable reports whether Recovery can save what the statement changes, so
// that it can be undone.
func (s Statement) Saveable() bool {
	return s.Class == ClassSchema && !s.Temporary && !s.Prepares && saveable[s.Tag]
}

// Lex says how the server reads the text of a query, which decides where
// strings end and so where statements end. The proxy keeps it in step with
// the server's ParameterStatus reports.
type Lex struct {
	// BackslashStrings is set when standard_conforming_strings is off: then
	// a backslash escapes the next character in plain '...' strings too.
	BackslashStrings bool
	// Encoding is the client_encoding. In BIG5, GBK, GB18030, UHC, JOHAB
	// and SJIS the second byte of a character can be a backslash (or, in
	// JOHAB, a semicolon); the server converts the text before reading it,
	// so the proxy must step over whole characters.
	Encoding string
}

// leadByte returns the test for the first byte of a two-byte character in
// the client encodings whose second bytes include ASCII, or nil.
func (lx Lex) leadByte() func(byte) bool {
	switch strings.ToUpper(strings.ReplaceAll(lx.Encoding, "-", "_")) {
	case "SJIS", "SHIFT_JIS", "SHIFT_JIS_2004", "MSKANJI", "WIN932", "WINDOWS932":
		// 0xA1-0xDF are one-byte katakana.
		return func(c byte) bool { return c >= 0x80 && (c < 0xA1 || c > 0xDF) }
	case "BIG5", "WIN950", "WINDOWS950", "GBK", "CP936", "WIN936", "WINDOWS936", "GB18030", "UHC", "WIN949", "WINDOWS949", "JOHAB":
		return func(c byte) bool { return c >= 0x80 }
	}
	return nil
}

// Class groups statement operations.
type Class string

const (
	ClassRead        Class = "read"
	ClassWrite       Class = "write"
	ClassSchema      Class = "schema"
	ClassTransaction Class = "transaction"
	ClassSession     Class = "session"
)

// Writes reports whether the statement can change data or schema.
func (s Statement) Writes() bool { return s.Class == ClassWrite || s.Class == ClassSchema }

// DML reports whether the statement changes rows (and may run inside a
// transaction block that Kestiro opens for it).
func (s Statement) DML() bool {
	switch s.Op {
	case "insert", "update", "delete", "merge", "copy":
		return s.Class == ClassWrite
	case "select":
		return s.Class == ClassWrite // data-modifying WITH
	}
	return false
}

// risk orders operations so a batch is judged by its riskiest statement.
var risk = map[string]int{
	"admin": 110, "drop": 100, "truncate": 95, "alter": 90, "grant": 88, "revoke": 88, "create": 85, "security": 85,
	"delete": 80, "update": 75, "merge": 74, "insert": 70, "copy": 68, "do": 66, "dynamic": 66, "call": 65, "execute": 64,
	"function_call": 64, "lock": 60, "refresh": 58, "reindex": 56, "cluster": 56, "vacuum": 55, "analyze": 54,
	"kill": 62, "optimize": 56, "repair": 56, "comment": 52, "import": 52, "load": 50, "checkpoint": 50, "set": 30, "reset": 29, "discard": 29,
	"listen": 20, "notify": 20, "unlisten": 20, "prepare": 15, "deallocate": 14,
	"begin": 10, "commit": 10, "rollback": 10, "savepoint": 9, "release": 9,
	"select": 5, "explain": 4, "show": 3, "fetch": 3, "declare": 3, "close": 2, "move": 2, "other": 1,
}

// Riskier reports whether a should judge a batch over b.
func Riskier(a, b Statement) bool {
	ra, rb := risk[a.Op], risk[b.Op]
	if ra != rb {
		return ra > rb
	}
	// Same operation: one that writes (a read calling a function that may
	// change data) is riskier; then one without WHERE.
	if a.Writes() != b.Writes() {
		return a.Writes()
	}
	// A scratch table must not stand for the lasting one made next to it.
	if a.Temporary != b.Temporary {
		return b.Temporary
	}
	return !a.HasWhere && b.HasWhere
}

// ---------------------------------------------------------------------------
// Tokenizer

type tokKind int

const (
	tWord   tokKind = iota // keyword or bare identifier (lowercased in val)
	tQuoted                // "quoted identifier" (val unquoted)
	tString                // any string literal
	tNumber
	tPunct   // ( ) , ; . and operators
	tParam   // $1
	tUserVar // MySQL @name
	tSysVar  // MySQL @@name
)

type token struct {
	kind  tokKind
	val   string
	pos   int // byte offset of the token
	end   int
	depth int // parenthesis depth before the token
	// raw is a MySQL word as it was written: names can be case-sensitive.
	raw string
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentPart(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$' }

// tokenize scans a query string. Unterminated strings or comments run to
// the end of the input, as the server would report an error anyway.
func tokenize(q string, lx Lex) []token {
	var toks []token
	depth := 0
	i := 0
	n := len(q)
	lead := lx.leadByte()
	// identEnd returns the end of an identifier starting at j, stepping over
	// whole two-byte characters.
	identEnd := func(j int) int {
		for j < n && isIdentPart(q[j]) {
			if lead != nil && lead(q[j]) && j+1 < n {
				j += 2
				continue
			}
			j++
		}
		return j
	}
	for i < n {
		c := q[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < n && q[i+1] == '-':
			for i < n && q[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && q[i+1] == '*':
			// Block comments nest in PostgreSQL.
			lvl := 0
			for i < n {
				if i+1 < n && q[i] == '/' && q[i+1] == '*' {
					lvl++
					i += 2
					continue
				}
				if i+1 < n && q[i] == '*' && q[i+1] == '/' {
					lvl--
					i += 2
					if lvl == 0 {
						break
					}
					continue
				}
				i++
			}
		case c == '\'':
			start := i
			i = scanQuoted(q, i+1, '\'', lx.BackslashStrings, lead)
			toks = append(toks, token{kind: tString, pos: start, end: i, depth: depth})
		case (c == 'e' || c == 'E') && i+1 < n && q[i+1] == '\'':
			start := i
			i = scanQuoted(q, i+2, '\'', true, lead)
			toks = append(toks, token{kind: tString, pos: start, end: i, depth: depth})
		case (c == 'n' || c == 'N') && i+1 < n && q[i+1] == '\'':
			// N'...' is read like a plain string.
			start := i
			i = scanQuoted(q, i+2, '\'', lx.BackslashStrings, lead)
			toks = append(toks, token{kind: tString, pos: start, end: i, depth: depth})
		case (c == 'b' || c == 'B' || c == 'x' || c == 'X') && i+1 < n && q[i+1] == '\'':
			start := i
			i = scanQuoted(q, i+2, '\'', false, lead)
			toks = append(toks, token{kind: tString, pos: start, end: i, depth: depth})
		case (c == 'u' || c == 'U') && i+2 < n && q[i+1] == '&' && (q[i+2] == '\'' || q[i+2] == '"'):
			start := i
			quote := q[i+2]
			i = scanQuoted(q, i+3, quote, false, lead)
			kind := tString
			if quote == '"' {
				kind = tQuoted
			}
			toks = append(toks, token{kind: kind, val: strings.ToLower(q[start+3 : max(start+3, i-1)]), pos: start, end: i, depth: depth})
		case c == '"':
			start := i
			i = scanQuoted(q, i+1, '"', false, lead)
			val := q[start+1 : max(start+1, i-1)]
			toks = append(toks, token{kind: tQuoted, val: strings.ReplaceAll(val, `""`, `"`), pos: start, end: i, depth: depth})
		case c == '$' && i+1 < n && q[i+1] >= '0' && q[i+1] <= '9':
			start := i
			i++
			for i < n && q[i] >= '0' && q[i] <= '9' {
				i++
			}
			toks = append(toks, token{kind: tParam, val: q[start:i], pos: start, end: i, depth: depth})
		case c == '$':
			// Dollar quote: $$...$$ or $tag$...$tag$.
			j := i + 1
			for j < n && q[j] != '$' && isIdentPart(q[j]) && q[j] != '$' {
				j++
			}
			if j < n && q[j] == '$' {
				tag := q[i : j+1]
				start := i
				k := strings.Index(q[j+1:], tag)
				if k < 0 {
					i = n
				} else {
					i = j + 1 + k + len(tag)
				}
				toks = append(toks, token{kind: tString, pos: start, end: i, depth: depth})
			} else {
				toks = append(toks, token{kind: tPunct, val: "$", pos: i, end: i + 1, depth: depth})
				i++
			}
		case isIdentStart(c):
			start := i
			i = identEnd(i)
			toks = append(toks, token{kind: tWord, val: strings.ToLower(q[start:i]), pos: start, end: i, depth: depth})
		case c >= '0' && c <= '9' || (c == '.' && i+1 < n && q[i+1] >= '0' && q[i+1] <= '9'):
			start := i
			for i < n && (q[i] >= '0' && q[i] <= '9' || q[i] == '.' || q[i] == 'e' || q[i] == 'E' || q[i] == '_') {
				i++
			}
			toks = append(toks, token{kind: tNumber, val: q[start:i], pos: start, end: i, depth: depth})
		case c == '(':
			toks = append(toks, token{kind: tPunct, val: "(", pos: i, end: i + 1, depth: depth})
			depth++
			i++
		case c == ')':
			if depth > 0 {
				depth--
			}
			toks = append(toks, token{kind: tPunct, val: ")", pos: i, end: i + 1, depth: depth})
			i++
		default:
			toks = append(toks, token{kind: tPunct, val: string(c), pos: i, end: i + 1, depth: depth})
			i++
		}
	}
	return toks
}

// scanQuoted returns the offset after the closing quote. A doubled quote is
// an escaped quote; backslash escapes apply to E-strings (and to plain
// strings when standard_conforming_strings is off). lead, when set, marks
// the first byte of a two-byte character, which is stepped over whole.
func scanQuoted(q string, i int, quote byte, backslash bool, lead func(byte) bool) int {
	n := len(q)
	for i < n {
		c := q[i]
		if lead != nil && lead(c) {
			i += 2
			continue
		}
		if backslash && c == '\\' {
			i += 2
			continue
		}
		if c == quote {
			if i+1 < n && q[i+1] == quote {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

// ---------------------------------------------------------------------------
// Splitting and classification

// Split breaks a query string into statements, skipping empty ones (the
// server sends no reply for them). Semicolons inside strings, dollar
// quotes, comments and BEGIN ATOMIC function bodies do not split. It reads
// strings as a server with default settings does; see SplitLex.
func Split(q string) []Statement { return SplitLex(q, Lex{}) }

// SplitLex is Split for a server whose string settings are lx.
func SplitLex(q string, lx Lex) []Statement {
	toks := tokenize(q, lx)
	var out []Statement
	startTok := 0
	atomic := 0 // nesting inside BEGIN ATOMIC ... END
	flush := func(endTok int) {
		if endTok > startTok {
			seg := toks[startTok:endTok]
			s := classify(q, seg)
			s.Start, s.End = seg[0].pos, seg[len(seg)-1].end
			s.Text = q[s.Start:s.End]
			s.SetsSearchPath = setsSearchPath(s)
			if s.Prepares && s.body > 0 {
				s.Inner = q[s.body:s.End]
			}
			out = append(out, s)
		}
		startTok = endTok + 1
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == tWord {
			switch {
			case t.val == "atomic" && i > 0 && toks[i-1].kind == tWord && toks[i-1].val == "begin" && isRoutineDef(toks[startTok:i]):
				atomic++
			case atomic > 0 && t.val == "case":
				atomic++
			case atomic > 0 && t.val == "end":
				atomic--
			}
		}
		if t.kind == tPunct && t.val == ";" && t.depth == 0 && atomic == 0 {
			flush(i)
		}
	}
	flush(len(toks))
	return out
}

func isRoutineDef(seg []token) bool {
	if len(seg) < 2 || seg[0].kind != tWord || seg[0].val != "create" {
		return false
	}
	for _, t := range seg[1:min(len(seg), 6)] {
		if t.kind == tWord && (t.val == "function" || t.val == "procedure") {
			return true
		}
	}
	return false
}

// Inspect classifies a single statement (for example the text of a
// prepared statement). When q holds several statements the riskiest one is
// returned.
func Inspect(q string) Statement { return InspectLex(q, Lex{}) }

// InspectLex is Inspect for a server whose string settings are lx.
func InspectLex(q string, lx Lex) Statement {
	ss := SplitLex(q, lx)
	if len(ss) == 0 {
		return Statement{Op: "other", Class: ClassRead}
	}
	best := ss[0]
	for _, s := range ss[1:] {
		if Riskier(s, best) {
			best = s
		}
	}
	return best
}

func word(t token, vals ...string) bool {
	if t.kind != tWord {
		return false
	}
	for _, v := range vals {
		if t.val == v {
			return true
		}
	}
	return false
}

// classify works on the tokens of one statement.
func classify(q string, seg []token) Statement {
	if len(seg) == 0 {
		return Statement{Op: "other", Class: ClassRead}
	}
	// Leading parentheses: (SELECT ...) UNION ...
	first := 0
	for first < len(seg) && seg[first].kind == tPunct && seg[first].val == "(" {
		first++
	}
	if first >= len(seg) {
		return Statement{Op: "other", Class: ClassRead}
	}
	base := seg[first].depth
	s := classifyAt(seg[first:], base)
	s = settingCommand(seg[first:], s)
	s = annotateCalls(q, seg, s)
	if s.Op == "do" || s.Op == "create" {
		s.SetsKestiro = s.SetsKestiro || codeSetsKestiro(q, seg)
	}
	if s.Class == ClassWrite || s.Class == ClassSchema {
		for _, t := range seg {
			if (t.kind == tWord || t.kind == tQuoted) && strings.HasPrefix(strings.ToLower(t.val), "kestiro_") {
				s.SetsKestiro = true // the change history itself
			}
		}
	}
	return s
}

// classifyAt classifies the statement starting at seg[0] whose own tokens
// are at parenthesis depth base.
func classifyAt(seg []token, base int) Statement {
	t := seg[0]
	if t.kind != tWord {
		return Statement{Op: "other", Class: ClassRead}
	}
	s := Statement{Op: t.val}
	switch t.val {
	case "with":
		return classifyWith(seg, base)
	case "select", "values", "table":
		s.Op, s.Class = "select", ClassRead
		// SELECT ... INTO new_table creates a table.
		if t.val == "select" {
			for i := 1; i < len(seg); i++ {
				if seg[i].depth != base {
					continue
				}
				if word(seg[i], "from", "union", "intersect", "except", "where") {
					break
				}
				if word(seg[i], "into") {
					s.Op, s.Class = "create", ClassSchema
					s.Tables = tablesAfter(seg[i+1:], base, "temporary", "temp", "unlogged", "table")
					for _, x := range seg[i+1 : min(len(seg), i+3)] {
						if word(x, "temporary", "temp") {
							s.Temporary = true
						}
					}
					break
				}
			}
		}
	case "insert":
		s.Class = ClassWrite
		s.Tables = tablesAfter(after(seg, base, "into"), base)
	case "update":
		s.Class = ClassWrite
		s.Tables = tablesAfter(seg[1:], base, "only")
		s.HasWhere = hasWhere(seg, base)
	case "delete":
		s.Class = ClassWrite
		s.Tables = tablesAfter(after(seg, base, "from"), base, "only")
		s.HasWhere = hasWhere(seg, base)
	case "merge":
		s.Class = ClassWrite
		s.Tables = tablesAfter(after(seg, base, "into"), base, "only")
		s.HasWhere = true // MERGE always joins on a condition
	case "truncate":
		s.Class = ClassSchema
		s.Tables = tableList(seg[1:], base, "table", "only")
		s.Tag, s.Rows = "TRUNCATE", true
	case "copy":
		s.Class = ClassRead
		s.Tables = tablesAfter(seg[1:], base)
		for i := 1; i < len(seg); i++ {
			if seg[i].depth == base && word(seg[i], "from") {
				s.Class = ClassWrite
				if i+1 < len(seg) && word(seg[i+1], "stdin") {
					s.CopyIn = true
				}
				break
			}
			if seg[i].depth == base && word(seg[i], "to") {
				break
			}
		}
		for i := 1; i+1 < len(seg); i++ {
			// A program or a file on the database server itself.
			if seg[i].depth == base && word(seg[i], "from", "to") && (word(seg[i+1], "program") || seg[i+1].kind == tString) {
				s.Op, s.Class = "admin", ClassSchema
			}
		}
	case "create", "alter", "drop":
		s.Class = ClassSchema
		s.Temporary, s.Tables = ddlTarget(seg[1:], base)
		s.Tag, s.Alone = schemaTag(seg, base)
		// CREATE TEMP TABLE and DROP of temporary objects stay schema
		// changes but are flagged so the built-in rule can let them pass.
	case "grant", "revoke", "comment", "security", "import", "reindex", "cluster", "refresh":
		s.Class = ClassSchema
		s.Alone = t.val == "reindex" || t.val == "cluster"
	case "vacuum", "analyze", "analyse", "lock", "load", "checkpoint", "do", "call", "execute":
		if t.val == "analyse" {
			s.Op = "analyze"
		}
		s.Class = ClassWrite
		// EXECUTE only runs prepared queries, which fit in a transaction.
		s.Alone = t.val != "execute"
	case "explain":
		s.Op, s.Class = "explain", ClassRead
		// EXPLAIN ANALYZE runs the statement.
		i := 1
		analyze := false
		if i < len(seg) && seg[i].kind == tPunct && seg[i].val == "(" {
			for i < len(seg) && !(seg[i].kind == tPunct && seg[i].val == ")" && seg[i].depth == base) {
				if word(seg[i], "analyze", "analyse") {
					analyze = true
					if i+1 < len(seg) && word(seg[i+1], "false", "off", "0") {
						analyze = false
					}
				}
				i++
			}
			i++
		}
		for i < len(seg) && word(seg[i], "analyze", "analyse", "verbose") {
			if word(seg[i], "analyze", "analyse") {
				analyze = true
			}
			i++
		}
		if analyze && i < len(seg) {
			inner := classifyAt(seg[i:], base)
			if inner.Writes() {
				return inner
			}
		}
	case "begin", "start":
		s.Op, s.Class, s.Begins = "begin", ClassTransaction, true
	case "commit", "end":
		s.Op, s.Class, s.Ends = "commit", ClassTransaction, true
		if t.val == "commit" && len(seg) > 1 && word(seg[1], "prepared") {
			s.Begins, s.Ends = false, false
		}
	case "rollback", "abort":
		s.Op, s.Class, s.Ends = "rollback", ClassTransaction, true
		if len(seg) > 1 && word(seg[1], "to", "prepared") {
			s.Ends = false
		}
	case "savepoint", "release":
		s.Class = ClassTransaction
	case "prepare":
		s.Class = ClassSession
		if len(seg) > 1 && word(seg[1], "transaction") {
			s.Op, s.Class, s.Ends = "commit", ClassTransaction, true
			break
		}
		// PREPARE name [(types)] AS statement: judge it by the statement, so
		// PREPARE p AS DELETE FROM t followed by EXECUTE p cannot get round
		// the rules for DELETE.
		for i := 1; i+1 < len(seg); i++ {
			if seg[i].depth == base && word(seg[i], "as") {
				if inner := classifyAt(seg[i+1:], base); inner.Writes() {
					inner.Prepares = true
					inner.CopyIn = false
					inner.body = seg[i+1].pos
					if slices.ContainsFunc(seg[i+1:], func(t token) bool { return t.kind == tParam }) {
						inner.body = 0 // it cannot be read without its values
					}
					return inner
				}
				break
			}
		}
	case "set", "reset", "discard", "listen", "unlisten", "notify", "deallocate":
		s.Class = ClassSession
	case "show", "fetch", "declare", "close", "move":
		s.Class = ClassRead
	default:
		s.Op, s.Class, s.Alone = "other", ClassWrite, true
	}
	return s
}

// schemaTag names a CREATE, ALTER or DROP the way the server does, and says
// whether it cannot run inside a transaction block.
func schemaTag(seg []token, base int) (string, bool) {
	kind := ""
	alone := false
	var prev string
	for _, t := range seg[1:] {
		if t.kind != tWord || t.depth != base {
			if kind != "" && t.kind == tQuoted {
				prev = ""
				continue
			}
			continue
		}
		if t.val == "concurrently" {
			alone = true
		}
		if kind == "" && !ddlNoise[t.val] && t.val != "temp" && t.val != "temporary" {
			kind = t.val
			switch {
			case kind == "view" && prev == "materialized":
				kind = "materialized view"
			case kind == "table" && prev == "foreign":
				kind = "foreign table"
			}
		}
		prev = t.val
	}
	switch kind {
	case "database", "tablespace", "system", "subscription":
		alone = true
	}
	return strings.ToUpper(seg[0].val + " " + kind), alone
}

// classifyWith handles WITH [RECURSIVE] name AS (...), ... main-statement.
// A data-modifying CTE makes the statement a write.
func classifyWith(seg []token, base int) Statement {
	i := 1
	if i < len(seg) && word(seg[i], "recursive") {
		i++
	}
	var inner []Statement
	for i < len(seg) {
		// name [ (cols) ] AS [NOT] [MATERIALIZED] ( body )
		for i < len(seg) && !(seg[i].kind == tPunct && seg[i].val == "(" && seg[i].depth == base && i > 0 && word(seg[i-1], "as", "materialized")) {
			i++
		}
		if i >= len(seg) {
			break
		}
		bodyStart := i + 1
		j := bodyStart
		for j < len(seg) && !(seg[j].kind == tPunct && seg[j].val == ")" && seg[j].depth == base) {
			j++
		}
		if bodyStart < j {
			inner = append(inner, classifyAt(seg[bodyStart:j], base+1))
		}
		i = j + 1
		if i < len(seg) && seg[i].kind == tPunct && seg[i].val == "," {
			i++
			continue
		}
		break
	}
	var main Statement
	if i < len(seg) {
		main = classifyAt(seg[i:], base)
	} else {
		main = Statement{Op: "select", Class: ClassRead}
	}
	best := main
	for _, s := range inner {
		if Riskier(s, best) {
			best = s
		}
	}
	if best.Op != main.Op && best.Writes() && main.Op == "select" {
		// SELECT over a data-modifying CTE: report the CTE's operation.
		return best
	}
	if best.Writes() && !main.Writes() {
		return best
	}
	return main
}

// after returns the tokens following the first base-level keyword kw.
func after(seg []token, base int, kw string) []token {
	for i, t := range seg {
		if t.depth == base && word(t, kw) {
			return seg[i+1:]
		}
	}
	return nil
}

// hasWhere reports whether an UPDATE or DELETE has a WHERE clause that picks
// rows. WHERE true, WHERE 1 = 1 and WHERE id = 5 OR 1 = 1 do not.
func hasWhere(seg []token, base int) bool {
	for i, t := range seg {
		if t.depth != base || !word(t, "where") {
			continue
		}
		cond := seg[i+1:]
		for j, u := range cond {
			if u.depth == base && word(u, "returning", "order", "limit") {
				cond = cond[:j]
				break
			}
		}
		return len(cond) == 0 || picksRows(cond) // the server refuses an empty one
	}
	return false
}

var conditionWords = setOf("true", "false", "not", "and", "or", "xor", "is", "null", "unknown", "like", "between", "in", "div", "mod", "isnull", "notnull")

// neverTrue reports whether a condition is one of the usual ways to match
// nothing, as libraries write it for an empty list: false, 1 = 0, 1 <> 1.
func neverTrue(cond []token) bool {
	if len(cond) == 1 {
		return word(cond[0], "false") || cond[0].kind == tNumber && cond[0].val == "0"
	}
	if len(cond) < 3 || cond[0].kind != tNumber || cond[len(cond)-1].kind != tNumber {
		return false
	}
	op := ""
	for _, t := range cond[1 : len(cond)-1] {
		if t.kind != tPunct {
			return false
		}
		op += t.val
	}
	a, err1 := strconv.Atoi(cond[0].val)
	b, err2 := strconv.Atoi(cond[len(cond)-1].val)
	if err1 != nil || err2 != nil {
		return false
	}
	return op == "=" && a != b || (op == "<>" || op == "!=") && a == b
}

// picksRows reports whether a condition depends on the row, or is never
// true: it names something, and so does every side of an OR.
func picksRows(cond []token) bool {
	for len(cond) > 1 && closes(cond) == len(cond)-1 {
		cond = cond[1 : len(cond)-1]
	}
	if neverTrue(cond) {
		return true
	}
	depth, start, names := 0, 0, false
	for i, t := range cond {
		switch {
		case t.kind == tPunct && t.val == "(":
			depth++
		case t.kind == tPunct && t.val == ")":
			depth--
		case depth == 0 && word(t, "or"):
			if !picksRows(cond[start:i]) {
				return false
			}
			start, names = i+1, false
		case t.kind == tWord && !conditionWords[t.val], t.kind == tQuoted:
			names = true
		}
	}
	if start == 0 && !names {
		return false
	}
	if start > 0 {
		return picksRows(cond[start:])
	}
	// "a = 1 AND (b = 2 OR true)" picks rows by its first half.
	return true
}

// closes finds the parenthesis that closes the one a condition starts with;
// -1 when it does not start with one.
func closes(cond []token) int {
	depth := 0
	for i, t := range cond {
		if t.kind == tPunct && t.val == "(" {
			depth++
		} else if t.kind == tPunct && t.val == ")" {
			depth--
		}
		if depth == 0 {
			if i == 0 {
				return -1
			}
			return i
		}
	}
	return -1
}

// tablesAfter reads one qualified name at the start of seg, skipping the
// given noise words.
func tablesAfter(seg []token, base int, skip ...string) []string {
	i := 0
	for i < len(seg) && seg[i].depth == base && word(seg[i], skip...) {
		i++
	}
	if name, _ := qualifiedName(seg[i:]); name != "" {
		return []string{name}
	}
	return nil
}

// tableList reads a comma-separated list of names (TRUNCATE a, b).
func tableList(seg []token, base int, skip ...string) []string {
	var out []string
	i := 0
	for i < len(seg) {
		for i < len(seg) && word(seg[i], skip...) {
			i++
		}
		name, n := qualifiedName(seg[i:])
		if name == "" {
			break
		}
		out = append(out, name)
		i += n
		if i < len(seg) && seg[i].kind == tPunct && seg[i].val == "*" {
			i++
		}
		if i < len(seg) && seg[i].kind == tPunct && seg[i].val == "," {
			i++
			continue
		}
		break
	}
	return out
}

var ddlNoise = map[string]bool{
	"or": true, "replace": true, "global": true, "local": true, "unlogged": true, "if": true, "not": true,
	"exists": true, "only": true, "concurrently": true, "unique": true, "recursive": true, "materialized": true,
	"foreign": true, "trusted": true, "procedural": true, "constraint": true,
}

// ddlTarget reads "[TEMP] TABLE [IF NOT EXISTS] name" style DDL heads.
func ddlTarget(seg []token, base int) (temp bool, tables []string) {
	i := 0
	for i < len(seg) && seg[i].kind == tWord && (ddlNoise[seg[i].val] || seg[i].val == "temp" || seg[i].val == "temporary") {
		if seg[i].val == "temp" || seg[i].val == "temporary" {
			temp = true
		}
		i++
	}
	if i >= len(seg) || seg[i].kind != tWord {
		return temp, nil
	}
	objType := seg[i].val
	i++
	for i < len(seg) && seg[i].kind == tWord && ddlNoise[seg[i].val] {
		i++
	}
	if objType == "table" || objType == "view" || objType == "index" || objType == "sequence" {
		if objType == "index" {
			// CREATE INDEX [name] ON table
			if on := after(seg[i:], base, "on"); on != nil {
				return temp, tablesAfter(on, base, "only")
			}
		}
		return temp, tableList(seg[i:], base)
	}
	return temp, nil
}

// qualifiedName reads a.b.c at the start of seg and returns it with the
// number of tokens used.
func qualifiedName(seg []token) (string, int) {
	var parts []string
	i := 0
	for i < len(seg) {
		t := seg[i]
		if t.kind != tWord && t.kind != tQuoted {
			break
		}
		if t.kind == tWord && reserved[t.val] {
			break
		}
		if t.raw != "" {
			parts = append(parts, t.raw)
		} else {
			parts = append(parts, t.val)
		}
		i++
		if i < len(seg) && seg[i].kind == tPunct && seg[i].val == "." {
			i++
			continue
		}
		break
	}
	return strings.Join(parts, "."), i
}

var reserved = map[string]bool{
	"select": true, "where": true, "set": true, "from": true, "using": true, "values": true, "default": true,
	"returning": true, "on": true, "as": true, "join": true, "cascade": true, "restrict": true, "restart": true,
	"continue": true, "identity": true, "with": true, "to": true, "stdin": true, "stdout": true,
}

// ---------------------------------------------------------------------------
// Masking

var passwordLit = regexp.MustCompile(`(?i)(\bpassword\s+)(E?'(?:[^']|'')*'|\$[A-Za-z0-9_]*\$.*?\$[A-Za-z0-9_]*\$)`)

func (s Statement) shown() string {
	if s.Shown != "" {
		return s.Shown
	}
	return MaskStatement(s.Text)
}

// MaskStatement hides password literals (CREATE ROLE ... PASSWORD '...') so
// statements can be recorded and shown.
func MaskStatement(q string) string {
	return passwordLit.ReplaceAllString(q, "${1}'[hidden]'")
}

// setsSearchPath reports a statement that can change how unqualified names
// resolve: SET/RESET search_path, RESET ALL, set_config of search_path, and
// ALTER ROLE/DATABASE SET search_path.
func setsSearchPath(s Statement) bool {
	if s.ResetsAll {
		return true
	}
	q := strings.ToLower(strings.TrimSpace(s.Text))
	if !strings.Contains(q, "search_path") {
		return false
	}
	switch {
	case strings.HasPrefix(q, "set "), strings.HasPrefix(q, "reset "):
		return true
	case strings.Contains(q, "set_config"):
		return true
	case strings.HasPrefix(q, "alter "):
		return true
	}
	return false
}

// distrustUnqualifiedReads treats every function call that is not written
// as pg_catalog.name as unknown. After search_path changes, an allowlisted
// name such as lower() may resolve to a user function.
func distrustUnqualifiedReads(s Statement) Statement {
	seg := tokenize(s.Text, Lex{})
	var unknown []string
	seen := map[string]bool{}
	for _, c := range functionCalls(seg) {
		if callIsCatalog(seg, c.open) {
			continue
		}
		name := c.name
		if name == "" {
			name = c.bare
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		unknown = append(unknown, name)
	}
	if len(unknown) == 0 {
		return s
	}
	sort.Strings(unknown)
	s.Functions = unknown
	s.Code = true
	if s.Class == ClassRead {
		s.Class = ClassWrite
		if s.Op == "explain" {
			s.Op = "select"
		}
	}
	return s
}

func callIsCatalog(seg []token, open int) bool {
	i := open - 1
	if i < 2 || seg[i-1].kind != tPunct || seg[i-1].val != "." {
		return false
	}
	schema := seg[i-2]
	return schema.kind == tWord && schema.val == "pg_catalog"
}

// applyPathShift reclassifies statements after search_path has changed, and
// after a SET search_path earlier in the same batch.
func applyPathShift(ss []Statement, already bool) []Statement {
	shifted := already
	out := make([]Statement, len(ss))
	for i, s := range ss {
		if shifted {
			s = distrustUnqualifiedReads(s)
		}
		out[i] = s
		if s.SetsSearchPath {
			shifted = true
		}
	}
	return out
}
