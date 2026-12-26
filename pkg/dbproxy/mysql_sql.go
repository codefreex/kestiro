// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"regexp"
	"slices"
	"strings"
)

// How MySQL and MariaDB read statements. The rules differ from PostgreSQL
// in ways that matter for judging a statement: backslashes escape in
// strings, "..." is a string unless ANSI_QUOTES is on, `...` quotes names,
// # and "-- " start comments, and /*! ... */ is a comment that runs.

// myLex says how the server currently reads query text.
type myLex struct {
	noBackslash bool // sql_mode NO_BACKSLASH_ESCAPES
	ansiQuotes  bool // sql_mode ANSI_QUOTES
	foldNames   bool // lower_case_table_names is not 0
	charset     string
	// skipExec reads /*! ... */ as a plain comment, the way a server older
	// than the version named in it does.
	skipExec bool
}

func (lx myLex) leadByte() func(byte) bool {
	switch strings.ToLower(lx.charset) {
	case "sjis", "cp932":
		return func(c byte) bool { return c >= 0x80 && (c < 0xA1 || c > 0xDF) }
	case "big5", "gbk", "gb18030":
		return func(c byte) bool { return c >= 0x80 }
	}
	return nil
}

// myNumber tells numbers from names: MySQL names may start with a digit.
var myNumber = regexp.MustCompile(`^(\d+(\.\d*)*([eE][+-]?\d*)?|0x[0-9a-fA-F]+|0b[01]+)$`)

func isMyIdent(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// myTokenize scans a query string. hasExec reports a /*! ... */ comment.
func myTokenize(q string, lx myLex) (toks []token, hasExec bool) {
	n := len(q)
	lead := lx.leadByte()
	depth, i := 0, 0
	inExec := 0
	add := func(k tokKind, val string, start, end int) {
		toks = append(toks, token{kind: k, val: val, pos: start, end: end, depth: depth})
	}
	identEnd := func(j int) int {
		for j < n && isMyIdent(q[j]) {
			if lead != nil && lead(q[j]) && j+1 < n {
				j++
			}
			j++
		}
		return min(j, n)
	}
	for i < n {
		c := q[i]
		switch {
		case c == ' ' || c >= '\t' && c <= '\r':
			i++
		case c == '#' || c == '-' && i+1 < n && q[i+1] == '-' && (i+2 == n || q[i+2] <= ' '):
			for i < n && q[i] != '\n' {
				i++
			}
		case inExec > 0 && c == '*' && i+1 < n && q[i+1] == '/':
			inExec--
			i += 2
		case c == '/' && i+1 < n && q[i+1] == '*':
			at := i + 2
			if at < n && (q[at] == 'M' || q[at] == 'm') && at+1 < n && q[at+1] == '!' {
				at++
			}
			if at < n && q[at] == '!' {
				hasExec = true
				if !lx.skipExec {
					at++
					for d := 0; d < 6 && at < n && q[at] >= '0' && q[at] <= '9'; d++ {
						at++
					}
					inExec++
					i = at
					break
				}
			}
			if end := strings.Index(q[i+2:], "*/"); end >= 0 {
				i += 2 + end + 2
			} else {
				i = n
			}
		case c == '\'' || c == '"' && !lx.ansiQuotes:
			start := i
			i = scanQuoted(q, i+1, c, !lx.noBackslash, lead)
			add(tString, "", start, i)
		case c == '"' || c == '`':
			start := i
			i = scanQuoted(q, i+1, c, false, lead)
			add(tQuoted, strings.ReplaceAll(q[start+1:max(start+1, i-1)], string([]byte{c, c}), string(c)), start, i)
		case c == '@' && i+1 < n && q[i+1] == '@':
			start := i
			i += 2
			var name strings.Builder
			for i < n && (isMyIdent(q[i]) || q[i] == '.' || q[i] == '`') {
				if q[i] != '`' {
					name.WriteByte(q[i])
				}
				i++
			}
			add(tSysVar, strings.ToLower(name.String()), start, i)
		case c == '@':
			start := i
			i++
			if i < n && (q[i] == '\'' || q[i] == '"' || q[i] == '`') {
				quote := q[i]
				from := i + 1
				i = scanQuoted(q, from, quote, quote != '`' && !lx.noBackslash, lead)
				name := strings.ReplaceAll(q[from:max(from, i-1)], `\`, "")
				add(tUserVar, strings.ToLower(name), start, i)
				break
			}
			from := i
			for i < n && (isMyIdent(q[i]) || q[i] == '.') {
				i++
			}
			add(tUserVar, strings.ToLower(q[from:i]), start, i)
		case isMyIdent(c):
			start := i
			i = identEnd(i)
			// 1.5 and 1e-3 are numbers; 0x1f and 1st need no special care.
			if c >= '0' && c <= '9' {
				for i < n && q[i] == '.' && i+1 < n && q[i+1] >= '0' && q[i+1] <= '9' {
					i = identEnd(i + 1)
				}
				if myNumber.MatchString(q[start:i]) {
					add(tNumber, q[start:i], start, i)
					break
				}
			}
			add(tWord, strings.ToLower(q[start:i]), start, i)
			toks[len(toks)-1].raw = q[start:i]
		case c == '(':
			add(tPunct, "(", i, i+1)
			depth++
			i++
		case c == ')':
			if depth > 0 {
				depth--
			}
			add(tPunct, ")", i, i+1)
			i++
		case c == ';':
			depth = 0
			add(tPunct, ";", i, i+1)
			i++
		case c == '?':
			add(tParam, "?", i, i+1)
			i++
		default:
			add(tPunct, string(c), i, i+1)
			i++
		}
	}
	return toks, hasExec
}

// mySplit breaks a query string into statements. A string with /*! ... */
// is read both ways, because it depends on the server's version whether the
// comment runs; count is the number of statements in the longer reading.
func mySplit(q string, lx myLex) (ss []Statement, count int) {
	toks, exec := myTokenize(q, lx)
	ss = mySegments(q, toks, lx)
	count = len(ss)
	if exec && !lx.skipExec {
		lx.skipExec = true
		toks, _ = myTokenize(q, lx)
		more := mySegments(q, toks, lx)
		count = max(count, len(more))
		ss = append(ss, more...)
		for i := range ss {
			ss[i].Known = false // which text PREPARE keeps depends on the server
		}
	}
	return ss, count
}

func mySegments(q string, toks []token, lx myLex) []Statement {
	var out []Statement
	start := 0
	for i := 0; i <= len(toks); i++ {
		if i < len(toks) && !(toks[i].kind == tPunct && toks[i].val == ";") {
			continue
		}
		if i > start {
			seg := toks[start:i]
			s := myClassify(q, seg)
			s.Start, s.End = seg[0].pos, seg[len(seg)-1].end
			s.Text = q[s.Start:s.End]
			s.Shown = myShown(q, seg)
			if lx.foldNames {
				for i := range s.Tables {
					s.Tables[i] = strings.ToLower(s.Tables[i])
				}
			}
			out = append(out, s)
		}
		start = i + 1
	}
	return out
}

// myShown is the statement with its passwords hidden, or "" when it has
// none.
func myShown(q string, seg []token) string {
	var b strings.Builder
	from, left := seg[0].pos, 0
	hide := len(seg) > 1 && word(seg[0], "set") && word(seg[1], "password")
	for _, t := range seg {
		switch {
		case t.kind == tWord && t.val == "identified":
			hide = true // up to the next account
		case (t.kind == tWord || t.kind == tQuoted) && strings.Contains(strings.ToLower(t.val), "password"):
			left = 4
		case punct(t, ",") && hide:
			hide = false
		}
		if t.kind == tString && (hide || left > 0) {
			b.WriteString(q[from:t.pos])
			b.WriteString("'[hidden]'")
			from, left = t.end, 0
		}
		left--
	}
	if b.Len() == 0 {
		return ""
	}
	b.WriteString(q[from:seg[len(seg)-1].end])
	return b.String()
}

func myClassify(q string, seg []token) Statement {
	first := 0
	for first < len(seg) && seg[first].kind == tPunct && seg[first].val == "(" {
		first++
	}
	if first >= len(seg) {
		return Statement{Op: "other", Class: ClassRead}
	}
	s := myClassifyAt(q, seg[first:], seg[first].depth)
	s = myCalls(seg, s)
	assigns := s.Class != ClassRead
	for i, t := range seg {
		assigns = assigns || word(t, "into") || punct(t, ":") && i+1 < len(seg) && punct(seg[i+1], "=")
	}
	for _, t := range seg {
		switch t.kind {
		case tUserVar:
			s.SetsKestiro = s.SetsKestiro || assigns && strings.HasPrefix(t.val, "kestiro_")
		case tWord, tQuoted:
			s.SetsKestiro = s.SetsKestiro || s.Writes() && strings.HasPrefix(strings.ToLower(t.val), "kestiro_")
		}
	}
	return s
}

// myAdmin are statements that change the server itself.
var myAdmin = setOf("flush", "reset", "purge", "shutdown", "restart", "install", "uninstall", "change", "stop", "clone",
	"binlog", "cache", "backup")

func punct(t token, v string) bool { return t.kind == tPunct && t.val == v }

func myClassifyAt(q string, seg []token, base int) Statement {
	t := seg[0]
	if t.kind != tWord {
		return Statement{Op: "other", Class: ClassWrite, Alone: true}
	}
	s := Statement{Op: t.val}
	next := func(i int, vals ...string) bool { return i < len(seg) && word(seg[i], vals...) }
	switch t.val {
	case "select", "values", "table", "do":
		s.Op, s.Class = "select", ClassRead
		for i, x := range seg {
			if word(x, "into") && next(i+1, "outfile", "dumpfile") {
				s.Op, s.Class = "admin", ClassSchema // writes a file on the server
			}
		}
	case "with":
		// WITH a AS (...), b AS (...) statement
		for i := 1; i < len(seg); i++ {
			if seg[i].depth == base && punct(seg[i-1], ")") && next(i, "select", "update", "delete", "insert", "replace", "table", "values") {
				return myClassifyAt(q, seg[i:], base)
			}
		}
		s.Op, s.Class = "select", ClassRead
	case "insert", "replace":
		s.Class = ClassWrite
		if t.val == "replace" {
			s.Op = "merge" // inserts a row or overwrites the one that is there
		}
		s.Tables = tablesAfter(seg[1:], base, "low_priority", "delayed", "high_priority", "ignore", "into")
	case "update":
		s.Class = ClassWrite
		s.Tables = myTableRefs(seg[1:], base, "low_priority", "ignore")
		s.HasWhere = hasWhere(seg, base)
	case "delete":
		s.Class = ClassWrite
		s.HasWhere = hasWhere(seg, base)
		// DELETE FROM t ..., DELETE FROM a, b USING ... and DELETE a, b FROM
		// ...: what follows USING or FROM names the tables.
		refs := after(seg, base, "using")
		if refs == nil {
			refs = after(seg, base, "from")
		}
		s.Tables = myTableRefs(refs, base, "history")
	case "truncate":
		s.Class, s.Tag, s.Rows = ClassSchema, "TRUNCATE", true
		s.Tables = tablesAfter(seg[1:], base, "table")
	case "load":
		if next(1, "index") {
			s.Op, s.Class = "other", ClassWrite
			break
		}
		s.Op, s.Class, s.CopyIn = "copy", ClassWrite, true
		s.Tables = tablesAfter(after(seg, base, "into"), base, "table")
	case "create", "alter", "drop":
		s.Class = ClassSchema
		myDDL(&s, seg, base)
	case "rename":
		s.Op, s.Class, s.Tag = "alter", ClassSchema, "ALTER USER"
		if next(1, "table", "tables") {
			s.Tag, s.Renames = "RENAME TABLE", map[string]string{}
			for i := 2; i < len(seg); {
				from, n := qualifiedName(seg[i:])
				if from == "" || !next(i+n, "to") {
					break
				}
				to, m := qualifiedName(seg[i+n+1:])
				s.Tables = append(s.Tables, from)
				s.Renames[from] = to
				i += n + 1 + m + 1 // and the comma
			}
		}
	case "grant", "revoke":
		s.Class = ClassSchema
	case "import":
		s.Class = ClassSchema
	case "set":
		s.Class = ClassSession
		if next(1, "password") {
			s.Op, s.Class, s.Tag = "alter", ClassSchema, "ALTER USER"
			break
		}
		if next(1, "default") && next(2, "role") {
			s.Op, s.Class = "grant", ClassSchema
			break
		}
		if next(1, "statement") { // MariaDB: SET STATEMENT name=value FOR statement
			inner := Statement{Op: "dynamic", Class: ClassWrite}
			for i, x := range seg {
				if x.depth == base && word(x, "for") && i+1 < len(seg) {
					inner = myClassifyAt(q, seg[i+1:], base)
					break
				}
			}
			inner.Rereads = true
			return inner
		}
		for i, x := range seg {
			target := x.depth == base && (i == 1 || i > 1 && punct(seg[i-1], ","))
			if target && (word(x, "global", "persist", "persist_only") ||
				x.kind == tSysVar && (strings.HasPrefix(x.val, "global") || strings.HasPrefix(x.val, "persist"))) {
				s.Op, s.Class = "admin", ClassSchema
			}
			if word(x, "sql_mode", "names", "charset", "character", "character_set_client") ||
				x.kind == tSysVar && (strings.HasSuffix(x.val, "sql_mode") || strings.HasSuffix(x.val, "character_set_client")) {
				s.Rereads = true
			}
		}
	case "show", "describe", "desc", "explain", "analyze":
		i := 1
		if t.val == "analyze" {
			for next(i, "no_write_to_binlog", "local") {
				i++
			}
			if next(i, "table", "tables") {
				s.Class = ClassWrite
				break
			}
		}
		runs := t.val == "analyze" // MariaDB's ANALYZE <statement> runs it
		s.Class = ClassRead
		for i < len(seg) {
			if next(i, "analyze") {
				runs = true
				i++
			} else if next(i, "extended", "partitions") {
				i++
			} else if next(i, "format") {
				i += 3
			} else {
				break
			}
		}
		if t.val == "show" {
			break
		}
		if t.val != "analyze" {
			s.Op = "explain"
		}
		if runs && i < len(seg) {
			if inner := myClassifyAt(q, seg[i:], base); inner.Writes() {
				return inner
			}
			s.Op = "select"
		}
	case "call":
		s.Class, s.Alone, s.Rereads = ClassWrite, true, true
	case "begin":
		s.Class, s.Begins = ClassTransaction, true
		if len(seg) > 1 && !next(1, "work") { // MariaDB runs BEGIN NOT ATOMIC ... END as code
			s.Op, s.Class, s.Begins, s.Alone, s.Rereads = "do", ClassWrite, false, true, true
		}
	case "if", "while", "loop", "repeat", "for", "case", "declare":
		s.Op, s.Class, s.Alone, s.Rereads = "do", ClassWrite, true, true
	case "start":
		if next(1, "transaction") {
			s.Op, s.Class, s.Begins = "begin", ClassTransaction, true
			break
		}
		s.Op, s.Class = "admin", ClassSchema
	case "commit":
		s.Class, s.Ends = ClassTransaction, true
	case "rollback":
		s.Class = ClassTransaction
		s.Ends = true
		for i := 1; i < len(seg); i++ {
			if word(seg[i], "to") {
				s.Ends = false
			}
		}
	case "savepoint", "release":
		s.Class = ClassTransaction
	case "xa":
		s.Class = ClassTransaction
		switch {
		case next(1, "start", "begin"):
			s.Op, s.Begins = "begin", true
		case next(1, "rollback"):
			s.Op, s.Ends = "rollback", true
		default:
			s.Op = "commit"
		}
	case "lock":
		s.Class = ClassWrite
	case "unlock", "use":
		s.Class = ClassSession
		if t.val == "use" && len(seg) > 1 {
			s.Tables = []string{seg[1].val}
		}
	case "prepare":
		// PREPARE name FROM 'text' | @variable
		s.Class, s.Prepares = ClassSession, true
		if len(seg) > 3 {
			s.Name = strings.ToLower(seg[1].val)
			if seg[3].kind == tString && len(seg) == 4 {
				if text, ok := stringLiteral(q, seg[3]); ok {
					s.Inner, s.Known = text, true
				} else if text, ok := doubleQuoted(q, seg[3]); ok {
					s.Inner, s.Known = text, true
				}
			}
		}
	case "execute":
		s.Class, s.Rereads = ClassWrite, true
		if next(1, "immediate") {
			s.Op = "dynamic"
			break
		}
		if len(seg) > 1 {
			s.Name = strings.ToLower(seg[1].val)
		}
	case "deallocate":
		s.Class = ClassSession
	case "kill", "optimize", "repair":
		s.Class = ClassWrite
	case "check", "checksum", "help", "handler", "get", "signal", "resignal":
		s.Class = ClassRead
	default:
		s.Class = ClassWrite
		if myAdmin[t.val] {
			s.Op, s.Class = "admin", ClassSchema
			break
		}
		s.Op = "other"
	}
	return s
}

// doubleQuoted is stringLiteral for "..." strings.
func doubleQuoted(q string, t token) (string, bool) {
	raw := q[t.pos:t.end]
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' || strings.Contains(raw, `\`) {
		return "", false
	}
	return strings.ReplaceAll(raw[1:len(raw)-1], `""`, `"`), true
}

var myKinds = setOf("table", "tables", "view", "index", "database", "schema", "trigger", "procedure", "function", "event", "user", "role", "server",
	"tablespace", "logfile", "sequence", "package", "resource", "instance", "prepare", "undo", "spatial_reference")

// myDDL reads CREATE, ALTER and DROP.
func myDDL(s *Statement, seg []token, base int) {
	replaces := false
	i := 1
	for ; i < len(seg); i++ {
		if seg[i].kind != tWord || seg[i].depth != base {
			continue
		}
		if word(seg[i], "temporary") {
			s.Temporary = true
		}
		if word(seg[i], "replace") && word(seg[i-1], "or") {
			replaces = true
		}
		if myKinds[seg[i].val] {
			break
		}
	}
	if i >= len(seg) {
		return
	}
	kind := seg[i].val
	if kind == "tables" {
		kind = "table"
	}
	if kind == "schema" {
		kind = "database"
	}
	s.Tag = strings.ToUpper(s.Op + " " + kind)
	rest := seg[i+1:]
	switch kind {
	case "prepare": // DROP PREPARE
		s.Op, s.Class, s.Tag = "deallocate", ClassSession, ""
	case "index":
		s.Tables = tablesAfter(after(rest, base, "on"), base)
	case "trigger":
		s.Tables = nil
		if s.Op == "create" {
			s.Tables = tablesAfter(after(rest, base, "on"), base)
		} else {
			// The table is not named; Recovery looks the trigger up.
			s.Tables = tablesAfter(rest, base, "if", "exists")
		}
	case "table":
		s.Tables = tablesAfter(rest, base, "if", "not", "exists")
		if s.Op == "drop" {
			s.Tables, s.Rows = tableList(rest, base, "if", "exists"), true
		}
		if s.Op == "create" && replaces {
			s.Tag, s.Rows = "DROP TABLE", true // it drops the table that is there
		}
		if s.Op == "alter" {
			i := 0
			for i < len(rest) && word(rest[i], "if", "exists") {
				i++
			}
			_, n := qualifiedName(rest[i:])
			myAlter(s, rest[i+n:], base)
		}
	}
}

// myAlter reads the clauses of ALTER TABLE: the new names, and whether
// values can be lost.
func myAlter(s *Statement, seg []token, base int) {
	s.Renames, s.Columns = map[string]string{}, map[string]string{}
	start := 0
	for i := 0; i <= len(seg); i++ {
		if i < len(seg) && !(seg[i].depth == base && punct(seg[i], ",")) {
			continue
		}
		if i > start {
			myClause(s, seg[start:i])
		}
		start = i + 1
	}
}

func myClause(s *Statement, c []token) {
	at := func(i int, vals ...string) bool { return i < len(c) && word(c[i], vals...) }
	name := func(i int) string {
		if i < len(c) && (c[i].kind == tWord || c[i].kind == tQuoted) {
			return c[i].val
		}
		return ""
	}
	if c[0].kind != tWord {
		s.Rows = true
		return
	}
	switch c[0].val {
	case "add", "alter", "force", "algorithm", "lock", "comment", "auto_increment", "row_format", "with", "without", "enable", "disable",
		"validate", "default", "character", "charset", "collate", "order", "remove", "key_block_size", "stats_persistent", "stats_auto_recalc", "stats_sample_pages":
	case "partition":
		// PARTITION BY keeps every row.
	case "drop":
		if !at(1, "index", "key", "foreign", "primary", "constraint", "check") {
			s.Rows = true
		}
	case "change":
		s.Rows = true
		i := 1
		if at(i, "column") {
			i++
		}
		if at(i, "if") {
			i += 2
		}
		if from, to := name(i), name(i+1); from != "" && to != "" && !strings.EqualFold(from, to) {
			s.Columns[from] = to
		}
	case "rename":
		switch {
		case at(1, "column"):
			if from, to := name(2), name(4); from != "" && to != "" {
				s.Columns[from] = to
			}
		case at(1, "index", "key"):
		default:
			i := 1
			if at(i, "to", "as") {
				i++
			}
			if to, _ := qualifiedName(c[min(i, len(c)):]); to != "" && len(s.Tables) > 0 {
				s.Renames[s.Tables[0]] = to
			}
		}
	case "exchange": // EXCHANGE PARTITION p WITH TABLE t changes both tables
		s.Rows = true
		for i := range c {
			if at(i, "table") {
				if t, _ := qualifiedName(c[i+1:]); t != "" {
					s.Tables = append(s.Tables, t)
				}
			}
		}
	default: // MODIFY, CONVERT, ENGINE, TRUNCATE PARTITION and anything new
		s.Rows = true
	}
}

// myTableRefs lists the tables of a FROM list or an UPDATE, joined ones
// too.
func myTableRefs(seg []token, base int, skip ...string) []string {
	var out []string
	start := true
	for i := 0; i < len(seg); i++ {
		t := seg[i]
		switch {
		case t.depth == base && word(t, "set", "where", "order", "limit", "returning"):
			return out
		case word(t, skip...) || punct(t, "(") && start:
			continue
		case punct(t, ",") && t.depth == base || word(t, "join", "straight_join"):
			start = true
			continue
		}
		if start {
			if name, n := qualifiedName(seg[i:]); name != "" && !slices.Contains(out, name) {
				out = append(out, name)
				i += n - 1
			}
		}
		start = false
	}
	return out
}

// myReadOnly are MySQL's and MariaDB's own functions without side effects,
// next to the ones PostgreSQL has too.
var myReadOnly = setOf(
	"ifnull", "isnull", "if", "group_concat", "json_arrayagg", "json_objectagg", "any_value", "approx_count_distinct", "std", "bit_xor", "bit_count", "median",
	"truncate", "conv", "crc32", "rand", "log2", "cot", "hex", "unhex", "bin", "oct", "ord", "elt", "field", "find_in_set", "make_set", "export_set",
	"insert", "instr", "locate", "mid", "lcase", "ucase", "quote", "space", "strcmp", "substring_index", "soundex", "to_base64", "from_base64",
	"weight_string", "convert", "cast", "binary", "char", "sha", "sha1", "sha2", "aes_encrypt", "aes_decrypt", "compress", "uncompress",
	"uncompressed_length", "random_bytes", "uuid", "uuid_short", "uuid_to_bin", "bin_to_uuid", "is_uuid", "inet_aton", "inet_ntoa", "inet6_aton", "inet6_ntoa",
	"is_ipv4", "is_ipv6", "date", "time", "year", "month", "day", "hour", "minute", "second", "microsecond", "quarter", "week", "weekday", "weekofyear",
	"yearweek", "dayofmonth", "dayofweek", "dayofyear", "dayname", "monthname", "last_day", "date_format", "time_format", "get_format", "str_to_date",
	"curdate", "curtime", "current_date", "current_time", "current_timestamp", "localtime", "localtimestamp", "sysdate", "utc_date", "utc_time",
	"utc_timestamp", "unix_timestamp", "from_unixtime", "date_add", "date_sub", "adddate", "subdate", "addtime", "subtime", "datediff", "timediff",
	"timestampdiff", "timestampadd", "maketime", "makedate", "period_add", "period_diff", "sec_to_time", "time_to_sec", "to_days", "from_days",
	"to_seconds", "convert_tz", "json_array", "json_extract", "json_unquote", "json_value", "json_quote", "json_contains", "json_contains_path",
	"json_keys", "json_length", "json_depth", "json_type", "json_valid", "json_search", "json_set", "json_insert", "json_replace", "json_remove",
	"json_merge", "json_merge_patch", "json_merge_preserve", "json_pretty", "json_table", "json_exists", "json_query", "json_overlaps", "json_storage_size",
	"json_array_append", "json_array_insert", "json_schema_valid", "member", "match", "against", "database", "schema", "user", "current_user",
	"session_user", "system_user", "connection_id", "found_rows", "row_count", "charset", "collation", "coercibility", "current_role", "format_bytes",
	"last_insert_id", "nvl", "nvl2", "st_x", "st_y", "st_astext", "st_geomfromtext", "st_distance", "st_contains", "st_within", "point", "geometry",
	"datetime", "varbinary", "enum", "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "double", "real", "dec", "fixed", "signed", "unsigned",
	"vector_distance", "vec_distance", "vec_distance_euclidean", "vec_distance_cosine", "vec_fromtext", "vec_totext", "grouping", "values", "value",
)

var myNotCalls = setOf("key", "index", "primary", "unique", "foreign", "references", "check", "constraint", "force", "use", "ignore", "fulltext", "spatial",
	"engine", "columns", "fields", "lines", "range", "hash", "list", "less", "than", "duplicate", "div", "mod", "xor", "rlike", "regexp", "binary",
	"straight_join", "high_priority", "distinctrow", "sql_calc_found_rows", "sql_no_cache", "sounds", "against", "against_mode", "replace", "do",
	"call", "row", "rows", "partitions", "exists", "without", "period", "separator", "global", "session")

// myCalls marks a read that calls a function MySQL does not provide itself
// as a write, like annotateCalls does for PostgreSQL.
func myCalls(seg []token, s Statement) Statement {
	var calls []string
	seen := map[string]bool{}
	for _, c := range functionCalls(seg) {
		if readOnlyFunctions[c.name] || myReadOnly[c.name] || myNotCalls[c.name] || seen[c.name] || s.Class != ClassRead && targetColumns(seg, c.open) {
			continue
		}
		seen[c.name] = true
		calls = append(calls, c.name)
	}
	s.Code = len(calls) > 0
	if s.Class != ClassRead && s.Class != ClassSession {
		return s
	}
	switch s.Op {
	case "select", "set", "handler":
	default:
		return s
	}
	if len(calls) > 0 {
		s.Class, s.Functions = ClassWrite, calls
	}
	return s
}
