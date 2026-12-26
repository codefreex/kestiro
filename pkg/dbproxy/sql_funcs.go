// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"sort"
	"strings"
)

// Function calls inside reads. A SELECT can change data through the
// functions it calls (SELECT refund_order(42), SELECT nextval('s'),
// SELECT pg_terminate_backend(…)), so a read that calls a function Kestiro
// does not know to be read-only is judged as a write. Known read-only
// functions (aggregates, string, date and JSON helpers, catalog lookups)
// keep the statement a read.
//
// set_config can also forge the session tags Recovery relies on
// (kestiro.session_id, kestiro.actor), so any call that may set a
// kestiro.* setting is marked SetsKestiro and refused by the proxy.

// readOnlyFunctions have no side effects (they may read the clock or the
// catalog). Type names used with a modifier, like numeric(10,2), are here
// too because they look like calls.
var readOnlyFunctions = setOf(
	// aggregates and windows
	"count", "sum", "avg", "min", "max", "array_agg", "string_agg", "json_agg", "jsonb_agg", "json_object_agg",
	"jsonb_object_agg", "bool_and", "bool_or", "every", "bit_and", "bit_or", "stddev", "stddev_pop", "stddev_samp",
	"variance", "var_pop", "var_samp", "corr", "covar_pop", "covar_samp", "percentile_cont", "percentile_disc", "mode",
	"row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value",
	"last_value", "nth_value", "grouping",
	// conditionals and maths
	"coalesce", "nullif", "greatest", "least", "abs", "ceil", "ceiling", "floor", "round", "trunc", "mod", "power",
	"pow", "sqrt", "cbrt", "exp", "ln", "log", "log10", "sign", "div", "pi", "degrees", "radians", "sin", "cos",
	"tan", "asin", "acos", "atan", "atan2", "width_bucket", "random", "num_nulls", "num_nonnulls",
	// strings
	"lower", "upper", "initcap", "length", "char_length", "character_length", "octet_length", "bit_length", "substr",
	"substring", "trim", "ltrim", "rtrim", "btrim", "replace", "concat", "concat_ws", "left", "right", "lpad", "rpad",
	"position", "strpos", "split_part", "repeat", "reverse", "translate", "regexp_replace", "regexp_match",
	"regexp_matches", "regexp_split_to_array", "regexp_split_to_table", "regexp_like", "regexp_count", "regexp_instr",
	"regexp_substr", "starts_with", "format", "quote_ident", "quote_literal", "quote_nullable", "md5", "sha224",
	"sha256", "sha384", "sha512", "encode", "decode", "to_hex", "ascii", "chr", "overlay", "string_to_array",
	"array_to_string", "to_char", "to_number", "to_date", "to_timestamp",
	// dates
	"now", "clock_timestamp", "statement_timestamp", "transaction_timestamp", "date_trunc", "date_part", "extract",
	"age", "make_date", "make_time", "make_timestamp", "make_timestamptz", "make_interval", "justify_days",
	"justify_hours", "justify_interval", "isfinite", "date_bin", "timezone",
	// JSON
	"to_json", "to_jsonb", "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
	"json_object", "jsonb_object", "json_array_elements", "jsonb_array_elements", "json_array_elements_text",
	"jsonb_array_elements_text", "json_each", "jsonb_each", "json_each_text", "jsonb_each_text", "json_extract_path",
	"jsonb_extract_path", "json_extract_path_text", "jsonb_extract_path_text", "json_object_keys", "jsonb_object_keys",
	"json_array_length", "jsonb_array_length", "json_typeof", "jsonb_typeof", "jsonb_set", "jsonb_insert",
	"jsonb_strip_nulls", "json_strip_nulls", "jsonb_pretty", "jsonb_path_query", "jsonb_path_exists",
	"jsonb_path_match", "jsonb_path_query_array", "jsonb_path_query_first", "row_to_json", "array_to_json",
	"json_populate_record", "jsonb_populate_record", "json_to_record", "jsonb_to_record", "json_to_recordset",
	"jsonb_to_recordset",
	// arrays and sets
	"array_length", "array_upper", "array_lower", "array_position", "array_positions", "array_append",
	"array_prepend", "array_cat", "array_remove", "array_replace", "array_dims", "array_ndims", "cardinality",
	"unnest", "generate_series", "generate_subscripts",
	// text search
	"to_tsvector", "to_tsquery", "plainto_tsquery", "phraseto_tsquery", "websearch_to_tsquery", "ts_rank",
	"ts_rank_cd", "ts_headline",
	// identifiers and catalog lookups
	"gen_random_uuid", "uuid_generate_v4", "version", "current_database", "current_schema", "current_schemas",
	"current_setting", "pg_backend_pid", "inet_client_addr", "pg_postmaster_start_time", "pg_typeof", "format_type",
	"pg_get_expr", "pg_get_indexdef", "pg_get_constraintdef", "pg_get_viewdef", "pg_get_functiondef",
	"pg_get_userbyid", "pg_table_size", "pg_total_relation_size", "pg_relation_size", "pg_indexes_size",
	"pg_database_size", "pg_size_pretty", "pg_column_size", "obj_description", "col_description",
	"shobj_description", "has_table_privilege", "has_schema_privilege", "has_column_privilege",
	"has_database_privilege", "has_function_privilege", "pg_has_role", "pg_is_in_recovery", "to_regclass",
	"to_regtype", "currval", "lastval",
	// gives back what the connection holds; pools call it
	"pg_advisory_unlock_all",
	// type names with modifiers
	"varchar", "char", "character", "numeric", "decimal", "timestamp", "timestamptz", "time", "timetz", "interval",
	"bit", "varbit", "float", "bpchar",
)

// notFunctions are keywords that can stand before a parenthesis without
// being a call.
var notFunctions = setOf(
	"select", "from", "join", "where", "and", "or", "not", "on", "using", "in", "exists", "any", "all", "some",
	"values", "row", "array", "as", "when", "then", "else", "case", "by", "having", "set", "into", "table", "with",
	"filter", "over", "within", "group", "lateral", "union", "intersect", "except", "returning", "limit", "offset",
	"is", "like", "ilike", "similar", "between", "distinct", "sets", "cube", "rollup", "recursive", "materialized",
	"of", "only", "partition", "order", "window", "inner", "outer", "full", "cross", "natural", "return", "nulls",
	"do", "end", "if", "conflict", "tablesample", "bernoulli", "system", "fetch", "for", "update", "share", "nowait",
	"skip", "locked", "key", "default", "cast", "ordinality", "escape", "collate", "zone", "at", "asc", "desc",
	"copy", "explain", "vacuum", "analyze", "analyse", "prepare", "execute", "declare", "cursor", "insert", "merge",
)

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// funcCall is one function call found in a statement.
type funcCall struct {
	name string // lower case; schema-qualified unless pg_catalog
	bare string // without the schema
	open int    // index of the "(" token
}

// functionCalls lists the calls in seg: a name directly followed by "(",
// that is not a keyword and not a column list after an alias.
func functionCalls(seg []token) []funcCall {
	var out []funcCall
	for i := 0; i+1 < len(seg); i++ {
		t := seg[i]
		if t.kind != tWord && t.kind != tQuoted {
			continue
		}
		if seg[i+1].kind != tPunct || seg[i+1].val != "(" {
			continue
		}
		if t.kind == tWord && notFunctions[t.val] {
			continue
		}
		// Words are already lower case; a quoted name keeps its case, so
		// "Lower"(x) is a different function from lower(x) and is not on
		// the read-only list.
		name := t.val
		prev := i - 1
		if i >= 2 && seg[i-1].kind == tPunct && seg[i-1].val == "." && (seg[i-2].kind == tWord || seg[i-2].kind == tQuoted) {
			if schema := seg[i-2].val; schema != "pg_catalog" {
				name = schema + "." + name
			}
			prev = i - 3
		}
		if prev >= 0 {
			p := seg[prev]
			// "AS t(a, b)" and "f(x) t(a)": a column list, not a call.
			if word(p, "as") || (p.kind == tPunct && p.val == ")") {
				continue
			}
		}
		if cteColumnList(seg, i+1) {
			continue // "WITH t(a, b) AS (SELECT ...)": a column list
		}
		out = append(out, funcCall{name: name, bare: t.val, open: i + 1})
	}
	return out
}

// runsPrepared reports whether a statement runs one that was prepared by
// name before, which can call anything.
func runsPrepared(seg []token, op string) bool {
	switch op {
	case "execute", "explain", "create":
	default:
		return false
	}
	for i, t := range seg {
		// CREATE TRIGGER ... EXECUTE FUNCTION only names what will run.
		if t.kind == tWord && t.val == "execute" && !(i+1 < len(seg) && word(seg[i+1], "function", "procedure")) {
			return true
		}
	}
	return false
}

// targetColumns reports whether the parenthesis at open starts the column
// list of the table a statement writes to: "INSERT INTO t(a, b)".
func targetColumns(seg []token, open int) bool {
	prev := open - 2
	for prev >= 1 && seg[prev].kind == tPunct && seg[prev].val == "." {
		prev -= 2
	}
	return prev >= 0 && word(seg[prev], "into", "copy", "insert", "replace", "ignore")
}

// cteColumnList reports whether the parenthesis at open starts the column
// list of a WITH query: "name(a, b) AS [NOT] [MATERIALIZED] (SELECT ...)".
// A column definition list after a function ("f(x) AS (a int)") starts
// with a column name, never with a statement keyword, so it stays a call.
func cteColumnList(seg []token, open int) bool {
	closeAt := matchParen(seg, open)
	if closeAt < 0 || closeAt+2 >= len(seg) || !word(seg[closeAt+1], "as") {
		return false
	}
	next := seg[closeAt+2]
	if word(next, "materialized", "not") {
		return true
	}
	if next.kind != tPunct || next.val != "(" || closeAt+3 >= len(seg) {
		return false
	}
	body := seg[closeAt+3]
	return word(body, "select", "values", "with", "insert", "update", "delete", "merge", "table") ||
		(body.kind == tPunct && body.val == "(")
}

// matchParen returns the index of the ")" closing the "(" at open, or -1.
func matchParen(seg []token, open int) int {
	depth := 0
	for k := open; k < len(seg); k++ {
		if seg[k].kind != tPunct {
			continue
		}
		switch seg[k].val {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

// stringLiteral returns the text of a plain or E'...' string token. A
// literal whose value Kestiro cannot be sure of (backslash escapes, dollar
// quotes, bit strings, Unicode escapes) is reported as unknown.
func stringLiteral(q string, t token) (string, bool) {
	if t.kind != tString || t.pos >= len(q) || t.end > len(q) {
		return "", false
	}
	raw := q[t.pos:t.end]
	if strings.HasPrefix(raw, "E'") || strings.HasPrefix(raw, "e'") {
		raw = raw[1:]
	}
	if len(raw) < 2 || raw[0] != '\'' || raw[len(raw)-1] != '\'' || strings.Contains(raw, `\`) {
		// E'kestiro\x2eactor' (or a plain string while
		// standard_conforming_strings is off) reads differently on the
		// server than it does here.
		return "", false
	}
	return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'"), true
}

// literalArg returns the text of the function argument starting at i when
// it is one string literal (optionally cast with ::type), so the server
// reads exactly that text. 'kestiro' || '.actor' and 'kes' 'tiro.actor'
// (adjacent literals on separate lines are joined) are not.
func literalArg(q string, seg []token, i int) (string, bool) {
	if i >= len(seg) {
		return "", false
	}
	v, ok := stringLiteral(q, seg[i])
	if !ok {
		return "", false
	}
	k := i + 1
	for k+2 < len(seg) && seg[k].kind == tPunct && seg[k].val == ":" && seg[k+1].kind == tPunct && seg[k+1].val == ":" &&
		(seg[k+2].kind == tWord || seg[k+2].kind == tQuoted) {
		k += 3
	}
	if k >= len(seg) || seg[k].kind != tPunct || (seg[k].val != "," && seg[k].val != ")") {
		return "", false
	}
	return v, true
}

// kestiroSetting reports whether a setting name is one of Kestiro's, or the
// one that switches every trigger off, Kestiro's too: work done under it
// would be missing from the change history.
func kestiroSetting(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(name, "kestiro.") || name == replicationRole
}

const replicationRole = "session_replication_role"

// namesKestiroSetting reports whether seg names such a setting as an
// identifier, as ALTER ROLE app SET kestiro.session_id = '...' does.
func namesKestiroSetting(seg []token) bool {
	for i, t := range seg {
		if t.kind != tWord && t.kind != tQuoted {
			continue
		}
		if kestiroSetting(t.val) || strings.EqualFold(t.val, "kestiro") && i+1 < len(seg) && punct(seg[i+1], ".") {
			return true
		}
	}
	return false
}

// recordingCatalog are the server's own tables that decide whether triggers
// run and what settings a role starts with.
var recordingCatalog = setOf("pg_trigger", "pg_event_trigger", "pg_class", "pg_proc", "pg_db_role_setting")

// changesCatalog reports a direct change of one of those tables anywhere in
// seg, which only a superuser can make: DELETE FROM pg_trigger.
func changesCatalog(seg []token) bool {
	for i := 0; i+1 < len(seg); i++ {
		j := i + 1
		switch {
		case word(seg[i], "update"):
		case word(seg[i], "delete") && word(seg[j], "from"), word(seg[i], "insert", "merge") && word(seg[j], "into"):
			j++
		default:
			continue
		}
		if j < len(seg) && word(seg[j], "only") {
			j++
		}
		name, _ := qualifiedName(seg[j:])
		if recordingCatalog[strings.TrimPrefix(name, "pg_catalog.")] {
			return true
		}
	}
	return false
}

// codeSetsKestiro reads the body of a DO block or a routine for the ways to
// change the marks. Text put together at run time cannot be read, which is
// why such code also needs a person's approval.
func codeSetsKestiro(q string, seg []token) bool {
	for _, t := range seg {
		if t.kind != tString {
			continue
		}
		body := q[t.pos:t.end]
		if i := strings.IndexByte(body[1:], '$'); body[0] == '$' && i >= 0 && len(body) >= 2*(i+2) {
			body = body[i+2 : len(body)-i-2]
		} else {
			body = strings.ReplaceAll(strings.Trim(body, "eEnN'"), "''", "'")
		}
		low := strings.ToLower(body)
		if strings.Contains(low, "kestiro.") || strings.Contains(low, "kestiro_") || strings.Contains(low, replicationRole) {
			return true
		}
		toks := tokenize(body, Lex{})
		for _, c := range functionCalls(toks) {
			if c.bare != "set_config" {
				continue
			}
			if _, ok := literalArg(body, toks, c.open+1); !ok {
				return true
			}
		}
	}
	return false
}

// ownsLog lists functions that can disturb recording from the database's log.
var ownsLog = map[string]bool{"pg_logical_emit_message": true, "pg_drop_replication_slot": true, "pg_replication_slot_advance": true,
	"pg_logical_slot_get_changes": true, "pg_logical_slot_get_binary_changes": true}

// nthLiteral returns argument n (counted from 0) of a call whose parenthesis
// is seg[open], when it is a plain string.
func nthLiteral(q string, seg []token, open, n int) (string, bool) {
	depth := seg[open].depth
	for i := open + 1; i < len(seg) && n > 0; i++ {
		if seg[i].kind != tPunct || seg[i].depth > depth+1 {
			continue
		}
		if seg[i].val == ")" && seg[i].depth <= depth {
			return "", false
		}
		if seg[i].val == "," {
			if n--; n == 0 {
				return literalArg(q, seg, i+1)
			}
		}
	}
	return "", false
}

// annotateCalls applies the function rules to a classified statement.
func annotateCalls(q string, seg []token, s Statement) Statement {
	calls := functionCalls(seg)
	var unknown []string
	seen := map[string]bool{}
	for _, c := range calls {
		if c.name == "set_config" {
			// set_config(name, value, is_local): a Kestiro setting, or one
			// whose name Kestiro cannot read, may forge session tags.
			name, ok := literalArg(q, seg, c.open+1)
			if !ok || kestiroSetting(name) {
				s.SetsKestiro = true
			}
		}
		if ownsLog[c.bare] {
			// The change history can be read from the database's own log:
			// notes in it, and the place Kestiro has read up to, are its own.
			if name, ok := literalArg(q, seg, c.open+1); c.bare == "pg_logical_emit_message" {
				name, ok = nthLiteral(q, seg, c.open, 1)
				if !ok || strings.EqualFold(name, "kestiro") {
					s.SetsKestiro = true
				}
			} else if !ok || strings.HasPrefix(strings.ToLower(name), "kestiro_") {
				s.SetsKestiro = true
			}
		}
		if strings.HasPrefix(strings.ToLower(c.bare), "kestiro_") {
			s.SetsKestiro = true // Kestiro's own functions set the same marks
		}
		if readOnlyFunctions[c.name] || seen[c.name] {
			continue
		}
		if s.Class != ClassRead && targetColumns(seg, c.open) {
			continue
		}
		seen[c.name] = true
		unknown = append(unknown, c.name)
	}
	s.Code = len(unknown) > 0 || runsPrepared(seg, s.Op)
	if len(unknown) == 0 || s.Class != ClassRead || !runsQuery(seg, s) {
		return s
	}
	sort.Strings(unknown)
	s.Class = ClassWrite
	s.Functions = unknown
	if s.Op == "explain" {
		s.Op = "select" // EXPLAIN ANALYZE runs the query
	}
	return s
}

// runsQuery reports whether a read statement runs its query now (so its
// function calls run): SELECT, VALUES, COPY (query) TO, DECLARE ... FOR
// (the cursor runs it) and EXPLAIN ANALYZE.
func runsQuery(seg []token, s Statement) bool {
	switch s.Op {
	case "select", "copy", "declare":
		return true
	case "explain":
		for i, t := range seg {
			if word(t, "select", "with", "values", "table") {
				return false
			}
			if word(t, "analyze", "analyse") {
				if i+1 < len(seg) && word(seg[i+1], "false", "off") {
					continue
				}
				return true
			}
		}
	}
	return false
}

// updatesSettings reports an UPDATE of the pg_settings view anywhere in
// seg (also inside WITH): updating its setting column is the same as SET,
// so "UPDATE pg_settings SET setting = 'x' WHERE name = 'kestiro.actor'"
// could forge the session tags. Which rows it touches cannot be known
// before it runs, so every client update of pg_settings is marked.
func updatesSettings(seg []token) bool {
	for i := 0; i+1 < len(seg); i++ {
		if !word(seg[i], "update") {
			continue
		}
		j := i + 1
		if word(seg[j], "only") {
			j++
		}
		if j+2 < len(seg) && (seg[j].kind == tWord || seg[j].kind == tQuoted) && seg[j].val == "pg_catalog" &&
			seg[j+1].kind == tPunct && seg[j+1].val == "." {
			j += 2
		}
		if j < len(seg) && (seg[j].kind == tWord || seg[j].kind == tQuoted) && seg[j].val == "pg_settings" {
			return true
		}
	}
	return false
}

// settingCommand marks SET, SET LOCAL/SESSION and RESET of a kestiro.*
// setting, updates of pg_settings, and RESET ALL (which clears the proxy's
// own tags inside a transaction).
func settingCommand(seg []token, s Statement) Statement {
	if updatesSettings(seg) || changesCatalog(seg) {
		s.SetsKestiro = true
	}
	if word(seg[0], "alter") && namesKestiroSetting(seg) {
		s.SetsKestiro = true
	}
	if len(seg) < 2 || !word(seg[0], "set", "reset") {
		return s
	}
	i := 1
	if word(seg[0], "set") && word(seg[i], "session", "local") {
		i++
	}
	if i >= len(seg) {
		return s
	}
	if word(seg[0], "reset") && word(seg[i], "all") {
		s.ResetsAll = true
		return s
	}
	t := seg[i]
	switch {
	case (t.kind == tWord || t.kind == tQuoted) && kestiroSetting(t.val):
		s.SetsKestiro = true
	case (t.kind == tWord || t.kind == tQuoted) && strings.EqualFold(t.val, "kestiro") &&
		i+1 < len(seg) && seg[i+1].kind == tPunct && seg[i+1].val == ".":
		s.SetsKestiro = true
	}
	return s
}
