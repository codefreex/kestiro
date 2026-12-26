// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"regexp"
	"strconv"
	"strings"
)

// SQL written as text: enough of it is read to know the table, the columns
// compared and the columns written.

var sqlStart = regexp.MustCompile(`(?is)^[\s(]*(select\b.*\bfrom\b|insert\s+(ignore\s+)?into\b|replace\s+into\b|update\b.*\bset\b|delete\s+from\b|with\b.*\b(select|update|delete|insert)\b)`)

// startsTx: what follows runs in a transaction, or alone.
var startsTx = regexp.MustCompile(`(?i)^\s*(?:begin\b|start\s+transaction\b|lock\s+tables?\b|select\s+(?:pg_advisory\w*lock|get_lock)\b)`)

func isSQL(v *val) bool {
	return v != nil && v.lit && len(v.text) > 11 && sqlStart.MatchString(v.text)
}

type sqlTok struct {
	s    string // lower-case word or operator
	raw  string
	kind byte // 'w' word, 'o' operator, 'p' placeholder, 'v' literal
	v    *val // placeholder value
}

// sqlToks splits a statement. Placeholders become values: a hole in the
// text is known at once, "?" and ":id" are bound now or later.
func sqlToks(q *val, args []*val) []sqlTok {
	var out []sqlTok
	t := q.text
	hole, pos := 0, 0
	flat := flatten(args)
	nextHole := func() *val {
		var v *val
		if hole < len(q.parts) {
			v = q.parts[hole]
		}
		hole++
		if v == nil {
			v = &val{}
		}
		return v
	}
	place := func(name string) *val {
		for _, a := range args {
			if a != nil && a.obj != nil {
				for _, k := range []string{name, ":" + name, "@" + name} {
					if v := a.obj.get(k); v != nil {
						return v
					}
				}
			}
			if a != nil && a.obj == nil && a.whole {
				return &val{src: a.src, key: name}
			}
		}
		return &val{lib: "bind", text: ":" + name}
	}
	if len(q.parts) > 0 && len(flat) > 1 {
		// "SET {names} WHERE id = %s": how many values the names stand for is
		// not known, so the places that can be seen take the last ones.
		if n := strings.Count(t, "?") + strings.Count(t, "%s"); n > 0 && n < len(flat) {
			pos = len(flat) - n
		}
	}
	for i := 0; i < len(t); {
		c := t[i]
		switch {
		case c == ' ' || c == '\n' || c == '\t' || c == '\r':
			i++
		case c == holeMark[0] && i+1 < len(t) && (isIDStart(t[i+1]) || t[i+1] == '_') && (i == 0 || t[i-1] != '.'):
			nextHole() // {$prefix}orders
			i++
		case c == holeMark[0]:
			out = append(out, sqlTok{kind: 'p', v: nextHole()})
			i++
		case c == '-' && i+1 < len(t) && t[i+1] == '-':
			for i < len(t) && t[i] != '\n' {
				i++
			}
		case c == '\'' || c == '"' && i+1 < len(t) && !isIDStart(t[i+1]):
			j := i + 1
			var v *val
			for j < len(t) && t[j] != c {
				if t[j] == holeMark[0] {
					if h := nextHole(); v == nil {
						v = h
					}
				}
				j++
			}
			if v != nil {
				out = append(out, sqlTok{kind: 'p', v: v})
			} else {
				out = append(out, sqlTok{kind: 'v', s: t[i+1 : min(j, len(t))]})
			}
			i = j + 1
		case c == '?' || c == '%' && i+1 < len(t) && (t[i+1] == 's' || t[i+1] == 'd'):
			v := argAt(flat, pos)
			if v == nil {
				v = &val{lib: "bind", text: "?" + strconv.Itoa(pos)}
			}
			pos++
			out = append(out, sqlTok{kind: 'p', v: v})
			i++
			if c == '%' {
				i++
			} else {
				for i < len(t) && isDigit(t[i]) { // ?1
					i++
				}
			}
		case c == '%' && i+1 < len(t) && t[i+1] == '(':
			j := strings.IndexByte(t[i:], ')')
			if j < 0 {
				i++
				continue
			}
			out = append(out, sqlTok{kind: 'p', v: place(t[i+2 : i+j])})
			i += j + 2
		case c == '$' && i+1 < len(t) && isDigit(t[i+1]):
			j := i + 1
			for j < len(t) && isDigit(t[j]) {
				j++
			}
			n, _ := strconv.Atoi(t[i+1 : j])
			v := argAt(flat, n-1)
			if v == nil {
				v = &val{lib: "bind", text: "?" + strconv.Itoa(n-1)}
			}
			out = append(out, sqlTok{kind: 'p', v: v})
			i = j
		case (c == ':' || c == '@' || c == '#') && i+1 < len(t) && (isIDStart(t[i+1]) || t[i+1] == '{'):
			if c == ':' && i > 0 && t[i-1] == ':' { // ::uuid
				i++
				for i < len(t) && isID(t[i]) {
					i++
				}
				if n := len(out); n > 0 && out[n-1].s == ":" {
					out = out[:n-1]
				}
				continue
			}
			j := i + 1
			if t[j] == '{' {
				j++
			}
			k := j
			for k < len(t) && (isID(t[k]) || t[k] == '.') {
				k++
			}
			out = append(out, sqlTok{kind: 'p', v: place(lastName(t[j:k]))})
			if k < len(t) && t[k] == '}' {
				k++
			}
			i = k
		case isIDStart(c) || c == '`' || c == '"' || c == '[':
			j := i
			for j < len(t) && (isID(t[j]) || t[j] == '.' || t[j] == '`' || t[j] == '"' || t[j] == '[' || t[j] == ']') {
				j++
			}
			if j == i {
				j++
			}
			w := strings.Trim(strings.NewReplacer("`", "", `"`, "", "[", "", "]", "").Replace(t[i:j]), ".")
			out = append(out, sqlTok{kind: 'w', s: strings.ToLower(w), raw: w})
			i = j
		case isDigit(c):
			j := i
			for j < len(t) && (isID(t[j]) || t[j] == '.') {
				j++
			}
			out = append(out, sqlTok{kind: 'v', s: t[i:j]})
			i = j
		default:
			j := i + 1
			if (c == '<' || c == '>' || c == '!') && j < len(t) && (t[j] == '=' || t[j] == '>') {
				j++
			}
			out = append(out, sqlTok{kind: 'o', s: t[i:j]})
			i = j
		}
	}
	return out
}

func flatten(vs []*val) []*val {
	if len(vs) == 1 && vs[0] != nil && len(vs[0].list) > 0 {
		return vs[0].list
	}
	var out []*val
	for _, v := range vs {
		if v != nil && len(v.list) > 0 {
			out = append(out, v.list...)
			continue
		}
		if v != nil && v.fn != nil { // a callback after the values
			continue
		}
		out = append(out, v)
	}
	return out
}

var sqlWords = set("select from where and or not null is in like between join left right inner outer on as order by group limit offset having set values into insert update delete case when then else end exists union all distinct returning for ilike lower upper cast coalesce true false desc asc")

func colName(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// sqlWhere reads "column = value" pairs from the tokens of a condition.
func sqlWhere(ts []sqlTok) []cond {
	var out []cond
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.kind != 'p' {
			continue
		}
		col, op := "", ""
		// column op ( ... value
		for j := i - 1; j >= 0 && j >= i-14; j-- {
			b := ts[j]
			if b.kind == 'w' && (b.s == "and" || b.s == "or" || b.s == "where" || b.s == "set" || b.s == "on" || b.s == "having" || b.s == "limit" || b.s == "offset") {
				break
			}
			if b.kind == 'o' && (b.s == "=" || b.s == "<" || b.s == ">" || b.s == "<=" || b.s == ">=" || b.s == "<>" || b.s == "!=") {
				op = b.s
			}
			if b.kind == 'w' && (b.s == "like" || b.s == "ilike" || b.s == "in" || b.s == "between") {
				op = b.s
			}
			if b.kind == 'w' && !sqlWords[b.s] && op != "" {
				col = b.raw
				break
			}
		}
		if col == "" && i+2 < len(ts) && ts[i+1].kind == 'o' && ts[i+2].kind == 'w' && !sqlWords[ts[i+2].s] { // ? = column
			col, op = ts[i+2].raw, ts[i+1].s
		}
		if col == "" {
			continue
		}
		if x := pickedBy(ts, i); x != "" {
			col = x
		}
		switch op {
		case "=", "in":
			op = ""
		case "<>", "!=":
			op = "not"
		}
		out = append(out, cond{field: colName(col), v: t.v, op: op})
	}
	return append(out, sqlFixed(ts)...)
}

// pickedBy: author_id = (SELECT id FROM users WHERE name = ?) asks for the
// owner of the record, whatever the inner column is called.
func pickedBy(ts []sqlTok, i int) string {
	depth := 0
	for j := i - 1; j > 1 && j > i-20; j-- {
		b := ts[j]
		if b.kind == 'w' && (b.s == "and" || b.s == "or") {
			return ""
		}
		if b.kind != 'o' {
			continue
		}
		switch b.s {
		case ")":
			depth++
		case "(":
			if depth--; depth >= 0 {
				continue
			}
			if ts[j+1].s == "select" && (ts[j-1].s == "=" || ts[j-1].s == "in") && ts[j-2].kind == 'w' && ownerField(ts[j-2].raw) {
				return ts[j-2].raw
			}
			return ""
		}
	}
	return ""
}

// sqlFixed reads what the statement itself asks of a role or of a record that
// everybody may see: "and role = 'admin'", "and published = true".
func sqlFixed(ts []sqlTok) []cond {
	var out []cond
	in := len(ts) > 0 && !(ts[0].kind == 'w' && (ts[0].s == "select" || ts[0].s == "update" || ts[0].s == "delete" || ts[0].s == "with" || ts[0].s == "insert"))
	for i, t := range ts {
		if t.kind != 'w' {
			continue
		}
		switch t.s {
		case "where":
			in = true
			continue
		case "returning", "order", "group", "limit":
			in = false
			continue
		}
		col := colName(t.raw)
		if !in || sqlWords[t.s] || !roleField(col) && !openField(col) && !stateField(col) || i > 0 && ts[i-1].kind == 'o' && ts[i-1].s != "(" {
			continue
		}
		if i > 0 && ts[i-1].kind == 'w' && ts[i-1].s == "not" {
			continue
		}
		if i+2 < len(ts) && ts[i+1].kind == 'o' && ts[i+1].s == "=" {
			switch v := ts[i+2]; {
			case v.kind == 'v' || v.kind == 'w' && (v.s == "true" || v.s == "false"):
				x := cond{field: col, v: text(v.s)}
				if stateField(col) && !x.open() { // where status = 'pending': the state is asked for
					x.op = "state"
				}
				out = append(out, x)
			}
		} else if openField(col) && (i+1 == len(ts) || ts[i+1].kind == 'w' && sqlWords[ts[i+1].s] && ts[i+1].s != "in" && ts[i+1].s != "is" && ts[i+1].s != "like") { // where id = $1 and published
			out = append(out, cond{field: col, v: text("true")})
		}
	}
	return out
}

func sqlConds(q *val, args []*val) []cond { return sqlWhere(sqlToks(q, args)) }

// sqlOp turns a statement into operations. The first is the main one.
func (e *ev) sqlOp(q *val, args []*val, line int32, via string) *val {
	ts := sqlToks(q, args)
	start := 0
	for start < len(ts) && (ts[start].kind == 'o' || ts[start].s == "with") {
		start++
	}
	if start >= len(ts) {
		return nil
	}
	kind := opRead
	k := start
	for ; k < len(ts); k++ {
		if ts[k].kind != 'w' {
			continue
		}
		found := true
		switch ts[k].s {
		case "select":
		case "insert", "replace":
			kind = opCreate
		case "update":
			kind = opUpdate
		case "delete":
			kind = opDelete
		default:
			found = false
		}
		if found {
			break
		}
	}
	if k >= len(ts) {
		return nil
	}
	table := ""
	where := -1
	depth := 0
	outer := false // the FROM of the statement itself was reached
	inside := ""
	var cols []string
	for i := k; i < len(ts); i++ {
		t := ts[i]
		if t.kind == 'o' {
			if t.s == "(" {
				depth++
			} else if t.s == ")" {
				depth--
			}
			continue
		}
		if t.kind != 'w' {
			continue
		}
		if kind == opRead && !outer {
			if depth > 0 && (t.s == "from" || t.s == "where") { // SELECT id, (SELECT name FROM users WHERE ...) FROM comments
				if t.s == "from" && inside == "" && i+1 < len(ts) && ts[i+1].kind == 'w' {
					inside = ts[i+1].raw
				}
				continue
			}
			outer = t.s == "from"
		}
		if table == "" && (t.s == "from" || t.s == "into" || t.s == "update") && i+1 < len(ts) && ts[i+1].kind == 'w' {
			table = ts[i+1].raw
			if kind == opRead && depth == 0 {
				cols = selected(ts[k+1 : i])
			}
		}
		if t.s == "where" && where < 0 {
			where = i
		}
	}
	if table == "" {
		table = inside
	}
	if table == "" {
		return nil
	}
	o := e.newOp(kind, resource(table), line, via)
	if o.res == "" {
		o.res = strings.ToLower(table)
	}
	o.sql, o.cols = true, cols
	if kind == opRead && k+1 < len(ts) && ts[k+1].s == "exists" { // SELECT EXISTS (...): yes or no, never the record
		o.truth = true
	}
	if kind == opRead && where < 0 {
		o.kind = opList
	}
	if where >= 0 {
		o.conds = sqlWhere(ts[where:])
	}
	low := strings.ToLower(q.text)
	if strings.Contains(low, "for update") {
		o.tx, o.lock = true, true
	}
	switch kind {
	case opUpdate:
		end := len(ts)
		if where >= 0 {
			end = where
		}
		col, arith := "", ""
		for i := k; i < end; i++ {
			t := ts[i]
			if t.kind == 'w' && i+1 < end && ts[i+1].kind == 'o' && ts[i+1].s == "=" && !sqlWords[t.s] {
				col, arith = colName(t.raw), ""
				i++
				continue
			}
			if t.kind == 'w' && col != "" && strings.EqualFold(colName(t.raw), col) {
				arith = "increment"
				if i+1 < end && ts[i+1].s == "-" {
					arith = "decrement"
				}
				o.atomic = true
				continue
			}
			if t.kind == 'p' && col == "" && (i == k || ts[i-1].kind != 'o' || ts[i-1].s != "=") {
				o.all = e.anyColumn(t.v, o.all)
			}
			if col != "" && (t.kind == 'p' || t.kind == 'v') {
				v := t.v
				if t.kind == 'v' {
					v = text(t.s)
				}
				o.sets = append(o.sets, cond{field: col, v: v, op: arith})
			}
		}
	case opCreate:
		var cols []string
		i := k
		for ; i < len(ts) && ts[i].s != "("; i++ {
			if ts[i].s == "values" || ts[i].s == "select" {
				break
			}
		}
		if i < len(ts) && ts[i].s == "(" {
			for i++; i < len(ts) && ts[i].s != ")"; i++ {
				if ts[i].kind == 'w' {
					cols = append(cols, ts[i].raw)
				}
				if ts[i].kind == 'p' {
					o.all = e.anyColumn(ts[i].v, o.all)
				}
			}
		}
		for ; i < len(ts) && ts[i].s != "values" && ts[i].s != "select"; i++ {
		}
		n, d := 0, 0
		for i++; i < len(ts); i++ {
			t := ts[i]
			switch {
			case t.kind == 'o' && t.s == "(":
				d++
				continue
			case t.kind == 'o' && t.s == ")":
				d--
				continue
			case t.kind == 'o' && t.s == ",":
				if d <= 1 {
					n++
				}
				continue
			case t.kind == 'w' && t.s == "on":
				i = len(ts)
				continue
			}
			if (t.kind == 'p' || t.kind == 'v') && n < len(cols) {
				v := t.v
				if t.kind == 'v' {
					v = text(t.s)
				}
				o.sets = append(o.sets, cond{field: cols[n], v: v})
			}
		}
	}
	return recordOf(o, line)
}

// anyColumn: the names of the columns that a statement changes come from the
// request: f"UPDATE users SET {', '.join(names)}". Every column can be named.
func (e *ev) anyColumn(v, all *val) *val {
	if w := wholeIn(v); w != nil {
		return w
	}
	if q := v.request(); q != nil && q.src&(srcBody|srcQuery) != 0 && !ranged(e.facts, q.key) {
		return &val{src: q.src, whole: true, line: q.line}
	}
	return all
}

// selected names the columns of a SELECT. It gives nothing when one of them is
// not a plain column.
func selected(ts []sqlTok) []string {
	var out []string
	name, depth := "", 0
	for _, t := range ts {
		switch {
		case t.kind == 'o' && t.s == "(":
			depth++
		case t.kind == 'o' && t.s == ")":
			depth--
		case depth > 0:
		case t.kind == 'o' && t.s == ",":
			out, name = append(out, name), ""
		case t.kind == 'o' && t.s == "*":
			return nil
		case t.kind == 'w':
			name = colName(t.raw) // the last word: "u.email AS address"
		}
	}
	return append(out, name)
}

// bindNamed gives a value to ":name" or to the nth "?" of a statement.
func (e *ev) bindNamed(o *dataOp, key, v *val) {
	if key == nil || !key.lit {
		return
	}
	n := ":" + strings.TrimLeft(key.text, ":@")
	if x, err := strconv.Atoi(key.text); err == nil {
		n = "?" + strconv.Itoa(x-1)
	}
	o.fill(n, v)
}

func (o *dataOp) fill(name string, v *val) {
	if v == nil {
		v = &val{}
	}
	for i := range o.conds {
		if c := &o.conds[i]; c.v != nil && c.v.lib == "bind" && c.v.text == name {
			c.v = v
		}
	}
	for i := range o.sets {
		if c := &o.sets[i]; c.v != nil && c.v.lib == "bind" && c.v.text == name {
			c.v = v
		}
	}
}

func (e *ev) bindAll(o *dataOp, args []*val) {
	for _, a := range args {
		if a != nil && a.obj != nil && a.obj.cls == nil {
			for _, k := range a.obj.order {
				o.fill(":"+strings.TrimLeft(k, ":@"), a.obj.fields[k])
			}
			return
		}
	}
	for i, v := range flatten(args) {
		o.fill("?"+strconv.Itoa(i), v)
	}
}
