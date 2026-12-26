// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Planning how a MySQL or MariaDB table goes back to a saved definition. The
// table is always built again beside the present one (my_swap.go), so a plan
// is a list of queries that together return every row of the wanted table.

// myHave stands for the table as it is now; its name changes at the swap.
const myHave = "{HAVE}"

// myFill returns rows of the wanted table from one source, alias b.
type myFill struct {
	cols, all []string // select lists: writable columns, all columns
	from      string
	where     []string
}

func (f myFill) query(list []string, more ...string) string {
	s := "SELECT " + strings.Join(list, ", ") + " FROM " + f.from
	if w := slices.Concat(f.where, more); len(w) > 0 {
		s += " WHERE " + strings.Join(w, " AND ")
	}
	return s
}

// numberColumns gives a column the same number in every saved definition,
// also when a statement in between renamed it, so colMap can follow it.
func numberColumns(r *restoreRequest) {
	next := 0
	number := func(d *TableDef, prev *TableDef, ren map[string]string) {
		if d == nil {
			return
		}
		old := map[string]int{}
		if prev != nil {
			for _, c := range prev.Columns {
				n := c.Name
				if to, ok := ren[n]; ok {
					n = to
				}
				old[n] = c.Num
			}
		}
		d.OID = 1
		for i := range d.Columns {
			if n, ok := old[d.Columns[i].Name]; ok {
				d.Columns[i].Num = n
				continue
			}
			next++
			d.Columns[i].Num = next
		}
	}
	number(r.Want, nil, nil)
	prev, ren := r.Want, map[string]string(nil)
	for i := range r.Saved {
		if s := &r.Saved[i]; s.Def != nil {
			if s.Def != r.Want {
				number(s.Def, prev, ren)
			}
			prev, ren = s.Def, s.After.Columns
		}
	}
	number(r.Have, prev, ren)
}

// myConvert turns a value into the wanted type, for values that people wrote
// after the agent changed a column's type.
func myConvert(ref, typ string) string {
	size := ""
	if i := strings.Index(typ, "("); i >= 0 {
		size = typ[i : strings.Index(typ, ")")+1]
	}
	switch myBase(typ) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "year", "bit":
		if strings.Contains(typ, "unsigned") {
			return "CAST(" + ref + " AS UNSIGNED)"
		}
		return "CAST(" + ref + " AS SIGNED)"
	case "decimal", "numeric":
		return "CAST(" + ref + " AS DECIMAL" + size + ")"
	case "float", "double", "real":
		return "(" + ref + " + 0e0)"
	case "date":
		return "CAST(" + ref + " AS DATE)"
	case "time":
		return "CAST(" + ref + " AS TIME" + size + ")"
	case "datetime", "timestamp":
		return "CAST(" + ref + " AS DATETIME" + size + ")"
	case "binary", "varbinary", "blob", "tinyblob", "mediumblob", "longblob":
		return "CAST(" + ref + " AS BINARY)"
	}
	return "CAST(" + ref + " AS CHAR)"
}

// myMisfit is true for a value that does not convert to the wanted type.
func myMisfit(ref, typ string) string {
	text := "CAST(" + ref + " AS CHAR)"
	switch myBase(typ) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "year", "bit":
		return text + " NOT REGEXP '^ *-?[0-9]+([.]0*)? *$'"
	case "decimal", "numeric", "float", "double", "real":
		return text + " NOT REGEXP '^ *-?[0-9]+([.][0-9]*)?([eE][-+]?[0-9]+)? *$'"
	case "date", "datetime", "timestamp":
		return "CAST(" + ref + " AS DATETIME) IS NULL"
	case "char", "varchar":
		if i := strings.Index(typ, "("); i >= 0 {
			return "CHAR_LENGTH(" + text + ") > " + strings.Trim(typ[i:strings.Index(typ, ")")+1], "()")
		}
	}
	return "FALSE"
}

type myMerge struct {
	fill     myFill
	resolved map[string]int64
	copies   []*Table
	actions  []string
	misfits  map[string]string // column: condition on alias b
}

// myMerged reads the wanted table from base, whose shape is baseDef. A
// column that base lost, or holds in another type, is read from the newest
// saved copy that still had it right; values other people changed since win.
func myMerged(r *restoreRequest, base string, baseDef *TableDef) *myMerge {
	want, pk := r.Want, r.Want.pk()
	out := &myMerge{resolved: map[string]int64{}, misfits: map[string]string{}, fill: myFill{from: base + " AS b"}}
	have := colMap(want, baseDef, nil)
	alias := map[int64]string{}
	byCopy := map[int64]*Table{}
	joins := 0
	join := func(s SavedTable, m map[string]*ColumnDef) string {
		if a, ok := alias[s.ID]; ok {
			return a
		}
		var on, keys []string
		a := "s" + strconv.Itoa(len(alias))
		for _, k := range pk {
			if m[k] == nil || have[k] == nil {
				return ""
			}
			on = append(on, a+"."+myQuote(m[k].Name)+" = b."+myQuote(have[k].Name))
			keys = append(keys, myQuote(m[k].Name)+" AS "+myQuote(k))
		}
		alias[s.ID] = a
		out.fill.from += " LEFT JOIN " + myQuote(s.Copy) + " AS " + a + " ON " + strings.Join(on, " AND ")
		t := &Table{Name: want.stored(), PK: pk, source: "SELECT " + strings.Join(keys, ", ")}
		for _, k := range pk {
			t.Columns = append(t.Columns, Column{Name: k, Type: want.column(k).Type})
		}
		byCopy[s.ID] = t
		return a
	}
	for _, c := range want.Columns {
		add := func(e string) {
			e += " AS " + myQuote(c.Name)
			out.fill.all = append(out.fill.all, e)
			if c.Generated == "" {
				out.fill.cols = append(out.fill.cols, e)
			}
		}
		h := have[c.Name]
		if h != nil && h.Type == c.Type && (h.Generated == "" || c.Generated != "") {
			add("b." + myQuote(h.Name))
			continue
		}
		fallback := "NULL"
		if v := myDefault(c.Def); v != "" && c.Generated == "" {
			fallback = myConvert(v, c.Type)
		}
		if h != nil {
			fallback = myConvert("b."+myQuote(h.Name), c.Type)
		}
		var from *SavedTable
		var m map[string]*ColumnDef
		for i := len(r.Saved) - 1; i >= 0 && from == nil; i-- {
			if s := r.Saved[i]; s.Copy != "" {
				m = colMap(want, s.Def, nil)
				if x := m[c.Name]; x != nil && x.Type == c.Type && (x.Generated == "" || c.Generated != "") {
					from = &r.Saved[i]
				}
			}
		}
		a := ""
		if from != nil && len(pk) > 0 {
			a = join(*from, m)
		}
		if a == "" {
			add(fallback)
			continue
		}
		cond := a + "." + myQuote(m[pk[0]].Name) + " IS NULL"
		switch {
		case h != nil: // values other people set after the change win
			l := "l" + strconv.Itoa(joins)
			joins++
			bt := baseDef.table()
			bt.PK = nil
			for _, k := range pk {
				bt.PK = append(bt.PK, have[k].Name)
			}
			var sess []string
			for _, s := range r.Sessions {
				sess = append(sess, myString(s))
			}
			path := myString(`$."` + strings.ReplaceAll(h.Name, `"`, `\"`) + `"`)
			out.fill.from += " LEFT JOIN (SELECT DISTINCT pk FROM kestiro_changes WHERE table_name IN (" + sqlStrings(r.Names, myString) + ")" +
				" AND id > " + strconv.FormatInt(from.LastChange, 10) + " AND COALESCE(session_id, '') NOT IN (" + strings.Join(sess, ", ") + ") AND op = 'update'" +
				" AND NOT (JSON_EXTRACT(before_image, " + path + ") <=> JSON_EXTRACT(after_image, " + path + "))) AS " + l +
				" ON " + l + ".pk = CONVERT(CAST(" + myRowJSON(bt, bt.PK, "b", nil) + " AS CHAR) USING utf8mb4) COLLATE utf8mb4_bin"
			cond += " OR " + l + ".pk IS NOT NULL"
			out.misfits[c.Name] = "(" + cond + ") AND b." + myQuote(h.Name) + " IS NOT NULL AND " + myMisfit("b."+myQuote(h.Name), c.Type)
			out.actions = append(out.actions, fmt.Sprintf("Change column %s back to %s with its saved values", c.Name, c.Type))
		case c.Generated == "":
			out.actions = append(out.actions, fmt.Sprintf("Put column %s back with its saved values", c.Name))
		default:
			out.actions = append(out.actions, fmt.Sprintf("Put computed column %s back", c.Name))
		}
		add("CASE WHEN " + cond + " THEN " + fallback + " ELSE " + a + "." + myQuote(m[c.Name].Name) + " END")
		out.resolved[c.Name] = from.LastChange
		if c.Generated == "" {
			t := byCopy[from.ID]
			t.Columns = append(t.Columns, Column{Name: c.Name, Type: c.Type})
			t.source += ", " + myQuote(m[c.Name].Name) + " AS " + myQuote(c.Name)
		}
	}
	for _, s := range r.Saved {
		if t := byCopy[s.ID]; t != nil {
			t.source = "(" + t.source + " FROM " + myQuote(s.Copy) + ")"
			out.copies = append(out.copies, t)
		}
	}
	return out
}

// myDefault reads the default value of a column from its line in SHOW CREATE
// TABLE. It is empty when there is none, or one that uses other columns.
func myDefault(def string) string {
	depth, quote, start := 0, byte(0), -1
	i := 0
	for ; i < len(def); i++ {
		switch c := def[i]; {
		case quote != 0:
			if c == '\\' && quote == '\'' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ' ' && depth == 0:
			if start >= 0 {
				return myPlainDefault(def[start:i])
			}
			if strings.HasPrefix(def[i:], " DEFAULT ") {
				start = i + len(" DEFAULT ")
				i = start - 1
			}
		}
	}
	if start < 0 {
		return ""
	}
	return myPlainDefault(def[start:])
}

func myPlainDefault(s string) string {
	if strings.EqualFold(s, "NULL") || strings.Contains(s, "`") {
		return ""
	}
	return s
}

// myReplaceWords replaces from in a column's line, but not in its texts.
func myReplaceWords(def, from, to string) string {
	quote := byte(0)
	for i := 0; i < len(def); i++ {
		switch c := def[i]; {
		case quote != 0:
			if c == '\\' && quote == '\'' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '`':
			quote = c
		case strings.HasPrefix(def[i:], from):
			return def[:i] + to + def[i+len(from):]
		}
	}
	return def
}

// myNullSpelling writes "may be empty" one way: depending on the type and
// the server it reads NULL, DEFAULT NULL, both or nothing.
func myNullSpelling(d *TableDef) *TableDef {
	c := *d
	c.Columns = slices.Clone(d.Columns)
	for i := range c.Columns {
		if x := &c.Columns[i]; !x.NotNull {
			x.Def = myReplaceWords(myReplaceWords(x.Def, " DEFAULT NULL", ""), " NULL", "")
		}
	}
	return &c
}

// emptied lists the copies made before the rows went away, newest first.
func emptied(saved []SavedTable) []SavedTable {
	var out []SavedTable
	for i := len(saved) - 1; i >= 0; i-- {
		if s := saved[i]; s.Copy != "" && (s.Tag == "TRUNCATE" || s.Tag == "DROP TABLE") {
			out = append(out, s)
		}
	}
	return out
}

func (d *mysqlDialect) count(ctx context.Context, q queryer, r *restoreRequest, query string) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, strings.ReplaceAll(query, myHave, myQuote(r.HaveName))).Scan(&n)
	return n, err
}

func (d *mysqlDialect) buildRestore(ctx context.Context, q queryer, r *restoreRequest) (*restoreResult, error) {
	if err := d.info(ctx, q); err != nil {
		return nil, err
	}
	if r.Want == nil { // the table did not exist before the recovery
		if r.Have == nil {
			return nil, nil
		}
		return &restoreResult{Kind: SchemaRecreate, Work: &restoreWork{name: r.HaveName, have: r.HaveName, haveDef: r.Have, expect: -1, rows: true}}, nil
	}
	same := r.Have != nil && r.Have.shape() == r.Want.shape() && r.HaveName == r.Name
	if same && !r.Replace && !hasTruncate(r.Saved) {
		return nil, nil
	}
	numberColumns(r)
	if r.Replace && r.Saved[0].Copy != "" {
		return d.myReplace(r), nil
	}
	gone := emptied(r.Saved)
	if r.Have == nil && len(gone) == 0 {
		return &restoreResult{Kind: SchemaKeep, Blocking: "The table is gone and no copy of its rows was saved, so Kestiro cannot bring it back. Restore it from a backup, then choose skip."}, nil
	}
	target := *r.Want
	target.Columns = slices.Clone(r.Want.Columns)
	kind := SchemaAlter
	var actions, kept []string
	switch {
	case r.Have == nil:
		kind = SchemaRecreate
		actions = append(actions, "Create the table with its "+inventory(r.Want))
	case r.Fresh:
		kind, target = SchemaRefill, *r.Have
		for _, c := range r.Want.Columns {
			if r.Have.column(c.Name) == nil {
				kept = append(kept, fmt.Sprintf("Saved values of column %s have no place in the new table. They stay in the saved copy until it is cleaned up.", c.Name))
			}
		}
		target.Sequences = nil
	case same:
		kind = SchemaRefill
	default:
		m := colMap(r.Want, r.Have, nil)
		extra, stay, err := d.myExtraColumns(ctx, q, r, m)
		if err != nil {
			return nil, err
		}
		for _, k := range stay {
			target.Columns = append(target.Columns, k)
			kept = append(kept, fmt.Sprintf("Column %s was added by the agent and holds values other people wrote, so it stays. Choose original for %s to remove it with its values.", k.Name, displayTable(r.Name)))
		}
		for _, c := range r.Want.Columns {
			h := m[c.Name]
			if c.Generated != "" || h != nil && h.Type == c.Type && h.Generated == "" {
				continue
			}
			if !slices.ContainsFunc(r.Saved, func(s SavedTable) bool {
				x := (*ColumnDef)(nil)
				if s.Copy != "" {
					x = colMap(r.Want, s.Def, nil)[c.Name]
				}
				return x != nil && x.Type == c.Type
			}) {
				return &restoreResult{Kind: SchemaAlter, Blocking: fmt.Sprintf("Column %s changed, and its earlier values were not saved. Restore it from a backup, then choose skip.", c.Name)}, nil
			}
			if len(r.Want.pk()) == 0 {
				return &restoreResult{Kind: SchemaAlter, Blocking: "This table has no primary key, so Kestiro cannot match the rows it holds now with the saved ones." + noKeyNote}, nil
			}
		}
		for _, k := range r.Want.pk() {
			if h := m[k]; h == nil || h.Type != r.Want.column(k).Type {
				return &restoreResult{Kind: SchemaAlter, Blocking: "The primary key of this table changed, so Kestiro cannot match the rows it holds now with the saved ones." + noKeyNote}, nil
			}
		}
		actions = append(actions, myChanges(r.Want, r.Have, m, extra)...)
	}
	rr := *r
	rr.Want = &target
	target.OID = 1
	w := &restoreWork{name: r.Name, have: r.HaveName, haveDef: r.Have, want: &target, expect: -1, rows: true, resolved: map[string]int64{}}
	if r.Fresh {
		w.name = r.HaveName
		target.Name = r.HaveName
	}
	var rowsBack int64
	add := func(m *myMerge) {
		w.fills = append(w.fills, m.fill)
		maps.Copy(w.resolved, m.resolved)
		w.copies = append(w.copies, m.copies...)
		for _, a := range m.actions {
			if !slices.Contains(actions, a) {
				actions = append(actions, a)
			}
		}
	}
	pk := target.pk()
	type source struct {
		name string
		def  *TableDef
	}
	var sources []source
	if r.Have != nil {
		m := myMerged(&rr, myHave, r.Have)
		for col, cond := range m.misfits {
			n, err := d.count(ctx, q, r, m.fill.query([]string{"COUNT(*)"}, cond))
			if err != nil {
				return nil, fmt.Errorf("check column %s: %w", col, err)
			}
			if n > 0 {
				return &restoreResult{Kind: SchemaAlter, Blocking: fmt.Sprintf("Values written to column %s since do not fit its earlier type (%s). Change those values, or choose original to put the whole saved table back, or skip.", col, plural64(n, "row", "rows"))}, nil
			}
		}
		add(m)
		// A column that must have a value but was removed: rows added since
		// have none.
		there := colMap(&target, r.Have, nil)
		for i := range target.Columns {
			c := &target.Columns[i]
			if there[c.Name] != nil || !c.NotNull || c.Generated != "" {
				continue
			}
			n, err := d.count(ctx, q, r, "SELECT COUNT(*) FROM ("+m.fill.query(m.fill.all)+") AS x WHERE x."+myQuote(c.Name)+" IS NULL")
			if err != nil {
				return nil, fmt.Errorf("check column %s: %w", c.Name, err)
			}
			if n > 0 {
				c.NotNull, c.Def = false, myReplaceWords(c.Def, " NOT NULL", " NULL")
				kept = append(kept, fmt.Sprintf("Column %s comes back without its \"must have a value\" rule, because %s added since have no value for it.", c.Name, plural64(n, "row", "rows")))
			}
		}
		w.renames = renames(&target, r.Have, nil)
		sources = append(sources, source{myHave, r.Have})
	}
	for _, s := range gone {
		if len(pk) == 0 && len(sources) > 0 {
			n, err := d.count(ctx, q, r, "SELECT COUNT(*) FROM "+sources[0].name)
			if err != nil {
				return nil, err
			}
			if n > 0 || len(sources) > 1 {
				return &restoreResult{Kind: SchemaRefill, Blocking: "This table has no primary key and is not empty, so Kestiro cannot tell which saved rows are missing." + noKeyNote}, nil
			}
		}
		m := myMerged(&rr, myQuote(s.Copy), s.Def)
		here := colMap(&target, s.Def, nil)
		match := func(src source, cols []string) string {
			there := colMap(&target, src.def, nil)
			var on []string
			for _, k := range cols {
				if here[k] == nil || there[k] == nil {
					return ""
				}
				on = append(on, "n."+myQuote(there[k].Name)+" = b."+myQuote(here[k].Name))
			}
			return "EXISTS (SELECT 1 FROM " + src.name + " AS n WHERE " + strings.Join(on, " AND ") + ")"
		}
		for _, src := range sources {
			if len(pk) == 0 {
				continue
			}
			c := match(src, pk)
			if c == "" {
				return &restoreResult{Kind: SchemaRefill, Blocking: "The table was created again with another primary key, so Kestiro cannot match the saved rows." + noKeyNote}, nil
			}
			m.fill.where = append(m.fill.where, "NOT "+c)
		}
		n, err := d.count(ctx, q, r, m.fill.query([]string{"COUNT(*)"}))
		if err != nil {
			return nil, fmt.Errorf("count the saved rows of %s: %w", displayTable(r.Name), err)
		}
		for _, u := range target.table().Uniques {
			for _, src := range sources {
				c := match(src, u)
				if c == "" || n == 0 {
					continue
				}
				bad, err := d.count(ctx, q, r, m.fill.query([]string{"COUNT(*)"}, c))
				if err != nil {
					return nil, err
				}
				if bad > 0 {
					return &restoreResult{Kind: SchemaRefill, Blocking: fmt.Sprintf("%s cannot be put back: other rows now use the same %s. Change those rows, or choose skip to leave the table as it is.", plural64(bad, "saved row", "saved rows"), strings.Join(u, ", "))}, nil
				}
			}
		}
		rowsBack += n
		if w.renames == nil {
			w.renames = renames(&target, s.Def, nil)
		}
		target.Sequences = furthest(target.Sequences, s.Def.Sequences)
		if n > 0 || r.Have == nil {
			add(m)
		}
		sources = append(sources, source{myQuote(s.Copy), s.Def})
	}
	if r.Have != nil {
		target.Sequences = furthest(target.Sequences, r.Have.Sequences)
	}
	if rowsBack > 0 {
		actions = append(actions, "Put back "+plural64(rowsBack, "row", "rows"))
	} else if kind == SchemaRefill {
		return nil, nil // every saved row is there
	}
	var parts []string
	for _, f := range w.fills {
		parts = append(parts, f.query(f.all))
	}
	w.virtual = virtualOf(&target, "("+strings.ReplaceAll(strings.Join(parts, " UNION ALL "), myHave, myQuote(r.HaveName))+")")
	return &restoreResult{Kind: kind, Work: w, Actions: actions, Kept: kept, RowsBack: rowsBack}, nil
}

// myReplace puts the saved table back as a whole.
func (d *mysqlDialect) myReplace(r *restoreRequest) *restoreResult {
	s := r.Saved[0]
	want := *r.Want
	f := myFill{from: myQuote(s.Copy) + " AS b"}
	w := &restoreWork{name: r.Name, have: r.HaveName, haveDef: r.Have, want: &want, expect: -1, rows: true, resolved: map[string]int64{}}
	for _, c := range want.Columns {
		w.resolved[c.Name] = s.LastChange
		f.all = append(f.all, "b."+myQuote(c.Name))
		if c.Generated == "" {
			f.cols = append(f.cols, "b."+myQuote(c.Name))
		}
	}
	if r.Have != nil {
		w.renames = renames(&want, r.Have, nil)
	}
	w.fills = []myFill{f}
	w.virtual = virtualOf(&want, myQuote(s.Copy))
	return &restoreResult{Kind: SchemaRecreate, Work: w, RowsBack: s.Rows,
		Actions: []string{fmt.Sprintf("Replace the whole table with the saved one: %s and %s", inventory(&want), plural64(s.Rows, "row", "rows")),
			"Later changes to this table are lost"}}
}

// myChanges says in words what goes back besides the rows.
func myChanges(want, have *TableDef, m map[string]*ColumnDef, extra []ColumnDef) []string {
	var out []string
	say := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if have.Name != want.Name {
		say("Rename the table from %s back to %s", have.Name, want.Name)
	}
	for _, c := range want.Columns {
		h := m[c.Name]
		if h == nil {
			continue
		}
		if h.Name != c.Name {
			say("Rename column %s back to %s", h.Name, c.Name)
		}
		if h.Type == c.Type && h.Def != c.Def {
			say("Set the rules of column %s back", c.Name)
		}
	}
	for _, e := range extra {
		say("Remove column %s, which the agent added", e.Name)
	}
	diff := func(what string, w, h []ObjectDef) {
		find := func(l []ObjectDef, n string) *ObjectDef {
			for i := range l {
				if l[i].Name == n {
					return &l[i]
				}
			}
			return nil
		}
		for _, x := range w {
			if y := find(h, x.Name); y == nil {
				say("Add %s %s again", what, x.Name)
			} else if y.Def != x.Def {
				say("Change %s %s back", what, x.Name)
			}
		}
		for _, x := range h {
			if find(w, x.Name) == nil {
				say("Remove %s %s, which the agent added", what, x.Name)
			}
		}
	}
	diff("rule", want.Constraints, have.Constraints)
	diff("index", want.Indexes, have.Indexes)
	diff("trigger", want.Triggers, have.Triggers)
	if !slices.Equal(want.Options, have.Options) || want.PartitionKey != have.PartitionKey {
		say("Set the storage settings back")
	}
	return out
}

// myExtraColumns splits columns the agent added into those that can go and
// those other people have written values into since.
func (d *mysqlDialect) myExtraColumns(ctx context.Context, q queryer, r *restoreRequest, m map[string]*ColumnDef) (extra, kept []ColumnDef, err error) {
	used := map[string]bool{}
	for _, c := range m {
		used[c.Name] = true
	}
	for _, c := range r.Have.Columns {
		if used[c.Name] {
			continue
		}
		if r.Replace || c.Generated != "" {
			extra = append(extra, c)
			continue
		}
		path := `$."` + strings.ReplaceAll(c.Name, `"`, `\"`) + `"`
		args := []any{path, path, path, path, r.HaveName, c.Name, r.Saved[0].LastChange}
		for _, s := range r.Sessions {
			args = append(args, s)
		}
		// An insert without the column stores its default, which nobody
		// wrote.
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM kestiro_changes
			WHERE ((op = 'update' AND NOT (JSON_EXTRACT(after_image, ?) <=> JSON_EXTRACT(before_image, ?)))
				OR (op = 'insert' AND COALESCE(JSON_TYPE(JSON_EXTRACT(after_image, ?)), 'NULL') <> 'NULL' AND JSON_UNQUOTE(JSON_EXTRACT(after_image, ?)) <>
					COALESCE((SELECT TRIM(BOTH '''' FROM CONVERT(COLUMN_DEFAULT USING utf8mb4)) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?), '')))
			AND table_name IN (`+sqlStrings(r.Names, myString)+`) AND id > ? AND COALESCE(session_id, '') NOT IN (`+marks(len(r.Sessions))+`) LIMIT 1) x`, args...).Scan(&n); err != nil {
			return nil, nil, fmt.Errorf("check column %s: %w", c.Name, err)
		}
		if n > 0 {
			kept = append(kept, c)
		} else {
			extra = append(extra, c)
		}
	}
	return extra, kept, nil
}

// runRestore is not used: tables are swapped as a whole (swapTables).
func (*mysqlDialect) runRestore(context.Context, queryer, *restoreWork, int, map[string]bool) (int64, []string, error) {
	return 0, nil, nil
}
