// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Reading and writing many rows in one round trip. A recovery of a hundred
// thousand rows over a network must not wait for the server several times
// for each of them.

// manyRows is a dialect that handles rows in batches.
type manyRows interface {
	// findEach calls fn for every row of t whose cols equal vals[i].
	findEach(ctx context.Context, q queryer, t *Table, cols []string, vals []Row, lock bool, fn func(i int, r Row) error) error
	insertMany(ctx context.Context, q queryer, t *Table, cols []string, rows []Row) error
	updateMany(ctx context.Context, q queryer, t *Table, cols []string, keys, sets []Row) error
	deleteMany(ctx context.Context, q queryer, t *Table, keys []Row) error
	// batchSize is how many rows go into one statement; types says which
	// column types a batch can write.
	batchSize() int
	batchType(typ string) bool
}

// findEach calls fn for every row of tbl whose cols equal vals[i]; rows with
// a NULL among them match nothing.
func (t *Target) findEach(ctx context.Context, q queryer, tbl *Table, cols []string, vals []Row, lock bool, fn func(i int, r Row) error) error {
	d := t.d.(manyRows)
	var at []int
	var part []Row
	flush := func() error {
		if len(part) == 0 {
			return nil
		}
		err := d.findEach(ctx, q, tbl, cols, part, lock, func(i int, r Row) error { return fn(at[i], r) })
		at, part = at[:0], part[:0]
		return err
	}
	for i, v := range vals {
		if v == nil || anyNil(v, cols) {
			continue
		}
		at, part = append(at, i), append(part, v)
		if len(part) == d.batchSize() {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// readRows reads the rows with the given keys, nil where there is none.
func (t *Target) readRows(ctx context.Context, q queryer, tbl *Table, keys []Row, lock bool) ([]Row, error) {
	out := make([]Row, len(keys))
	if len(keys) == 1 {
		r, err := t.d.readRow(ctx, q, tbl, keys[0], lock)
		out[0] = r
		return out, err
	}
	loose := false
	if err := t.findEach(ctx, q, tbl, tbl.PK, keys, lock, func(i int, r Row) error {
		out[i] = r
		loose = loose || canonical(keyOf(r, tbl.PK)) != canonical(keyOf(keys[i], tbl.PK))
		return nil
	}); err != nil || !loose {
		return out, err
	}
	// The column's collation takes different keys for the same one.
	for i, k := range keys {
		if out[i] == nil {
			r, err := t.d.readRow(ctx, q, tbl, k, lock)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
	}
	return out, nil
}

// readSteps reads the current row of each step.
func (t *Target) readSteps(ctx context.Context, q queryer, steps []*Step, lock bool) ([]Row, error) {
	out := make([]Row, len(steps))
	for i := 0; i < len(steps); {
		j := i
		var keys []Row
		for ; j < len(steps) && steps[j].table == steps[i].table && len(keys) < 2000; j++ {
			keys = append(keys, steps[j].Key)
		}
		got, err := t.readRows(ctx, q, steps[i].table, keys, lock)
		if err != nil {
			return nil, err
		}
		copy(out[i:], got)
		i = j
	}
	return out, nil
}

// rowWrite is one row to write: before is what is there (nil: nothing) and
// after what must be there (nil: nothing).
type rowWrite struct {
	table *Table
	key   Row
	ref   string
	kind  Op
	set   Row  // the whole row for an insert, the changed fields for an update
	free  bool // no other row holds a value it takes
}

func stepWrite(s *Step) (rowWrite, bool) {
	w := rowWrite{table: s.table, key: s.Key, ref: s.Ref, kind: OpUpdate, set: s.Set}
	switch {
	case !s.Write:
		return w, false
	case s.Kind == StepReinsert:
		w.kind, w.set = OpInsert, s.Result
	case s.Kind == StepDelete:
		w.kind, w.set = OpDelete, nil
	}
	return w, true
}

// writeRows writes rows in order. Neighbours that need the same statement go
// together where the order inside the batch cannot matter.
func (t *Target) writeRows(ctx context.Context, q queryer, list []rowWrite) error {
	d := t.d.(manyRows)
	for i := 0; i < len(list); {
		w := &list[i]
		cols := writableIn(w.table, w.set)
		n := 1
		if t.canBatch(d, w, cols) {
			// Servers limit the parameters and the size of one statement.
			most := min(d.batchSize(), 60000/((len(cols)+1)*(len(w.table.PK)+1)))
			for size := rowSize(w.set); i+n < len(list) && n < most && size < 4<<20 && list[i+n].table == w.table && list[i+n].kind == w.kind && slices.Equal(writableIn(w.table, list[i+n].set), cols); {
				n++
				size += rowSize(list[i+n-1].set)
			}
		}
		var err error
		switch {
		case n == 1 && w.kind == OpInsert:
			err = t.d.insertRow(ctx, q, w.table, w.set)
		case n == 1 && w.kind == OpDelete:
			err = t.d.deleteRow(ctx, q, w.table, w.key)
		case n == 1:
			err = t.d.updateRow(ctx, q, w.table, w.key, w.set)
		default:
			keys, sets := make([]Row, n), make([]Row, n)
			for k := range n {
				keys[k], sets[k] = list[i+k].key, list[i+k].set
			}
			switch w.kind {
			case OpInsert:
				err = d.insertMany(ctx, q, w.table, cols, sets)
			case OpDelete:
				err = d.deleteMany(ctx, q, w.table, keys)
			default:
				err = d.updateMany(ctx, q, w.table, cols, keys, sets)
			}
		}
		if err != nil {
			return &writeError{ref: w.ref, n: n, err: err}
		}
		i += n
	}
	return nil
}

func rowSize(r Row) int {
	n := 0
	for _, v := range r {
		switch x := v.(type) {
		case string:
			n += len(x)
		case map[string]any, []any:
			n += len(canonical(x))
		}
		n += 16
	}
	return n
}

// writeError says which row, or batch of rows, could not be written.
type writeError struct {
	ref string
	n   int
	err error
}

func (e *writeError) Error() string {
	if e.n == 1 {
		return e.ref + ": " + e.err.Error()
	}
	return fmt.Sprintf("%s and %d rows after it: %v", e.ref, e.n-1, e.err)
}
func (e *writeError) Unwrap() error { return e.err }

// canBatch reports whether rows like w may be written in any order.
func (t *Target) canBatch(d manyRows, w *rowWrite, cols []string) bool {
	self := slices.ContainsFunc(w.table.FKs, func(fk ForeignKey) bool { return fk.RefTable == w.table.Name })
	for _, c := range cols {
		if !d.batchType(w.table.typeOf(c)) {
			return false
		}
	}
	switch w.kind {
	case OpInsert: // rows go in one after the other, as listed
		return true
	case OpDelete:
		return !self || !isMySQL(t.d)
	}
	if len(cols) == 0 || self && isMySQL(t.d) {
		return false
	}
	for _, u := range w.table.Uniques {
		if !w.free && anyKey(w.set, u) {
			return false // one row may have to give up a value first
		}
	}
	return true
}

// -------------------------------------------------------------------- SQLite

func (sqliteDialect) batchSize() int        { return 500 }
func (sqliteDialect) batchType(string) bool { return true }

func (d sqliteDialect) findEach(ctx context.Context, q queryer, t *Table, cols []string, vals []Row, _ bool, fn func(int, Row) error) error {
	names := make([]string, len(cols))
	on := make([]string, len(cols))
	for i, c := range cols {
		names[i] = "k" + strconv.Itoa(i)
		on[i] = "r." + quoteIdent(c) + " = o." + names[i]
	}
	one := "(?" + strings.Repeat(",?", len(cols)) + ")"
	list := make([]string, len(vals))
	args := make([]any, 0, len(vals)*(len(cols)+1))
	for i, v := range vals {
		list[i] = one
		args = append(args, i)
		for _, c := range cols {
			args = append(args, sqliteArg(v[c]))
		}
	}
	rows, err := q.QueryContext(ctx, `WITH o(ord, `+strings.Join(names, ", ")+`) AS (VALUES `+strings.Join(list, ",")+`) SELECT o.ord, `+sqliteRowJSON(t, "r")+
		` FROM o CROSS JOIN `+quoteIdent(t.Name)+` AS r ON `+strings.Join(on, " AND "), args...)
	if err != nil {
		return fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var s string
		if err := rows.Scan(&i, &s); err != nil {
			return err
		}
		r, err := decodeRow([]byte(s))
		if err != nil {
			return err
		}
		if err := fn(i, r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// each runs one statement for many rows; SQLite compiles the statement, with
// the triggers it runs, only once.
func (sqliteDialect) each(ctx context.Context, q queryer, what, query string, n int, args func(i int) []any) error {
	p, ok := q.(interface {
		PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
	})
	if !ok {
		return fmt.Errorf("%s: this connection cannot keep a statement", what)
	}
	st, err := p.PrepareContext(ctx, query)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer st.Close()
	for i := range n {
		res, err := st.ExecContext(ctx, args(i)...)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if got, _ := res.RowsAffected(); got != 1 {
			return fmt.Errorf("%s: expected 1 row, changed %d", what, got)
		}
	}
	return nil
}

func sqliteArgs(cols []string, r Row) []any {
	out := make([]any, len(cols))
	for i, c := range cols {
		out[i] = sqliteArg(r[c])
	}
	return out
}

func sqliteSet(cols []string, sep string) string {
	list := make([]string, len(cols))
	for i, c := range cols {
		list[i] = quoteIdent(c) + " = ?"
	}
	return strings.Join(list, sep)
}

func (d sqliteDialect) insertMany(ctx context.Context, q queryer, t *Table, cols []string, list []Row) error {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = quoteIdent(c)
	}
	return d.each(ctx, q, "put back a row in "+displayTable(t.Name), `INSERT INTO `+quoteIdent(t.Name)+` (`+strings.Join(names, ", ")+`) VALUES (`+marks(len(cols))+`)`,
		len(list), func(i int) []any { return sqliteArgs(cols, list[i]) })
}

func (d sqliteDialect) updateMany(ctx context.Context, q queryer, t *Table, cols []string, keys, sets []Row) error {
	return d.each(ctx, q, "restore a row in "+displayTable(t.Name), `UPDATE `+quoteIdent(t.Name)+` SET `+sqliteSet(cols, ", ")+` WHERE `+sqliteSet(t.PK, " AND "),
		len(keys), func(i int) []any { return append(sqliteArgs(cols, sets[i]), sqliteArgs(t.PK, keys[i])...) })
}

func (d sqliteDialect) deleteMany(ctx context.Context, q queryer, t *Table, keys []Row) error {
	return d.each(ctx, q, "remove a row from "+displayTable(t.Name), `DELETE FROM `+quoteIdent(t.Name)+` WHERE `+sqliteSet(t.PK, " AND "),
		len(keys), func(i int) []any { return sqliteArgs(t.PK, keys[i]) })
}

// ---------------------------------------------------------------- PostgreSQL

func (pgDialect) batchSize() int        { return 1000 }
func (pgDialect) batchType(string) bool { return true }

// pgFrom turns the JSON array param (or a member of its elements) into rows.
func pgFrom(t *Table, cols []string, expr, alias string) string {
	list := make([]string, len(cols))
	for i, c := range cols {
		list[i] = quoteIdent(c) + " " + t.typeOf(c)
	}
	return "jsonb_to_record(" + expr + ") AS " + alias + "(" + strings.Join(list, ", ") + ")"
}

func pgEqual(cols []string, a, b string) string {
	list := make([]string, len(cols))
	for i, c := range cols {
		list[i] = a + "." + quoteIdent(c) + " = " + b + "." + quoteIdent(c)
	}
	return strings.Join(list, " AND ")
}

func rowsText(rows []Row) (string, error) {
	b, err := json.Marshal(rows)
	if err != nil {
		return "", fmt.Errorf("prepare rows: %w", err)
	}
	return string(b), nil
}

func (d pgDialect) findEach(ctx context.Context, q queryer, t *Table, cols []string, vals []Row, lock bool, fn func(int, Row) error) error {
	small := make([]Row, len(vals))
	for i, v := range vals {
		small[i] = keyOf(v, cols)
	}
	vj, err := rowsText(small)
	if err != nil {
		return err
	}
	s := `SELECT o.ord, to_jsonb(r)::text FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY o(j, ord) CROSS JOIN LATERAL ` + pgFrom(t, cols, "o.j", "x") +
		` JOIN ` + t.from(d) + ` AS r ON ` + pgEqual(cols, "r", "x")
	if lock && t.source == "" {
		s += " FOR UPDATE OF r"
	}
	rows, err := q.QueryContext(ctx, s, vj)
	if err != nil {
		return fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	defer rows.Close()
	for rows.Next() {
		var ord int
		var raw []byte
		if err := rows.Scan(&ord, &raw); err != nil {
			return err
		}
		r, err := decodeRow(raw)
		if err != nil {
			return err
		}
		if err := fn(ord-1, r); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	return nil
}

func (pgDialect) insertMany(ctx context.Context, q queryer, t *Table, cols []string, list []Row) error {
	rj, err := rowsText(list)
	if err != nil {
		return err
	}
	res, err := q.ExecContext(ctx, `INSERT INTO `+quoteQualified(t.Name)+` (`+pgCols(cols, "")+`) OVERRIDING SYSTEM VALUE SELECT `+pgCols(cols, "x")+
		` FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY o(j, ord) CROSS JOIN LATERAL `+pgFrom(t, cols, "o.j", "x")+` ORDER BY o.ord`, rj)
	return wrote(res, err, "put back", displayTable(t.Name), len(list))
}

func (pgDialect) updateMany(ctx context.Context, q queryer, t *Table, cols []string, keys, sets []Row) error {
	kj, err := rowsText(keys)
	if err != nil {
		return err
	}
	sj, err := rowsText(sets)
	if err != nil {
		return err
	}
	list := make([]string, len(cols))
	for i, c := range cols {
		list[i] = quoteIdent(c) + " = x." + quoteIdent(c)
	}
	res, err := q.ExecContext(ctx, `UPDATE `+quoteQualified(t.Name)+` AS r SET `+strings.Join(list, ", ")+
		` FROM ROWS FROM (jsonb_array_elements($1::jsonb), jsonb_array_elements($2::jsonb)) AS o(k, s) CROSS JOIN LATERAL `+pgFrom(t, t.PK, "o.k", "k")+
		` CROSS JOIN LATERAL `+pgFrom(t, cols, "o.s", "x")+` WHERE `+pgEqual(t.PK, "r", "k"), kj, sj)
	return wrote(res, err, "restore", displayTable(t.Name), len(keys))
}

func (pgDialect) deleteMany(ctx context.Context, q queryer, t *Table, keys []Row) error {
	kj, err := rowsText(keys)
	if err != nil {
		return err
	}
	res, err := q.ExecContext(ctx, `DELETE FROM `+quoteQualified(t.Name)+` AS r USING jsonb_array_elements($1::jsonb) AS o(k) CROSS JOIN LATERAL `+pgFrom(t, t.PK, "o.k", "k")+
		` WHERE `+pgEqual(t.PK, "r", "k"), kj)
	return wrote(res, err, "remove", displayTable(t.Name), len(keys))
}

func wrote(res interface{ RowsAffected() (int64, error) }, err error, verb, table string, want int) error {
	if err != nil {
		return fmt.Errorf("%s rows in %s: %w", verb, table, err)
	}
	if n, _ := res.RowsAffected(); n != int64(want) {
		return fmt.Errorf("%s rows in %s: expected %d rows, changed %d", verb, table, want, n)
	}
	return nil
}

// ---------------------------------------------------------- MySQL and MariaDB

func (*mysqlDialect) batchSize() int { return 200 }

// batchType leaves out types whose literals do not survive being one branch
// of a CASE.
func (*mysqlDialect) batchType(typ string) bool {
	switch myBase(typ) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "decimal", "numeric", "double", "float", "real", "year",
		"char", "varchar", "tinytext", "text", "mediumtext", "longtext", "enum", "set", "date", "time", "datetime", "timestamp", "uuid",
		"binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob":
		return true
	}
	return false
}

// myCase is "CASE WHEN <row 0> THEN <val 0> WHEN ... END".
func myCase(t *Table, cols []string, vals []Row, alias string, val func(i int) (string, any)) (string, []any) {
	var b strings.Builder
	var args []any
	b.WriteString("CASE")
	for i, v := range vals {
		where, wargs := myWhere(t, cols, v, alias)
		mark, arg := val(i)
		b.WriteString(" WHEN " + where + " THEN " + mark)
		args = append(args, wargs...)
		if arg != nil || mark == "?" {
			args = append(args, arg)
		}
	}
	b.WriteString(" END")
	return b.String(), args
}

func myAny(t *Table, cols []string, vals []Row, alias string) (string, []any) {
	list := make([]string, len(vals))
	var args []any
	for i, v := range vals {
		where, wargs := myWhere(t, cols, v, alias)
		list[i] = "(" + where + ")"
		args = append(args, wargs...)
	}
	return strings.Join(list, " OR "), args
}

func (d *mysqlDialect) findEach(ctx context.Context, q queryer, t *Table, cols []string, vals []Row, lock bool, fn func(int, Row) error) error {
	// Two rows asked for may be the same to the column's collation, so each
	// row found is given to the first one that asked for it and, when there
	// are several, looked up again one by one.
	seen := map[string]bool{}
	for _, v := range vals {
		k := strings.ToLower(valsKey(v, cols))
		if seen[k] {
			for i, v := range vals {
				rows, err := d.findRows(ctx, q, t, cols, v)
				if err != nil {
					return err
				}
				for _, r := range rows {
					if err := fn(i, r); err != nil {
						return err
					}
				}
			}
			return nil
		}
		seen[k] = true
	}
	which, args := myCase(t, cols, vals, "r", func(i int) (string, any) { return strconv.Itoa(i), nil })
	where, wargs := myAny(t, cols, vals, "r")
	s := `SELECT ` + which + `, ` + myRowJSON(t, myAll(t), "r", nil) + ` FROM ` + t.from(d) + ` AS r WHERE ` + where
	if lock && t.source == "" {
		s += " FOR UPDATE"
	}
	rows, err := q.QueryContext(ctx, s, append(args, wargs...)...)
	if err != nil {
		return fmt.Errorf("read %s: %w", t.Name, err)
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var raw []byte
		if err := rows.Scan(&i, &raw); err != nil {
			return err
		}
		r, err := decodeRow(raw)
		if err != nil {
			return err
		}
		if err := fn(i, r); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read %s: %w", t.Name, err)
	}
	return nil
}

func (*mysqlDialect) insertMany(ctx context.Context, q queryer, t *Table, cols []string, list []Row) error {
	one := "(" + marks(len(cols)) + ")"
	var args []any
	vals := make([]string, len(list))
	for i, r := range list {
		vals[i] = one
		for _, c := range cols {
			args = append(args, myArg(t, c, r[c]))
		}
	}
	res, err := q.ExecContext(ctx, `INSERT INTO `+myQuote(t.Name)+` (`+myQuotes(cols, "")+`) VALUES `+strings.Join(vals, ", "), args...)
	return wrote(res, err, "put back", t.Name, len(list))
}

func (*mysqlDialect) updateMany(ctx context.Context, q queryer, t *Table, cols []string, keys, list []Row) error {
	var sets []string
	var args []any
	for _, c := range t.Columns {
		switch {
		case c.Generated:
		case slices.Contains(cols, c.Name):
			s, a := myCase(t, t.PK, keys, "", func(i int) (string, any) { return "?", myArg(t, c.Name, list[i][c.Name]) })
			sets, args = append(sets, myQuote(c.Name)+" = "+s), append(args, a...)
		case c.onUpdate:
			sets = append(sets, myQuote(c.Name)+" = "+myQuote(c.Name))
		}
	}
	where, wargs := myAny(t, t.PK, keys, "")
	res, err := q.ExecContext(ctx, `UPDATE `+myQuote(t.Name)+` SET `+strings.Join(sets, ", ")+` WHERE `+where, append(args, wargs...)...)
	return wrote(res, err, "restore", t.Name, len(keys))
}

func (*mysqlDialect) deleteMany(ctx context.Context, q queryer, t *Table, keys []Row) error {
	where, args := myAny(t, t.PK, keys, "")
	res, err := q.ExecContext(ctx, `DELETE FROM `+myQuote(t.Name)+` WHERE `+where, args...)
	return wrote(res, err, "remove", t.Name, len(keys))
}

// finder looks rows up by column values and remembers the answers while a
// plan is checked, during which nothing changes.
type finder struct {
	t    *Target
	q    queryer
	rows map[string][]Row
}

func newFinder(t *Target, q queryer) *finder { return &finder{t: t, q: q, rows: map[string][]Row{}} }

func findKey(tbl *Table, cols []string, vals Row) string {
	return tbl.Name + "\x00" + strings.Join(cols, "\x00") + "\x00" + valsKey(vals, cols)
}

// want is one lookup: the rows of table whose cols hold vals.
type want struct {
	table *Table
	cols  []string
	vals  Row
}

// load answers many lookups at once.
func (f *finder) load(ctx context.Context, list []want) error {
	type group struct {
		table *Table
		cols  []string
		keys  []string
		vals  []Row
	}
	groups := map[string]*group{}
	var order []*group
	for _, w := range list {
		k := findKey(w.table, w.cols, w.vals)
		if _, ok := f.rows[k]; ok {
			continue
		}
		f.rows[k] = nil
		gk := w.table.Name + "\x00" + strings.Join(w.cols, "\x00")
		g := groups[gk]
		if g == nil {
			g = &group{table: w.table, cols: w.cols}
			groups[gk], order = g, append(order, g)
		}
		g.keys, g.vals = append(g.keys, k), append(g.vals, w.vals)
	}
	for _, g := range order {
		if err := f.t.findEach(ctx, f.q, g.table, g.cols, g.vals, false, func(i int, r Row) error {
			f.rows[g.keys[i]] = append(f.rows[g.keys[i]], r)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (f *finder) find(ctx context.Context, tbl *Table, cols []string, vals Row) ([]Row, error) {
	k := findKey(tbl, cols, vals)
	r, ok := f.rows[k]
	if !ok {
		if err := f.load(ctx, []want{{tbl, cols, vals}}); err != nil {
			return nil, err
		}
		r = f.rows[k]
	}
	return r, nil
}
