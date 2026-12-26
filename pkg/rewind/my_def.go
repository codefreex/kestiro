// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Reading a table's definition on MySQL and MariaDB, and saving the table
// before it is changed. SHOW CREATE TABLE prints one column, key or rule per
// line, so the parts are taken from there exactly as the server wrote them.

var (
	myAutoInc = regexp.MustCompile(` AUTO_INCREMENT=(\d+)`)
	myFKName  = regexp.MustCompile("^CONSTRAINT (`(?:[^`]|``)+`) FOREIGN KEY ")
	myCheck   = regexp.MustCompile("^CONSTRAINT (`(?:[^`]|``)+`) CHECK ")
	myKeyName = regexp.MustCompile("KEY (`(?:[^`]|``)+`)")
	myDefiner = regexp.MustCompile("^CREATE DEFINER=(`(?:[^`]|``)*`@`(?:[^`]|``)*`) ")
	myOnTable = regexp.MustCompile("(?i) ON `(?:[^`]|``)+` FOR EACH ROW ")
)

func myUnquote(s string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(s, "`"), "`"), "``", "`")
}

// myFirstName splits "`name` rest".
func myFirstName(s string) (name, rest string) {
	for i := 1; i < len(s); i++ {
		if s[i] != '`' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '`' {
			i++
			continue
		}
		return myUnquote(s[:i+1]), strings.TrimSpace(s[i+1:])
	}
	return s, ""
}

func (d *mysqlDialect) tableDef(ctx context.Context, q queryer, name string) (*TableDef, error) {
	if err := d.info(ctx, q); err != nil {
		return nil, err
	}
	t, err := d.describe(ctx, q, name)
	if err == errNoTable {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var n, create string
	if err := q.QueryRowContext(ctx, `SHOW CREATE TABLE `+myQuote(name)).Scan(&n, &create); err != nil {
		if isMissingTable(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read the definition of %s: %w", name, err)
	}
	def := parseCreate(create, t)
	if err := d.readTriggers(ctx, q, def); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT TABLE_NAME, CONSTRAINT_NAME FROM information_schema.KEY_COLUMN_USAGE
		WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = ? AND TABLE_NAME <> ? ORDER BY 1, 2`, name, name)
	if err != nil {
		return nil, fmt.Errorf("read foreign keys to %s: %w", name, err)
	}
	for rows.Next() {
		var f InboundDef
		if err := rows.Scan(&f.Table, &f.Name); err != nil {
			rows.Close()
			return nil, err
		}
		def.Inbound = append(def.Inbound, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range def.Inbound {
		f := &def.Inbound[i]
		if strings.HasPrefix(f.Table, "kestiro_") {
			continue
		}
		var c string
		if err := q.QueryRowContext(ctx, `SHOW CREATE TABLE `+myQuote(f.Table)).Scan(&n, &c); err != nil {
			return nil, fmt.Errorf("read the definition of %s: %w", f.Table, err)
		}
		for _, o := range parseCreate(c, &Table{Name: f.Table}).Constraints {
			if o.Kind == "f" && o.Name == f.Name {
				f.Def = o.Def
			}
		}
	}
	def.Inbound = slices.DeleteFunc(def.Inbound, func(f InboundDef) bool { return f.Def == "" })
	return def, nil
}

// parseCreate takes the text of SHOW CREATE TABLE apart. t supplies column
// types and keys.
func parseCreate(create string, t *Table) *TableDef {
	def := &TableDef{Name: t.Name, Kind: "r"}
	lines := strings.Split(create, "\n")
	i := 1
	for ; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, ")") {
			break
		}
		l = strings.TrimSuffix(l, ",")
		switch {
		case strings.HasPrefix(l, "`"):
			n, rest := myFirstName(l)
			c := ColumnDef{Name: n, Def: rest}
			for _, x := range t.Columns {
				if x.Name == n {
					c.Type, c.NotNull = x.Type, x.NotNull
					if x.Generated {
						c.Generated = "s"
					}
				}
			}
			def.Columns = append(def.Columns, c)
		case strings.HasPrefix(l, "PRIMARY KEY"):
			def.Constraints = append(def.Constraints, ObjectDef{Name: "PRIMARY", Kind: "p", Def: l, Cols: t.PK})
		case myFKName.MatchString(l):
			o := ObjectDef{Name: myUnquote(myFKName.FindStringSubmatch(l)[1]), Kind: "f", Def: l}
			o.Cols, o.RefTable, o.RefCols = parseFK(l)
			def.Constraints = append(def.Constraints, o)
		case myCheck.MatchString(l):
			def.Constraints = append(def.Constraints, ObjectDef{Name: myUnquote(myCheck.FindStringSubmatch(l)[1]), Kind: "c", Def: l})
		default:
			o := ObjectDef{Def: l}
			if m := myKeyName.FindStringSubmatch(l); m != nil {
				o.Name = myUnquote(m[1])
			}
			if strings.HasPrefix(l, "UNIQUE") {
				open := strings.Index(l, "(")
				o.Cols = keyColumns(l[open:])
				if !slices.ContainsFunc(t.Uniques, func(u []string) bool { return slices.Equal(u, o.Cols) }) {
					o.Cols = nil // on part of a value or an expression
				}
			}
			def.Indexes = append(def.Indexes, o)
		}
	}
	if i < len(lines) {
		opts := strings.TrimSpace(strings.TrimPrefix(lines[i], ")"))
		if m := myAutoInc.FindStringSubmatch(opts); m != nil {
			opts = strings.Replace(opts, m[0], "", 1)
			s := SequenceDef{Last: json.Number(m[1])}
			for _, c := range def.Columns {
				if strings.Contains(c.Def, " AUTO_INCREMENT") {
					s.Column = c.Name
				}
			}
			def.Sequences = append(def.Sequences, s)
		}
		def.Options = []string{opts}
		def.PartitionKey = strings.Join(lines[i+1:], "\n")
		if def.PartitionKey != "" {
			def.Kind = "p"
		}
	}
	return def
}

// keyColumns reads "(`a`,`b`(10))"; a part of a value gives no name.
func keyColumns(s string) []string {
	var out []string
	s = strings.TrimPrefix(s, "(")
	for strings.HasPrefix(s, "`") {
		n, rest := myFirstName(s)
		if !strings.HasPrefix(rest, ",") && !strings.HasPrefix(rest, ")") {
			n = ""
		}
		out = append(out, n)
		_, s, _ = strings.Cut(rest, ",")
	}
	return out
}

func parseFK(l string) (cols []string, ref string, refCols []string) {
	_, rest, _ := strings.Cut(l, "FOREIGN KEY ")
	a, b, ok := strings.Cut(rest, " REFERENCES ")
	if !ok {
		return nil, "", nil
	}
	ref, b = myFirstName(b)
	if i := strings.Index(b, ")"); i >= 0 {
		b = b[:i+1]
	}
	for _, x := range strings.Split(strings.Trim(a, "() "), "`, `") {
		cols = append(cols, myUnquote(x))
	}
	for _, x := range strings.Split(strings.Trim(b, "() "), "`, `") {
		refCols = append(refCols, myUnquote(x))
	}
	return cols, ref, refCols
}

// readTriggers adds the customer's triggers in the order they run.
func (d *mysqlDialect) readTriggers(ctx context.Context, q queryer, def *TableDef) error {
	rows, err := q.QueryContext(ctx, `SELECT TRIGGER_NAME, SQL_MODE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ?
		AND TRIGGER_NAME NOT LIKE 'kestiro\_%' ORDER BY EVENT_MANIPULATION, ACTION_TIMING, ACTION_ORDER`, def.Name)
	if err != nil {
		return fmt.Errorf("read triggers of %s: %w", def.Name, err)
	}
	for rows.Next() {
		var o ObjectDef
		if err := rows.Scan(&o.Name, &o.Enabled); err != nil { // Enabled holds the trigger's sql_mode
			rows.Close()
			return err
		}
		def.Triggers = append(def.Triggers, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range def.Triggers {
		r, err := q.QueryContext(ctx, `SHOW CREATE TRIGGER `+myQuote(def.Triggers[i].Name))
		if err != nil {
			return fmt.Errorf("read trigger %s: %w", def.Triggers[i].Name, err)
		}
		cols, _ := r.Columns()
		if r.Next() {
			vals, ptrs := make([]sql.NullString, len(cols)), make([]any, len(cols))
			for j := range vals {
				ptrs[j] = &vals[j]
			}
			if err := r.Scan(ptrs...); err != nil {
				r.Close()
				return err
			}
			def.Triggers[i].Def = vals[2].String
		}
		r.Close()
		if def.Triggers[i].Def == "" {
			return fmt.Errorf("this login may not read trigger %s of %s; give it the TRIGGER privilege", def.Triggers[i].Name, def.Name)
		}
	}
	return nil
}

// myCreate writes CREATE TABLE for a definition under another name. Keys to
// other tables are left out, and on MySQL also the named checks: both have
// names that must be unique in the database, so they are added once the old
// table gave them up. bare leaves out all indexes but the primary key.
func (d *mysqlDialect) myCreate(def *TableDef, name string, bare bool) string {
	var parts []string
	auto := ""
	for _, c := range def.Columns {
		parts = append(parts, myQuote(c.Name)+" "+c.Def)
		if strings.Contains(c.Def, " AUTO_INCREMENT") {
			auto = c.Name
		}
	}
	for _, c := range def.Constraints {
		if c.Kind == "p" || c.Kind == "c" && d.maria {
			parts = append(parts, c.Def)
		}
	}
	pk := def.pk()
	for _, i := range def.Indexes {
		// A numbered column must be first in some key.
		needed := auto != "" && (len(pk) == 0 || pk[0] != auto) && strings.Contains(i.Def, "("+myQuote(auto))
		if !bare || needed {
			parts = append(parts, i.Def)
		}
	}
	s := "CREATE TABLE " + myQuote(name) + " (\n  " + strings.Join(parts, ",\n  ") + "\n)"
	for _, o := range def.Options {
		s += " " + o
	}
	for _, q := range def.Sequences {
		s += " AUTO_INCREMENT=" + q.Last.String()
	}
	if def.PartitionKey != "" && !bare {
		s += "\n" + def.PartitionKey
	}
	return s
}

func (d *mysqlDialect) currentName(ctx context.Context, q queryer, s SavedTable) (string, bool, error) {
	name := s.Table
	if s.After.Table != "" {
		name = s.After.Table // the statement gave it another name
	}
	// Follow later renames by anyone, and notice a drop.
	later, err := (&Target{Engine: MySQL, d: d}).savedTables(ctx, q, `id >= ? AND reason = 'schema_change'`, s.ID)
	if err != nil {
		return "", false, err
	}
	dropped := s.Tag == "DROP TABLE"
	for _, l := range later {
		if l.ID == s.ID || l.Table != name {
			continue
		}
		if l.After.Table != "" {
			name = l.After.Table
		}
		dropped = l.Tag == "DROP TABLE"
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'`, name).Scan(&n); err != nil {
		return "", false, err
	}
	if n == 0 {
		to, err := d.movedTo(ctx, q, name) // renamed by somebody else
		return to, false, err
	}
	if !dropped {
		return name, false, nil
	}
	// The name exists although the table was dropped. It is the same table
	// again only when a recovery put it back.
	var back int
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM kestiro_saved v JOIN kestiro_recoveries r ON r.id = v.recovery_id
		WHERE v.reason = 'recovery' AND v.table_name = ? AND v.id > ? AND r.status IN ('applied', 'verified')`, name, s.ID).Scan(&back)
	return name, back == 0, err
}

// lockTables does nothing: the swap notices and carries over what others
// write while a table is built.
func (*mysqlDialect) lockTables(context.Context, queryer, []string) error { return nil }

func (d *mysqlDialect) fingerprint(ctx context.Context, q queryer, name string) (string, error) {
	def, err := d.tableDef(ctx, q, name)
	if err != nil {
		return "", err
	}
	if def == nil {
		return "absent", nil
	}
	var n string
	var sum sql.NullString
	if err := q.QueryRowContext(ctx, `CHECKSUM TABLE `+myQuote(name)).Scan(&n, &sum); err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	return def.shape() + ":" + sum.String, nil
}

// saveTable keeps the definition of a table and, with rows, a copy of its
// rows. Before a recovery only the definition is written: the table itself
// becomes the copy when the two versions are swapped.
func (d *mysqlDialect) saveTable(ctx context.Context, q queryer, name, reason, tag string, event int64, recovery string, rows bool) (int64, error) {
	def, err := d.tableDef(ctx, q, name)
	if err != nil {
		return 0, err
	}
	if def == nil {
		return 0, fmt.Errorf("table %s: %w", name, errNoTable)
	}
	b, _ := json.Marshal(def)
	var ev, rec any
	if event != 0 {
		ev = event
	}
	if recovery != "" {
		rec = recovery
	}
	res, err := q.ExecContext(ctx, `INSERT INTO kestiro_saved(reason, event_id, recovery_id, table_name, tag, session_id, actor, definition, last_change, at)
		SELECT ?, ?, ?, ?, ?, @kestiro_session_id, COALESCE(@kestiro_actor, 'human'), ?, (SELECT COALESCE(MAX(id), 0) FROM kestiro_changes), UTC_TIMESTAMP(6)`, reason, ev, rec, name, tag, string(b))
	if err != nil {
		return 0, fmt.Errorf("save %s: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	copyName := "kestiro_saved_" + strconv.FormatInt(id, 10)
	if reason == "recovery" {
		_, err := q.ExecContext(ctx, `UPDATE kestiro_saved SET copy_table = ? WHERE id = ?`, copyName, id)
		return id, err
	}
	if !rows {
		return id, nil
	}
	bare := *def
	bare.Sequences = nil
	cols := myQuotes(def.table().Writable(), "")
	n := int64(0)
	for _, s := range []string{`DROP TABLE IF EXISTS ` + myQuote(copyName), d.myCreate(&bare, copyName, true),
		`INSERT INTO ` + myQuote(copyName) + ` (` + cols + `) SELECT ` + cols + ` FROM ` + myQuote(name)} {
		res, err := q.ExecContext(ctx, s)
		if err != nil {
			_, _ = q.ExecContext(ctx, `DROP TABLE IF EXISTS `+myQuote(copyName))
			_, _ = q.ExecContext(ctx, `DELETE FROM kestiro_saved WHERE id = ?`, id)
			return 0, fmt.Errorf("copy %s: %w", name, err)
		}
		n, _ = res.RowsAffected()
	}
	_, err = q.ExecContext(ctx, `UPDATE kestiro_saved SET copy_table = ?, saved_rows = ? WHERE id = ?`, copyName, n, id)
	return id, err
}

func (d *mysqlDialect) checkRestore(ctx context.Context, q queryer, w *restoreWork) ([]string, error) {
	return checkDef(ctx, q, d, w)
}
