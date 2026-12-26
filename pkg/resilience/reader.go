// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// reader reads one database. Every statement runs in a transaction that the
// database itself keeps from writing.
type reader struct {
	t      *rewind.Target
	conn   *sql.Conn
	engine rewind.Engine
	tables []*table
}

type table struct {
	Schema, Name string
	Cols         []column
	PK           []string
	FKs          []link
	Unique       [][]string
}

type column struct {
	Name, Type string
	Null       bool
}

// link is a column that points at another table.
type link struct {
	Column, Table, Ref string
	Declared           bool
}

func (t *table) col(name string) *column {
	for i := range t.Cols {
		if strings.EqualFold(t.Cols[i].Name, name) {
			return &t.Cols[i]
		}
	}
	return nil
}

func (t *table) full() string {
	if t.Schema == "" || t.Schema == "public" {
		return t.Name
	}
	return t.Schema + "." + t.Name
}

const (
	statementTime = 30 * time.Second
	maxTables     = 300
)

func openReader(ctx context.Context, s rewind.Source) (*reader, error) {
	t, err := rewind.Open(ctx, s.Engine, s.DSN, s.Name)
	if err != nil {
		return nil, fmt.Errorf("the database %s cannot be opened: %w", s.Name, err)
	}
	c, err := t.DB.Conn(ctx)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("the database %s cannot be opened: %w", s.Name, err)
	}
	r := &reader{t: t, conn: c, engine: s.Engine}
	for _, q := range r.pick([]string{"SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY", "SET statement_timeout = 30000"},
		[]string{"SET SESSION TRANSACTION READ ONLY"}, []string{"PRAGMA query_only = 1"}) {
		if _, err := c.ExecContext(ctx, q); err != nil {
			r.close()
			return nil, fmt.Errorf("the database %s cannot be opened for reading only: %w", s.Name, err)
		}
	}
	return r, nil
}

func (r *reader) pick(pg, my, lite []string) []string {
	switch r.engine {
	case rewind.Postgres:
		return pg
	case rewind.MySQL:
		return my
	}
	return lite
}

func (r *reader) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The connection goes back to nobody, but leave it as it was found.
	for _, q := range r.pick([]string{"SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE"}, []string{"SET SESSION TRANSACTION READ WRITE"}, []string{"PRAGMA query_only = 0"}) {
		_, _ = r.conn.ExecContext(ctx, q)
	}
	r.conn.Close()
	r.t.Close()
}

func (r *reader) q(name string) string {
	if r.engine == rewind.MySQL {
		return "`" + strings.ReplaceAll(name, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func (r *reader) name(t *table) string {
	if t.Schema != "" {
		return r.q(t.Schema) + "." + r.q(t.Name)
	}
	return r.q(t.Name)
}

// text casts a column so that values of different types compare.
func (r *reader) text(col string) string {
	if r.engine == rewind.MySQL {
		return "CAST(" + col + " AS CHAR)"
	}
	return "CAST(" + col + " AS TEXT)"
}

// rows runs a statement and returns every value as text.
func (r *reader) rows(ctx context.Context, limit int, q string, args ...any) (cols []string, out [][]string, err error) {
	ctx, cancel := context.WithTimeout(ctx, statementTime)
	defer cancel()
	rs, err := r.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	if cols, err = rs.Columns(); err != nil {
		return nil, nil, err
	}
	for rs.Next() {
		v := make([]any, len(cols))
		p := make([]any, len(cols))
		for i := range v {
			p[i] = &v[i]
		}
		if err := rs.Scan(p...); err != nil {
			return nil, nil, err
		}
		row := make([]string, len(cols))
		for i, x := range v {
			row[i] = textOf(x)
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return cols, out, rs.Err()
}

func textOf(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []byte:
		return string(x)
	case string:
		return x
	case time.Time:
		return x.UTC().Format(time.RFC3339)
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	return fmt.Sprint(v)
}

func (r *reader) number(ctx context.Context, q string, args ...any) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, statementTime)
	defer cancel()
	var n sql.NullInt64
	err := r.conn.QueryRowContext(ctx, q, args...).Scan(&n)
	return n.Int64, err
}

// shape reads the tables, their keys and what they point at.
func (r *reader) shape(ctx context.Context) error {
	if r.tables != nil {
		return nil
	}
	by := map[string]*table{}
	get := func(schema, name string) *table {
		k := schema + "." + name
		if by[k] == nil {
			by[k] = &table{Schema: schema, Name: name}
			r.tables = append(r.tables, by[k])
		}
		return by[k]
	}
	r.tables = []*table{}
	if r.engine == rewind.SQLite {
		_, names, err := r.rows(ctx, 0, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'kestiro_%' ORDER BY name`)
		if err != nil {
			return err
		}
		for _, n := range names {
			t := get("", n[0])
			_, cols, err := r.rows(ctx, 0, `SELECT name, type, "notnull", pk FROM pragma_table_info(?)`, n[0])
			if err != nil {
				return err
			}
			for _, c := range cols {
				t.Cols = append(t.Cols, column{Name: c[0], Type: strings.ToLower(c[1]), Null: c[2] == "0"})
				if c[3] != "0" {
					t.PK = append(t.PK, c[0])
				}
			}
			_, fks, err := r.rows(ctx, 0, `SELECT "from", "table", COALESCE("to",''), id FROM pragma_foreign_key_list(?)`, n[0])
			if err != nil {
				return err
			}
			count := map[string]int{}
			for _, f := range fks {
				count[f[3]]++
			}
			for _, f := range fks {
				if count[f[3]] == 1 {
					t.FKs = append(t.FKs, link{Column: f[0], Table: f[1], Ref: f[2], Declared: true})
				}
			}
			_, idx, err := r.rows(ctx, 0, `SELECT l.name, (SELECT group_concat(name) FROM pragma_index_info(l.name)) FROM pragma_index_list(?) l WHERE l."unique" = 1`, n[0])
			if err != nil {
				return err
			}
			for _, x := range idx {
				t.Unique = append(t.Unique, strings.Split(x[1], ","))
			}
		}
	} else {
		cols, keys, fks := pgShape[0], pgShape[1], pgShape[2]
		if r.engine == rewind.MySQL {
			cols, keys, fks = myShape[0], myShape[1], myShape[2]
		}
		_, rows, err := r.rows(ctx, 0, cols)
		if err != nil {
			return fmt.Errorf("read the tables: %w", err)
		}
		for _, c := range rows {
			t := get(c[0], c[1])
			t.Cols = append(t.Cols, column{Name: c[2], Type: strings.ToLower(c[3]), Null: c[4] == "YES"})
		}
		if _, rows, err = r.rows(ctx, 0, keys); err != nil {
			return fmt.Errorf("read the keys: %w", err)
		}
		uniq := map[string][]string{}
		var order [][3]string
		for _, k := range rows { // schema, table, index, column, primary
			t := by[k[0]+"."+k[1]]
			if t == nil {
				continue
			}
			if k[4] == "1" || k[4] == "true" {
				t.PK = append(t.PK, k[3])
				continue
			}
			id := k[0] + "." + k[1] + "." + k[2]
			if uniq[id] == nil {
				order = append(order, [3]string{k[0] + "." + k[1], id})
			}
			uniq[id] = append(uniq[id], k[3])
		}
		for _, o := range order {
			by[o[0]].Unique = append(by[o[0]].Unique, uniq[o[1]])
		}
		if _, rows, err = r.rows(ctx, 0, fks); err != nil {
			return fmt.Errorf("read what the tables point at: %w", err)
		}
		for _, f := range rows { // schema, table, column, ref schema, ref table, ref column
			if t := by[f[0]+"."+f[1]]; t != nil {
				ref := f[4]
				if f[3] != f[0] {
					ref = f[3] + "." + f[4]
				}
				t.FKs = append(t.FKs, link{Column: f[2], Table: ref, Ref: f[5], Declared: true})
			}
		}
	}
	if len(r.tables) > maxTables {
		r.tables = r.tables[:maxTables]
	}
	sort.SliceStable(r.tables, func(i, j int) bool { return r.tables[i].full() < r.tables[j].full() })
	return nil
}

var pgShape = [3]string{
	`SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.is_nullable FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema, table_name)
	 WHERE t.table_type='BASE TABLE' AND c.table_schema NOT IN ('pg_catalog','information_schema') AND c.table_schema NOT LIKE 'kestiro%' AND c.table_name NOT LIKE 'kestiro\_%' ORDER BY 1,2,c.ordinal_position`,
	`SELECT n.nspname, c.relname, i.relname, a.attname, CASE WHEN x.indisprimary THEN '1' ELSE '0' END FROM pg_index x JOIN pg_class c ON c.oid=x.indrelid JOIN pg_class i ON i.oid=x.indexrelid
	 JOIN pg_namespace n ON n.oid=c.relnamespace JOIN LATERAL unnest(x.indkey) WITH ORDINALITY k(att,pos) ON true JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.att
	 WHERE x.indisunique AND x.indpred IS NULL AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1,2,3,k.pos`,
	`SELECT n.nspname, c.relname, a.attname, rn.nspname, rc.relname, ra.attname FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
	 JOIN pg_class rc ON rc.oid=k.confrelid JOIN pg_namespace rn ON rn.oid=rc.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.conkey[1] JOIN pg_attribute ra ON ra.attrelid=rc.oid AND ra.attnum=k.confkey[1]
	 WHERE k.contype='f' AND array_length(k.conkey,1)=1 ORDER BY 1,2,3`,
}

var myShape = [3]string{
	`SELECT '' , c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE, c.IS_NULLABLE FROM information_schema.COLUMNS c JOIN information_schema.TABLES t ON t.TABLE_SCHEMA=c.TABLE_SCHEMA AND t.TABLE_NAME=c.TABLE_NAME
	 WHERE t.TABLE_TYPE='BASE TABLE' AND c.TABLE_SCHEMA=DATABASE() AND c.TABLE_NAME NOT LIKE 'kestiro\_%' ORDER BY 2, c.ORDINAL_POSITION`,
	`SELECT '', TABLE_NAME, INDEX_NAME, COLUMN_NAME, CASE WHEN INDEX_NAME='PRIMARY' THEN '1' ELSE '0' END FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND NON_UNIQUE=0 ORDER BY 2,3,SEQ_IN_INDEX`,
	`SELECT '', TABLE_NAME, COLUMN_NAME, '', REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE k WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL
	 AND (SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE o WHERE o.TABLE_SCHEMA=k.TABLE_SCHEMA AND o.TABLE_NAME=k.TABLE_NAME AND o.CONSTRAINT_NAME=k.CONSTRAINT_NAME)=1 ORDER BY 2,3`,
}

func (r *reader) table(name string) *table {
	for _, t := range r.tables {
		if strings.EqualFold(t.full(), name) || strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// counts are the rows of every table, by its name in small letters.
func (r *reader) counts(ctx context.Context) (map[string]int64, error) {
	if err := r.shape(ctx); err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, t := range r.tables {
		n, err := r.number(ctx, "SELECT COUNT(*) FROM "+r.name(t))
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // too large to count in time, or not allowed
		}
		out[strings.ToLower(t.full())] = n
	}
	return out, nil
}

var (
	sqlNoise = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*`)
	sqlReads = regexp.MustCompile(`(?is)^\s*(select|with)\b`)
	sqlDoes  = regexp.MustCompile(`(?i)\b(insert|update|delete|merge|truncate|drop|alter|create|grant|revoke|copy|call|do|set|lock|vacuum|into\s+outfile|into\s+dumpfile|pg_sleep|pg_read_file|lo_import|lo_export|dblink|load_file|sleep|benchmark)\b`)
	sqlText  = regexp.MustCompile(`'(?:[^']|'')*'`)
)

// readOnlySQL refuses statements that are not a single plain question. The
// database refuses writes as well; this gives the better answer.
func readOnlySQL(q string) error {
	bare := sqlText.ReplaceAllString(sqlNoise.ReplaceAllString(q, " "), "''")
	bare = strings.TrimRight(strings.TrimSpace(bare), "; \n\t")
	switch {
	case bare == "":
		return errors.New("write a statement that returns the rows that are wrong")
	case !sqlReads.MatchString(bare):
		return errors.New("it must start with SELECT and return the rows that are wrong")
	case strings.Contains(bare, ";"), strings.Contains(bare, `\`):
		return errors.New("write one statement only")
	case sqlDoes.MatchString(bare):
		return fmt.Errorf("it may only read, and %q does more", strings.TrimSpace(sqlDoes.FindString(bare)))
	}
	return nil
}

// condition refuses text that is more than a condition of a WHERE.
func condition(c string) error {
	if strings.TrimSpace(c) == "" {
		return errors.New("write a condition, for example paid_at IS NOT NULL")
	}
	bare := sqlText.ReplaceAllString(sqlNoise.ReplaceAllString(c, " "), "''")
	depth := 0
	for _, x := range bare {
		switch x {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return errors.New("the brackets do not match")
			}
		}
	}
	if depth != 0 || strings.Count(bare, "'")%2 != 0 {
		return errors.New("the brackets or quotes do not match")
	}
	return readOnlySQL("SELECT 1 WHERE " + c)
}
