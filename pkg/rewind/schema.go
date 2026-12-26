// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strings"
)

// Column describes one column.
type Column struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	NotNull   bool   `json:"not_null,omitempty"`
	Generated bool   `json:"generated,omitempty"`

	onUpdate bool // the server sets it at every update (MySQL)
}

// ForeignKey is a reference from Columns to RefTable(RefColumns).
type ForeignKey struct {
	Columns    []string `json:"columns"`
	RefTable   string   `json:"ref_table"`
	RefColumns []string `json:"ref_columns"`
}

// Table describes a table Kestiro can recover.
type Table struct {
	Name    string       `json:"name"` // "orders" (SQLite) or "public.orders" (PostgreSQL)
	Columns []Column     `json:"columns"`
	PK      []string     `json:"primary_key"`
	FKs     []ForeignKey `json:"foreign_keys,omitempty"`
	Uniques [][]string   `json:"uniques,omitempty"` // excluding the primary key

	// source is what the rows are read from when that is not the table
	// itself: a saved copy, or the table as a schema step will leave it.
	source string
	work   *restoreWork
}

// from is the FROM item to read rows from.
func (t *Table) from(d dialect) string {
	if t.source != "" {
		return t.source
	}
	return d.quote(t.Name)
}

// typeOf returns a column's type.
func (t *Table) typeOf(c string) string {
	for _, x := range t.Columns {
		if x.Name == c {
			return x.Type
		}
	}
	return "text"
}

// Writable lists columns Kestiro may write (generated columns excluded).
func (t *Table) Writable() []string {
	var out []string
	for _, c := range t.Columns {
		if !c.Generated {
			out = append(out, c.Name)
		}
	}
	return out
}

// HasColumn reports whether the table has column c.
func (t *Table) HasColumn(c string) bool {
	for _, x := range t.Columns {
		if x.Name == c {
			return true
		}
	}
	return false
}

// Signature is a short fingerprint of the table's shape, used to notice
// schema changes made after capture started.
func (t *Table) Signature() string {
	var b strings.Builder
	for _, c := range t.Columns {
		b.WriteString(c.Name)
		b.WriteByte(':')
		b.WriteString(strings.ToLower(c.Type))
		b.WriteByte(';')
	}
	b.WriteString("pk=" + strings.Join(t.PK, ","))
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:8])
}

// errNoTable means the table does not exist (any more).
var errNoTable = errors.New("table does not exist")

// queryer is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// schemaCache keeps table descriptions for one plan or apply.
type schemaCache struct {
	d      dialect
	q      queryer
	tables map[string]*Table
	miss   map[string]bool
	refs   map[string][]refBy
}

func newSchemaCache(d dialect, q queryer) *schemaCache {
	return &schemaCache{d: d, q: q, tables: map[string]*Table{}, miss: map[string]bool{}, refs: map[string][]refBy{}}
}

func (s *schemaCache) get(ctx context.Context, name string) (*Table, error) {
	if t, ok := s.tables[name]; ok {
		return t, nil
	}
	if s.miss[name] {
		return nil, errNoTable
	}
	t, err := s.d.describe(ctx, s.q, name)
	if errors.Is(err, errNoTable) {
		s.miss[name] = true
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	s.tables[name] = t
	return t, nil
}

// referencing lists foreign keys in any known or listed table that point at
// table name. It describes every user table once and remembers the answer
// per table, so a plan with many removed rows lists tables only once each.
func (s *schemaCache) referencing(ctx context.Context, name string) ([]refBy, error) {
	if r, ok := s.refs[name]; ok {
		return r, nil
	}
	names, err := s.d.listTables(ctx, s.q)
	if err != nil {
		return nil, err
	}
	for n, t := range s.tables { // tables that come back with this recovery
		if t.work != nil && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	var out []refBy
	for _, n := range names {
		t, err := s.get(ctx, n)
		if err != nil {
			if errors.Is(err, errNoTable) {
				continue
			}
			return nil, err
		}
		for _, fk := range t.FKs {
			if fk.RefTable == name {
				out = append(out, refBy{Child: t, FK: fk})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Child.Name < out[j].Child.Name })
	s.refs[name] = out
	return out, nil
}

type refBy struct {
	Child *Table
	FK    ForeignKey
}

// refColumns returns the parent columns a foreign key points at, using the
// parent's primary key when the key does not name them.
func refColumns(fk ForeignKey, parent *Table) []string {
	if len(fk.RefColumns) == len(fk.Columns) && len(fk.RefColumns) > 0 && fk.RefColumns[0] != "" {
		return fk.RefColumns
	}
	if parent != nil {
		return parent.PK
	}
	return fk.RefColumns
}
