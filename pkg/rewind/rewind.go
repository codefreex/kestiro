// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package rewind is Kestiro's recovery engine (08 Part B): it records every
// row change made to a database together with who made it, and it can undo
// what one or more agent sessions changed while keeping what people changed
// afterwards.
//
// The package name is internal. Everything a customer reads says
// "recovery", "change history" and "undo window" (gap analysis section 7).
//
// Pieces:
//   - Capture (capture.go): triggers installed by `kestiro recover capture`
//     write before and after images into a kestiro_changes table inside the
//     customer's own database (SQLite or PostgreSQL), with the session id and
//     actor of the writer. On PostgreSQL an event trigger records schema
//     changes and holds them for approval (GAP-078); TRUNCATE is held the
//     same way and its rows are saved before it runs.
//   - Plan (plan.go): the recovery algorithm of 08 B2 steps 1 to 7. The plan
//     is a deterministic document with a digest; applying it writes exactly
//     what it shows.
//   - Apply, verify and undo (apply.go): steps 8 to 11 in one database
//     transaction with a snapshot, invariant checks and an undo.
//   - Learn (learn.go): step 12, a proposed Guard rule.
//   - Money safety (impact.go): Kestiro never moves money; it creates owner
//     tasks with exact amounts.
//   - Store batches (batch.go): resumable, idempotent recovery for store
//     APIs that have no transactions.
package rewind

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Engine names a database engine.
type Engine string

const (
	SQLite   Engine = "sqlite"
	Postgres Engine = "postgres"
	MySQL    Engine = "mysql"
	MariaDB  Engine = "mariadb"
)

// Label is the customer-facing engine name.
func (e Engine) Label() string {
	switch e {
	case SQLite:
		return "SQLite"
	case Postgres:
		return "PostgreSQL"
	case MySQL:
		return "MySQL"
	case MariaDB:
		return "MariaDB"
	}
	return StoreKind(e).Label()
}

// ParseEngine accepts common spellings.
func ParseEngine(s string) (Engine, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sqlite", "sqlite3":
		return SQLite, nil
	case "postgres", "postgresql", "pg":
		return Postgres, nil
	case "mysql", "percona", "aurora-mysql":
		return MySQL, nil
	case "mariadb", "maria":
		return MariaDB, nil
	}
	return "", fmt.Errorf("database type %q is not supported (use postgres, mysql, mariadb or sqlite)", s)
}

// Op is a row operation.
type Op string

const (
	OpInsert Op = "insert"
	OpUpdate Op = "update"
	OpDelete Op = "delete"
)

// Actor says who made a change.
type Actor string

const (
	ActorAgent  Actor = "agent"
	ActorHuman  Actor = "human"
	ActorSystem Actor = "system"
)

// Valid reports whether a is a known actor.
func (a Actor) Valid() bool { return a == ActorAgent || a == ActorHuman || a == ActorSystem }

// Label is the customer-facing word.
func (a Actor) Label() string {
	switch a {
	case ActorAgent:
		return "Agent"
	case ActorHuman:
		return "Person"
	case ActorSystem:
		return "Kestiro"
	}
	return string(a)
}

// Row is one row as a JSON object: column name to value. Numbers are kept
// as json.Number so that values survive a round trip exactly.
type Row map[string]any

// Clone returns a shallow copy.
func (r Row) Clone() Row {
	if r == nil {
		return nil
	}
	out := make(Row, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

// Change is one captured row change (06 `change`).
type Change struct {
	ID          int64     `json:"id"`
	Table       string    `json:"table"`
	Op          Op        `json:"op"`
	Key         Row       `json:"key"`
	Before      Row       `json:"before,omitempty"`
	After       Row       `json:"after,omitempty"`
	TxID        int64     `json:"txid,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	Step        string    `json:"step,omitempty"`
	Actor       Actor     `json:"actor"`
	CommittedAt time.Time `json:"committed_at"`

	saved bool // read from a saved table, not from the change history
}

// Errors.
var (
	ErrNotCaptured      = errors.New("change history is not set up on this database; run kestiro recover capture first")
	ErrNoChanges        = errors.New("no recorded changes for that session")
	ErrPlanChanged      = errors.New("the data changed since the preview; preview the recovery again and approve the new plan")
	ErrApprovalRequired = errors.New("a person must approve this recovery first")
	ErrBlocked          = errors.New("this recovery has conflicts that must be resolved before anything is written")
	ErrRecoveryNotFound = errors.New("no such recovery")
	ErrUndoWindowOver   = errors.New("the undo window for this recovery has ended, so it can no longer be undone")
	ErrChangedSince     = errors.New("rows changed after the recovery was applied, so undoing it would overwrite those changes")
	ErrAlreadyRecovered = errors.New("this session was already recovered; undo that recovery to recover it again")
)

// decodeRow parses a JSON object keeping numbers exact.
func decodeRow(b []byte) (Row, error) {
	if len(bytes.TrimSpace(b)) == 0 || string(bytes.TrimSpace(b)) == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var r Row
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("read row image: %w", err)
	}
	return r, nil
}

// canonical returns stable JSON for v (object keys sorted by encoding/json).
func canonical(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// valueEqual compares two JSON values.
func valueEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if na, ok := a.(json.Number); ok {
		if nb, ok := b.(json.Number); ok {
			return numEqual(na, nb)
		}
	}
	return canonical(a) == canonical(b)
}

// numEqual treats 1, 1.0 and 1e0 as equal while keeping big integers exact.
func numEqual(a, b json.Number) bool {
	if a == b {
		return true
	}
	ia, ea := a.Int64()
	ib, eb := b.Int64()
	if ea == nil && eb == nil {
		return ia == ib
	}
	fa, e1 := a.Float64()
	fb, e2 := b.Float64()
	return e1 == nil && e2 == nil && fa == fb
}

// rowsEqual compares two rows (nil means "row absent").
func rowsEqual(a, b Row) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok || !valueEqual(v, w) {
			return false
		}
	}
	return true
}

// changedFields lists columns whose values differ between a and b.
func changedFields(a, b Row) []string {
	seen := map[string]bool{}
	var out []string
	for k, v := range a {
		seen[k] = true
		if w, ok := b[k]; !ok || !valueEqual(v, w) {
			out = append(out, k)
		}
	}
	for k := range b {
		if !seen[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// keyOf extracts the primary key columns of r.
func keyOf(r Row, pk []string) Row {
	if r == nil {
		return nil
	}
	k := make(Row, len(pk))
	for _, c := range pk {
		k[c] = r[c]
	}
	return k
}

// RowRef is the customer-facing reference of a row: table/key, e.g.
// "orders/1042" or "order_items/1042,3".
func RowRef(table string, pk []string, key Row) string {
	parts := make([]string, len(pk))
	for i, c := range pk {
		parts[i] = displayValue(key[c])
	}
	return displayTable(table) + "/" + strings.Join(parts, ",")
}

// displayTable drops the default "public." schema of PostgreSQL names.
func displayTable(t string) string { return strings.TrimPrefix(t, "public.") }

// TableName is a stored table name the way people write it.
func TableName(t string) string { return displayTable(t) }

// displayValue renders a value for people.
func displayValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "empty"
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	return canonical(v)
}

// quoteValue renders a value for people, quoting text.
func quoteValue(v any) string {
	if s, ok := v.(string); ok {
		return fmt.Sprintf("%q", s)
	}
	return displayValue(v)
}

const timeFormat = "2006-01-02T15:04:05.000000000Z"
