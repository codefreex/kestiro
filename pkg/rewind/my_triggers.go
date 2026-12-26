// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The triggers that record changes on MySQL and MariaDB.

func (d *mysqlDialect) fill(s string) string { return strings.ReplaceAll(s, "{U}", myString(d.user)) }

// record is the INSERT a trigger runs.
func (d *mysqlDialect) record(table, op, pk, before, after, rest string) string {
	return d.fill(`INSERT INTO kestiro_changes(table_name, op, pk, before_image, after_image, txid, session_id, actor, committed_at, conn) SELECT ` +
		myString(table) + `, '` + op + `', ` + pk + `, ` + before + `, ` + after + `, CAST(@kestiro_txn AS UNSIGNED), NULLIF(@kestiro_session_id, ''),
		CASE WHEN @kestiro_actor = 'system' AND ` + mysqlMine + ` THEN 'system' WHEN @kestiro_actor = 'human' THEN 'human'
			WHEN COALESCE(@kestiro_actor, '') <> '' OR COALESCE(@kestiro_session_id, '') <> '' THEN 'agent' ELSE 'human' END,
		UTC_TIMESTAMP(6), CONNECTION_ID() ` + rest)
}

// myAwake is false while Kestiro itself fills a table.
const myAwake = `(COALESCE(@kestiro_saving, 0) <> 1 OR NOT ` + mysqlMine + `)`

// careful runs body, and only notes that recording stopped when the body
// does not fit the table any more. A column that is removed or renamed
// without Kestiro knowing must never make the customer's own writes fail.
func careful(table, body string) string {
	return "BEGIN DECLARE EXIT HANDLER FOR 1054 INSERT INTO kestiro_settings(`key`, value) VALUES (" + myString("stale:"+table) +
		", DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%d %H:%i:%s')) ON DUPLICATE KEY UPDATE value = value; " + body + "; END"
}

type myTrigger struct{ suffix, when, body string }

func (d *mysqlDialect) installTable(ctx context.Context, q queryer, t *Table) error {
	return d.installOn(ctx, q, t, t.Name, "")
}

// installOn records changes to the table on as changes to t. tag keeps
// trigger names apart while two versions of a table exist.
func (d *mysqlDialect) installOn(ctx context.Context, q queryer, t *Table, on, tag string) error {
	if err := d.info(ctx, q); err != nil {
		return err
	}
	all := myAll(t)
	oldRow, newRow := myRowJSON(t, all, "OLD", nil), myRowJSON(t, all, "NEW", nil)
	oldKey, newKey := myRowJSON(t, t.PK, "OLD", nil), myRowJSON(t, t.PK, "NEW", nil)
	var same []string
	for _, c := range t.Columns {
		a, b := "OLD."+myQuote(c.Name), "NEW."+myQuote(c.Name)
		switch myBase(c.Type) {
		case "char", "varchar", "tinytext", "text", "mediumtext", "longtext", "enum", "set", "json":
			// A change of case or accent only is a change too.
			a, b = "CAST(CAST("+a+" AS CHAR) AS BINARY)", "CAST(CAST("+b+" AS CHAR) AS BINARY)"
		}
		same = append(same, a+" <=> "+b)
	}
	return d.createTriggers(ctx, q, on, t.Name, tag, []myTrigger{
		{"ai", "AFTER INSERT", careful(t.Name, d.record(t.Name, "insert", newKey, "NULL", newRow, "FROM DUAL WHERE "+myAwake))},
		{"au", "AFTER UPDATE", careful(t.Name, d.record(t.Name, "update", oldKey, oldRow, newRow, "FROM DUAL WHERE "+myAwake+" AND NOT ("+strings.Join(same, " AND ")+")"))},
		{"ad", "AFTER DELETE", careful(t.Name, d.record(t.Name, "delete", oldKey, oldRow, "NULL", "FROM DUAL WHERE "+myAwake))},
	}, []string{"ai", "au", "ad"})
}

// createTriggers replaces the triggers with the given suffixes on the table
// on, which is called as or will be. The name holds a fingerprint of the
// body, so nothing happens when none changed.
func (d *mysqlDialect) createTriggers(ctx context.Context, q queryer, on, as, tag string, list []myTrigger, suffixes []string) error {
	rows, err := q.QueryContext(ctx, `SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ? AND TRIGGER_NAME LIKE 'kestiro\_%'`, on)
	if err != nil {
		return fmt.Errorf("read triggers of %s: %w", on, err)
	}
	names, err := myStrings(rows)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, n := range names {
		for _, s := range suffixes {
			if strings.HasSuffix(n, "_"+s) {
				have[n] = true
			}
		}
	}
	base := sanitizeName(as)
	if len(base) > 28 {
		base = base[:28]
	}
	if tag != "" {
		tag = "_" + tag
	}
	type made struct{ name, stmt string }
	var create []made
	for _, x := range list {
		x.body = d.fill(x.body)
		h := sha256.Sum256([]byte(as + "\x00\x00" + x.body))
		name := "kestiro_" + base + "_" + hex.EncodeToString(h[:6])
		found := ""
		for n := range have { // with or without a tag
			if strings.HasPrefix(n, name+"_") && strings.HasSuffix(n, "_"+x.suffix) {
				found = n
			}
		}
		if found != "" {
			delete(have, found)
			continue
		}
		name += tag + "_" + x.suffix
		create = append(create, made{name, "CREATE TRIGGER " + myQuote(name) + " " + x.when + " ON " + myQuote(on) + " FOR EACH ROW " + x.body})
	}
	for n := range have {
		if _, err := q.ExecContext(ctx, "DROP TRIGGER IF EXISTS "+myQuote(n)); err != nil {
			return fmt.Errorf("stop recording %s: %w", on, err)
		}
	}
	for _, c := range create {
		_, err := q.ExecContext(ctx, c.stmt)
		if myErr(err, 1359) {
			// The copy that a recovery keeps of a table, or a table that was
			// renamed, still has the trigger of that name.
			if _, err = q.ExecContext(ctx, "DROP TRIGGER IF EXISTS "+myQuote(c.name)); err == nil {
				_, err = q.ExecContext(ctx, c.stmt)
			}
		}
		if err != nil {
			if myErr(err, 1419) {
				return fmt.Errorf("record changes to %s: this login may not create triggers while the binary log is on. Ask the administrator to run SET GLOBAL log_bin_trust_function_creators = 1, or run capture once with an administrator login", on)
			}
			return fmt.Errorf("record changes to %s: %w", on, err)
		}
	}
	return nil
}

// movedTo finds a table that was renamed: its triggers went with it and
// still record under the old name.
func (d *mysqlDialect) movedTo(ctx context.Context, q queryer, name string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME LIKE 'kestiro\_%\_ai'
		AND EVENT_OBJECT_TABLE <> ? AND EVENT_OBJECT_TABLE NOT LIKE 'kestiro\_%' AND INSTR(ACTION_STATEMENT, ?) > 0`, name, "SELECT "+myString(name)+", 'insert',")
	if err != nil {
		return "", fmt.Errorf("look for %s under another name: %w", name, err)
	}
	list, err := myStrings(rows)
	if err != nil || len(list) != 1 {
		return "", err
	}
	return list[0], nil
}

// myLink is a foreign key that changes the child when the parent changes.
type myLink struct {
	child            *Table
	fk               ForeignKey
	onDelete, onEdit string
}

// installLinks records rows that go with their parent. The server deletes
// and changes them without firing their triggers.
func (d *mysqlDialect) installLinks(ctx context.Context, q queryer, tables []string) error {
	links := map[string][]myLink{}
	desc := map[string]*Table{}
	for _, n := range tables {
		t, err := d.describe(ctx, q, n)
		if errors.Is(err, errNoTable) {
			continue
		}
		if err != nil {
			return err
		}
		desc[n] = t
	}
	rows, err := q.QueryContext(ctx, `SELECT r.TABLE_NAME, r.CONSTRAINT_NAME, r.REFERENCED_TABLE_NAME, r.DELETE_RULE, r.UPDATE_RULE, k.COLUMN_NAME, k.REFERENCED_COLUMN_NAME
		FROM information_schema.REFERENTIAL_CONSTRAINTS r JOIN information_schema.KEY_COLUMN_USAGE k
		ON k.CONSTRAINT_SCHEMA = r.CONSTRAINT_SCHEMA AND k.CONSTRAINT_NAME = r.CONSTRAINT_NAME AND k.TABLE_NAME = r.TABLE_NAME
		WHERE r.CONSTRAINT_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_SCHEMA = DATABASE() ORDER BY r.TABLE_NAME, r.CONSTRAINT_NAME, k.ORDINAL_POSITION`)
	if err != nil {
		return fmt.Errorf("read foreign keys: %w", err)
	}
	last := ""
	for rows.Next() {
		var tb, cn, ref, del, upd, col, rc string
		if err := rows.Scan(&tb, &cn, &ref, &del, &upd, &col, &rc); err != nil {
			rows.Close()
			return err
		}
		child := desc[tb]
		if child == nil || len(child.PK) == 0 {
			continue
		}
		if k := tb + "\x00" + cn; k != last {
			links[ref] = append(links[ref], myLink{child: child, fk: ForeignKey{RefTable: ref}, onDelete: strings.ToUpper(del), onEdit: strings.ToUpper(upd)})
			last = k
		}
		l := &links[ref][len(links[ref])-1]
		l.fk.Columns, l.fk.RefColumns = append(l.fk.Columns, col), append(l.fk.RefColumns, rc)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	block := func(name string, list []string) string {
		return careful(name, "IF "+myAwake+" THEN "+strings.Join(list, "; ")+"; END IF")
	}
	for _, name := range tables {
		if desc[name] == nil {
			continue
		}
		var list []myTrigger
		if del := d.linkedDeletes(links, name); len(del) > 0 {
			list = append(list, myTrigger{"bd", "BEFORE DELETE", block(name, del)})
		}
		if upd := d.linkedEdits(links, name); len(upd) > 0 {
			list = append(list, myTrigger{"bu", "BEFORE UPDATE", block(name, upd)})
		}
		if err := d.createTriggers(ctx, q, name, name, "", list, []string{"bd", "bu"}); err != nil {
			return err
		}
	}
	return nil
}

func nulls(cols []string) map[string]string {
	m := map[string]string{}
	for _, c := range cols {
		m[c] = "NULL"
	}
	return m
}

// linkedDeletes builds one INSERT per path of cascading keys below table.
// The server follows at most 15 levels.
func (d *mysqlDialect) linkedDeletes(links map[string][]myLink, table string) []string {
	var out []string
	// from holds the joined tables so far, where the conditions on them.
	var walk func(parent, alias string, from, where []string)
	walk = func(parent, alias string, from, where []string) {
		for _, l := range links[parent] {
			if l.onDelete != "CASCADE" && l.onDelete != "SET NULL" || len(from) >= 15 || len(out) >= 60 {
				continue
			}
			a := "c" + strconv.Itoa(len(from)+1)
			f := append(from[:len(from):len(from)], myQuote(l.child.Name)+" AS "+a)
			w := where[:len(where):len(where)]
			for i, c := range l.fk.Columns {
				w = append(w, a+"."+myQuote(c)+" = "+alias+"."+myQuote(l.fk.RefColumns[i]))
			}
			rest := "FROM " + strings.Join(f, " JOIN ") + " WHERE " + strings.Join(w, " AND ")
			row, key := myRowJSON(l.child, myAll(l.child), a, nil), myRowJSON(l.child, l.child.PK, a, nil)
			if l.onDelete == "SET NULL" {
				out = append(out, d.record(l.child.Name, "update", key, row, myRowJSON(l.child, myAll(l.child), a, nulls(l.fk.Columns)), rest))
				continue
			}
			walk(l.child.Name, a, f, w) // rows below come first
			out = append(out, d.record(l.child.Name, "delete", key, row, "NULL", rest))
		}
	}
	walk(table, "OLD", nil, nil)
	return out
}

// linkedEdits records children whose key follows the parent's.
func (d *mysqlDialect) linkedEdits(links map[string][]myLink, table string) []string {
	var out []string
	for _, l := range links[table] {
		if l.onEdit != "CASCADE" && l.onEdit != "SET NULL" {
			continue
		}
		over := nulls(l.fk.Columns)
		var on, same []string
		for i, c := range l.fk.Columns {
			rc := l.fk.RefColumns[i]
			on = append(on, "c."+myQuote(c)+" = OLD."+myQuote(rc))
			same = append(same, "OLD."+myQuote(rc)+" <=> NEW."+myQuote(rc))
			if l.onEdit == "CASCADE" {
				over[c] = myValue(l.child.typeOf(c), "NEW."+myQuote(rc))
			}
		}
		out = append(out, d.record(l.child.Name, "update", myRowJSON(l.child, l.child.PK, "c", nil), myRowJSON(l.child, myAll(l.child), "c", nil),
			myRowJSON(l.child, myAll(l.child), "c", over), "FROM "+myQuote(l.child.Name)+" AS c WHERE "+strings.Join(on, " AND ")+" AND NOT ("+strings.Join(same, " AND ")+")"))
	}
	return out
}
