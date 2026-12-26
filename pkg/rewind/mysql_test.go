// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"strings"
	"testing"
)

// allRowsText renders every row as Kestiro records it.
func (x *h) rowsOf(table string) string {
	x.t.Helper()
	tbl, err := x.tg.d.describe(x.ctx, x.tg.DB, table)
	if err != nil {
		x.t.Fatal(err)
	}
	rows, err := x.tg.d.allRows(x.ctx, x.tg.DB, tbl)
	if err != nil {
		x.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, canonical(r))
	}
	return strings.Join(out, "\n")
}

const myTypes = `CREATE TABLE kinds(
	id BIGINT UNSIGNED PRIMARY KEY, tiny TINYINT(1), big BIGINT, ubig BIGINT UNSIGNED, dec1 DECIMAL(30,10), f FLOAT, d DOUBLE, b BIT(12), y YEAR,
	da DATE, ti TIME(3), dt DATETIME(6), dt0 DATETIME, ts TIMESTAMP(3) NULL, ts0 TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
	c CHAR(10), v VARCHAR(100) CHARACTER SET latin1, tx MEDIUMTEXT, e ENUM('a','b c'), s SET('x','y','z'), j JSON,
	bi BINARY(4), vb VARBINARY(20), bl LONGBLOB, g POINT,
	total DECIMAL(31,2) GENERATED ALWAYS AS (dec1 * 2) STORED, up VARCHAR(120) GENERATED ALWAYS AS (UPPER(c)) VIRTUAL)`

// REC-001: every column type of MySQL and MariaDB survives damage and undo
// exactly, whatever time zone, sql_mode and character set the writer uses.
func TestREQ_REC001_MySQLTypesSurvive(t *testing.T) {
	x := newMySQL(t, "shop")
	x.exec(myTypes)
	x.exec(`INSERT INTO kinds(id, tiny, big, ubig, dec1, f, d, b, y, da, ti, dt, dt0, ts, ts0, c, v, tx, e, s, j, bi, vb, bl, g) VALUES
		(18446744073709551615, 1, -9223372036854775808, 18446744073709551615, 12345678901234567890.0123456789, 0.1, 0.1, b'101', 2026, '2026-02-28', '-12:34:56.789',
		 '2026-03-01 10:00:00.123456', '2026-03-01 10:00:00', '2026-10-25 01:30:00.250', '2026-10-25 01:30:00', 'abc', 'caf\u00e9', 'kst:blob:41 \\ "x" \n', 'b c', 'x,z',
		 '{"a": [1, 2.50, null], "b": "\\u00e9"}', X'00FF0010', X'DEAD', X'00010203FF', ST_GeomFromText('POINT(1 2)')),
		(2, 0, 0, 0, 0, 1e-30, -1.7976931348623157e308, 0, 1901, '0000-00-00', '00:00:00', '1000-01-01 00:00:00', '0000-00-00 00:00:00', NULL, NULL, '', '', '', 'a', '', 'null', X'', X'', X'', NULL),
		(3, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)`)
	x.capture(nil)
	raw := func() string {
		return x.text(`SELECT GROUP_CONCAT(CONCAT_WS('|', HEX(id), big, ubig, dec1, f+0e0, d, HEX(b), da, ti, dt, dt0, UNIX_TIMESTAMP(ts), UNIX_TIMESTAMP(ts0), HEX(c), HEX(v), HEX(tx), e, s, j, HEX(bi), HEX(vb), HEX(bl), HEX(g), total, up) ORDER BY id SEPARATOR '\n') FROM kinds`)
	}
	x.exec(`SET GLOBAL group_concat_max_len = 1000000`)
	before, rows := raw(), x.rowsOf("kinds")
	// The agent's connection has its own settings.
	x.agent("ses_1",
		st(`SET time_zone = '-07:00', sql_mode = 'ANSI_QUOTES'`),
		st(`SET NAMES latin1`),
		st(`UPDATE kinds SET big = 1, ubig = 2, dec1 = 3, f = 4, d = 5, b = 6, da = '2020-01-01', ti = '01:00', dt = '2020-01-01', ts = '2026-10-25 01:30:00', c = 'ABC', v = 'x', tx = 'y', j = '[]', bi = 'z', vb = 'z', bl = 'z', g = NULL WHERE id > 2`),
		st(`DELETE FROM kinds WHERE id = 2`),
		st(`SET time_zone = '+00:00', sql_mode = '`+mysqlMode+`'`), st(`SET NAMES utf8mb4`))
	p, rec := x.apply([]string{"ses_1"}, nil)
	for _, s := range p.Steps {
		if strings.Join(s.Flags, " ") != "money" { // it has a column named total
			t.Errorf("%s has flags %v", s.Ref, s.Flags)
		}
	}
	x.same("the recorded values", x.rowsOf("kinds"), rows)
	x.same("the stored values", raw(), before)
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM kinds`); n != 2 {
		t.Fatalf("rows after undo = %d", n)
	}
	// A change of case only is a change.
	x.exec(`UPDATE kinds SET c = 'aBc' WHERE id = 3`)
	x.agent("ses_2", st(`UPDATE kinds SET c = 'ABC' WHERE id = 3`))
	x.apply([]string{"ses_2"}, nil)
	if s := x.text(`SELECT c FROM kinds WHERE id = 3`); s != "aBc" {
		t.Fatalf("c = %q", s)
	}
}

// REC-001: rows the server removes or changes with their parent are
// recorded, although their own triggers do not fire.
func TestREQ_REC001_MySQLCascadesRecorded(t *testing.T) {
	x := newMySQL(t, "shop")
	for _, s := range []string{
		`CREATE TABLE a(id INTEGER PRIMARY KEY, n VARCHAR(20))`,
		`CREATE TABLE b(id INTEGER PRIMARY KEY, a_id INTEGER, CONSTRAINT b_a FOREIGN KEY (a_id) REFERENCES a(id) ON DELETE CASCADE ON UPDATE CASCADE)`,
		`CREATE TABLE c(id INTEGER PRIMARY KEY, b_id INTEGER, note VARCHAR(20), CONSTRAINT c_b FOREIGN KEY (b_id) REFERENCES b(id) ON DELETE CASCADE)`,
		`CREATE TABLE d(id INTEGER PRIMARY KEY, a_id INTEGER, CONSTRAINT d_a FOREIGN KEY (a_id) REFERENCES a(id) ON DELETE SET NULL ON UPDATE SET NULL)`,
		`CREATE TABLE tree(id INTEGER PRIMARY KEY, up INTEGER, CONSTRAINT tree_up FOREIGN KEY (up) REFERENCES tree(id) ON DELETE CASCADE)`,
		`INSERT INTO a VALUES (1, 'one'), (2, 'two'), (3, 'three')`,
		`INSERT INTO b VALUES (10, 1), (11, 1), (20, 2), (30, 3)`,
		`INSERT INTO c VALUES (100, 10, 'x'), (101, 10, 'y'), (110, 11, 'z'), (200, 20, 'q')`,
		`INSERT INTO d VALUES (1, 1), (2, 2), (3, 3)`,
		`INSERT INTO tree VALUES (1, NULL), (2, 1), (3, 2), (4, 3), (5, NULL)`,
	} {
		x.exec(s)
	}
	x.capture(nil)
	all := func() string {
		var out []string
		for _, tb := range []string{"a", "b", "c", "d", "tree"} {
			out = append(out, x.dump(tb))
		}
		return strings.Join(out, "\n")
	}
	before := all()
	x.agent("ses_1", st(`DELETE FROM a WHERE id = 1`), st(`UPDATE a SET id = 9 WHERE id = 3`), st(`DELETE FROM tree WHERE id = 1`))
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE op = 'delete'`); n != 1+2+3+4 {
		t.Fatalf("deletes recorded = %d, want 10", n)
	}
	damaged := all()
	x.exec(`UPDATE c SET note = 'person' WHERE id = 200`)
	_, rec := x.apply([]string{"ses_1"}, nil)
	x.same("the data", strings.Replace(all(), "note=person", "note=q", 1), before)
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	x.same("the data after undo", strings.Replace(all(), "note=person", "note=q", 1), damaged)
}
