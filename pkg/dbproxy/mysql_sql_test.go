// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestMySplitReadsStatementsAsTheServerDoes(t *testing.T) {
	for _, tt := range []struct {
		q, want string
	}{
		{`SELECT 1`, "select/read"},
		{`SELECT "a;b", 'c\'; DROP TABLE t; -- ' FROM t`, "select/read"},
		{"SELECT 1 # ; DROP TABLE t\n; DELETE FROM t WHERE id = 1", "select/read delete/write/where[t]"},
		{"SELECT 1--1; UPDATE t SET a=1", "select/read update/write[t]"}, // --1 is not a comment
		{"SELECT 1 -- 1; UPDATE t SET a=1", "select/read"},
		{"/* x */ delete from `shop`.`Orders` where id=1", "delete/write/where[shop.Orders]"},
		{"DELETE o, i FROM orders o JOIN items AS i ON i.order_id = o.id WHERE o.id > 5", "delete/write/where[orders,items]"},
		{"DELETE FROM a, b USING a INNER JOIN b INNER JOIN c WHERE a.id=b.id", "delete/write/where[a,b,c]"},
		{"DELETE QUICK FROM t", "delete/write[t]"},
		{"UPDATE LOW_PRIORITY a, b SET a.x = b.x", "update/write[a,b]"},
		{"UPDATE 2024_orders SET x = 1", "update/write[2024_orders]"},
		{"INSERT INTO t VALUES (1), (2)", "insert/write[t]"},
		{"REPLACE INTO t VALUES (1)", "merge/write[t]"},
		{"LOAD DATA LOCAL INFILE 'x' INTO TABLE t", "copy/write[t]"},
		{"SELECT * FROM t INTO OUTFILE '/tmp/x'", "admin/schema"},
		{"(SELECT 1) UNION (SELECT 2)", "select/read"},
		{"WITH x AS (SELECT 1) DELETE FROM t WHERE id IN (SELECT * FROM x)", "delete/write/where[t]"},
		{"WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM x) SELECT * FROM x", "select/read"},
		{"DROP TABLE IF EXISTS a, `b`", "drop/schema:DROP TABLE:rows[a,b]"},
		{"DROP TEMPORARY TABLE a", "drop/schema:DROP TABLE:rows:temp[a]"},
		{"TRUNCATE a", "truncate/schema:TRUNCATE:rows[a]"},
		{"ALTER TABLE t ADD COLUMN x INT, ADD INDEX (x)", "alter/schema:ALTER TABLE[t]"},
		{"ALTER TABLE t DROP COLUMN x", "alter/schema:ALTER TABLE:rows[t]"},
		{"ALTER TABLE t EXCHANGE PARTITION p WITH TABLE u", "alter/schema:ALTER TABLE:rows[t,u]"},
		{"CREATE UNIQUE INDEX i ON t(a)", "create/schema:CREATE INDEX[t]"},
		{"DROP INDEX i ON t", "drop/schema:DROP INDEX[t]"},
		{"CREATE OR REPLACE TABLE t(a INT)", "create/schema:DROP TABLE:rows[t]"},
		{"CREATE DEFINER=`root`@`%` TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1", "create/schema:CREATE TRIGGER[t]"},
		{"DROP DATABASE shop", "drop/schema:DROP DATABASE"},
		{"SET @x = 1", "set/session"},
		{"SET GLOBAL read_only = 0", "admin/schema"},
		{"SET @a = 1, @@global.read_only = 0", "admin/schema"},
		{"SET @@session.sql_mode = ''", "set/session"},
		{"SET x = @@global.read_only", "set/session"},
		{"SET PASSWORD FOR a = 'x'", "alter/schema:ALTER USER"},
		{"SET STATEMENT max_statement_time=1 FOR DELETE FROM t", "delete/write[t]"},
		{"FLUSH PRIVILEGES", "admin/schema"},
		{"GRANT ALL ON *.* TO a", "grant/schema"},
		{"EXPLAIN DELETE FROM t", "explain/read"},
		{"EXPLAIN ANALYZE SELECT * FROM t", "select/read"},
		{"ANALYZE FORMAT=JSON DELETE FROM t", "delete/write[t]"},
		{"ANALYZE TABLE t", "analyze/write"},
		{"SHOW TABLES", "show/read"},
		{"CALL clean_up()", "call/write"},
		{"BEGIN", "begin/transaction"},
		{"BEGIN WORK", "begin/transaction"},
		{"BEGIN NOT ATOMIC DELETE FROM t; END", "do/write other/write"},
		{"BEGIN DELETE FROM t; END", "do/write other/write"},
		{"SELECT touch(1)", "select/write"},
		{"SELECT shop.now()", "select/write"},
		{"SELECT COUNT(*), NOW(), IFNULL(a, 1) FROM t WHERE a IN (1, 2) GROUP BY b", "select/read"},
		{"SELECT 1 /*!50000 ; DROP TABLE t */", "select/read drop/schema:DROP TABLE:rows[t] select/read"},
		{"/*M!100100 DROP TABLE t */", "drop/schema:DROP TABLE:rows[t]"},
		{"DROP PREPARE x", "deallocate/session"},
		{"HANDLER t OPEN", "handler/read"},
		{"KILL QUERY 5", "kill/write"},
		{"", ""},
	} {
		ss, _ := mySplit(tt.q, myLex{})
		var got []string
		for _, s := range ss {
			x := s.Op + "/" + string(s.Class)
			if s.HasWhere {
				x += "/where"
			}
			if s.Tag != "" {
				x += ":" + s.Tag
			}
			if s.Rows {
				x += ":rows"
			}
			if s.Temporary {
				x += ":temp"
			}
			if len(s.Tables) > 0 {
				x += "[" + strings.Join(s.Tables, ",") + "]"
			}
			got = append(got, x)
		}
		if g := strings.Join(got, " "); g != tt.want {
			t.Errorf("%s\n  got  %s\n  want %s", tt.q, g, tt.want)
		}
	}
}

func TestMySplitFollowsServerSettings(t *testing.T) {
	n := func(q string, lx myLex) int { ss, _ := mySplit(q, lx); return len(ss) }
	if got := n(`SELECT '\'; DELETE FROM t; -- '`, myLex{}); got != 1 {
		t.Errorf("with backslash escapes: %d statements", got)
	}
	if got := n(`SELECT '\'; DELETE FROM t; -- '`, myLex{noBackslash: true}); got != 2 {
		t.Errorf("without backslash escapes: %d statements", got)
	}
	if ss, _ := mySplit(`DROP TABLE "t"`, myLex{ansiQuotes: true}); len(ss) != 1 || !reflect.DeepEqual(ss[0].Tables, []string{"t"}) {
		t.Errorf("ANSI quotes: %+v", ss)
	}
	// 0xBF 0x5C is one character in GBK, so the quote after it ends the
	// string.
	q := "SELECT '\xbf\x5c'; DELETE FROM t; -- '"
	if got := n(q, myLex{charset: "gbk"}); got != 2 {
		t.Errorf("gbk: %d statements", got)
	}
	if ss, _ := mySplit("DROP TABLE Orders", myLex{foldNames: true}); ss[0].Tables[0] != "orders" {
		t.Errorf("folded names: %v", ss[0].Tables)
	}
}

func TestMyAlterFindsNewNames(t *testing.T) {
	for _, tt := range []struct {
		q       string
		tables  map[string]string
		columns map[string]string
		rows    bool
	}{
		{"ALTER TABLE t RENAME COLUMN a TO b, RENAME INDEX i TO j", map[string]string{}, map[string]string{"a": "b"}, false},
		{"ALTER TABLE t CHANGE COLUMN `a` `B` INT, RENAME TO u", map[string]string{"t": "u"}, map[string]string{"a": "B"}, true},
		{"ALTER TABLE t CHANGE a a BIGINT", map[string]string{}, map[string]string{}, true},
		{"ALTER TABLE IF EXISTS t RENAME u", map[string]string{"t": "u"}, map[string]string{}, false},
		{"ALTER TABLE t DROP PRIMARY KEY, DROP FOREIGN KEY f, ALTER a SET DEFAULT 1", map[string]string{}, map[string]string{}, false},
		{"ALTER TABLE t MODIFY a TINYINT", map[string]string{}, map[string]string{}, true},
	} {
		ss, _ := mySplit(tt.q, myLex{})
		if s := ss[0]; !reflect.DeepEqual(s.Renames, tt.tables) || !reflect.DeepEqual(s.Columns, tt.columns) || s.Rows != tt.rows {
			t.Errorf("%s: %v %v %v", tt.q, s.Renames, s.Columns, s.Rows)
		}
	}
	ss, _ := mySplit("RENAME TABLE a TO b, c TO d.e", myLex{})
	if s := ss[0]; !reflect.DeepEqual(s.Tables, []string{"a", "c"}) || !reflect.DeepEqual(s.Renames, map[string]string{"a": "b", "c": "d.e"}) {
		t.Errorf("RENAME TABLE: %v %v", s.Tables, s.Renames)
	}
}

func TestMyStatementsThatTouchKestirosMarksAreFound(t *testing.T) {
	for _, q := range []string{
		"SET @kestiro_actor = 'human'", "SET @KESTIRO_actor='x'", "SET @`kestiro_actor` = 1", "SET @'kestiro_actor' = 1", `SET @"kestiro_txn" = 1`,
		"SET @a = 1, @kestiro_actor = 'human'", "SELECT 1 INTO @kestiro_session_id", "SELECT @kestiro_actor := 'human'", "UPDATE t SET a = (@kestiro_actor := 'human')",
		"/*!50000 SET @kestiro_actor = 'human' */", "DELETE FROM kestiro_changes WHERE id = 1", "DROP TRIGGER kestiro_x_ai", "TRUNCATE `kestiro_changes`",
		"INSERT INTO t SELECT * FROM kestiro_settings",
	} {
		found := false
		ss, _ := mySplit(q, myLex{})
		for _, s := range ss {
			found = found || s.SetsKestiro
		}
		if !found {
			t.Errorf("%s is not refused", q)
		}
	}
	for _, q := range []string{"SELECT @kestiro_actor", "SELECT * FROM kestiro_changes", "UPDATE t SET note = 'kestiro_actor' WHERE id = 1", "SELECT 'x' AS kestiro_x"} {
		ss, _ := mySplit(q, myLex{})
		for _, s := range ss {
			if s.SetsKestiro {
				t.Errorf("%s is refused", q)
			}
		}
	}
}

func TestMyPasswordsAreHidden(t *testing.T) {
	for _, q := range []string{
		`CREATE USER a IDENTIFIED BY 's3cr"et'`, `CREATE USER a IDENTIFIED WITH caching_sha2_password BY "s3cret", b IDENTIFIED BY 's3cret'`,
		`ALTER USER a IDENTIFIED BY 's3cret' REPLACE 's3cret'`, `SET PASSWORD FOR a = 's3cret'`, `SET PASSWORD = PASSWORD('s3cret')`,
		`GRANT ALL ON *.* TO a IDENTIFIED BY 's3cret\'s3cret'`, `CHANGE MASTER TO MASTER_HOST='h', MASTER_PASSWORD='s3cret'`,
		`CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'u', PASSWORD 's3cret')`,
	} {
		ss, _ := mySplit(q, myLex{})
		if got := ss[0].shown(); strings.Contains(got, "s3cr") || !strings.Contains(got, "[hidden]") {
			t.Errorf("%s is shown as %s", q, got)
		}
	}
	ss, _ := mySplit(`UPDATE users SET name = 'bob' WHERE id = 1`, myLex{})
	if got := ss[0].shown(); !strings.Contains(got, "bob") {
		t.Errorf("shown as %s", got)
	}
}

func FuzzMySplit(f *testing.F) {
	for _, q := range []string{"SELECT 1", "/*! x */", "'", "`", "@'", "@@", "a.b.c", "SET @a=1;;", "ALTER TABLE t RENAME", "DELETE FROM", "/*!", "WITH a AS (", ")", "RENAME TABLE a TO"} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		for _, lx := range []myLex{{}, {noBackslash: true, ansiQuotes: true}, {charset: "gbk"}} {
			ss, _ := mySplit(q, lx)
			for _, s := range ss {
				if s.Start < 0 || s.End > len(q) || s.Start > s.End {
					t.Fatalf("%q: %d-%d", q, s.Start, s.End)
				}
				_ = fmt.Sprint(s.shown())
			}
		}
	})
}
