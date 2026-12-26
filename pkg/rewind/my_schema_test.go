// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

var myShopDDL = []string{
	`CREATE TABLE suppliers(id INTEGER PRIMARY KEY, name VARCHAR(50) NOT NULL)`,
	`CREATE TABLE audit(id INTEGER AUTO_INCREMENT PRIMARY KEY, what VARCHAR(20))`,
	"CREATE TABLE `Items`(" + `
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		supplier_id INTEGER,
		sku VARCHAR(20) NOT NULL COMMENT 'stock code',
		price DECIMAL(10,2) NOT NULL DEFAULT 1.50,
		qty INTEGER NOT NULL DEFAULT 0,
		total DECIMAL(20,2) GENERATED ALWAYS AS (price * qty) STORED,
		up VARCHAR(20) GENERATED ALWAYS AS (UPPER(sku)) VIRTUAL,
		meta JSON,
		state ENUM('ok','bad') DEFAULT 'ok',
		` + "`Weird Name`" + ` TEXT,
		raw_bytes VARBINARY(20),
		updated_at TIMESTAMP(6) NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
		UNIQUE KEY items_sku (sku), KEY items_supplier (supplier_id, qty DESC), KEY items_weird (` + "`Weird Name`" + `(10)),
		CONSTRAINT items_supplier_fk FOREIGN KEY (supplier_id) REFERENCES suppliers(id) ON DELETE CASCADE,
		CONSTRAINT price_ok CHECK (price >= 0)) COMMENT='what we sell; it''s all here'`,
	`CREATE TRIGGER items_log AFTER UPDATE ON ` + "`Items`" + ` FOR EACH ROW INSERT INTO audit(what) VALUES ('update')`,
	`CREATE TABLE sales(id INTEGER PRIMARY KEY, item_id BIGINT, amount INTEGER, CONSTRAINT sales_item FOREIGN KEY (item_id) REFERENCES ` + "`Items`" + `(id))`,
	`INSERT INTO suppliers VALUES (1,'S1'),(2,'S2'),(3,'S3'),(4,'S4'),(5,'S5')`,
	"INSERT INTO `Items`(supplier_id, sku, price, qty, meta, `Weird Name`, raw_bytes)" + `
		WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 40)
		SELECT (i % 5) + 1, CONCAT('sku-', i), i + 0.25, i, JSON_OBJECT('n', i), CONCAT('w', i), CHAR(0, i) FROM s`,
	`INSERT INTO sales WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 20) SELECT i, i, i * 10 FROM s`,
}

func newMyShop(t *testing.T) *h {
	x := newMySQL(t, "shop")
	for _, s := range myShopDDL {
		if _, err := x.tg.DB.ExecContext(x.ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	x.capture(nil)
	return x
}

func (x *h) myState(tables ...string) string {
	x.t.Helper()
	var out []string
	for _, tb := range tables {
		d, err := x.tg.d.(*mysqlDialect).tableDef(x.ctx, x.tg.DB, tb)
		if err != nil {
			x.t.Fatal(err)
		}
		if d == nil {
			out = append(out, tb+" does not exist")
			continue
		}
		d.Sequences = nil // numbers go on, they never go back
		b, _ := json.MarshalIndent(d, "", " ")
		out = append(out, string(b), x.rowsOf(tb))
	}
	return strings.Join(out, "\n")
}

// alter does what the Guard database proxy does with an approved statement.
func (x *h) alter(c SchemaChange) {
	x.t.Helper()
	p, err := x.tg.BeforeSchemaChange(x.ctx, c)
	if err != nil {
		x.t.Fatalf("%s: %v", c.Statement, err)
	}
	_, err = x.tg.DB.ExecContext(x.ctx, c.Statement)
	if derr := p.Done(x.ctx, err); derr != nil {
		x.t.Fatalf("%s: %v", c.Statement, derr)
	}
	if err != nil {
		x.t.Fatalf("%s: %v", c.Statement, err)
	}
}

func (x *h) myUndoAll(session, want string, tables ...string) {
	x.t.Helper()
	damaged := x.myState(tables...)
	_, rec := x.apply([]string{session}, nil)
	x.same("the recovered state", x.myState(tables...), want)
	if len(rec.Notes) > 0 {
		x.t.Fatalf("notes: %v", rec.Notes)
	}
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		x.t.Fatalf("undo: %v", err)
	}
	x.same("the state after undoing the recovery", x.myState(tables...), damaged)
	_, rec = x.apply([]string{session}, nil)
	x.same("the state after recovering again", x.myState(tables...), want)
	if v, err := x.tg.VerifyRecovery(x.ctx, rec.ID); err != nil || !v.OK {
		x.t.Fatalf("verify: %+v %v", v, err)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND (TABLE_NAME LIKE 'kestiro\_new%' OR TABLE_NAME LIKE 'kestiro\_old%')`); n != 0 {
		x.t.Fatalf("%d working tables left behind", n)
	}
}

// GAP-078: a table an agent dropped comes back with its keys, checks,
// computed columns, triggers, comments and rows, and the undo of that is
// exact too.
func TestREQ_GAP078_MySQLDroppedTableComesBack(t *testing.T) {
	x := newMyShop(t)
	all := []string{"suppliers", "Items", "sales"}
	before := x.myState(all...)
	x.agent("ses_1", st("UPDATE `Items` SET price = 0 WHERE id <= 10"), st("DELETE FROM sales WHERE id = 5"))
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE sales DROP FOREIGN KEY sales_item", SessionID: "ses_1", Tables: []string{"sales"}, ApprovalCode: "apr_1"})
	x.alter(SchemaChange{Tag: "DROP TABLE", Statement: "DROP TABLE `Items`", SessionID: "ses_1", Tables: []string{"Items"}, Rows: true, ApprovalCode: "apr_1"})
	x.myUndoAll("ses_1", before, all...)
	if n := x.scalar(`SELECT COUNT(*) FROM audit`); n != 0 {
		t.Fatalf("audit rows = %d: what the customer's trigger did for the agent, or during the recovery, stayed", n)
	}
	// Changes to the table that came back are recorded again.
	x.agent("ses_2", st("DELETE FROM `Items` WHERE id = 30"))
	x.apply([]string{"ses_2"}, nil)
	x.same("the state", x.myState(all...), before)
	if _, err := x.tg.DB.ExecContext(x.ctx, `INSERT INTO sales VALUES (99, 12345, 1)`); err == nil {
		t.Fatal("the foreign key is not enforced")
	}
}

// GAP-078: dropped, retyped, renamed and added columns, indexes and names go
// back with the values the columns had.
func TestREQ_GAP078_MySQLAlteredTableGoesBack(t *testing.T) {
	for name, list := range map[string][]SchemaChange{
		"drop a column":   {{Statement: "ALTER TABLE `Items` DROP COLUMN meta", Rows: true}},
		"change a type":   {{Statement: "ALTER TABLE `Items` MODIFY qty TINYINT NOT NULL", Rows: true}},
		"rename a column": {{Statement: "ALTER TABLE `Items` RENAME COLUMN sku TO code", Columns: map[string]string{"sku": "code"}}},
		"rename the table": {{Statement: "ALTER TABLE `Items` RENAME TO goods", Renames: map[string]string{"Items": "goods"}},
			{Statement: "ALTER TABLE goods DROP COLUMN raw_bytes, ADD COLUMN extra INT DEFAULT 7", Tables: []string{"goods"}, Rows: true}},
		"add and remove": {{Statement: "ALTER TABLE `Items` ADD COLUMN extra INT DEFAULT 5, DROP INDEX items_weird, DROP FOREIGN KEY items_supplier_fk, COMMENT 'x'"}},
		"truncate":       {{Tag: "TRUNCATE", Statement: "TRUNCATE TABLE sales", Tables: []string{"sales"}, Rows: true}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newMyShop(t)
			if strings.Contains(list[0].Statement, "RENAME COLUMN") {
				x.exec("ALTER TABLE `Items` DROP COLUMN up")
				x.capture(nil)
			}
			all := []string{"suppliers", "Items", "sales"}
			before := x.myState(all...)
			for _, c := range list {
				if c.Tag == "" {
					c.Tag = "ALTER TABLE"
				}
				if c.Tables == nil {
					c.Tables = []string{"Items"}
				}
				c.SessionID, c.ApprovalCode = "ses_1", "apr_1"
				x.alter(c)
			}
			x.myUndoAll("ses_1", before, all...)
		})
	}
}

// GAP-078: what people do after the agent's schema change stays, also in a
// column the agent retyped.
func TestREQ_GAP078_MySQLPeoplesWorkStays(t *testing.T) {
	x := newMyShop(t)
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE `Items` DROP COLUMN meta, MODIFY qty VARCHAR(5) NOT NULL DEFAULT 'zero'", SessionID: "ses_1", Tables: []string{"Items"}, Rows: true})
	x.exec("UPDATE `Items` SET qty = '77' WHERE id = 3")
	x.exec("INSERT INTO `Items`(id, supplier_id, sku, qty) VALUES (500, 1, 'new', '9')")
	x.exec("DELETE FROM `Items` WHERE id = 39")
	x.agent("ses_1", st("UPDATE `Items` SET price = 0"), st("DELETE FROM sales"))
	x.apply([]string{"ses_1"}, nil)
	for q, want := range map[string]int64{
		"SELECT qty FROM `Items` WHERE id = 3":                         77,
		"SELECT qty FROM `Items` WHERE id = 500":                       9,
		"SELECT qty FROM `Items` WHERE id = 4":                         4,
		"SELECT COUNT(*) FROM `Items`":                                 40,
		"SELECT COUNT(*) FROM `Items` WHERE meta IS NULL":              1,
		"SELECT COUNT(*) FROM `Items` WHERE price = 0":                 0,
		"SELECT COUNT(*) FROM sales":                                   20,
		"SELECT meta->>'$.n' FROM `Items` WHERE id = 12":               12,
		"SELECT CAST(total * 100 AS SIGNED) FROM `Items` WHERE id = 4": 1700,
		"SELECT COUNT(*) FROM audit WHERE what = 'update'":             1,
	} {
		if strings.Contains(q, "->>") {
			q = strings.Replace(q, "meta->>'$.n'", "JSON_EXTRACT(meta, '$.n')", 1)
		}
		if got := x.scalar(q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	// A value that does not fit the earlier type needs a person.
	x = newMyShop(t)
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE suppliers MODIFY name VARCHAR(400)", SessionID: "ses_1", Tables: []string{"suppliers"}, Rows: true})
	x.exec("UPDATE suppliers SET name = REPEAT('x', 390) WHERE id = 1")
	p, err := x.tg.Preview(x.ctx, []string{"ses_1"}, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Blocked || !strings.Contains(strings.Join(p.BlockReasons, " "), "do not fit") {
		t.Fatalf("reasons = %v", p.BlockReasons)
	}
	// A truncate keeps rows added since.
	x.alter(SchemaChange{Tag: "TRUNCATE", Statement: "TRUNCATE TABLE sales", SessionID: "ses_9", Tables: []string{"sales"}, Rows: true})
	x.exec(`INSERT INTO sales VALUES (3, 1, 333), (100, 1, 1)`)
	x.apply([]string{"ses_9"}, nil)
	if n := x.scalar(`SELECT COUNT(*) * 1000 + MAX(CASE WHEN id = 3 THEN amount END) FROM sales`); n != 21333 {
		t.Fatalf("sales = %d", n)
	}
}

// GAP-078: when a check fails after the tables were swapped, everything goes
// back to how it was.
func TestREQ_GAP078_MySQLFailureLeavesNothingBehind(t *testing.T) {
	x := newMyShop(t)
	x.capture(&Settings{Checks: []Check{{Name: "no cheap items", SQL: "SELECT id FROM `Items` WHERE price < 5"}}})
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE `Items` DROP COLUMN meta", SessionID: "ses_1", Tables: []string{"Items"}, Rows: true})
	x.agent("ses_1", st("UPDATE `Items` SET price = 1000"))
	all := []string{"suppliers", "Items", "sales", "audit"}
	damaged := x.myState(all...)
	p, err := x.tg.Preview(x.ctx, []string{"ses_1"}, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := x.tg.Apply(x.ctx, []string{"ses_1"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"})
	if !errors.Is(err, ErrVerifyFailed) || rec.Status != StatusFailed {
		t.Fatalf("apply = %+v, %v", rec, err)
	}
	x.same("the state after a failed recovery", x.myState(all...), damaged)
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_saved WHERE reason = 'recovery'`); n != 0 {
		t.Fatalf("saved = %d", n)
	}
	x.agent("ses_2", st("DELETE FROM sales WHERE id = 1"))
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_2'`); n != 1 {
		t.Fatalf("changes recorded = %d", n)
	}
}

// REC-004: the customer's own triggers cannot be paused on MySQL; what they
// do during a recovery goes again.
func TestREQ_REC004_MySQLTriggersAreSettled(t *testing.T) {
	x := newMySQL(t, "shop")
	for _, s := range []string{
		`CREATE TABLE stock(id INTEGER PRIMARY KEY, qty INTEGER NOT NULL)`,
		`CREATE TABLE orders(id INTEGER PRIMARY KEY, item INTEGER, n INTEGER, changed_at DATETIME(6), note VARCHAR(20))`,
		`CREATE TABLE log(id INTEGER AUTO_INCREMENT PRIMARY KEY, v VARCHAR(50))`,
		`CREATE TRIGGER o_ai AFTER INSERT ON orders FOR EACH ROW BEGIN UPDATE stock SET qty = qty - NEW.n WHERE id = NEW.item; INSERT INTO log(v) VALUES ('insert'); END`,
		`CREATE TRIGGER o_ad AFTER DELETE ON orders FOR EACH ROW UPDATE stock SET qty = qty + OLD.n WHERE id = OLD.item`,
		`CREATE TRIGGER o_au AFTER UPDATE ON orders FOR EACH ROW UPDATE stock SET qty = qty + OLD.n - NEW.n WHERE id = OLD.item`,
		`CREATE TRIGGER o_bu BEFORE UPDATE ON orders FOR EACH ROW SET NEW.changed_at = NOW(6)`,
		`INSERT INTO stock VALUES (1, 100), (2, 100)`,
		`INSERT INTO orders VALUES (1, 1, 5, '2026-01-01', 'a'), (2, 1, 5, '2026-01-01', 'b'), (3, 2, 5, '2026-01-01', 'c')`,
	} {
		if _, err := x.tg.DB.ExecContext(x.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	x.capture(nil)
	all := func() string { return x.dump("stock") + x.dump("orders") + x.dump("log") }
	before := all()
	x.agent("ses_1", st(`UPDATE orders SET n = 50 WHERE id = 1`), st(`DELETE FROM orders WHERE id = 2`), st(`INSERT INTO orders VALUES (9, 2, 40, NULL, 'agent')`))
	damaged := all()
	p, rec := x.apply([]string{"ses_1"}, nil)
	x.same("the data", all(), before)
	if len(p.Warnings) == 0 || !strings.Contains(p.Warnings[0], "cannot pause") {
		t.Fatalf("warnings = %v", p.Warnings)
	}
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	x.same("the data after undo", all(), damaged)
}

// REC-001: a schema change made without Kestiro never breaks the customer's
// writes, and recording goes on afterwards.
func TestREQ_REC001_MySQLShapeChangeOutside(t *testing.T) {
	x := newMySQL(t, "shop")
	x.exec(`CREATE TABLE t(id INTEGER PRIMARY KEY, a INTEGER, b INTEGER)`)
	x.exec(`INSERT INTO t VALUES (1, 1, 1), (2, 2, 2)`)
	x.capture(nil)
	x.exec(`ALTER TABLE t DROP COLUMN b, ADD COLUMN c VARCHAR(10)`)
	x.exec(`UPDATE t SET a = 5 WHERE id = 1`) // not recorded, and not refused
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes`); n != 0 {
		t.Fatalf("changes = %d", n)
	}
	x.exec(`INSERT INTO t VALUES (3, 3, 'x')`)
	got, err := x.tg.Renew(x.ctx)
	if err != nil || fmt.Sprint(got) != "[t]" {
		t.Fatalf("renew = %v, %v", got, err)
	}
	x.agent("ses_1", st(`UPDATE t SET c = 'agent', a = 9 WHERE id = 3`))
	p, _ := x.apply([]string{"ses_1"}, nil)
	if !strings.Contains(strings.Join(p.Warnings, " "), "not recorded between") {
		t.Fatalf("warnings = %v", p.Warnings)
	}
	if s := x.text(`SELECT CONCAT(a, c) FROM t WHERE id = 3`); s != "3x" {
		t.Fatalf("row = %s", s)
	}
	x.exec(`RENAME TABLE t TO t2`)
	if got, err := x.tg.Renew(x.ctx); err != nil || fmt.Sprint(got) != "[t2]" {
		t.Fatalf("renew = %v, %v", got, err)
	}
}

// GAP-078: an agent that drops a table and makes a new one under the same
// name gets the old table back as a whole, unless a person works in the new
// one.
func TestREQ_GAP078_MySQLTableMadeAgainGoesBack(t *testing.T) {
	x := newMyShop(t)
	want := x.myState("sales")
	drop := SchemaChange{Tag: "DROP TABLE", Statement: "DROP TABLE sales", SessionID: "ses_1", Tables: []string{"sales"}, Rows: true}
	x.alter(drop)
	x.alter(SchemaChange{Tag: "CREATE TABLE", Statement: "CREATE TABLE sales(id INTEGER PRIMARY KEY, cents BIGINT)", SessionID: "ses_1"})
	x.agent("ses_1", st("INSERT INTO sales VALUES (1, 1), (2, 2)"))
	x.myUndoAll("ses_1", want, "sales")

	drop.SessionID = "ses_2"
	x.alter(drop)
	x.alter(SchemaChange{Tag: "CREATE TABLE", Statement: "CREATE TABLE sales(id INTEGER PRIMARY KEY, amount INTEGER)", SessionID: "ses_2"})
	x.exec(`INSERT INTO sales VALUES (1, 999), (77, 7)`)
	x.apply([]string{"ses_2"}, nil)
	if got := x.scalar(`SELECT COUNT(*) * 1000000 + SUM(CASE WHEN id = 1 THEN amount * 1000 WHEN id IN (5, 77) THEN amount END) FROM sales`); got != 21999057 {
		t.Fatalf("sales = %d", got)
	}
}

// GAP-078: a table that a recovery built again records under its own name, is
// not touched when nothing changed, and can be changed in the same way again,
// although the recovery keeps a copy with the same triggers.
func TestREQ_GAP078_MySQLRebuiltTableRecordsAsBefore(t *testing.T) {
	x := newMyShop(t)
	names := func() string {
		return x.text(`SELECT GROUP_CONCAT(TRIGGER_NAME ORDER BY TRIGGER_NAME) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = 'sales' AND TRIGGER_NAME LIKE 'kestiro%'`)
	}
	change := SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE sales ADD COLUMN extra INT DEFAULT 5", SessionID: "ses_1", Tables: []string{"sales"}}
	x.alter(change)
	x.apply([]string{"ses_1"}, nil)
	first := names()
	if n := strings.Count(first, "kestiro_sales_"); n < 3 || n != strings.Count(first, "kestiro_") {
		t.Fatalf("triggers of the rebuilt table: %s", first)
	}
	x.capture(nil)
	if got := names(); got != first {
		t.Fatalf("made again for nothing: %s, earlier %s", got, first)
	}
	x.exec(change.Statement) // a person does the same
	x.capture(nil)
	x.exec(`UPDATE sales SET extra = 9 WHERE id = 5`)
	if got := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE table_name = 'sales' AND actor = 'human' AND JSON_EXTRACT(after_image, '$.extra') = 9`); got != 1 {
		t.Fatalf("%d changes recorded", got)
	}
}

// GAP-078: a table dropped while the server did not check foreign keys leaves
// tables behind that point at nothing. Undoing the recovery goes back to that.
func TestREQ_GAP078_MySQLUndoOfADropWithoutChecks(t *testing.T) {
	x := newMyShop(t)
	all := []string{"suppliers", "Items", "sales"}
	want := x.myState(all...)
	x.alter(SchemaChange{Tag: "TRUNCATE", Statement: "TRUNCATE TABLE sales", SessionID: "ses_1", Tables: []string{"sales"}, Rows: true})
	c, err := x.tg.DB.Conn(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	do := func(q string) {
		t.Helper()
		if _, err := c.ExecContext(x.ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	p, err := x.tg.BeforeSchemaChange(x.ctx, SchemaChange{Tag: "DROP TABLE", Statement: "DROP TABLE `Items`", SessionID: "ses_1", Tables: []string{"Items"}, Rows: true})
	if err != nil {
		t.Fatal(err)
	}
	do(`SET foreign_key_checks = 0`)
	do("DROP TABLE `Items`")
	do(`SET foreign_key_checks = 1`)
	if err := errors.Join(p.Done(x.ctx, nil), c.Close()); err != nil {
		t.Fatal(err)
	}
	x.myUndoAll("ses_1", want, all...)
}

// GAP-078: a removed column that must have a value comes back although people
// added rows meanwhile, which have none: with its default where it has one,
// and otherwise without the rule, which the plan says.
func TestREQ_GAP078_MySQLRequiredColumnComesBack(t *testing.T) {
	x := newMyShop(t)
	x.exec(`CREATE TABLE carts(id INTEGER PRIMARY KEY, total INTEGER NOT NULL, state VARCHAR(20) NOT NULL DEFAULT 'not, DEFAULT', seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, note VARCHAR(20) NOT NULL COMMENT 'is NOT NULL')`)
	x.exec(`INSERT INTO carts(id, total, state, note) VALUES (1, 10, 'open', 'a'), (2, 20, 'paid', 'b')`)
	x.capture(nil)
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE carts DROP COLUMN total, DROP COLUMN state, DROP COLUMN seen", SessionID: "ses_1", Tables: []string{"carts"}, Rows: true})
	x.exec(`INSERT INTO carts(id, note) VALUES (3, 'a person')`)
	p, _ := x.apply([]string{"ses_1"}, nil)
	kept := strings.Join(p.Schema[0].Kept, " ")
	if !strings.Contains(kept, `Column total comes back without its "must have a value" rule, because 1 row added since have no value for it.`) || strings.Contains(kept, "Column state") || strings.Contains(kept, "Column seen") {
		t.Errorf("the plan says %q", kept)
	}
	if got := x.text(`SELECT GROUP_CONCAT(CONCAT_WS(' ', id, COALESCE(total, '-'), state, seen IS NOT NULL, note) ORDER BY id SEPARATOR '|') FROM carts`); got != "1 10 open 1 a|2 20 paid 1 b|3 - not, DEFAULT 1 a person" {
		t.Errorf("carts = %s", got)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'carts' AND IS_NULLABLE = 'NO'`); n != 4 {
		t.Errorf("%d required columns, want 4", n)
	}
}

func TestMySQLColumnDefaults(t *testing.T) {
	for def, want := range map[string]string{
		"int NOT NULL": "", "int DEFAULT NULL": "", "int NOT NULL DEFAULT '0' COMMENT 'a DEFAULT 5'": "'0'",
		"varchar(9) COLLATE utf8mb4_bin NOT NULL DEFAULT 'it''s \\' a (b'": `'it''s \' a (b'`, "text COMMENT 'has DEFAULT 5'": "",
		"datetime(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)": "CURRENT_TIMESTAMP(6)", "varchar(36) DEFAULT (concat(uuid(), ' '))": "(concat(uuid(), ' '))",
		"int(11) NOT NULL DEFAULT 5": "5", "int DEFAULT (`a` + 1)": "", "bit(1) DEFAULT b'0'": "b'0'",
	} {
		if got := myDefault(def); got != want {
			t.Errorf("%s: %q, want %q", def, got, want)
		}
	}
	for def, want := range map[string]string{
		"int NOT NULL": "int NULL", "int NOT NULL COMMENT 'NOT NULL'": "int NULL COMMENT 'NOT NULL'", "text COMMENT ' NOT NULL'": "text COMMENT ' NOT NULL'",
	} {
		if got := myReplaceWords(def, " NOT NULL", " NULL"); got != want {
			t.Errorf("%s: %q, want %q", def, got, want)
		}
	}
}
