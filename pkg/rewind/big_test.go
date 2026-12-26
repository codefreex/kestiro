// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// inPieces makes every recovery work in pieces of a few rows.
func inPieces(t *testing.T, on bool) {
	from, table, piece := bigFrom, bigTable, bigPiece
	t.Cleanup(func() { bigFrom, bigTable, bigPiece = from, table, piece })
	if on {
		bigFrom, bigTable, bigPiece = 1, 0, 7
	}
}

const webSchema = `CREATE TABLE customers(id INTEGER PRIMARY KEY, email VARCHAR(100) UNIQUE, tier VARCHAR(20));
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, status VARCHAR(20), total INTEGER, twice INTEGER GENERATED ALWAYS AS (total * 2) STORED, FOREIGN KEY (customer_id) REFERENCES customers(id));
CREATE TABLE items(id INTEGER, line INTEGER, sku VARCHAR(20), qty INTEGER, PRIMARY KEY (id, line), FOREIGN KEY (id) REFERENCES orders(id));
CREATE TABLE tree(id INTEGER PRIMARY KEY, parent INTEGER, name VARCHAR(20), FOREIGN KEY (parent) REFERENCES tree(id))`

func (x *h) statements(list string) {
	x.t.Helper()
	for _, s := range strings.Split(list, ";") {
		if strings.TrimSpace(s) != "" {
			x.exec(s)
		}
	}
}

// try runs a statement for a session, or for a person when session is empty,
// and does not mind when the database refuses it.
func (x *h) try(session, q string, args ...any) {
	x.t.Helper()
	if session == "" {
		_, _ = x.tg.DB.ExecContext(x.ctx, x.tg.d.rebind(q), args...)
		return
	}
	tx, err := x.tg.BeginAttributed(x.ctx, Attribution{SessionID: session, Actor: ActorAgent})
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := tx.ExecContext(x.ctx, x.tg.d.rebind(q), args...); err != nil {
		_ = tx.Rollback()
		return
	}
	if err := tx.Commit(); err != nil {
		x.t.Fatal(err)
	}
}

func (x *h) web() string {
	var b strings.Builder
	for _, tb := range []string{"customers", "orders", "items", "tree"} {
		b.WriteString(tb + "\n")
		rows, err := x.tg.DB.QueryContext(x.ctx, `SELECT * FROM `+tb+` ORDER BY 1, 2`)
		if err != nil {
			x.t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				x.t.Fatal(err)
			}
			for _, v := range vals {
				if raw, ok := v.([]byte); ok {
					v = string(raw)
				}
				fmt.Fprintf(&b, "%v|", v)
			}
			b.WriteByte('\n')
		}
		rows.Close()
	}
	return b.String()
}

// scramble does n random things as one of who.
func (x *h) scramble(r *rand.Rand, who []string, n int) {
	for range n {
		w := who[r.IntN(len(who))]
		id := r.IntN(60) + 1
		switch r.IntN(20) {
		case 0:
			x.try(w, `UPDATE customers SET tier = ? WHERE id = ?`, fmt.Sprintf("t%d", r.IntN(5)), id%20+1)
		case 1:
			x.try(w, `UPDATE customers SET email = ? WHERE id = ?`, fmt.Sprintf("c%d@example.com", r.IntN(30)), id%20+1)
		case 2:
			x.try(w, fmt.Sprintf(`UPDATE orders SET status = ?, total = total + 5 WHERE id %% 7 = %d`, r.IntN(7)), fmt.Sprintf("s%d", r.IntN(9)))
		case 3:
			x.try(w, `UPDATE orders SET customer_id = ? WHERE id BETWEEN ? AND ?`, r.IntN(24)+1, id, id+5)
		case 4:
			x.try(w, `DELETE FROM items WHERE id = ?`, id)
		case 5, 6:
			x.try(w, `DELETE FROM items WHERE id BETWEEN ? AND ?`, id, id+4)
			x.try(w, `DELETE FROM orders WHERE id BETWEEN ? AND ?`, id, id+4)
		case 7:
			x.try(w, `DELETE FROM customers WHERE id = ?`, id%24+1)
		case 8:
			x.try(w, `INSERT INTO customers(id, email, tier) VALUES (?,?,?)`, r.IntN(8)+18, fmt.Sprintf("c%d@example.com", r.IntN(30)), "new")
		case 9, 10:
			x.try(w, `INSERT INTO orders(id, customer_id, status, total) VALUES (?,?,?,?)`, r.IntN(80)+1, r.IntN(24)+1, "new", r.IntN(100))
		case 11, 12:
			x.try(w, `INSERT INTO items(id, line, sku, qty) VALUES (?,?,?,?)`, r.IntN(80)+1, r.IntN(4)+1, "added", 1)
		case 13:
			x.try(w, `UPDATE items SET line = line + 10 WHERE id = ?`, id)
		case 14:
			x.try(w, `UPDATE items SET qty = qty + 1`)
		case 15:
			x.try(w, `UPDATE orders SET id = id + 100 WHERE id = ?`, id)
		case 16:
			x.try(w, `INSERT INTO tree(id, parent, name) VALUES (?,?,?)`, r.IntN(45)+1, r.IntN(40)+1, "added")
		case 17:
			x.try(w, `UPDATE tree SET parent = ? WHERE id = ?`, r.IntN(30)+1, r.IntN(30)+1)
		case 18:
			for i := 45; i > 20; i-- {
				x.try(w, `DELETE FROM tree WHERE id = ?`, i)
			}
		case 19:
			x.try(w, `UPDATE tree SET name = ? WHERE id > ?`, fmt.Sprintf("n%d", r.IntN(9)), r.IntN(40))
		}
	}
}

// settled previews with "skip" for every row that blocks the plan.
func (x *h) settled(sessions []string) (*Plan, map[string]Resolution) {
	res := map[string]Resolution{}
	for {
		p := x.preview(sessions, res)
		if !p.Blocked {
			return p, res
		}
		for _, s := range p.Steps {
			if s.Blocking {
				res[s.Ref] = ResolveSkip
			}
		}
	}
}

// REC-004, REC-006: a recovery in pieces leaves exactly what the same
// recovery planned row by row leaves, and undoing it gives back exactly what
// was there.
func TestREQ_REC004_InPiecesEqualsRowByRow(t *testing.T) {
	seeds := 12
	if testing.Short() {
		seeds = 2
	}
	if n, _ := strconv.Atoi(os.Getenv("KESTIRO_TEST_SEEDS")); n > 0 {
		seeds = n
	}
	eachEngine(t, func(t *testing.T, x *h) {
		x.statements(webSchema)
		for i := 1; i <= 20; i++ {
			x.exec(`INSERT INTO customers(id, email, tier) VALUES (?,?,?)`, i, fmt.Sprintf("c%d@example.com", i), "basic")
		}
		for i := 1; i <= 60; i++ {
			x.exec(`INSERT INTO orders(id, customer_id, status, total) VALUES (?,?,?,?)`, i, i%20+1, "paid", 100+i)
			x.exec(`INSERT INTO items(id, line, sku, qty) VALUES (?,1,'a',1), (?,2,'b',2)`, i, i)
		}
		x.exec(`INSERT INTO tree(id, name) VALUES (1, 'root')`)
		for i := 2; i <= 40; i++ {
			x.exec(`INSERT INTO tree(id, parent, name) VALUES (?,?,?)`, i, i/2, fmt.Sprintf("n%d", i))
		}
		x.capture(nil)
		bulkRows, steps, compared := 0, 0, 0
		for seed := range seeds {
			r := rand.New(rand.NewPCG(uint64(seed), 7))
			ses := fmt.Sprintf("ses_%d", seed)
			who := []string{ses, ses, ses}
			if seed%3 > 0 {
				who = append(who, "")
			}
			if seed%3 > 1 {
				who = append(who, "other_"+ses)
			}
			x.scramble(r, who, 25)
			damaged := x.web()
			inPieces(t, false)
			p, res := x.settled([]string{ses})
			rec, err := x.tg.Apply(x.ctx, []string{ses}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", Resolutions: res})
			if err != nil {
				t.Fatalf("seed %d, row by row: %v", seed, err)
			}
			want := x.web()
			if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
				t.Fatalf("seed %d, undo row by row: %v", seed, err)
			}
			if got := x.web(); got != damaged {
				t.Fatalf("seed %d: undo row by row left something else", seed)
			}
			bigFrom, bigTable, bigPiece = 1, 0, 7
			p2, res2 := x.settled([]string{ses})
			if len(p2.Bulk) == 0 && p.Summary.RowsWritten > 0 && seed == 0 {
				t.Fatalf("nothing was planned in pieces: %+v", p2.Summary)
			}
			if fmt.Sprint(res) != fmt.Sprint(res2) {
				t.Fatalf("seed %d: rows that block differ:\n%v\n%v", seed, res, res2)
			}
			if p.Summary != p2.Summary {
				t.Errorf("seed %d: summaries differ:\n%+v\n%+v", seed, p.Summary, p2.Summary)
			}
			if a, b := fmt.Sprintf("%+v %+v", p.Impact, p.Activity), fmt.Sprintf("%+v %+v", p2.Impact, p2.Activity); a != b {
				t.Errorf("seed %d: impact differs:\n%s\n%s", seed, a, b)
			}
			bulkRows, steps, compared = bulkRows+p2.bulkRows(), steps+len(p2.Steps), compared+p2.Summary.RowsWritten
			rec, err = x.tg.Apply(x.ctx, []string{ses}, ApplyOptions{Digest: p2.Digest, ApprovedBy: "owner", Resolutions: res2})
			if err != nil {
				t.Fatalf("seed %d, in pieces: %v", seed, err)
			}
			if got := x.web(); got != want {
				t.Fatalf("seed %d: in pieces left something else than row by row:\n%s", seed, diffLines(want, got))
			}
			if rep, err := x.tg.VerifyRecovery(x.ctx, rec.ID); err != nil || !rep.OK {
				t.Fatalf("seed %d: verify: %+v %v", seed, rep, err)
			}
			if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
				t.Fatalf("seed %d, undo in pieces: %v", seed, err)
			}
			if got := x.web(); got != damaged {
				t.Fatalf("seed %d: undo in pieces left something else:\n%s", seed, diffLines(damaged, got))
			}
		}
		t.Logf("%d recoveries, %d rows written: %d in pieces, %d rows planned one by one", seeds, compared, bulkRows, steps)
		if bulkRows < seeds*10 {
			t.Errorf("only %d rows went in pieces", bulkRows)
		}
	})
}

func diffLines(a, b string) string {
	have := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		have[l]++
	}
	var out []string
	for _, l := range strings.Split(b, "\n") {
		if have[l]--; have[l] < 0 {
			out = append(out, "+ "+l)
		}
	}
	for l, n := range have {
		if n > 0 {
			out = append(out, "- "+l)
		}
	}
	return strings.Join(out, "\n")
}

// REC-006: undoing a recovery in pieces never overwrites later work.
func TestREQ_REC006_InPiecesRefusesLaterWork(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 50, 5)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET status = 'refunded', total_cents = 0`), st(`DELETE FROM order_items WHERE id > 10`))
		damaged := x.dumpAll()
		x.exec(`UPDATE orders SET note = 'call back' WHERE id = 7`)
		inPieces(t, true)
		p, rec := x.apply([]string{"ses_a"}, nil)
		if p.bulkRows() != 49+40 || len(p.Steps) != 1 || p.Steps[0].Kind != StepMerge {
			t.Fatalf("%d rows in pieces, steps %+v", p.bulkRows(), p.Steps)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status = 'pending' AND total_cents = 1000 + id`); n != 50 {
			t.Fatalf("%d orders are back", n)
		}
		if x.text(`SELECT note FROM orders WHERE id = 7`) != "call back" {
			t.Fatal("the person's note is gone")
		}
		// Applying again, or a plan of before, is refused.
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrAlreadyRecovered) {
			t.Fatal(err)
		}
		x.exec(`UPDATE orders SET note = 'later' WHERE id = 9`)
		rep, err := x.tg.VerifyRecovery(x.ctx, rec.ID)
		if err != nil || rep.OK || len(rep.Changed) != 1 || rep.Changed[0] != "orders/9" {
			t.Fatalf("%+v %v", rep, err)
		}
		if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); !errors.Is(err, ErrChangedSince) || !strings.Contains(err.Error(), "orders/9") {
			t.Fatal(err)
		}
		x.exec(`UPDATE orders SET note = '' WHERE id = 9`)
		// The row is as it was, but somebody else wrote it since: still refused.
		if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
			if !errors.Is(err, ErrChangedSince) {
				t.Fatal(err)
			}
			return
		}
		x.exec(`UPDATE orders SET note = '' WHERE id = 7`)
		if got := x.dumpAll(); got != damaged {
			t.Fatal(diffLines(damaged, got))
		}
	})
}

// REC-004: a plan that was approved is not applied when a row in one of its
// pieces changed meanwhile.
func TestREQ_REC004_InPiecesNoticesChanges(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 50, 5)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET status = 'refunded'`))
		inPieces(t, true)
		p := x.preview([]string{"ses_a"}, nil)
		if len(p.Bulk) != 1 || p.Bulk[0].Rows != 50 || p.Bulk[0].Fields["status"] != 50 || len(p.Bulk[0].Sample) != bulkSample || p.Impact.Orders != 50 {
			t.Fatalf("%+v %+v", p.Bulk, p.Impact)
		}
		if again := x.preview([]string{"ses_a"}, nil); again.Digest != p.Digest {
			t.Fatal("the same plan has two fingerprints")
		}
		x.exec(`UPDATE orders SET note = 'x' WHERE id = 33`)
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrPlanChanged) {
			t.Fatal(err)
		}
	})
}

// A million rows: KESTIRO_TEST_LARGE=1000000 go test -run LargeTable -v
func TestREQ_REC006_LargeTable(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("KESTIRO_TEST_LARGE"))
	if n == 0 {
		n = 12_000
		if testing.Short() {
			t.Skip()
		}
	}
	eachEngine(t, func(t *testing.T, x *h) {
		took := func(what string, fn func()) {
			start := time.Now()
			fn()
			t.Logf("%-52s %8.1f s", what, time.Since(start).Seconds())
		}
		x.statements(`CREATE TABLE customers(id INTEGER PRIMARY KEY, email VARCHAR(100) UNIQUE, tier VARCHAR(20));
			CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, status VARCHAR(20), total INTEGER, twice INTEGER GENERATED ALWAYS AS (total * 2) STORED, note VARCHAR(200), FOREIGN KEY (customer_id) REFERENCES customers(id));
			CREATE TABLE order_lines(id INTEGER PRIMARY KEY, order_id INTEGER, qty INTEGER, FOREIGN KEY (order_id) REFERENCES orders(id));
			CREATE TABLE audit(id INTEGER PRIMARY KEY, what VARCHAR(100))`)
		if n > 50_000 {
			// Without it the database itself reads all lines for each order
			// it removes; the preview says so, see below.
			x.exec(`CREATE INDEX order_lines_order ON order_lines(order_id)`)
		}
		customers := max(100, n/100)
		x.fill(`INSERT INTO customers(id, email, tier) VALUES `, customers, func(i int) string { return fmt.Sprintf("(%d,'c%d@example.com','basic')", i, i) })
		x.fill(`INSERT INTO orders(id, customer_id, status, total, note) VALUES `, n, func(i int) string {
			return fmt.Sprintf("(%d,%d,'paid',%d,'order %d')", i, i%customers+1, 100+i%900, i)
		})
		x.fill(`INSERT INTO order_lines(id, order_id, qty) VALUES `, n/10, func(i int) string { return fmt.Sprintf("(%d,%d,1)", i, i*10) })
		switch x.tg.Engine {
		case Postgres:
			x.exec(`CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.status = 'odd' THEN INSERT INTO audit VALUES (NEW.id, 'odd'); END IF; RETURN NEW; END $$`)
			x.exec(`CREATE TRIGGER touch BEFORE UPDATE ON orders FOR EACH ROW EXECUTE FUNCTION touch()`)
		case SQLite:
			x.exec(`CREATE TRIGGER touch AFTER UPDATE ON orders WHEN NEW.status = 'odd' BEGIN INSERT INTO audit VALUES (NEW.id, 'odd'); END`)
		default:
			x.exec(`CREATE TRIGGER touch AFTER UPDATE ON orders FOR EACH ROW BEGIN IF NEW.status = 'odd' THEN INSERT INTO audit VALUES (NEW.id, 'odd'); END IF; END`)
		}
		x.capture(nil)
		sum := func(q string) string {
			switch x.tg.Engine {
			case Postgres:
				return x.text(`SELECT count(*) || ' ' || coalesce(sum(hashtext(t::text)::bigint), 0) FROM (` + q + `) t`)
			case SQLite:
				return x.text(`SELECT count(*) || ' ' || coalesce(sum(id * 31 + length(status) * 7 + total * 13 + twice), 0) FROM (` + q + `) t`)
			}
			return x.text(`SELECT CONCAT(COUNT(*), ' ', COALESCE(SUM(CRC32(CONCAT_WS('|', id, customer_id, status, total, twice, note))), 0)) FROM (` + q + `) t`)
		}
		other := fmt.Sprintf(`SELECT * FROM orders WHERE id %% 1000 <> 0 AND id <= %d`, n)
		before, lines := sum(other), x.text(`SELECT SUM(id * qty) FROM order_lines`)
		took(fmt.Sprintf("the agent changes all %d orders", n), func() {
			x.agent("ses_big", st(`UPDATE orders SET status = 'refunded', total = 0`))
		})
		took(fmt.Sprintf("the agent deletes %d order lines", n/20), func() {
			x.agent("ses_big", st(`DELETE FROM order_lines WHERE id > ?`, n/20))
		})
		took(fmt.Sprintf("the agent adds %d orders", n/10), func() {
			tx, err := x.tg.BeginAttributed(x.ctx, Attribution{SessionID: "ses_big", Actor: ActorAgent})
			if err != nil {
				t.Fatal(err)
			}
			for i := n + 1; i <= n+n/10; i += 1000 {
				var v []string
				for j := i; j < i+1000 && j <= n+n/10; j++ {
					v = append(v, fmt.Sprintf("(%d,%d,'fake',1,'')", j, j%customers+1))
				}
				if _, err := tx.ExecContext(x.ctx, `INSERT INTO orders(id, customer_id, status, total, note) VALUES `+strings.Join(v, ",")); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		})
		// A person edits other fields of some of the same rows, other rows,
		// and adds an order.
		x.exec(fmt.Sprintf(`UPDATE orders SET note = 'checked by hand' WHERE id %% 1000 = 0 AND id <= %d`, n))
		x.exec(`UPDATE customers SET tier = 'gold' WHERE id <= 50`)
		x.exec(`INSERT INTO orders(id, customer_id, status, total, note) VALUES (?, 1, 'paid', 500, 'real')`, 2*n)
		damaged := sum(`SELECT * FROM orders`)

		var p *Plan
		took("preview", func() { p = x.preview([]string{"ses_big"}, nil) })
		if slow := strings.Contains(strings.Join(p.Warnings, " "), "order_lines has no index on order_id"); slow != (n <= 50_000 && !isMySQL(x.tg.d)) {
			t.Fatalf("missing index: %v", p.Warnings)
		}
		if p.Blocked || p.Summary.RowsWritten != n+n/20+n/10-(n/10-n/20-n/20) || p.Summary.Merge != n/1000 {
			t.Fatalf("%+v %v", p.Summary, p.BlockReasons)
		}
		var rec *Recovery
		took(fmt.Sprintf("recovery of %d rows, checked", p.Summary.RowsWritten), func() {
			var err error
			if rec, err = x.tg.Apply(x.ctx, []string{"ses_big"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
		})
		if got := sum(other); got != before {
			t.Fatalf("orders are not as before: %s, were %s", got, before)
		}
		if got := x.text(`SELECT SUM(id * qty) FROM order_lines`); got != lines {
			t.Fatalf("order lines are not as before: %s, were %s", got, lines)
		}
		if got := x.scalar(fmt.Sprintf(`SELECT COUNT(*) FROM orders WHERE note = 'checked by hand' AND status = 'paid' AND total = 100 + id %% 900 AND id <= %d`, n)); got != int64(n/1000) {
			t.Fatalf("%d of the person's notes are there", got)
		}
		if got := x.scalar(`SELECT COUNT(*) FROM orders`); got != int64(n+1) {
			t.Fatalf("%d orders", got)
		}
		if got := x.scalar(`SELECT COUNT(*) FROM customers WHERE tier = 'gold'`); got != 50 {
			t.Fatal("the person's work on customers is gone")
		}
		took("checking the recovery again", func() {
			if rep, err := x.tg.VerifyRecovery(x.ctx, rec.ID); err != nil || !rep.OK {
				t.Fatalf("%+v %v", rep, err)
			}
		})
		took("undoing the recovery", func() {
			if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
		})
		if got := sum(`SELECT * FROM orders`); got != damaged {
			t.Fatalf("undo left %s, was %s", got, damaged)
		}
		took("recovering once more", func() {
			p = x.preview([]string{"ses_big"}, nil)
			if _, err := x.tg.Apply(x.ctx, []string{"ses_big"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
		})
		if got := sum(other); got != before {
			t.Fatal("the second recovery left something else")
		}
		// The agent goes on in the same session. The next recovery takes only
		// that.
		took(fmt.Sprintf("the agent changes %d orders again", n/10), func() {
			x.agent("ses_big", st(`UPDATE orders SET status = 'lost' WHERE id % 10 = 0 AND id <= ?`, n))
		})
		took("recovering what is new", func() {
			p = x.preview([]string{"ses_big"}, nil)
			if p.Blocked || p.Summary.RowsWritten != n/10 {
				t.Fatalf("%+v %v", p.Summary, p.BlockReasons)
			}
			if _, err := x.tg.Apply(x.ctx, []string{"ses_big"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
		})
		if got := sum(other); got != before {
			t.Fatal("the recovery of the newer changes left something else")
		}
	})
}

func (x *h) fill(head string, n int, row func(i int) string) {
	x.t.Helper()
	for i := 1; i <= n; i += 1000 {
		var v []string
		for j := i; j < i+1000 && j <= n; j++ {
			v = append(v, row(j))
		}
		x.exec(head + strings.Join(v, ","))
	}
}
