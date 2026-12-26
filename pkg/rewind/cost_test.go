// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// What recording costs a program that writes. The numbers in
// docs/adr/0005-recovery-recording.md come from this test:
//
//	KESTIRO_TEST_COST=100000 go test -run RecordingCost -v
//
// Each kind of work runs five times on a table of its own; the middle time
// counts. The log of PostgreSQL needs a server with wal_level=logical.
func TestREQ_REC001_RecordingCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("KESTIRO_TEST_COST"))
	if n == 0 {
		t.Skip("KESTIRO_TEST_COST names the number of rows, for example 100000")
	}
	const table = `CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, status VARCHAR(20), total INTEGER, note VARCHAR(200))`
	const small = 1000
	works := []string{"adding rows, one statement", "changing rows, one statement", "removing rows, one statement", "changing one row, one transaction each"}
	eachEngine(t, func(t *testing.T, x *h) {
		numbers := `WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < ` + strconv.Itoa(n) + `) SELECT i, i, 'paid', i, 'a note of a usual length for an order' FROM s`
		add := `INSERT INTO orders ` + numbers
		// The setting belongs to one connection, so everything measured uses
		// that one. Starting to record needs a second one for its lock.
		oneConnection := func() {
			if x.tg.Engine == MariaDB {
				x.tg.DB.SetMaxOpenConns(1)
				x.exec(`SET SESSION max_recursive_iterations = ` + strconv.Itoa(n+1))
			} else if x.tg.Engine == MySQL {
				x.tg.DB.SetMaxOpenConns(1)
				x.exec(`SET SESSION cte_max_recursion_depth = ` + strconv.Itoa(n+1))
			}
		}
		oneConnection()
		measure := func() []time.Duration {
			took := make([][]time.Duration, len(works))
			timed := func(i int, fn func()) {
				start := time.Now()
				fn()
				took[i] = append(took[i], time.Since(start))
			}
			for range 5 {
				x.exec(`DELETE FROM orders`)
				timed(0, func() { x.exec(add) })
				timed(1, func() { x.exec(`UPDATE orders SET status = 'sent', total = total + 1`) })
				timed(3, func() {
					for id := 1; id <= small; id++ {
						x.exec(`UPDATE orders SET note = 'one' WHERE id = ` + strconv.Itoa(id))
					}
				})
				timed(2, func() { x.exec(`DELETE FROM orders`) })
			}
			var out []time.Duration
			for _, d := range took {
				slices.Sort(d)
				out = append(out, d[len(d)/2])
			}
			return out
		}
		x.exec(table)
		plain := measure()
		methods := []Method{MethodTriggers}
		if x.tg.Engine == Postgres && os.Getenv("KESTIRO_TEST_PG_METHOD") == "log" {
			methods = append(methods, MethodLog)
		}
		for _, m := range methods {
			o := CaptureOptions{}
			if x.tg.Engine == Postgres {
				o.Method = m
			}
			if x.tg.Engine != SQLite {
				x.tg.DB.SetMaxOpenConns(0)
			}
			if _, err := x.tg.Capture(x.ctx, o); err != nil {
				t.Fatal(err)
			}
			oneConnection()
			with := measure()
			for i, what := range works {
				rows := n
				if i == 3 {
					rows = small
				}
				per := func(d time.Duration) float64 { return float64(d.Microseconds()) / float64(rows) }
				t.Logf("%-8s %-40s %8.1f us a row without, %8.1f us with (%.1f times)", m, what, per(plain[i]), per(with[i]), per(with[i])/per(plain[i]))
			}
			if x.scalar(`SELECT COUNT(*) FROM kestiro_changes`) == 0 && m == MethodTriggers {
				t.Fatal("nothing was recorded")
			}
		}
	})
}
