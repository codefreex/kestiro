// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func (x *h) captureLog(s *Settings) *CaptureReport {
	x.t.Helper()
	rep, err := x.tg.Capture(x.ctx, CaptureOptions{Settings: s, Method: MethodLog})
	if err != nil {
		x.t.Fatal(err)
	}
	if rep.Method != MethodLog {
		x.t.Fatalf("recorded with %s: %s", rep.Method, rep.MethodNote)
	}
	return rep
}

func (x *h) catchUp() {
	x.t.Helper()
	if err := x.tg.catchUp(x.ctx); err != nil {
		x.t.Fatal(err)
	}
}

type recordedChange struct{ Table, Op, PK, Before, After, Session, Actor string }

func (x *h) recordedChanges() []recordedChange {
	x.t.Helper()
	x.catchUp()
	rows, err := x.tg.DB.QueryContext(x.ctx, `SELECT table_name, op, pk::text, COALESCE(before_image::text, ''), COALESCE(after_image::text, ''), COALESCE(session_id, ''), actor FROM kestiro_changes ORDER BY id`)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []recordedChange
	for rows.Next() {
		var c recordedChange
		if err := rows.Scan(&c.Table, &c.Op, &c.PK, &c.Before, &c.After, &c.Session, &c.Actor); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		x.t.Fatal(err)
	}
	return out
}

// everyType has a column of each kind PostgreSQL offers, awkward names, a
// generated column, defaults and values that live outside the row.
const everyType = `
CREATE TYPE mood AS ENUM ('sad', 'it''s "ok"', 'happy');
CREATE DOMAIN price AS numeric(12,3) CHECK (VALUE >= 0);
CREATE TYPE addr AS (street text, "Zip Code" text, n int);
CREATE SCHEMA "My Shop";
CREATE TABLE "My Shop"."Every Type"(
	a int, "B b" bigint, "select" smallint, num numeric, num2 numeric(20,5), f4 real, f8 double precision,
	t text, v varchar(20), c char(6), nm name, raw bytea, yes boolean, d date, tm time(3), tmz timetz, ts timestamp, tsz timestamptz(3), iv interval,
	u uuid, j json, jb jsonb, ia int[], ta text[][], m mood, ma mood[], p price, ad addr, ada addr[],
	r int4range, tr tstzrange, ip inet, net cidr, mac macaddr, b3 bit(3), vb varbit, pt point, bx box, tsv tsvector, cash money, "quote""d" text,
	big text, bigj jsonb,
	total numeric GENERATED ALWAYS AS (num2 * 2) STORED,
	low text GENERATED ALWAYS AS (lower(t)) STORED,
	PRIMARY KEY (a, "B b"))`

func everyTypeWork(x *h) {
	x.agent("ses_t", st(`INSERT INTO "My Shop"."Every Type"(a, "B b", "select", num, num2, f4, f8, t, v, c, nm, raw, yes, d, tm, tmz, ts, tsz, iv, u, j, jb, ia, ta, m, ma, p, ad, ada, r, tr, ip, net, mac, b3, vb, pt, bx, tsv, cash, "quote""d", big, bigj)
		VALUES (1, 9007199254740993, -3, 123456789012345678901234567890.123456789, 1.50000, 0.1, 0.1::float8 + 0.2::float8, E'Tab\t "q" \\ \u00e9\u4f60\U0001F600 {a,b}', 'vv', 'ab', 'nm', '\x00ff10', true, '2024-02-29', '12:34:56.789',
		'01:02:03+05:30', '2026-10-25 02:30:00.123456', '2026-10-25 02:30:00.123+05:30', '1 year 2 mons 3 days 04:05:06.7', 'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11',
		'{"b": 1,  "a": [1.0, null], "b": 2}', '{"b": 1.10, "a": null}', '{1,NULL,3}', '{{"a b",NULL},{"NULL","c\"d"}}', 'it''s "ok"', '{sad,"it''s \"ok\""}', 10.5, ROW('a, "b"', NULL, 5), ARRAY[ROW('x', '1', 1)::addr],
		'[1,5)', '["2026-01-01 00:00:00+00",)', '10.0.0.1/8', '10.0.0.0/8', '08:00:2b:01:02:03', B'101', B'1', '(1.5,-2)', '((0,0),(1,1))', to_tsvector('simple', 'the fat cat'), 12.34, 'q"', repeat('0123456789abcdef', 20000), jsonb_build_object('k', repeat('z', 90000)))`),
		st(`INSERT INTO "My Shop"."Every Type"(a, "B b", num, f4, f8, d, ts, tsz, r) VALUES (2, 1, 'NaN', 'Infinity', '-Infinity', 'infinity', '-infinity', '0044-03-15 12:00:00+00 BC', 'empty')`),
		st(`INSERT INTO "My Shop"."Every Type"(a, "B b") VALUES (3, 3)`))
	// The big values stay where they are: the log does not repeat them.
	x.agent("ses_t", st(`UPDATE "My Shop"."Every Type" SET t = 'CHANGED', num2 = NULL WHERE a = 1`))
	x.exec(`UPDATE "My Shop"."Every Type" SET big = big || 'x', c = '' WHERE a = 1`)
	x.exec(`UPDATE "My Shop"."Every Type" SET t = t WHERE a = 1`) // changes nothing
	x.agent("ses_t", st(`UPDATE "My Shop"."Every Type" SET a = 30 WHERE a = 3`))
	x.exec(`DELETE FROM "My Shop"."Every Type" WHERE a IN (1, 30)`)
}

// REC-001: reading changes from PostgreSQL's log gives exactly the same
// history as recording them with triggers, for every type.
func TestREQ_REC001_LogEqualsTriggers(t *testing.T) {
	work := func(x *h) []recordedChange {
		x.exec(everyType)
		x.exec(`CREATE TABLE people(id INT PRIMARY KEY, boss INT REFERENCES people(id) ON DELETE SET NULL, name TEXT);
			CREATE TABLE pets(id INT PRIMARY KEY, owner INT REFERENCES people(id) ON DELETE CASCADE ON UPDATE CASCADE, name TEXT);
			CREATE TABLE log_lines(id SERIAL PRIMARY KEY, what TEXT);
			CREATE FUNCTION note_pet() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO log_lines(what) VALUES (TG_OP || ' ' || OLD.name); RETURN NULL; END $$;
			CREATE TRIGGER note_pet AFTER DELETE ON pets FOR EACH ROW EXECUTE FUNCTION note_pet();
			CREATE TABLE sales(id INT, at DATE, n INT, PRIMARY KEY (id, at)) PARTITION BY RANGE (at);
			CREATE TABLE sales_1 PARTITION OF sales FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
			CREATE TABLE sales_2 PARTITION OF sales FOR VALUES FROM ('2026-02-01') TO ('2026-03-01')`)
		if x.tg.Name == "log" {
			x.captureLog(&Settings{Hold: HoldOff})
		} else {
			x.capture(&Settings{Hold: HoldOff})
		}
		everyTypeWork(x)
		x.exec(`INSERT INTO people VALUES (1, NULL, 'ann'), (2, 1, 'bo'), (3, 1, 'cy')`)
		x.exec(`INSERT INTO pets VALUES (1, 1, 'rex'), (2, 1, 'tom'), (3, 2, 'kit')`)
		x.agent("ses_c", st(`UPDATE people SET id = 20 WHERE id = 2`), st(`DELETE FROM people WHERE id = 1`))
		x.exec(`INSERT INTO sales VALUES (1, '2026-01-05', 1), (2, '2026-02-05', 2)`)
		x.agent("ses_p", st(`UPDATE sales SET n = n + 1`))
		x.agent("ses_p", st(`TRUNCATE pets`))
		x.exec(`INSERT INTO pets VALUES (9, 20, 'new')`)
		return x.recordedChanges()
	}
	if testing.Short() {
		t.Skip()
	}
	t.Setenv("KESTIRO_TEST_PG_METHOD", "")
	trig, logged := work(newPostgres(t, "triggers")), work(newPostgres(t, "log"))
	// Within one statement PostgreSQL runs row triggers after all rows have
	// changed, so only the order inside each table is the same.
	for _, l := range [][]recordedChange{trig, logged} {
		sort.SliceStable(l, func(a, b int) bool { return l[a].Table < l[b].Table })
	}
	if len(trig) != len(logged) || len(trig) < 25 {
		t.Fatalf("%d changes with triggers, %d from the log", len(trig), len(logged))
	}
	for i := range trig {
		if !reflect.DeepEqual(trig[i], logged[i]) {
			a, b := reflect.ValueOf(trig[i]), reflect.ValueOf(logged[i])
			for f := range a.NumField() {
				if p, q := a.Field(f).String(), b.Field(f).String(); p != q {
					t.Errorf("change %d (%s %s) differs in %s:\n trigger %.1500s\n log     %.1500s", i, trig[i].Op, trig[i].Table, a.Type().Field(f).Name, p, q)
				}
			}
		}
	}
}

// REC-001: moving a row to another partition is one delete and one insert
// with triggers, and an update or the same pair in the log; the undo works.
func TestREQ_REC001_LogPartitionMove(t *testing.T) {
	x := newPostgres(t, "log")
	x.exec(`CREATE TABLE sales(id INT, at DATE, n INT, PRIMARY KEY (id, at)) PARTITION BY RANGE (at);
		CREATE TABLE sales_1 PARTITION OF sales FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
		CREATE TABLE sales_2 PARTITION OF sales FOR VALUES FROM ('2026-02-01') TO ('2026-03-01');
		INSERT INTO sales VALUES (1, '2026-01-05', 1), (2, '2026-01-06', 2)`)
	x.captureLog(nil)
	x.agent("ses_m", st(`UPDATE sales SET at = '2026-02-20' WHERE id = 1`))
	_, rec := x.apply([]string{"ses_m"}, nil)
	if got := x.text(`SELECT string_agg(id || ' ' || at || ' ' || n, ', ' ORDER BY id) FROM sales`); got != "1 2026-01-05 1, 2 2026-01-06 2" {
		t.Fatal(got)
	}
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if got := x.text(`SELECT at::text FROM sales WHERE id = 1`); got != "2026-02-20" {
		t.Fatal(got)
	}
}

// REC-001: sessions that work at the same time keep their own changes, in
// the order in which they were committed, and big transactions are read too.
func TestREQ_REC001_LogManySessions(t *testing.T) {
	x := newPostgres(t, "log")
	x.exec(`CREATE TABLE items(id INT PRIMARY KEY, n INT, who TEXT)`)
	x.exec(`INSERT INTO items SELECT i, 0, 'start' FROM generate_series(1, 30000) i`)
	x.captureLog(nil)
	ctx, stop := context.WithCancel(x.ctx)
	defer stop()
	var bg sync.WaitGroup
	for range 2 { // two readers at once, as when the console and Guard both run
		bg.Add(1)
		go func() {
			defer bg.Done()
			x.tg.Follow(ctx, 10*time.Millisecond, func(err error) { t.Error(err) })
		}()
	}
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess := fmt.Sprintf("ses_%d", w)
			for i := range 25 {
				tx, err := x.tg.DB.BeginTx(x.ctx, nil)
				if err != nil {
					t.Error(err)
					return
				}
				if w != 3 { // the last one is a person
					if err := x.tg.d.attribute(x.ctx, tx, Attribution{SessionID: sess, Actor: ActorAgent}); err != nil {
						t.Error(err)
					}
				}
				for k := range 4 {
					if _, err := tx.ExecContext(x.ctx, `UPDATE items SET n = n + 1, who = $1 WHERE id = $2`, sess, k*4+(i+w)%4+1); err != nil {
						t.Error(err)
					}
				}
				if i%5 == 4 {
					err = tx.Rollback()
				} else {
					err = tx.Commit()
				}
				if err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	start := time.Now()
	x.agent("ses_big", st(`UPDATE items SET n = n + 1000`))
	stop()
	bg.Wait()
	x.catchUp()
	t.Logf("30,000 rows changed and read in %s", time.Since(start).Round(time.Millisecond))
	for w := range 4 {
		sess, q := fmt.Sprintf("ses_%d", w), `SELECT count(*) FROM kestiro_changes WHERE session_id = $1 AND actor = 'agent' AND after_image->>'who' = $1`
		if w == 3 {
			q = `SELECT count(*) FROM kestiro_changes WHERE session_id IS NULL AND actor = 'human' AND after_image->>'who' = $1`
		}
		if n := x.scalar(q, sess); n != 80 {
			t.Errorf("%s has %d changes, want 80", sess, n)
		}
	}
	if n := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE session_id = 'ses_big'`); n != 30000 {
		t.Fatalf("%d of 30000 changes of the big transaction", n)
	}
	// Each change starts from the row the change before it left behind.
	if n := x.scalar(`SELECT count(*) FROM (SELECT before_image b, lag(after_image) OVER (PARTITION BY pk ORDER BY id) a FROM kestiro_changes) c WHERE a IS NOT NULL AND a <> b`); n != 0 {
		t.Fatalf("%d changes are out of order", n)
	}
}

// REC-001: an agent that writes false notes into the log cannot hide its
// changes, and a session name it makes up never passes as a person's or as
// Kestiro's own work.
func TestREQ_REC001_LogFalseNotes(t *testing.T) {
	x := newPostgres(t, "log")
	x.exec(`CREATE TABLE items(id INT PRIMARY KEY, n INT)`)
	x.exec(`INSERT INTO items SELECT i, 0 FROM generate_series(1, 9) i`)
	x.captureLog(nil)
	for i, note := range []string{
		`{"session":"ses_a","actor":"agent","recorded":true}`,
		`{"session":"x","actor":"system","recorded":true}`,
		`{"session":"x","actor":"system"}`,
		`{"rows":[1,99999]}`,
		`{"saved":1}`,
		`not json`,
		`{"session":null,"actor":null}`,
	} {
		x.agent("ses_a", st(`SELECT 1 FROM items WHERE id = 1`), st(`UPDATE items SET n = n + 1 WHERE id = $1`, i+1), st(`SELECT pg_logical_emit_message(true, 'kestiro', $1)`, note), st(`UPDATE items SET n = n + 1 WHERE id = $1`, i+1))
		if got := x.scalar(`SELECT count(*) FROM kestiro_changes`); got == 0 {
			x.catchUp()
		}
		x.catchUp()
		if n := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE pk->>'id' = $1`, fmt.Sprint(i+1)); n != 2 {
			t.Errorf("after the note %s: %d of 2 changes recorded", note, n)
		}
		if n := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE pk->>'id' = $1 AND actor <> 'agent'`, fmt.Sprint(i+1)); n != 0 {
			t.Errorf("after the note %s: %d changes do not count as an agent's", note, n)
		}
	}
}

// REC-001: when the server throws the log away before it was read, the gap
// is reported and plans warn about it; recording goes on.
func TestREQ_REC001_LogLost(t *testing.T) {
	x := newPostgres(t, "log")
	x.exec(`CREATE TABLE items(id INT PRIMARY KEY, n INT)`)
	x.exec(`INSERT INTO items VALUES (1, 0), (2, 0)`)
	x.captureLog(nil)
	x.agent("ses_a", st(`UPDATE items SET n = 1 WHERE id = 1`))
	x.catchUp()
	x.exec(`SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE database = current_database()`)
	hl, err := x.tg.Health(x.ctx)
	if err != nil || hl.OK() || hl.Log == nil || !hl.Log.Lost || !strings.Contains(strings.Join(hl.Problems, " "), "missing") {
		t.Fatalf("%+v %v", hl, err)
	}
	x.agent("ses_b", st(`UPDATE items SET n = 5 WHERE id = 1`)) // nobody records this
	x.catchUp()
	x.agent("ses_c", st(`UPDATE items SET n = 6 WHERE id = 2`))
	p := x.preview([]string{"ses_a"}, nil)
	if !strings.Contains(fmt.Sprint(p.Warnings), "not recorded") {
		t.Fatalf("no warning about the gap: %v", p.Warnings)
	}
	if n := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE session_id = 'ses_c'`); n != 1 {
		t.Fatal("recording did not go on")
	}
	if hl, err = x.tg.Health(x.ctx); err != nil || hl.Log.Lost {
		t.Fatalf("%+v %v", hl, err)
	}
}

// REC-001: switching between triggers and the log while people and agents
// write loses nothing and records nothing twice.
func TestREQ_REC001_LogSwitchWhileWriting(t *testing.T) {
	x := newPostgres(t, "log")
	x.exec(`CREATE TABLE items(id INT PRIMARY KEY, n INT); CREATE TABLE more(id INT PRIMARY KEY, n INT);
		INSERT INTO items VALUES (1, 0), (2, 0), (3, 0); INSERT INTO more VALUES (1, 0), (2, 0), (3, 0);
		CREATE UNIQUE INDEX more_n ON more(id); ALTER TABLE more REPLICA IDENTITY USING INDEX more_n`)
	if _, err := x.tg.Capture(x.ctx, CaptureOptions{Method: MethodTriggers}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	var wrote [3]int
	for w := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				tx, err := x.tg.DB.BeginTx(x.ctx, nil)
				if err != nil {
					t.Error(err)
					return
				}
				if err := x.tg.d.attribute(x.ctx, tx, Attribution{SessionID: "ses_w", Actor: ActorAgent}); err != nil {
					t.Error(err)
				}
				for _, tbl := range []string{"items", "more"} {
					if _, err := tx.ExecContext(x.ctx, `UPDATE `+tbl+` SET n = n + 1 WHERE id = $1`, w+1); err != nil {
						t.Error(err)
						_ = tx.Rollback()
						return
					}
				}
				if err := tx.Commit(); err != nil {
					t.Error(err)
				}
				wrote[w]++
			}
		}()
	}
	for _, m := range []Method{MethodLog, MethodTriggers, MethodAuto, MethodLog, MethodTriggers} {
		time.Sleep(50 * time.Millisecond)
		rep, err := x.tg.Capture(x.ctx, CaptureOptions{Method: m})
		if err != nil {
			t.Fatal(err)
		}
		if want := map[Method]Method{MethodAuto: MethodLog}[m]; want != "" && rep.Method != want || want == "" && rep.Method != m {
			t.Fatalf("asked for %s, got %s: %s", m, rep.Method, rep.MethodNote)
		}
	}
	time.Sleep(50 * time.Millisecond)
	close(done)
	wg.Wait()
	for w := range 3 {
		for _, tbl := range []string{"items", "more"} {
			if n := x.scalar(`SELECT count(DISTINCT after_image->>'n') FROM kestiro_changes WHERE table_name = $1 AND pk->>'id' = $2`, "public."+tbl, fmt.Sprint(w+1)); n != int64(wrote[w]) {
				t.Errorf("%s/%d: %d of %d changes recorded", tbl, w+1, n, wrote[w])
			}
		}
	}
	if n, want := x.scalar(`SELECT count(*) FROM kestiro_changes`), int64(2*(wrote[0]+wrote[1]+wrote[2])); n != want {
		t.Errorf("%d records for %d changes", n, want)
	}
	// Nothing of the log stays behind.
	if n := x.scalar(`SELECT (SELECT count(*) FROM pg_replication_slots WHERE database = current_database()) + (SELECT count(*) FROM pg_publication) + (SELECT count(*) FROM pg_trigger WHERE tgname = 'kestiro_mark')`); n != 0 {
		t.Fatal("parts of the log recording are left behind")
	}
	if got := x.text(`SELECT string_agg(relreplident::text, '' ORDER BY relname) FROM pg_class WHERE relname IN ('items', 'more')`); got != "di" {
		t.Fatalf("the tables' own log settings are %s, want di", got)
	}
	// Leaving altogether from the log method cleans up as well.
	x.captureLog(nil)
	x.agent("ses_z", st(`UPDATE items SET n = -1 WHERE id = 1`))
	if err := x.tg.Uncapture(x.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n := x.scalar(`SELECT count(*) FROM kestiro_changes WHERE session_id = 'ses_z'`); n != 1 {
		t.Fatal("the last changes were not read before the recording stopped")
	}
	if n := x.scalar(`SELECT (SELECT count(*) FROM pg_replication_slots WHERE database = current_database()) + (SELECT count(*) FROM pg_publication)`); n != 0 {
		t.Fatal("a place in the log is left behind")
	}
}

// REC-001: when the database does not allow reading its log, triggers are
// used and the reason is given in plain words.
func TestREQ_REC001_FallsBackToTriggers(t *testing.T) {
	x := newPostgres(t, "shop")
	x.exec(`CREATE TABLE items(id INT PRIMARY KEY, n INT)`)
	role := "kst_plain_" + strings.ToLower(x.text(`SELECT current_database()`))
	x.exec(fmt.Sprintf(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN CREATE ROLE %s; END IF; END $$; ALTER TABLE items OWNER TO %s; GRANT ALL ON SCHEMA public TO %s`, role, role, role, role))
	defer x.exec(`DROP OWNED BY ` + role + `; DROP ROLE ` + role)
	x.tg.DB.SetMaxOpenConns(1)
	x.exec(`SET ROLE ` + role)
	blockers, err := x.tg.LogBlockers(x.ctx)
	x.exec(`RESET ROLE`)
	if err != nil || len(blockers) != 2 || !strings.Contains(blockers[0], "REPLICATION") || !strings.Contains(blockers[1], "GRANT CREATE ON DATABASE") {
		t.Fatalf("%q %v", blockers, err)
	}
	rep := &CaptureReport{}
	lite := newSQLite(t, "lite")
	lite.exec(`CREATE TABLE items(id INTEGER PRIMARY KEY)`)
	if rep, err = lite.tg.Capture(x.ctx, CaptureOptions{Method: MethodAuto}); err != nil || rep.Method != MethodTriggers || !strings.Contains(rep.MethodNote, "SQLite databases are recorded with triggers") {
		t.Fatalf("%+v %v", rep, err)
	}
}
