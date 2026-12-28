// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type helperSQL struct {
	Mark, Clear []string
	Recording   string
}

func helperStatements(t *testing.T) map[string]helperSQL {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "integrations", "statements.json"))
	if err != nil {
		if b, err = os.ReadFile(os.Getenv("KESTIRO_TEST_STATEMENTS")); err != nil {
			t.Skip("the integrations folder is not here")
		}
	}
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]helperSQL{}
	for _, e := range []string{"postgresql", "mysql", "sqlite"} {
		var s helperSQL
		if err := json.Unmarshal(raw[e], &s); err != nil {
			t.Fatal(err)
		}
		out[e] = s
	}
	return out
}

func (x *h) helperSQL() helperSQL {
	all := helperStatements(x.t)
	switch x.tg.Engine {
	case Postgres:
		return all["postgresql"]
	case SQLite:
		return all["sqlite"]
	}
	return all["mysql"]
}

// The statements of the helper libraries mark exactly the agent's part,
// also when one agent's work is inside another's or inside a person's, and
// a transaction that fails leaves no mark behind.
func TestREQ_REC002_HelperMarksExactlyTheAgentsWork(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		s := x.helperSQL()
		x.statements(`CREATE TABLE work(id INTEGER PRIMARY KEY, kind VARCHAR(20), n INTEGER)`)
		conn, err := x.tg.DB.Conn(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		do := func(q string) {
			t.Helper()
			if _, err := conn.ExecContext(x.ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		mark := func(id string) {
			t.Helper()
			for _, q := range s.Mark {
				do(strings.Replace(q, "SESSION", id, 1))
			}
		}
		clear := func() {
			t.Helper()
			for _, q := range s.Clear {
				do(q)
			}
		}
		on := func() (n int) {
			t.Helper()
			if err := conn.QueryRowContext(x.ctx, s.Recording).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		id := 0
		add := func(kind string) { id++; do(fmt.Sprintf(`INSERT INTO work VALUES (%d, '%s', 1)`, id, kind)) }
		if on() != 0 {
			t.Fatal("recording is said to be on before it is")
		}
		if x.tg.Engine != SQLite { // where the table with the mark is not there yet
			do("BEGIN")
			mark("ses_early")
			add("early")
			clear()
			do("COMMIT")
		}
		x.capture(nil)
		if on() == 0 {
			t.Fatal("recording is said to be off")
		}
		do("BEGIN")
		add("person")
		mark("ses_a")
		add("a")
		mark("ses_b")
		add("b")
		mark("ses_a")
		add("a")
		clear()
		clear()
		add("a")
		do(`UPDATE work SET n = 2 WHERE kind = 'person'`)
		clear()
		add("person")
		do("COMMIT")
		add("person")
		do("BEGIN")
		mark("ses_c")
		add("lost")
		if isMySQL(x.tg.d) {
			clear() // variables outlive a rollback; the libraries do this too
		}
		do("ROLLBACK")
		id--
		add("person")
		do("BEGIN")
		mark("ses_c")
		add("c")
		if x.tg.Engine != Postgres { // where the mark ends with the transaction
			clear()
		}
		do("COMMIT")
		add("person")
		if err := x.tg.catchUp(x.ctx); err != nil {
			t.Fatal(err)
		}
		all, err := x.tg.changesWhere(x.ctx, x.tg.DB, "1 = 1")
		if err != nil {
			t.Fatal(err)
		}
		txids := map[string]map[int64]bool{}
		for _, c := range all {
			row := c.After
			if row["kind"] == nil {
				continue
			}
			want := "ses_" + fmt.Sprint(row["kind"])
			actor := ActorAgent
			if row["kind"] == "person" {
				want, actor = "", ActorHuman
				if c.Op == OpUpdate {
					want, actor = "ses_a", ActorAgent
				}
			}
			if c.SessionID != want || c.Actor != actor {
				t.Errorf("%s of %v is recorded as %q by %s", c.Op, row, c.SessionID, c.Actor)
			}
			if txids[want] == nil {
				txids[want] = map[int64]bool{}
			}
			txids[want][c.TxID] = true
		}
		if len(all) != 11 || len(txids["ses_a"]) != 1 || len(txids["ses_c"]) != 1 {
			t.Fatalf("%d changes, transactions %v", len(all), txids)
		}
	})
}

// Every helper library, with the database libraries of its language, against
// real servers: KESTIRO_TEST_HELPERS names what to run, for example
// "node=/work/node/run.sh python=/work/python/run.sh". Each program gets
// the addresses of its databases in PROOF_PG, PROOF_MYSQL, PROOF_MARIADB
// and PROOF_SQLITE and prints "proof <who>" for each library that did its
// steps: see integrations/node/proof/proof.mjs.
func TestREQ_REC002_HelperLibraries(t *testing.T) {
	list := strings.Fields(os.Getenv("KESTIRO_TEST_HELPERS"))
	if len(list) == 0 {
		t.Skip("KESTIRO_TEST_HELPERS is not set")
	}
	for _, e := range list {
		lang, program, _ := strings.Cut(e, "=")
		t.Run(lang, func(t *testing.T) {
			var sources []*h
			cmd := exec.Command("sh", program)
			cmd.Env = os.Environ()
			add := func(name, address string, x *h) {
				id := `INTEGER PRIMARY KEY`
				switch x.tg.Engine {
				case Postgres:
					id = `SERIAL PRIMARY KEY`
				case MySQL, MariaDB:
					id = `INTEGER AUTO_INCREMENT PRIMARY KEY`
				}
				x.exec(`CREATE TABLE work(id ` + id + `, who VARCHAR(80), kind VARCHAR(20), n INTEGER)`)
				x.capture(nil)
				cmd.Env = append(cmd.Env, name+"="+address)
				sources = append(sources, x)
			}
			dir := t.TempDir()
			if base := os.Getenv("KESTIRO_TEST_SHARED"); base != "" { // a folder the containers see too
				var err error
				if dir, err = os.MkdirTemp(base, "sqlite"); err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir)
			}
			file := filepath.Join(dir, "shop.db")
			lite, err := Open(context.Background(), SQLite, newFile(t, file), "shop")
			if err != nil {
				t.Fatal(err)
			}
			defer lite.Close()
			add("PROOF_SQLITE", file, &h{t: t, ctx: context.Background(), tg: lite})
			pg := newPostgres(t, "shop")
			add("PROOF_PG", pg.url, pg)
			if os.Getenv("KESTIRO_TEST_MYSQL_URL") != "" {
				my := newMySQL(t, "shop")
				name := "PROOF_MYSQL"
				if my.tg.Engine == MariaDB {
					name = "PROOF_MARIADB"
				}
				add(name, my.url, my)
			}
			out, err := cmd.CombinedOutput()
			done := map[string]bool{}
			for _, l := range strings.Split(string(out), "\n") {
				if who, ok := strings.CutPrefix(strings.TrimSpace(l), "proof "); ok {
					done[who] = true
				}
			}
			if err != nil || len(done) == 0 || strings.Contains(string(out), "failed "+lang+"/") {
				t.Errorf("%s: %v\n%s", program, err, out)
			}
			seen := map[string]bool{}
			for _, x := range sources {
				for _, who := range x.checkHelperWork() {
					seen[who] = true
				}
			}
			var names []string
			for who := range done {
				names = append(names, who)
				if !seen[who] {
					t.Errorf("%s says it is done, but its changes are not there", who)
				}
			}
			sort.Strings(names)
			t.Logf("%d: %s", len(names), strings.Join(names, " "))
		})
	}
}

// checkHelperWork checks who is recorded for each change, undoes all agents'
// work and checks that exactly the people's rows are left.
func (x *h) checkHelperWork() []string {
	t := x.t
	t.Helper()
	if err := x.tg.catchUp(x.ctx); err != nil {
		t.Fatal(err)
	}
	all, err := x.tg.changesWhere(x.ctx, x.tg.DB, "1 = 1")
	if err != nil {
		t.Fatal(err)
	}
	counts, sessions := map[string]map[string]int{}, map[string]bool{}
	for _, c := range all {
		row := c.After
		who, kind := fmt.Sprint(row["who"]), fmt.Sprint(row["kind"])
		want, actor := "proof."+strings.ReplaceAll(who, "/", "."), ActorAgent
		switch {
		case kind == "inner":
			want += ".inner"
		case kind == "person" && c.Op == OpInsert:
			want, actor = "", ActorHuman
		}
		if c.SessionID != want || c.Actor != actor {
			t.Errorf("%s: %s %s is recorded as %q by %s, want %q", x.tg.Engine, c.Op, kind, c.SessionID, c.Actor, want)
		}
		if want != "" {
			sessions[want] = true
		}
		if counts[who] == nil {
			counts[who] = map[string]int{}
		}
		counts[who][string(c.Op)+" "+kind]++
	}
	var names, ids []string
	for who, c := range counts {
		names = append(names, who)
		if c["insert agent"] != 2 || c["insert inner"] != 1 || c["insert person"] < 2 || c["update person"] != 1 || c["insert lost"] != 0 {
			t.Errorf("%s: %v", who, c)
		}
	}
	for s := range sessions {
		ids = append(ids, s)
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	p := x.preview(ids, nil)
	if _, err := x.tg.Apply(x.ctx, ids, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM work WHERE kind <> 'person' OR n <> 1`); n != 0 {
		t.Errorf("%s: %d rows are not as the people left them", x.tg.Engine, n)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM work`); n < int64(2*len(names)) {
		t.Errorf("%s: only %d of the people's rows are there", x.tg.Engine, n)
	}
	return names
}
