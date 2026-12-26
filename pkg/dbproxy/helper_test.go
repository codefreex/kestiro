// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type helperStatements struct {
	Mark, Clear []string
	Recording   string
}

func readHelperStatements(t *testing.T) map[string]helperStatements {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "integrations", "statements.json"))
	if os.IsNotExist(err) {
		t.Skip("the integrations folder is not here")
	}
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]helperStatements{}
	for _, e := range []string{"postgresql", "mysql", "sqlite"} {
		var s helperStatements
		if err := json.Unmarshal(raw[e], &s); err != nil || len(s.Mark) == 0 || len(s.Clear) == 0 || s.Recording == "" {
			t.Fatalf("%s: %+v %v", e, s, err)
		}
		out[e] = s
	}
	return out
}

// The proxy and all helper libraries use the same statements.
func TestREQ_REC002_HelperStatementsAreTheSameEverywhere(t *testing.T) {
	all := readHelperStatements(t)
	pg, my := all["postgresql"], all["mysql"]
	if len(pg.Mark) != 1 || pg.Mark[0] != helperPGMark || len(pg.Clear) != 1 || pg.Clear[0] != helperPGClear {
		t.Fatalf("PostgreSQL statements differ from integrations/statements.json")
	}
	if len(my.Mark) != 1 || my.Mark[0] != helperMyMark || len(my.Clear) != 1 || my.Clear[0] != helperMyClear {
		t.Fatalf("MySQL statements differ from integrations/statements.json")
	}
	for lang, file := range map[string]string{
		"node":   "node/index.js",
		"python": "python/src/kestiro_session/_statements.py",
		"php":    "php/src/Statements.php",
		"go":     "go/statements.go",
		"java":   "java/src/main/java/io/kestiro/session/Statements.java",
		"dotnet": "dotnet/Kestiro.Session/Statements.cs",
		"ruby":   "ruby/lib/kestiro/session/statements.rb",
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "integrations", filepath.FromSlash(file)))
		if err != nil {
			t.Errorf("%s: %v", lang, err)
			continue
		}
		for engine, s := range all {
			for _, q := range append(append(append([]string{}, s.Mark...), s.Clear...), s.Recording) {
				if !strings.Contains(string(b), `"`+q+`"`) {
					t.Errorf("%s: %s does not have this %s statement word for word: %s", lang, file, engine, q)
				}
			}
		}
	}
}

func TestREQ_GRD017_HelperTextIsExact(t *testing.T) {
	mark := func(m, id string) string { return strings.Replace(m, "SESSION", id, 1) }
	for _, m := range [][2]string{{helperPGMark, helperPGClear}, {helperMyMark, helperMyClear}} {
		for _, q := range []string{m[1], mark(m[0], "ses_1"), " " + mark(m[0], "a.B-9:@/+=_") + " ;", "/*!50000 " + mark(m[0], "x") + " */",
			mark(m[0], "x") + " /*application:Shop,controller:orders*/", "/* app */ " + m[1] + " /*a*/ /*b*/;", m[1] + "; /*traceparent='00-1'*/"} {
			if !helperText(q, m[0], m[1]) {
				t.Errorf("not recognised: %s", q)
			}
		}
		for _, q := range []string{
			mark(m[0], ""), mark(m[0], "a'b"), mark(m[0], "a', true), pg_sleep(9), set_config('x', '"), mark(m[0], `a\`), mark(m[0], "a b"), mark(m[0], strings.Repeat("a", 129)),
			mark(m[0], "x") + "; DELETE FROM t", m[1] + "; DELETE FROM t", strings.Replace(mark(m[0], "x"), "'agent'", "'human'", 1), "/*!50000 " + m[1], "",
			"/*!50000 DELETE FROM t */ " + m[1], m[1] + " /*!50000 , @a = 1 */", m[1] + " /*M! , @a = 1 */", m[1] + " /*+ hint */", "/* a /* b */ DELETE FROM t */ " + m[1], "/* a", "/**/", m[1] + "*/",
		} {
			if helperText(q, m[0], m[1]) {
				t.Errorf("must not pass: %s", q)
			}
		}
	}
}

// A program that marks its own work and runs behind the proxy keeps
// working, and its work carries the proxy's session.
func TestREQ_GRD017_HelpersBehindTheProxy(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		env := newEnv(t, enforcePolicy, true, nil)
		cl := env.client(nil)
		cl.query("BEGIN")
		if r := cl.query(strings.Replace(helperPGMark, "SESSION", "ses_forged", 1)); r.err != nil || r.status != 'T' {
			t.Fatalf("mark: %+v", r)
		}
		if r := cl.query("UPDATE orders SET status = 'paid' WHERE id = 7"); r.err != nil {
			t.Fatalf("UPDATE: %+v", r)
		}
		if r := cl.query(helperPGClear); r.err != nil {
			t.Fatalf("clear: %+v", r)
		}
		cl.query("COMMIT")
		if rec, ok := env.pg.ran(`^UPDATE orders`); !ok || rec.Session != env.sessionID() || rec.Session == "ses_forged" {
			t.Fatalf("UPDATE ran with session %q", rec.Session)
		}
		if _, ok := env.pg.ran(`kestiro\.outer`); ok {
			t.Fatal("the helper's statement reached the server")
		}
		m := withoutHelper(parseMsg("s1", helperPGClear, []uint32{25}))
		if p, err := readParse(m.payload); err != nil || p.name != "s1" || p.query != helperPGNothing || len(p.oids) != 1 {
			t.Fatalf("prepared: %+v %v", p, err)
		}
		// Anything else that touches the settings stays refused.
		if r := cl.query("SELECT set_config('kestiro.actor', 'human', true)"); r.err == nil {
			t.Fatal("another way to set it was let through")
		}
	})
	t.Run("mysql", func(t *testing.T) {
		e := newMyEnv(t, true, nil)
		db := e.open(nil)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{strings.Replace(helperMyMark, "SESSION", "ses_forged", 1), "/*!50000 " + strings.Replace(helperMyMark, "SESSION", "ses_forged", 1) + " */",
			`INSERT INTO t VALUES (1)`, helperMyClear} {
			if _, err := tx.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(e.my.seen(), "\n")
		if strings.Contains(got, "ses_forged") || strings.Contains(got, "kestiro_outer") || !strings.Contains(got, "SET @kestiro_session_id = '"+e.sessionID()+"'") {
			t.Fatalf("the server saw:\n%s", got)
		}
		if _, err := db.Exec("SET @kestiro_actor = 'human'"); err == nil {
			t.Fatal("another way to set it was let through")
		}
	})
}

// Functions that a supported server has given up: MySQL 9 no longer has MD5
// and SHA1 built in.
func TestREQ_REC002_HelperStatementsUseLastingFunctions(t *testing.T) {
	for _, s := range []string{helperMyMark, helperMyClear} {
		for _, gone := range []string{"MD5(", "SHA1(", "SHA("} {
			if strings.Contains(strings.ToUpper(s), gone) {
				t.Errorf("%s in %s", gone, s)
			}
		}
	}
}
