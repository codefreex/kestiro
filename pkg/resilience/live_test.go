// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"bytes"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// These tests use real databases where the machine has them: a server given
// by its address, and Docker for the throwaway databases.

func liveDB(t *testing.T, k *kit, engine rewind.Engine, name string) *sql.DB {
	t.Helper()
	env := map[rewind.Engine]string{rewind.Postgres: "KESTIRO_TEST_PG17", rewind.MySQL: "KESTIRO_TEST_MYSQL_URL"}[engine]
	at := os.Getenv(env)
	if at == "" {
		t.Skip("needs a database server in " + env)
	}
	db := fmt.Sprintf("res_%d", time.Now().UnixNano())
	dsn := func(d string) string {
		if engine == rewind.MySQL {
			return fmt.Sprintf(at, d)
		}
		u, err := url.Parse(at)
		if err != nil {
			t.Fatal(err)
		}
		u.Path = "/" + d
		return u.String()
	}
	first := map[rewind.Engine]string{rewind.Postgres: "postgres", rewind.MySQL: "mysql"}[engine]
	admin, err := rewind.Open(k.ctx, engine, dsn(first), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.DB.Exec("CREATE DATABASE " + db); err != nil {
		t.Fatal(err)
	}
	x, err := rewind.Open(k.ctx, engine, dsn(db), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		x.Close()
		_, _ = admin.DB.Exec("DROP DATABASE " + db)
		admin.Close()
	})
	if err := k.l.SaveSource(k.ctx, rewind.Source{Name: name, Engine: engine, DSN: dsn(db)}); err != nil {
		t.Fatal(err)
	}
	return x.DB
}

func eachEngine(t *testing.T, fn func(t *testing.T, k *kit, e rewind.Engine, db *sql.DB)) {
	for _, e := range []rewind.Engine{rewind.Postgres, rewind.MySQL} {
		t.Run(string(e), func(t *testing.T) {
			k := setup(t)
			fn(t, k, e, liveDB(t, k, e, "Shop"))
		})
	}
}

func script(t *testing.T, db *sql.DB, text string) {
	t.Helper()
	for _, q := range strings.Split(text, ";") {
		if strings.TrimSpace(q) != "" {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
}

func TestREQ_DET026_RealDatabases(t *testing.T) {
	eachEngine(t, func(t *testing.T, k *kit, e rewind.Engine, db *sql.DB) {
		script(t, db, healthScript)
		seedHealth(t, db)
		checkHealth(t, k, "Shop")
	})
}

func TestREQ_REC009_RealDatabases(t *testing.T) {
	eachEngine(t, func(t *testing.T, k *kit, e rewind.Engine, db *sql.DB) {
		script(t, db, `CREATE TABLE orders(id INTEGER PRIMARY KEY, status VARCHAR(20), total DECIMAL(10,2), sent BOOLEAN, updated_at TIMESTAMP NULL);
			INSERT INTO orders VALUES (1,'paid',9.50,true,'2026-12-01 10:00:00');
			INSERT INTO orders VALUES (2,'paid',9.50,false,'2026-12-01 10:00:00')`)
		k.Now = func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }
		yes := map[rewind.Engine]string{rewind.Postgres: "true", rewind.MySQL: "1"}[e]
		it := k.save(KindJobs, "Orders", 0, Jobs{Place: "Shop", Table: "orders", Steps: []JobStep{{Name: "payment", Done: "t.status = 'paid'"}, {Name: "sending", Done: "t.sent", Way: Way{Set: map[string]string{"sent": yes, "updated_at": "2026-12-02 09:00:00"}}}}})
		res := into[JobsResult](t, k.run(it))
		if len(res.Cases) != 1 {
			t.Fatalf("%+v", res)
		}
		p, err := k.Plan(k.ctx, it.ID, map[string]string{res.Cases[0].ID: "finish"})
		if err != nil {
			t.Fatal(err)
		}
		if p, err = k.ApplyRepair(k.ctx, p.ID, p.Digest, "anna"); err != nil || p.Status != "applied" {
			t.Fatalf("%v %+v", err, p)
		}
		var sent bool
		if err := db.QueryRow(`SELECT sent FROM orders WHERE id=2`).Scan(&sent); err != nil || !sent {
			t.Fatalf("sent %v: %v", sent, err)
		}
		u, err := k.UndoRepair(k.ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if u, err = k.ApplyRepair(k.ctx, u.ID, u.Digest, "anna"); err != nil || u.Status != "applied" {
			t.Fatalf("undo: %v %+v", err, u)
		}
	})
}

// dump runs the dump program of a server that runs in a container.
func dump(t *testing.T, to string, args ...string) {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"exec"}, args...)...)
	var out, bad bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &bad
	if err := cmd.Run(); err != nil {
		t.Fatalf("dump: %v %s", err, bad.String())
	}
	if err := os.WriteFile(to, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestREQ_EID010_DatabaseBackupIsRestoredAndTimed(t *testing.T) {
	names := map[rewind.Engine]string{rewind.Postgres: os.Getenv("KESTIRO_TEST_PG17_CONTAINER"), rewind.MySQL: os.Getenv("KESTIRO_TEST_MYSQL_CONTAINER")}
	if names[rewind.Postgres] == "" || names[rewind.MySQL] == "" {
		t.Skip("needs the names of the containers of both servers")
	}
	eachEngine(t, func(t *testing.T, k *kit, e rewind.Engine, db *sql.DB) {
		script(t, db, healthScript)
		seedHealth(t, db)
		var name string
		q := "SELECT current_database()"
		if e == rewind.MySQL {
			q = "SELECT DATABASE()"
		}
		if err := db.QueryRow(q).Scan(&name); err != nil {
			t.Fatal(err)
		}
		box := filepath.Join(k.dir, "backups")
		if err := os.MkdirAll(box, 0o700); err != nil {
			t.Fatal(err)
		}
		good := filepath.Join(box, "shop.dump")
		holds := HoldsPostgres
		if e == rewind.Postgres {
			dump(t, good, names[e], "pg_dump", "-U", "postgres", "-Fc", name)
		} else {
			holds = HoldsMySQL
			dump(t, good, "-e", "MYSQL_PWD="+os.Getenv("KESTIRO_TEST_MYSQL_PASSWORD"), names[e], "mysqldump", "-uroot", "--single-transaction", name)
		}
		it := k.save(KindBackup, "Shop", 0, Backup{Holds: holds, Protects: "Shop", Folder: box, Rules: []Rule{{Name: "orders without a total", SQL: "SELECT id FROM orders WHERE total IS NULL"}}})
		r, err := k.TestRestore(k.ctx, it.ID, "anna")
		if err != nil {
			t.Fatal(err)
		}
		res := into[RestoreResult](t, r)
		t.Logf("%s: %s (fetch %d ms, start %d ms, load %d ms, check %d ms, %s)", e, r.Summary, res.FetchMS, res.StartMS, res.LoadMS, res.CheckMS, res.Image)
		if r.Status != StatusOK || len(res.Tables) != 3 || res.Rows != 30+30+61 || res.TotalMS <= 0 {
			t.Fatalf("%s %+v", r.Summary, res)
		}
		for _, x := range res.Tables {
			if x.Live == nil || *x.Live != x.Rows {
				t.Errorf("%s: %+v", x.Name, x)
			}
		}
		// A rule that is broken, a dump that is cut off and a table that is
		// missing are found.
		bad := filepath.Join(box, "zz.sql")
		if e == rewind.Postgres {
			dump(t, bad, names[e], "pg_dump", "-U", "postgres", "--no-owner", "-T", "customers", name)
		} else {
			dump(t, bad, "-e", "MYSQL_PWD="+os.Getenv("KESTIRO_TEST_MYSQL_PASSWORD"), names[e], "mysqldump", "-uroot", "--ignore-table="+name+".customers", name)
		}
		b, _ := os.ReadFile(bad)
		if err := os.WriteFile(bad, b[:len(b)-250], 0o600); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(time.Minute)
		_ = os.Chtimes(bad, later, later)
		it = k.save(KindBackup, "Shop", 0, Backup{Holds: holds, Protects: "Shop", Folder: box, Rules: []Rule{{Name: "cheap", SQL: "SELECT id FROM orders WHERE total > 40"}}})
		if r, err = k.TestRestore(k.ctx, it.ID, "anna"); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(into[RestoreResult](t, r).Problems, "\n")
		for _, want := range []string{"stopped halfway", `"cheap"`, "customers"} {
			if !strings.Contains(all, want) {
				t.Errorf("not found: %s in\n%s", want, all)
			}
		}
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label="+testLabel, "--filter", "name="+os.Getenv("KESTIRO_CONTAINER_PREFIX")+"restore-").Output()
		if strings.TrimSpace(string(out)) != "" {
			t.Errorf("a throwaway database is still there: %s", out)
		}
	})
}
