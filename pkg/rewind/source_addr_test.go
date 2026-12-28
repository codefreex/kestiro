// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourcesOfTheSameDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	a, b := newFile(t, filepath.Join(dir, "a.db")), newFile(t, filepath.Join(dir, "b.db"))
	lite := func(dsn string) Source { return Source{Engine: SQLite, DSN: dsn} }
	pg := func(dsn string) Source { return Source{Engine: Postgres, DSN: dsn} }
	my := func(dsn string) Source { return Source{Engine: MySQL, DSN: dsn} }
	list := []struct {
		x, y Source
		same bool
	}{
		{lite(a), lite("./a.db"), true},
		{lite(a), lite("sqlite://" + filepath.ToSlash(a)), true},
		{lite(a), lite(b), false},
		{lite(a), lite(filepath.Join(dir, "gone.db")), false},
		{lite(filepath.Join(dir, "gone.db")), lite("gone.db"), true},
		{lite(a), pg("postgres://u@h/a.db"), false},
		{pg("postgres://u:one@h/shop"), pg("postgres://v:two@H:5432/shop?sslmode=disable"), true},
		{pg("postgres://u@h/shop"), pg("host=h user=u dbname=shop"), true},
		{pg("postgres://u@h/shop"), pg("postgres://u@h/blog"), false},
		{pg("postgres://u@h/shop"), pg("postgres://u@h2/shop"), false},
		{pg("host=/run/pg user=u dbname=shop"), pg("host=/run/pg user=v dbname=shop"), true},
		{pg("host=/run/pg user=u dbname=shop"), pg("host=/run/other user=u dbname=shop"), false},
		{my("mysql://u:one@h/shop"), Source{Engine: MariaDB, DSN: "mariadb://u:two@h:3306/shop"}, true},
		{my("mysql://u@h/shop"), my("mysql://u@h:3307/shop"), false},
		{my("mysql://u@h/shop"), pg("postgres://u@h:3306/shop"), false},
	}
	if link := filepath.Join(dir, "link.db"); os.Symlink(a, link) == nil {
		list = append(list, struct {
			x, y Source
			same bool
		}{lite(a), lite(link), true})
	}
	for _, c := range list {
		if c.x.SameDatabase(c.y) != c.same || c.y.SameDatabase(c.x) != c.same {
			t.Errorf("%s and %s: same should be %v", c.x.DSN, c.y.DSN, c.same)
		}
	}
	if err := CreateSQLite(context.Background(), a); err == nil {
		t.Error("an existing database was made anew")
	}
	if got := sqliteURI("//server/share/a b#1.db"); got != "file:////server/share/a%20b%231.db" {
		t.Errorf("a file in a network folder: %s", got)
	}
}

// passwordForms are addresses that Address accepts. Each password is written
// in pieces that start with HUN, so any of them shows up in a search.
var passwordForms = []struct {
	engine Engine
	dsn    string
	want   []string // what a person needs to tell databases apart
}{
	{MySQL, "app:HUNTER2secret@tcp(db.internal:3306)/shop", []string{"app", "db.internal:3306", "shop"}},
	{MySQL, "mysql://app:HUNTER2@HUNsecret@dbhost/shop", []string{"app", "dbhost:3306", "shop"}},
	{MySQL, "app:HUN/TER2@HUN@unix(/run/mysql.sock)/shop", []string{"app", "/run/mysql.sock", "shop"}},
	{MariaDB, "mariadb://app:HUN2@dbhost:3307/shop?password=HUN3", []string{"dbhost:3307", "shop"}},
	{Postgres, "host=db user=app password='HUNTER2 HUNsecret' dbname=shop", []string{"app", "db:5432", "shop"}},
	{Postgres, "host=db user=app password=HUN2 dbname=shop", []string{"db:5432", "shop"}},
	{Postgres, "host=db user=app password=HUN#HUN2secret dbname=shop", []string{"db:5432", "shop"}},
	{Postgres, "host=/run/pg user=app password=HUN2 dbname=shop", []string{"/run/pg", "shop"}},
	{Postgres, "postgres://app:HUN2@dbhost/shop?sslpassword=HUN3", []string{"dbhost:5432", "shop"}},
	{Postgres, "postgres://app:HUN%40HUN2@[::1]:5433/shop", []string{"[::1]:5433", "shop"}},
	{Postgres, "postgres://app:HUN%3A%2F%3F%23%40TER@dbhost/shop", []string{"app", "dbhost:5432", "shop"}},
	{Postgres, "postgresql://app:HUN:TER@db-1.example.com:5433/shop?sslmode=require", []string{"app", "db-1.example.com:5433", "shop"}},
	{Postgres, "postgres://app:HUN@db1:5432,db2:5433/my-shop", []string{"app", "db1:5432", "my-shop"}},
	{Postgres, "postgres://app@dbhost/shop?password=HUN", []string{"app", "dbhost:5432", "shop"}},
	{Postgres, "postgres://dbhost/shop?user=app&password=HUN", []string{"app", "dbhost:5432", "shop"}},
	{Postgres, "host=db user=app password=HUN@HUN:HUN/HUN?HUN dbname=shop", []string{"app", "db:5432", "shop"}},
	{MySQL, "mysql://app:HUN:TER@dbhost/shop", []string{"app", "dbhost:3306", "shop"}},
	{MySQL, "mysql://app:HUN%2F%40TER@[::1]:3307/shop", []string{"app", "[::1]:3307", "shop"}},
	{MySQL, "mysql://app:HUN@dbhost/shop?socket=/run/mysql.sock", []string{"app", "/run/mysql.sock", "shop"}},
	{MySQL, "app:HUN:TER?x#y@tcp(db.internal:3306)/shop?tls=false", []string{"app", "db.internal:3306", "shop"}},
	{MySQL, "app:HUN/TER@tcp(db.internal:3306)/shop", []string{"app", "db.internal:3306", "shop"}},
}

// brokenForms do not say clearly where the password ends.
var brokenForms = []struct {
	engine Engine
	dsn    string
}{
	{MySQL, "mysql://app:12/HUNTER@dbhost/shop"},
	{MySQL, "mysql://app:HUN#TER@dbhost/shop"},
	{Postgres, "postgres://app:12#HUN@dbhost/shop"},
	{Postgres, "postgres://app:12?HUN@dbhost/shop"},
	{Postgres, "postgres://app:HUN/TER@dbhost/shop"},
	{Postgres, "host=db password='HUNTER"},
	{MySQL, "app:HUNTER@dbhost/shop"},
	{"other", "app:HUNTER@dbhost/shop"},
	// A second @: the driver takes what follows the first one for the server.
	{Postgres, "postgres://app:x@HUNTER@dbhost/shop"},
	{Postgres, "postgresql://app:x@HUNTER@dbhost:5432/shop?sslmode=disable"},
	{Postgres, "postgres://app:@HUNTER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN@TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN,TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN:5432,y@dbhost/shop"},
	{Postgres, "postgres://app:x@[HUN]@dbhost/shop"},
	{Postgres, "postgres://app@corp:HUN@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN/TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN:12/TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN?a=TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN#TER@dbhost/shop"},
	{Postgres, "postgres://app:x@HUN%40dbhost/shop"},
	{Postgres, "postgres://app:x@HUN%3Ay/shop"},
	{Postgres, "postgres://app:x@HUN%23y%2Fz/shop"},
	{Postgres, "postgres://app%3AHUN@dbhost/shop"},
	{Postgres, "postgres://app:HUN:TER/x@dbhost/shop"},
	{Postgres, "postgres://app:12/HUN?x=TER@dbhost/shop"},
	{Postgres, "postgres://app:12/HUN#TER@dbhost/shop"},
	{Postgres, "postgres://app:12?a=b&dbname=HUN@dbhost/shop"},
	{Postgres, "postgres://dbhost/HUN%40x"},
	{Postgres, "postgres://dbhost/shop?user=app&password=x&dbname=HUN"},
	{Postgres, "postgres://dbhost/shop?password=x&user=HUN"},
	{Postgres, "POSTGRES://app:HUN@dbhost/shop?sslmode=disable"},
	{Postgres, "host=db user=app password=x dbname=shop@HUN"},
	{Postgres, "host=x@HUN user=app dbname=shop"},
	{MySQL, "mysql://app@corp:HUN@dbhost/shop"},
	{MySQL, "mysql://app:12?HUN@dbhost/shop"},
	{MySQL, "mysql://app:x@HUN/TER@dbhost/shop"},
	{MySQL, "mysql://app:x@HUN:12/TER@dbhost/shop"},
	{MySQL, "mysql://app:x@HUN?TER@dbhost/shop"},
	{MySQL, "mysql://app:x@HUN#TER@dbhost/shop"},
	{MySQL, "mysql://app:12/HUN#TER@dbhost/shop"},
	{MySQL, "mysql://app:x@HUN%40y/shop"},
	{MySQL, "mysql://app%3AHUN@dbhost/shop"},
	{MySQL, "mysql://dbhost/HUN%40x"},
	{MySQL, "mysql://app:HUN@tcp(dbhost)/shop"},
	{MariaDB, "mariadb://app:x@HUN/TER@dbhost/shop"},
	{MySQL, "app:HUN/TER@tcp(dbhost:3306)"},
	{MySQL, "app:HUN@tcp/TER@tcp(dbhost:3306)"},
	{MySQL, "app:x@tcp/HUN?y@tcp(dbhost:3306)"},
	{MySQL, "app:x@tcp(HUN)/TER?y@tcp(dbhost:3306)"},
	{MySQL, "app:x@tcp(HUN)/TER#y@tcp(dbhost:3306)"},
	{MySQL, "app:x@tcp(y@HUN)/shop"},
	{MySQL, "app:x@unix(@HUN)/shop"},
}

// What the driver answers can name the wrong part as well.
func TestREQ_REC002_AnUnclearAddressIsNotInErrors(t *testing.T) {
	for _, x := range []struct {
		engine Engine
		dsn    string
	}{
		{Postgres, "postgres://app:x@HUNTER@127.0.0.1:1/shop"},
		{Postgres, "postgres://app:x@HUNTER%zz/shop"},
		{Postgres, "postgres://127.0.0.1:1/HUN%40x"},
		{MySQL, "mysql://app:12/HUN@127.0.0.1:1/shop"},
		{MySQL, "app:x@tcp(y@HUN)/shop"},
	} {
		_, err := Open(context.Background(), x.engine, x.dsn, "shop")
		if err == nil || strings.Contains(err.Error(), "HUN") || !strings.Contains(err.Error(), "%40") {
			t.Errorf("%s: %v", x.dsn, err)
		}
	}
	if _, err := Open(context.Background(), Postgres, "postgres://app:HUN@127.0.0.1:1/shop?sslmode=disable", "shop"); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("a clear address: %v", err)
	}
}

func TestREQ_REC002_ShownAddressHasNoPassword(t *testing.T) {
	ctx, l := context.Background(), newLocal(t)
	check := func(engine Engine, dsn string, want []string) {
		s := Source{Name: "shop", Engine: engine, DSN: dsn}
		got := s.Shown()
		if strings.Contains(got, "HUN") || strings.Contains(got, "12") {
			t.Errorf("%s is shown as %s", dsn, got)
		}
		for _, w := range append(want, engine.Label()) {
			if len(want) == 0 && w != got || len(want) > 0 && w != engine.Label() && !strings.Contains(got, w) {
				t.Errorf("%s is shown as %q, without %q", dsn, got, w)
			}
		}
		if err := l.SaveSource(ctx, s); err != nil {
			t.Fatal(err)
		}
		// An earlier version kept more.
		var saved string
		read := func() string {
			if err := l.db.QueryRowContext(ctx, `SELECT dsn_display FROM rewind_sources WHERE name='shop'`).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			return saved
		}
		if read() != got {
			t.Errorf("%s was saved as %s", dsn, saved)
		}
		if _, err := l.db.ExecContext(ctx, `UPDATE rewind_sources SET dsn_display=? WHERE name='shop'`, dsn); err != nil {
			t.Fatal(err)
		}
		back, err := l.Source(ctx, "shop")
		if err != nil || back.Display != got || back.DSN != dsn || read() != got {
			t.Errorf("%s: read as %q and left as %q, %v", dsn, back.Display, saved, err)
		}
	}
	for _, f := range passwordForms {
		check(f.engine, f.dsn, f.want)
	}
	for _, f := range brokenForms {
		check(f.engine, f.dsn, nil)
	}
	lite := Source{Engine: SQLite, DSN: filepath.Join(t.TempDir(), "my shop.db")}
	if got := lite.Shown(); got != lite.DSN {
		t.Errorf("a file is shown as %s", got)
	}
}
