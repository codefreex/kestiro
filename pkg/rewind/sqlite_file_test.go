// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// dbBytes is a database with one table that says who it is.
func dbBytes(t *testing.T, who string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plain.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE who(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO who VALUES (1, '` + who + `')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func whoIs(t *testing.T, dsn string) string {
	t.Helper()
	tg, err := Open(context.Background(), SQLite, dsn, "shop")
	if err != nil {
		t.Errorf("open %s: %v", dsn, err)
		return ""
	}
	defer tg.Close()
	var who string
	if err := tg.DB.QueryRow(`SELECT name FROM who`).Scan(&who); err != nil {
		t.Errorf("read %s: %v", dsn, err)
	}
	return who
}

func files(t *testing.T, dir string) string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

// REC-002: opening a database never makes a file, and says which file is
// wrong and how.
func TestREQ_REC002_OpenNeverMakesADatabaseFile(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	empty := put("empty.db", nil)
	text := put("text.db", []byte(strings.Repeat("this is a text, not a database. ", 40)))
	short := put("short.db", []byte("hi"))
	if err := os.Mkdir(filepath.Join(dir, "folder.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := files(t, dir)
	for _, c := range []struct{ path, want string }{
		{filepath.Join(dir, "nope.db"), "does not exist"},
		{filepath.Join(dir, "no folder", "nope.db"), "does not exist"},
		{empty, "is empty"},
		{text, "is not a SQLite database"},
		{short, "is not a SQLite database"},
		{filepath.Join(dir, "folder.db"), "is a folder"},
	} {
		for _, dsn := range []string{c.path, "sqlite://" + filepath.ToSlash(c.path)} {
			tg, err := Open(context.Background(), SQLite, dsn, "shop")
			if err == nil {
				tg.Close()
				t.Errorf("%s was opened", dsn)
				continue
			}
			if !strings.Contains(err.Error(), c.path) || !strings.Contains(err.Error(), c.want) || core.CodeOf(err) != core.ExitUsage {
				t.Errorf("%s: %v (code %d)", dsn, err, core.CodeOf(err))
			}
		}
	}
	if after := files(t, dir); after != before {
		t.Fatalf("files before: %s\nafter: %s", before, after)
	}
}

// REC-002: characters that mean something in an address are part of the
// file's name. The neighbour is the file that would be opened otherwise.
func TestREQ_REC002_OpenOpensExactlyTheNamedFile(t *testing.T) {
	names := map[string]string{ // name: neighbour
		"my shop.db": "", "café ü 店.db": "", "a#b.db": "a", "100%25.db": "100%.db", "50%.db": "", "x%20y.db": "x y.db", "a&_pragma=b.db": "", "it's;+,=@.db": "",
	}
	if runtime.GOOS != "windows" {
		names["a?b.db"], names[`back\slash.db`], names["?.db"] = "a", "", ""
	}
	for name, other := range names {
		dir := t.TempDir()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, dbBytes(t, "right"), 0o600); err != nil {
			t.Fatal(err)
		}
		if other != "" {
			if err := os.WriteFile(filepath.Join(dir, other), dbBytes(t, "wrong"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before := files(t, dir)
		for _, dsn := range []string{p, filepath.ToSlash(p), "sqlite://" + filepath.ToSlash(p)} {
			if got := whoIs(t, dsn); got != "right" {
				t.Errorf("%s led to %q", dsn, got)
			}
		}
		if after := files(t, dir); after != before {
			t.Errorf("%s: files before: %s, after: %s", name, before, after)
		}
	}
}

// REC-002: a database that another program holds is named once the wait is
// over, and not waited for twice.
func TestREQ_REC002_OpenSaysThatADatabaseIsInUse(t *testing.T) {
	if testing.Short() {
		t.Skip("waits ten seconds")
	}
	p := filepath.Join(t.TempDir(), "shop.db")
	if err := os.WriteFile(p, dbBytes(t, "right"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := liteFile(t, p, `BEGIN EXCLUSIVE`)
	start := time.Now()
	c := checkDatabase(context.Background(), Source{Name: "shop", Engine: SQLite, DSN: p})
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("it took %s", d)
	}
	if !strings.Contains(c.Problem, "another program is using") || !strings.Contains(c.Problem, p) {
		t.Errorf("problem: %s", c.Problem)
	}
	liteRun(t, db, `COMMIT`)
	if got := whoIs(t, p); got != "right" {
		t.Errorf("led to %q", got)
	}
}

func TestREQ_REC002_OpenAddressForms(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "my shop.db")
	if err := os.WriteFile(p, dbBytes(t, "right"), 0o600); err != nil {
		t.Fatal(err)
	}
	slash := filepath.ToSlash(p)
	// The address form of a full path has three slashes, also with a drive.
	if got := whoIs(t, "sqlite:///"+strings.TrimPrefix(slash, "/")); got != "right" {
		t.Errorf("three slashes led to %q", got)
	}
	if got := whoIs(t, "sqlite://"+strings.ReplaceAll(slash, " ", "%20")); got != "right" {
		t.Errorf("a space written as %%20 led to %q", got)
	}
	t.Chdir(dir)
	for _, dsn := range []string{"my shop.db", "./my shop.db", "sqlite://my shop.db"} {
		if got := whoIs(t, dsn); got != "right" {
			t.Errorf("%s led to %q", dsn, got)
		}
	}
}

func TestREQ_REC002_OpenLinkAndReadOnlyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "real.db")
	if err := os.WriteFile(p, dbBytes(t, "right"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	if got := whoIs(t, p); got != "right" {
		t.Errorf("a read-only file led to %q", got)
	}
	link, gone := filepath.Join(dir, "link.db"), filepath.Join(dir, "gone.db")
	if err := os.Symlink(p, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if got := whoIs(t, link); got != "right" {
		t.Errorf("a link led to %q", got)
	}
	if err := os.Symlink(filepath.Join(dir, "nothing.db"), gone); err != nil {
		t.Fatal(err)
	}
	if tg, err := Open(context.Background(), SQLite, gone, "shop"); err == nil {
		tg.Close()
		t.Error("a link to nothing was opened")
	}
	if strings.Contains(files(t, dir), "nothing.db") {
		t.Error("a file was made through the link")
	}
}
