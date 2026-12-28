// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// liteFile opens a database file with the plain driver, like a shop would.
func liteFile(t *testing.T, path, script string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteURI(path)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	liteRun(t, db, script)
	return db
}

func liteRun(t *testing.T, db *sql.DB, script string) {
	t.Helper()
	if _, err := db.Exec(script); err != nil {
		t.Fatalf("%s: %v", script, err)
	}
}

// liteOrders is who ordered, and whether the database is whole.
func liteOrders(t *testing.T, path string) string {
	t.Helper()
	db := liteFile(t, path, `SELECT 1`)
	defer db.Close()
	var whole string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&whole); err != nil {
		return err.Error()
	}
	if whole != "ok" {
		return whole
	}
	var who sql.NullString
	if err := db.QueryRow(`SELECT group_concat(who, ' ') FROM (SELECT DISTINCT who FROM orders ORDER BY who)`).Scan(&who); err != nil {
		return err.Error()
	}
	return who.String
}

const (
	liteShop = `CREATE TABLE orders(id INTEGER PRIMARY KEY, who TEXT, note TEXT); INSERT INTO orders(who, note) VALUES ('anna', 'x'), ('ben', 'x')`
	liteMany = `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 600) INSERT INTO orders(who, note) SELECT 'agent', hex(randomblob(200)) FROM n`
)

func copyOver(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// leftOut checks that a plan does not touch the database and says why.
func leftOut(t *testing.T, p *Plan, want ...string) {
	t.Helper()
	for _, s := range p.Steps {
		if strings.Contains(s.Ref, "shop.db") {
			t.Errorf("%s is in the plan as %s, write=%v", s.Ref, s.Kind, s.Write)
		}
	}
	said := strings.Join(p.CannotUndo, "\n")
	for _, w := range want {
		if !strings.Contains(said, w) {
			t.Errorf("the plan does not say %q: %s", w, said)
		}
	}
}

// REC-014: what people committed is still in the file beside the database.
// An older main file under it would break the database.
func TestREQ_REC014_ALiveDatabaseWithALogIsLeftAlone(t *testing.T) {
	l, root, shop := newLocal(t), t.TempDir(), t.TempDir()
	live, here := filepath.Join(shop, "shop.db"), filepath.Join(root, "shop.db")
	db := liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('carl')`)
	bring := func() { // as a crash leaves them: without the -shm file
		copyOver(t, live, here)
		copyOver(t, live+"-wal", here+"-wal")
	}
	bring()
	put(t, root, "readme.txt", "mine")
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() {
		put(t, root, "readme.txt", "agent")
		liteRun(t, db, liteMany+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('dora')`)
		bring()
	})
	liteRun(t, db, `INSERT INTO orders(who, note) SELECT 'person', hex(randomblob(300)) FROM orders LIMIT 200`)
	copyOver(t, live+"-wal", here+"-wal")
	main, log := text(t, root, "shop.db"), text(t, root, "shop.db-wal")

	f := openFolder(t, l, root)
	leftOut(t, f.preview(nil, "ses_1"), "shop.db", "recover capture --sqlite")
	f.undo(nil, "ses_1")
	if text(t, root, "readme.txt") != "mine" {
		t.Error("readme.txt did not come back")
	}
	if text(t, root, "shop.db") != main || text(t, root, "shop.db-wal") != log {
		t.Error("the files of the database were changed")
	}
	if got := liteOrders(t, here); got != "agent anna ben carl dora person" {
		t.Errorf("orders after the recovery: %s", got)
	}
}

// REC-014: a customer orders while the agent's command runs.
func TestREQ_REC014_AnOrderDuringTheActionStays(t *testing.T) {
	ctx, l, root := context.Background(), newLocal(t), t.TempDir()
	path := filepath.Join(root, "shop.db")
	db := liteFile(t, path, liteShop)
	put(t, root, "readme.txt", "mine")
	if err := l.SaveSource(ctx, Source{Name: "webshop", Engine: SQLite, DSN: path}); err != nil {
		t.Fatal(err)
	}
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() {
		put(t, root, "readme.txt", "agent")
		liteRun(t, db, `DELETE FROM orders WHERE who='ben'; INSERT INTO orders(who) VALUES ('customer')`)
	})
	f := openFolder(t, l, root)
	leftOut(t, f.preview(nil, "ses_1"), "shop.db", "kestiro recover preview ses_1 --source webshop")
	// The database stays open: on Windows it could not be replaced at all.
	rec := f.undo(nil, "ses_1")
	if got := liteOrders(t, path); got != "anna customer" {
		t.Errorf("orders after the recovery: %s", got)
	}
	if text(t, root, "readme.txt") != "mine" {
		t.Error("readme.txt did not come back")
	}
	if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	// A choice in the plan does not open the way either.
	leftOut(t, f.preview(map[string]Resolution{"files/shop.db": ResolveOriginal}, "ses_1"), "shop.db")
}

// REC-014: recoveries that an earlier version began can still hold a step
// for a database.
func TestREC014_NoWriteReplacesALiveDatabase(t *testing.T) {
	ctx, l, root := context.Background(), newLocal(t), t.TempDir()
	path := filepath.Join(root, "shop.db")
	db := liteFile(t, path, liteShop)
	put(t, root, "a.txt", "a")
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() { liteRun(t, db, `DELETE FROM orders`) })
	f := openFolder(t, l, root)
	ch, err := f.c.Changes(ctx, StoreChangeFilter{Sessions: []string{"ses_1"}, ID: "shop.db", Object: ObjectFiles})
	if err != nil || len(ch) != 1 {
		t.Fatalf("changes = %v, %v", ch, err)
	}
	var no *refusedErr
	if err := f.conn.Put(ctx, ObjectFiles, "shop.db", ch[0].Before, ""); !errors.As(err, &no) {
		t.Errorf("replaced: %v", err)
	}
	if err := f.conn.Put(ctx, ObjectFiles, "shop.db", Row{"kind": kindFolder}, ""); !errors.As(err, &no) {
		t.Errorf("replaced with a folder: %v", err)
	}
	if err := f.conn.Delete(ctx, ObjectFiles, "shop.db", ""); !errors.As(err, &no) {
		t.Errorf("deleted: %v", err)
	}
	if got := liteOrders(t, path); got != "" {
		t.Errorf("orders = %s", got)
	}
	for _, x := range files2(t, root) {
		if strings.HasPrefix(x, ".kestiro-") {
			t.Errorf("%s was left behind", x)
		}
	}
}

func files2(t *testing.T, dir string) []string { return strings.Fields(files(t, dir)) }

// REC-014: a database that is gone comes back, with the log that belongs to
// it, and only while nothing newer stands there.
func TestREQ_REC014_ADeletedDatabaseComesBackWithItsLog(t *testing.T) {
	ctx, l, root, shop := context.Background(), newLocal(t), t.TempDir(), t.TempDir()
	live, here := filepath.Join(shop, "shop.db"), filepath.Join(root, "data", "shop.db")
	liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('carl')`)
	put(t, root, "data/other.txt", "x")
	copyOver(t, live, here)
	copyOver(t, live+"-wal", here+"-wal")
	agent(t, l, FileCall{Session: "ses_1", What: "rm -r data", Folder: root, Whole: true}, func() {
		if err := os.RemoveAll(filepath.Join(root, "data")); err != nil {
			t.Fatal(err)
		}
	})
	f := openFolder(t, l, root)

	// Not without its log.
	p := f.preview(map[string]Resolution{"files/data/shop.db-wal": ResolveSkip}, "ses_1")
	for _, s := range p.Steps {
		if strings.Contains(s.Ref, "shop.db") && s.Write {
			t.Errorf("%s would come back alone", s.Ref)
		}
	}
	if !strings.Contains(strings.Join(p.CannotUndo, "\n"), "data/shop.db") {
		t.Errorf("the plan does not say why: %v", p.CannotUndo)
	}

	rec := f.undo(nil, "ses_1")
	if text(t, root, "data/shop.db") != text(t, shop, "shop.db") || text(t, root, "data/shop.db-wal") != text(t, shop, "shop.db-wal") {
		t.Fatal("the database did not come back as it was")
	}
	// Nobody used it, so this can be undone and done again.
	if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if !gone(root, "data/shop.db") || !gone(root, "data/shop.db-wal") {
		t.Fatal("the undo left the database there")
	}
	rec = f.undo(nil, "ses_1")
	if got := liteOrders(t, here); got != "anna ben carl" {
		t.Fatalf("orders = %s", got)
	}

	// Somebody uses it now: it is not taken away again.
	db := liteFile(t, here, `PRAGMA wal_autocheckpoint=0; INSERT INTO orders(who) VALUES ('person')`)
	if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err == nil {
		t.Error("the undo removed a database that is in use")
	}
	db.Close()
	if got := liteOrders(t, here); got != "anna ben carl person" {
		t.Errorf("orders = %s", got)
	}
}

// REC-014: a log that is newer than the copy, or that nobody knows, would
// break the older database file.
func TestREQ_REC014_ADeletedDatabaseDoesNotComeBackUnderANewerLog(t *testing.T) {
	l, root, shop := newLocal(t), t.TempDir(), t.TempDir()
	live, here := filepath.Join(shop, "shop.db"), filepath.Join(root, "shop.db")
	db := liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('carl')`)
	copyOver(t, live, here)
	copyOver(t, live+"-wal", here+"-wal")
	put(t, root, "readme.txt", "mine")
	agent(t, l, FileCall{Session: "ses_1", What: "rm shop.db", Folder: root, Whole: true}, func() {
		put(t, root, "readme.txt", "agent")
		if err := os.Remove(here); err != nil {
			t.Fatal(err)
		}
	})
	f := openFolder(t, l, root)
	write := func(p *Plan) bool {
		return slices.ContainsFunc(p.Steps, func(s Step) bool { return s.Ref == "files/shop.db" && s.Write })
	}
	if p := f.preview(nil, "ses_1"); !write(p) {
		t.Errorf("the log did not change, so the database fits it: %v", p.CannotUndo)
	}
	liteRun(t, db, `INSERT INTO orders(who) VALUES ('person')`)
	copyOver(t, live+"-wal", here+"-wal")
	p := f.preview(nil, "ses_1")
	if write(p) || !strings.Contains(strings.Join(p.CannotUndo, "\n"), "shop.db") {
		t.Errorf("an old database under a newer log: %v", p.CannotUndo)
	}
	f.undo(nil, "ses_1")
	if text(t, root, "readme.txt") != "mine" || !gone(root, "shop.db") {
		t.Error("the rest did not come back, or the database did")
	}
}

func TestREQ_REC014_WhatIsNoLiveDatabaseStillComesBack(t *testing.T) {
	l, root := newLocal(t), t.TempDir()
	path := filepath.Join(root, "shop.db")
	liteFile(t, path, liteShop).Close()
	was := text(t, root, "shop.db")
	put(t, root, "notes-wal", "a text")
	put(t, root, "notes-journal", "a text")
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() {
		put(t, root, "shop.db", "oops")
		put(t, root, "notes-wal", "agent")
		if err := os.Remove(filepath.Join(root, "notes-journal")); err != nil {
			t.Fatal(err)
		}
		liteFile(t, filepath.Join(root, "new.db"), liteShop).Close()
	})
	f := openFolder(t, l, root)
	p := f.preview(nil, "ses_1")
	if said := strings.Join(p.CannotUndo, "\n"); !strings.Contains(said, "new.db") || !strings.Contains(said, "added by the agent") {
		t.Errorf("said: %s", said)
	}
	f.undo(nil, "ses_1")
	if text(t, root, "shop.db") != was || text(t, root, "notes-wal") != "a text" || text(t, root, "notes-journal") != "a text" {
		t.Error("the files did not come back")
	}
	if gone(root, "new.db") {
		t.Error("a database that may be in use was removed")
	}
	if runtime.GOOS == "windows" && strings.Contains(files(t, root), ".kestiro-") {
		t.Error("a temporary file was left behind")
	}
}

// REC-014: outside recorded folders only named files are copied. The log
// belongs to the database that is named.
func TestREC014_ADatabaseOutsideAnyFolderKeepsItsLog(t *testing.T) {
	l, root, other, shop := newLocal(t), t.TempDir(), t.TempDir(), t.TempDir()
	live, here := filepath.Join(shop, "shop.db"), filepath.Join(other, "shop.db")
	liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('carl')`)
	copyOver(t, live, here)
	copyOver(t, live+"-wal", here+"-wal")
	agent(t, l, FileCall{Session: "ses_1", What: "rm shop.db*", Folder: root, Whole: true, Named: []string{here}}, func() {
		_ = os.Remove(here)
		_ = os.Remove(here + "-wal")
	})
	src, err := l.Store(context.Background(), OtherFiles)
	if err != nil {
		t.Fatal(err)
	}
	openPlace(t, l, src).undo(nil, "ses_1")
	if got := liteOrders(t, here); got != "anna ben carl" {
		t.Errorf("orders = %s", got)
	}
}

// remake deletes a database and makes a new one with the same name.
func remake(t *testing.T, path, script string) {
	t.Helper()
	for _, x := range append([]string{""}, liteSides...) {
		if err := os.Remove(path + x); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	liteFile(t, path, script).Close()
}

const liteEmpty = `CREATE TABLE orders(id INTEGER PRIMARY KEY, who TEXT, note TEXT)`

func says(t *testing.T, p *Plan, want ...string) {
	t.Helper()
	said := strings.Join(append(append([]string{}, p.Warnings...), p.CannotUndo...), "\n")
	for _, w := range want {
		if !strings.Contains(said, w) {
			t.Errorf("the plan does not say %q: %s", w, said)
		}
	}
}

// REC-014: rm shop.db && ./migrate. The new file stays, and the data comes
// back beside it.
func TestREQ_REC014_ADatabaseMadeAnewGetsItsOldCopyBesideIt(t *testing.T) {
	ctx := context.Background()
	for _, x := range []struct {
		name string
		do   func(t *testing.T, l *Local, root, path string)
	}{
		{"in one action", func(t *testing.T, l *Local, root, path string) {
			agent(t, l, FileCall{Session: "ses_1", What: "rm && migrate", Folder: root, Whole: true}, func() { remake(t, path, liteEmpty) })
		}},
		{"with more changes than the old one had", func(t *testing.T, l *Local, root, path string) {
			agent(t, l, FileCall{Session: "ses_1", What: "rm && migrate", Folder: root, Whole: true}, func() {
				remake(t, path, liteEmpty)
				db := liteFile(t, path, `SELECT 1`)
				for range 20 {
					liteRun(t, db, `INSERT INTO orders(who) VALUES ('seed')`)
				}
				db.Close()
			})
		}},
		{"in two actions", func(t *testing.T, l *Local, root, path string) {
			agent(t, l, FileCall{Session: "ses_1", What: "rm", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
			agent(t, l, FileCall{Session: "ses_1", What: "migrate", Folder: root, Whole: true}, func() { remake(t, path, liteEmpty) })
		}},
		{"made anew by a person", func(t *testing.T, l *Local, root, path string) {
			agent(t, l, FileCall{Session: "ses_1", What: "rm", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
			remake(t, path, liteEmpty)
		}},
		{"copied over", func(t *testing.T, l *Local, root, path string) {
			agent(t, l, FileCall{Session: "ses_1", What: "cp empty.db shop.db", Folder: root, Whole: true}, func() {
				other := filepath.Join(t.TempDir(), "empty.db")
				liteFile(t, other, liteEmpty).Close()
				copyOver(t, other, path)
			})
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			l, root := newLocal(t), t.TempDir()
			path := filepath.Join(root, "data", "shop.db")
			put(t, root, "readme.txt", "mine")
			put(t, root, "data/shop-before-agent.db", "in use")
			db := liteFile(t, path, liteShop)
			db.Close()
			if err := l.SaveSource(ctx, Source{Name: "webshop", Engine: SQLite, DSN: path}); err != nil {
				t.Fatal(err)
			}
			x.do(t, l, root, path)
			agent(t, l, FileCall{Session: "ses_1", What: "echo", Folder: root, Whole: true}, func() { put(t, root, "readme.txt", "agent") })
			now := text(t, root, "data/shop.db")

			f := openFolder(t, l, root)
			p := f.preview(nil, "ses_1")
			says(t, p, "data/shop.db", "data/shop-before-agent-2.db", "stays as it is", "kestiro recover capture --name webshop")
			for _, w := range append(p.CannotUndo, p.Warnings...) {
				if strings.Contains(w, "--source webshop") {
					t.Errorf("advice that leads nowhere: %s", w)
				}
			}
			for _, w := range f.preview(map[string]Resolution{"files/data/shop.db": ResolveOriginal}, "ses_1").CannotUndo {
				t.Errorf("asked for the old copy: %s", w)
			}
			// Leaving it out is a choice.
			for _, ref := range []string{"files/data/shop.db", "files/data/shop-before-agent-2.db"} {
				for _, s := range f.preview(map[string]Resolution{ref: ResolveSkip}, "ses_1").Steps {
					if s.Write && strings.Contains(s.Ref, "before-agent") {
						t.Errorf("%s is put back after %s was skipped", s.Ref, ref)
					}
				}
			}
			rec := f.undo(nil, "ses_1")
			if got := liteOrders(t, filepath.Join(root, "data", "shop-before-agent-2.db")); got != "anna ben" {
				t.Errorf("orders in the copy: %s", got)
			}
			if text(t, root, "data/shop.db") != now || text(t, root, "data/shop-before-agent.db") != "in use" || text(t, root, "readme.txt") != "mine" {
				t.Error("another file is not as it should be")
			}
			if _, err := f.c.Preview(ctx, f.conn, []string{"ses_1"}, PlanOptions{}); !errors.Is(err, ErrAlreadyRecovered) {
				t.Errorf("a second preview: %v", err)
			}
			if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
				t.Fatal(err)
			}
			if !gone(root, "data/shop-before-agent-2.db") || text(t, root, "data/shop.db") != now {
				t.Error("the undo of the recovery")
			}
		})
	}
}

// REC-014: the copy brings the log it had, and never one of the new file.
func TestREQ_REC014_TheCopyBesideADatabaseHasItsOwnLog(t *testing.T) {
	l, root, shop := newLocal(t), t.TempDir(), t.TempDir()
	live, here := filepath.Join(shop, "shop.db"), filepath.Join(root, "shop.db")
	liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO orders(who) VALUES ('carl')`)
	copyOver(t, live, here)
	copyOver(t, live+"-wal", here+"-wal")
	var db *sql.DB
	agent(t, l, FileCall{Session: "ses_1", What: "rm shop.db* && migrate", Folder: root, Whole: true}, func() {
		_ = os.Remove(here)
		_ = os.Remove(here + "-wal")
		db = liteFile(t, here, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteEmpty+`; INSERT INTO orders(who) VALUES ('new')`)
	})
	f := openFolder(t, l, root)
	f.undo(nil, "ses_1")
	if got := liteOrders(t, filepath.Join(root, "shop-before-agent.db")); got != "anna ben carl" {
		t.Errorf("orders in the copy: %s", got)
	}
	db.Close()
	if got := liteOrders(t, here); got != "new" {
		t.Errorf("orders in the new database: %s", got)
	}
}

// REC-014: when it cannot be told that the file is a new one, the kept copy
// is still within reach, and the plan says how.
func TestREQ_REC014_TheOldCopyOfAChangedDatabaseCanBeAskedFor(t *testing.T) {
	l, root := newLocal(t), t.TempDir()
	path := filepath.Join(root, "shop.db")
	db := liteFile(t, path, liteShop)
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() { liteRun(t, db, `DELETE FROM orders`) })
	f := openFolder(t, l, root)
	p := f.preview(nil, "ses_1")
	leftOut(t, p, "shop.db")
	says(t, p, `kestiro undo --session ses_1 --choose files/shop.db=original`)
	if p.Summary.RowsWritten != 0 {
		t.Error("a copy is put back that nobody asked for")
	}
	f.undo(map[string]Resolution{"files/shop.db": ResolveOriginal}, "ses_1")
	if got := liteOrders(t, filepath.Join(root, "shop-before-agent.db")); got != "anna ben" {
		t.Errorf("orders in the copy: %s", got)
	}
	if got := liteOrders(t, path); got != "" {
		t.Errorf("orders in the database: %s", got)
	}
}

// REC-014: a copy that is not kept any more is not promised.
func TestREC014_AnOldDatabaseWithoutACopy(t *testing.T) {
	l, root := newLocal(t), t.TempDir()
	path := filepath.Join(root, "shop.db")
	liteFile(t, path, liteShop).Close()
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() { remake(t, path, liteEmpty) })
	dir, err := copiesDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	p := openFolder(t, l, root).preview(nil, "ses_1")
	leftOut(t, p, "shop.db", "cannot come back", "older than the history")
	if p.Summary.RowsWritten != 0 {
		t.Error("something is written")
	}
}

// REC-014: a person saves between two actions of one session, and the second
// one deletes the database.
func TestREQ_REC014_WhatAPersonSavedBetweenTwoActionsComesBack(t *testing.T) {
	add := func(t *testing.T, path, who string) {
		liteFile(t, path, `INSERT INTO orders(who) VALUES ('`+who+`')`).Close()
	}
	first := func(t *testing.T) (*Local, string, string) {
		l, root := newLocal(t), t.TempDir()
		path := filepath.Join(root, "shop.db")
		liteFile(t, path, liteShop).Close()
		agent(t, l, FileCall{Session: "ses_1", What: "one", Folder: root, Whole: true}, func() { add(t, path, "agent") })
		add(t, path, "person")
		return l, root, path
	}
	t.Run("deleted", func(t *testing.T) {
		l, root, path := first(t)
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
		f := openFolder(t, l, root)
		says(t, f.preview(nil, "ses_1"), "somebody else saved in it", "--choose files/shop.db=original")
		f.undo(nil, "ses_1")
		if got := liteOrders(t, path); got != "agent anna ben person" {
			t.Errorf("orders = %s", got)
		}
	})
	t.Run("the one from before the agent", func(t *testing.T) {
		l, root, path := first(t)
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
		openFolder(t, l, root).undo(map[string]Resolution{"files/shop.db": ResolveOriginal}, "ses_1")
		if got := liteOrders(t, path); got != "anna ben" {
			t.Errorf("orders = %s", got)
		}
	})
	t.Run("made anew", func(t *testing.T) {
		l, root, path := first(t)
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { remake(t, path, liteEmpty) })
		f := openFolder(t, l, root)
		says(t, f.preview(nil, "ses_1"), "somebody else saved in it", "--choose files/shop.db=original")
		f.undo(nil, "ses_1")
		if got := liteOrders(t, filepath.Join(root, "shop-before-agent.db")); got != "agent anna ben person" {
			t.Errorf("orders = %s", got)
		}
	})
	t.Run("made anew twice", func(t *testing.T) {
		l, root := newLocal(t), t.TempDir()
		path := filepath.Join(root, "shop.db")
		liteFile(t, path, liteShop).Close()
		agent(t, l, FileCall{Session: "ses_1", What: "one", Folder: root, Whole: true}, func() { remake(t, path, liteEmpty) })
		add(t, path, "person")
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
		openFolder(t, l, root).undo(nil, "ses_1")
		if got := liteOrders(t, path); got != "anna ben" {
			t.Errorf("orders = %s", got)
		}
		if got := liteOrders(t, filepath.Join(root, "shop-before-agent.db")); got != "person" {
			t.Errorf("orders in the second copy = %s", got)
		}
	})
	t.Run("in a database the agent made", func(t *testing.T) {
		l, root := newLocal(t), t.TempDir()
		path := filepath.Join(root, "shop.db")
		put(t, root, "a.txt", "a")
		agent(t, l, FileCall{Session: "ses_1", What: "one", Folder: root, Whole: true}, func() { liteFile(t, path, liteEmpty).Close() })
		add(t, path, "person")
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
		openFolder(t, l, root).undo(nil, "ses_1")
		if got := liteOrders(t, path); got != "person" {
			t.Errorf("orders = %s", got)
		}
	})
	t.Run("nobody else", func(t *testing.T) {
		l, root := newLocal(t), t.TempDir()
		path := filepath.Join(root, "shop.db")
		put(t, root, "a.txt", "a")
		agent(t, l, FileCall{Session: "ses_1", What: "one", Folder: root, Whole: true}, func() { liteFile(t, path, liteEmpty).Close() })
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() { _ = os.Remove(path) })
		if p := openFolder(t, l, root).preview(nil, "ses_1"); p.Summary.RowsWritten != 0 || len(p.CannotUndo) != 0 {
			t.Errorf("written %d, %v", p.Summary.RowsWritten, p.CannotUndo)
		}
	})
	t.Run("only its log changed", func(t *testing.T) {
		l, root, shop := newLocal(t), t.TempDir(), t.TempDir()
		live, here := filepath.Join(shop, "shop.db"), filepath.Join(root, "shop.db")
		db := liteFile(t, live, `PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; `+liteShop+`; PRAGMA wal_checkpoint(TRUNCATE)`)
		save := func(who string) {
			liteRun(t, db, `INSERT INTO orders(who) VALUES ('`+who+`')`)
			copyOver(t, live, here)
			copyOver(t, live+"-wal", here+"-wal")
		}
		save("carl")
		agent(t, l, FileCall{Session: "ses_1", What: "one", Folder: root, Whole: true}, func() { save("agent") })
		save("person")
		agent(t, l, FileCall{Session: "ses_1", What: "two", Folder: root, Whole: true}, func() {
			_ = os.Remove(here)
			_ = os.Remove(here + "-wal")
		})
		openFolder(t, l, root).undo(nil, "ses_1")
		if got := liteOrders(t, here); got != "agent anna ben carl person" {
			t.Errorf("orders = %s", got)
		}
	})
}
