// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// rcvSources reads and changes what is recorded, past the command line.
func rcvSources(t *testing.T, change func(*rewind.Local)) map[string]rewind.Source {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(l)
	}
	list, err := l.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]rewind.Source{}
	for _, s := range list {
		out[s.Name] = s
	}
	return out
}

func rcvLite(t *testing.T, path, script string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(script); err != nil {
		t.Fatal(err)
	}
	return db
}

func rcvGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s was created", path)
	}
}

func rcvMust(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, code := grdRun(t, args...)
	if code != 0 {
		t.Fatalf("%v: %d\n%s%s", args, code, out, errOut)
	}
	return out + errOut
}

// rcvWrong runs a command that has to refuse and say every one of want.
func rcvWrong(t *testing.T, args []string, want ...string) string {
	t.Helper()
	out, errOut, code := grdRun(t, args...)
	if code != core.ExitUsage {
		t.Errorf("%v: exit code %d\n%s%s", args, code, out, errOut)
	}
	if out != "" {
		t.Errorf("%v printed: %s", args, out)
	}
	for _, w := range want {
		if !strings.Contains(errOut, w) {
			t.Errorf("%v does not say %q:\n%s", args, w, errOut)
		}
	}
	rcvCheckWords(t, errOut)
	return errOut
}

// REC-002: a file that is missing, empty, no database or without tables is
// refused, is not created or changed, and the database recorded before
// stays recorded.
func TestREQ_REC002_CaptureOfAWrongFileChangesNothing(t *testing.T) {
	path, db := rcvSetupDB(t)
	dir := filepath.Dir(path)
	rcvMust(t, "recover", "capture", "--sqlite", path)
	rcvAgentWrite(t, db, "ses_bad", `DELETE FROM orders WHERE id = 3`)

	nope, empty, text, bare := filepath.Join(dir, "nope.db"), filepath.Join(dir, "empty.db"), filepath.Join(dir, "text.db"), filepath.Join(dir, "bare.db")
	for p, b := range map[string]string{empty: "", text: strings.Repeat("only text ", 100)} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rcvLite(t, bare, `CREATE TABLE x(id INTEGER); DROP TABLE x`)
	before, err := os.ReadFile(bare)
	if err != nil {
		t.Fatal(err)
	}
	for _, more := range [][]string{nil, {"--name", "other"}} {
		for p, want := range map[string]string{nope: "does not exist", empty: "is empty", text: "is not a SQLite database", bare: "has no tables", dir: "is a folder"} {
			if p != nope && p != empty && p != dir && more == nil {
				want = "" // the name is refused first
			}
			rcvWrong(t, append([]string{"recover", "capture", "--sqlite", p}, more...), p, want)
		}
	}
	rcvWrong(t, []string{"recover", "capture", "--sqlite", nope, "--stop"}, nope, "does not exist")
	for p, want := range map[string]string{nope: "does not exist", text: "is not a SQLite database", bare: "has no tables"} {
		rcvWrong(t, []string{"recover", "capture", "--sqlite", p, "--name", "main", "--move"}, p, want)
	}
	rcvGone(t, nope)
	if st, err := os.Stat(empty); err != nil || st.Size() != 0 {
		t.Error("the empty file was changed")
	}
	if after, _ := os.ReadFile(bare); string(after) != string(before) {
		t.Error("the database without tables was changed")
	}
	if s := rcvSources(t, nil); len(s) != 1 || s["main"].DSN != path {
		t.Fatalf("recorded: %+v", s)
	}
	if out := rcvMust(t, "recover", "sessions"); !strings.Contains(out, "ses_bad") {
		t.Fatalf("the history is lost: %s", out)
	}
}

// REC-002: the full path is saved, so every command works from any folder
// and leaves no file there.
func TestREQ_REC002_CaptureOfARelativePathWorksFromEveryFolder(t *testing.T) {
	path, db := rcvSetupDB(t)
	t.Chdir(filepath.Dir(path))
	rcvMust(t, "recover", "capture", "--sqlite", "./shop.db")
	rcvAgentWrite(t, db, "ses_bad", `DELETE FROM orders WHERE id = 3`)
	else1 := t.TempDir()
	t.Chdir(else1)
	if out := rcvMust(t, "recover", "sessions"); !strings.Contains(out, "ses_bad") {
		t.Errorf("sessions: %s", out)
	}
	if out := rcvMust(t, "recover", "preview", "ses_bad"); !strings.Contains(out, "put back") {
		t.Errorf("preview: %s", out)
	}
	if out := rcvMust(t, "recover", "verify"); !strings.Contains(out, "main (SQLite): recording") {
		t.Errorf("verify: %s", out)
	}
	rcvGone(t, filepath.Join(else1, "shop.db"))
	if s := rcvSources(t, nil)["main"]; !filepath.IsAbs(s.DSN) || !strings.HasSuffix(s.DSN, "shop.db") {
		t.Errorf("saved as %s", s.DSN)
	}
}

// REC-002: a name never changes to another database by itself; a database
// that was moved is followed with --move and keeps its history.
func TestREQ_REC002_CaptureKeepsNamesApart(t *testing.T) {
	path, db := rcvSetupDB(t)
	dir := filepath.Dir(path)
	rcvMust(t, "recover", "capture", "--sqlite", path, "--env", "staging", "--keep", "14d")
	rcvAgentWrite(t, db, "ses_bad", `DELETE FROM orders WHERE id = 3`)
	blog := filepath.Join(dir, "my blog.db")
	rcvLite(t, blog, `CREATE TABLE posts(id INTEGER PRIMARY KEY)`)

	for _, args := range [][]string{{}, {"--name", "main"}, {"--name", "main", "--stop"}} {
		rcvWrong(t, append([]string{"recover", "capture", "--sqlite", blog}, args...), path, blog, "--name my-blog", "--name main --move", "Nothing was changed")
	}
	if s := rcvSources(t, nil); len(s) != 1 || s["main"].DSN != path {
		t.Fatalf("recorded: %+v", s)
	}
	// A server is another database too, and its password is not shown.
	if e := rcvWrong(t, []string{"recover", "capture", "--postgres", "postgres://u:hidden-pw@127.0.0.1:1/books"}, "--name books"); strings.Contains(e, "hidden-pw") {
		t.Errorf("the password is shown: %s", e)
	}
	for _, x := range [][2]string{
		{"--mysql", "app:HUNTER2secret@tcp(127.0.0.1:1)/books"},
		{"--mysql", "mysql://app:x@HUNTER2@127.0.0.1:1/books"},
		{"--postgres", "host=127.0.0.1 port=1 user=app password='HUNTER2 HUN' dbname=books"},
		{"--postgres", "host=127.0.0.1 port=1 user=app password=HUN2 dbname=books"},
		{"--postgres", "host=127.0.0.1 port=1 user=app password=x#HUNTER2 dbname=books"},
	} {
		if e := rcvWrong(t, []string{"recover", "capture", x[0], x[1], "--name", "main"}, "127.0.0.1:1", "--name books"); strings.Contains(e, "HUN") {
			t.Errorf("the password is shown: %s", e)
		}
	}
	if e := rcvWrong(t, []string{"recover", "capture", "--mysql", "mysql://app:12/HUNTER@127.0.0.1:1/books", "--name", "main"}, "To record MySQL as well", "--name second"); strings.Contains(e, "HUN") {
		t.Errorf("the password is shown: %s", e)
	}
	bad := "postgres://app:x@HUNTER2@127.0.0.1:1/books"
	if e := rcvWrong(t, []string{"recover", "capture", "--postgres", bad}, "To record PostgreSQL as well", "--name second"); strings.Contains(e, "HUN") {
		t.Errorf("the password is shown: %s", e)
	}
	if out, e, code := runCLI(t, "recover", "capture", "--postgres", bad, "--name", "books"); code == 0 || strings.Contains(out+e, "HUN") || !strings.Contains(e, "%40") {
		t.Errorf("the password is shown, or the way to write it is not: %d %s%s", code, out, e)
	}
	// Nor is the one of the database that has the name.
	rcvSources(t, func(l *rewind.Local) {
		if err := l.SaveSource(context.Background(), rewind.Source{Name: "m", Engine: rewind.MySQL, DSN: "app:HUNTER2secret@tcp(127.0.0.1:1)/books"}); err != nil {
			t.Fatal(err)
		}
	})
	if e := rcvWrong(t, []string{"recover", "capture", "--sqlite", blog, "--name", "m"}, "127.0.0.1:1"); strings.Contains(e, "HUN") {
		t.Errorf("the password is shown: %s", e)
	}
	rcvSources(t, func(l *rewind.Local) {
		if err := l.RemoveSource(context.Background(), "m"); err != nil {
			t.Fatal(err)
		}
	})
	rcvMust(t, "recover", "capture", "--sqlite", blog, "--name", "my-blog")
	if out := rcvMust(t, "recover", "capture", "--sqlite", blog); !strings.Contains(out, "Recording changes to my-blog") {
		t.Errorf("a recorded database lost its name: %s", out)
	}
	// The same database again keeps its name, environment and settings.
	if out := rcvMust(t, "recover", "capture", "--sqlite", path); !strings.Contains(out, "Recording changes to main") || !strings.Contains(out, "14 days") {
		t.Errorf("again: %s", out)
	}
	if s := rcvSources(t, nil); len(s) != 2 || s["main"].Env != "staging" || s["my-blog"].DSN != blog {
		t.Fatalf("recorded: %+v", s)
	}

	db.Close()
	moved := filepath.Join(dir, "shop new.db")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	rcvWrong(t, []string{"recover", "sessions", "--source", "main"}, path, "does not exist", "--name main", "--move")
	rcvWrong(t, []string{"recover", "capture", "--name", "main"}, path, "does not exist", "--move")
	rcvWrong(t, []string{"recover", "capture", "--sqlite", moved}, "not there now", "--name main --move")
	rcvWrong(t, []string{"recover", "capture", "--name", "main", "--move"}, "--move needs")
	rcvWrong(t, []string{"recover", "capture", "--sqlite", moved, "--name", "new", "--move"}, "nothing to move")
	rcvWrong(t, []string{"recover", "capture", "--sqlite", moved, "--name", "main", "--move", "--stop"}, "--stop")
	rcvGone(t, path)
	if out := rcvMust(t, "recover", "capture", "--sqlite", moved, "--name", "main", "--move"); strings.Contains(out, "no change history") {
		t.Errorf("move: %s", out)
	}
	if out := rcvMust(t, "recover", "sessions", "--source", "main"); !strings.Contains(out, "ses_bad") {
		t.Errorf("the history did not move along: %s", out)
	}
	if s := rcvSources(t, nil); len(s) != 2 || s["main"].DSN != moved || s["main"].Env != "staging" {
		t.Fatalf("recorded: %+v", s)
	}
}

// REC-002: earlier versions saved the path as it was typed.
func TestREQ_REC002_PathSavedWithoutItsFolder(t *testing.T) {
	path, db := rcvSetupDB(t)
	home := filepath.Dir(path)
	rcvMust(t, "recover", "capture", "--sqlite", path)
	rcvAgentWrite(t, db, "ses_bad", `DELETE FROM orders WHERE id = 3`)
	old := func() {
		rcvSources(t, func(l *rewind.Local) {
			if err := l.SaveSource(context.Background(), rewind.Source{Name: "main", Engine: rewind.SQLite, DSN: "./shop.db", Env: "lab"}); err != nil {
				t.Fatal(err)
			}
		})
	}
	old()
	t.Chdir(home)
	if out := rcvMust(t, "recover", "sessions"); !strings.Contains(out, "ses_bad") {
		t.Errorf("in its own folder: %s", out)
	}
	away := t.TempDir()
	t.Chdir(away)
	for _, args := range [][]string{{"sessions"}, {"preview", "ses_bad"}, {"verify"}, {"capture", "--name", "main"}} {
		rcvWrong(t, append([]string{"recover"}, args...), filepath.Join(away, "shop.db"), "does not exist", `saved as "./shop.db"`, "--name main --sqlite", "--move")
	}
	rcvGone(t, filepath.Join(away, "shop.db"))

	// Another database with the same file name is not taken for the old one.
	other := t.TempDir()
	t.Chdir(other)
	rcvLite(t, "shop.db", `CREATE TABLE posts(id INTEGER PRIMARY KEY)`)
	for _, args := range [][]string{{"--name", "main"}, {"--sqlite", "shop.db"}} {
		rcvWrong(t, append([]string{"recover", "capture"}, args...), filepath.Join(other, "shop.db"), "has no change history", "--move", "Nothing was changed")
	}
	if _, errOut, _ := grdRun(t, "recover", "sessions"); !strings.Contains(errOut, `saved as "./shop.db"`) {
		t.Errorf("sessions beside another shop.db: %s", errOut)
	}
	if s := rcvSources(t, nil)["main"]; s.DSN != "./shop.db" {
		t.Fatalf("saved as %s", s.DSN)
	}

	// Nor one that is recorded under a name of its own.
	rcvMust(t, "recover", "capture", "--sqlite", "shop.db", "--name", "blog")
	for _, args := range [][]string{{"--name", "main"}, {"--sqlite", "shop.db", "--name", "main"}} {
		rcvWrong(t, append([]string{"recover", "capture"}, args...), "blog", "Nothing was changed")
	}
	if s := rcvSources(t, nil)["main"]; s.DSN != "./shop.db" {
		t.Fatalf("saved as %s", s.DSN)
	}
	rcvMust(t, "recover", "capture", "--name", "blog", "--stop")

	// Both ways to repair it save the full path.
	rcvMust(t, "recover", "capture", "--name", "main", "--sqlite", path, "--move")
	if s := rcvSources(t, nil)["main"]; s.DSN != path || s.Env != "lab" {
		t.Fatalf("saved as %+v", s)
	}
	old()
	t.Chdir(home)
	rcvMust(t, "recover", "capture", "--name", "main")
	t.Chdir(away)
	if out := rcvMust(t, "recover", "sessions"); !strings.Contains(out, "ses_bad") {
		t.Errorf("after the repair: %s", out)
	}
}

func TestREQ_REC002_CaptureOfAReadOnlyFile(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write everything")
	}
	path, db := rcvSetupDB(t)
	db.Close()
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	rcvWrong(t, []string{"recover", "capture", "--sqlite", path}, path, "read-only")
	if s := rcvSources(t, nil); len(s) != 0 {
		t.Fatalf("recorded: %+v", s)
	}
}

// REC-002: when nothing can be recorded, the answer does not read like
// success.
func TestREQ_REC002_CaptureThatRecordsNothingSaysSo(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "logs.db")
	rcvLite(t, path, `CREATE TABLE lines(text TEXT)`)
	out := rcvMust(t, "recover", "capture", "--sqlite", path)
	if strings.Contains(out, "Recording changes to") || !strings.Contains(out, "No changes are recorded for main") || !strings.Contains(out, "primary key") {
		t.Fatal(out)
	}
}

// REC-014: a database in the project is left alone, and the answer does not
// say that everything is as it was.
func TestREQ_REC014_UndoLeavesADatabaseAlone(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	db := rcvLite(t, filepath.Join(dir, "shop.db"), `CREATE TABLE orders(id INTEGER PRIMARY KEY); INSERT INTO orders VALUES (1), (2)`)
	a := &undoAgent{t: t, dir: dir, session: "5d2c"}
	a.sh("sqlite3 shop.db", func() {
		if _, err := db.Exec(`DELETE FROM orders WHERE id = 2; INSERT INTO orders VALUES (3)`); err != nil {
			t.Fatal(err)
		}
	})
	out := rcvMust(t, "undo", "--preview")
	if !strings.Contains(out, "shop.db is a database") || !strings.Contains(out, "recover capture --sqlite") || strings.Contains(out, "Everything is as it was") {
		t.Errorf("preview: %s", out)
	}
	rcvCheckWords(t, out)
}
