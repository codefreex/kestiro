// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

const sqlitePrefix = "sqlite://"

var slashDrive = regexp.MustCompile(`^/[A-Za-z]:`)

// sqlitePath is the full path of the file that dsn names (a path, or a path
// after sqlite://).
func sqlitePath(dsn string) (string, error) {
	p, isURL := strings.CutPrefix(dsn, sqlitePrefix)
	if isURL {
		if runtime.GOOS == "windows" && slashDrive.MatchString(p) {
			p = p[1:]
		}
		// An address can write a space as %20. The name as it stands wins.
		if _, err := os.Stat(p); err != nil {
			if plain, err := url.PathUnescape(p); err == nil && plain != p {
				if _, err := os.Stat(plain); err == nil {
					p = plain
				}
			}
		}
	}
	if strings.TrimSpace(p) == "" {
		return "", core.Usage("give the SQLite database file")
	}
	return filepath.Abs(p)
}

// sqliteURI is the address of a file for the driver.
func sqliteURI(path string) string { return store.FileURI(path) }

// SQLiteFile returns the full path of a SQLite database file and checks that
// the file is there. It does not open it: on Unix, closing a file takes away
// the locks that other connections of this program hold on it.
func SQLiteFile(dsn string) (string, error) {
	path, err := sqlitePath(dsn)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return "", core.Usage("the database file %s does not exist", path)
	case err != nil:
		if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
			err = pe.Err
		}
		return "", core.Usage("the database file %s cannot be read: %v", path, err)
	case st.IsDir():
		return "", core.Usage("%s is a folder, not a database file", path)
	case st.Mode().IsRegular() && st.Size() == 0:
		return "", core.Usage("the file %s is empty, so it is not a database yet", path)
	}
	return path, nil
}

// RelativePath reports whether s names a SQLite file without its full path,
// as earlier versions saved it: it is found only from the folder it was
// recorded in.
func (s Source) RelativePath() bool {
	p := strings.TrimPrefix(s.DSN, sqlitePrefix)
	return s.Engine == SQLite && !filepath.IsAbs(p) && !(strings.HasPrefix(s.DSN, sqlitePrefix) && slashDrive.MatchString(p))
}

// MoveHint says how to point a recorded SQLite database at the right file.
func (s Source) MoveHint() string {
	name := s.Name
	if strings.ContainsAny(name, " \t'&|<>$;()") {
		name = `"` + name + `"`
	}
	if s.RelativePath() {
		return fmt.Sprintf("%s was saved as %q, without its folder, so it is found only from the folder where the recording was started. To use it from every folder, run: kestiro recover capture --name %s --sqlite <full path of the file> --move",
			s.Name, strings.TrimPrefix(s.DSN, sqlitePrefix), name)
	}
	return fmt.Sprintf("If it was moved or renamed, run: kestiro recover capture --name %s --sqlite <new file> --move", name)
}

// openSQLite opens an existing database file. It never creates one.
func openSQLite(ctx context.Context, dsn, name string) (*sql.DB, error) {
	path, err := SQLiteFile(dsn)
	if err != nil {
		if name == "" {
			return nil, err
		}
		return nil, core.Usage("%w. %s", err, Source{Name: name, Engine: SQLite, DSN: dsn}.MoveHint())
	}
	db, err := sql.Open("sqlite", sqliteURI(path)+"?mode=rw&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// SQLite looks at the file only when something is read.
	var n int
	switch err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master`).Scan(&n); {
	case err == nil:
	case strings.Contains(err.Error(), "not a database"):
		db.Close()
		return nil, core.Usage("%s is not a SQLite database, or it is encrypted", path)
	case (sqliteDialect{}).busy(err): // it was waited for already
		db.Close()
		return nil, fmt.Errorf("another program is using %s; try again when it is finished", path)
	}
	return db, nil
}

// CreateSQLite makes a new database file without tables, for programs that
// need a database of their own. A file that is there already is an error.
func CreateSQLite(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create the database: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("create the database: %w", err)
	}
	db, err := sql.Open("sqlite", sqliteURI(path)+"?mode=rw")
	if err != nil {
		return fmt.Errorf("create the database: %w", err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `PRAGMA user_version = 0`); err != nil {
		return fmt.Errorf("create the database: %w", err)
	}
	return nil
}
