// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package testdb gives tests real databases: an embedded PostgreSQL that is
// started once per test program, or servers named in the environment.
//
//	KESTIRO_TEST_POSTGRES_URL  postgres://user:password@host:port/%s?sslmode=require
//	KESTIRO_TEST_MYSQL_URL     mysql://root:password@host:port/%s?sslmode=require (or mariadb://)
//	KESTIRO_TEST_NO_POSTGRES   set to 1 to skip the embedded PostgreSQL
package testdb

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var (
	pgOnce    sync.Once
	pgServer  *embeddedpostgres.EmbeddedPostgres
	pgPort    uint32
	pgErr     error
	pgDataDir string
	seq       atomic.Int64
)

// Stop stops the embedded PostgreSQL. Call it at the end of TestMain.
func Stop() {
	if pgServer != nil {
		_ = pgServer.Stop()
	}
	if pgDataDir != "" {
		_ = os.RemoveAll(pgDataDir)
	}
}

// PostgresURL is the address of a database on the PostgreSQL test server.
func PostgresURL(db string) string {
	if u := os.Getenv("KESTIRO_TEST_POSTGRES_URL"); u != "" {
		return fmt.Sprintf(u, db)
	}
	return fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", pgPort, db)
}

// NewPostgres makes an empty database and returns its address. The test is
// skipped when no PostgreSQL can start on this machine.
func NewPostgres(t testing.TB) string {
	t.Helper()
	external := os.Getenv("KESTIRO_TEST_POSTGRES_URL") != ""
	if !external {
		pgOnce.Do(startPostgres)
		if pgErr != nil {
			t.Skipf("PostgreSQL tests skipped: embedded PostgreSQL could not start (%v)", pgErr)
		}
	}
	admin, err := sql.Open("pgx", PostgresURL("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	db := fmt.Sprintf("kst_%d_%d", os.Getpid(), seq.Add(1))
	if _, err := admin.ExecContext(context.Background(), "CREATE DATABASE "+db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !external {
			return // the whole server goes away
		}
		if a, err := sql.Open("pgx", PostgresURL("postgres")); err == nil {
			_, _ = a.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
			a.Close()
		}
	})
	return PostgresURL(db)
}

// HasMySQL reports whether a MySQL or MariaDB test server is set.
func HasMySQL() bool { return os.Getenv("KESTIRO_TEST_MYSQL_URL") != "" }

// NewMySQL makes an empty database on the MySQL or MariaDB test server and
// returns its address.
func NewMySQL(t testing.TB) string {
	t.Helper()
	tmpl := os.Getenv("KESTIRO_TEST_MYSQL_URL")
	if tmpl == "" {
		t.Skip("MySQL tests skipped: set KESTIRO_TEST_MYSQL_URL to a server that may be written to")
	}
	u, err := url.Parse(fmt.Sprintf(tmpl, "mysql"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.DBName = "tcp", u.Host, u.User.Username(), "mysql"
	cfg.Passwd, _ = u.User.Password()
	cfg.TLSConfig = "preferred"
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	db := fmt.Sprintf("kst_%d_%d", os.Getpid(), seq.Add(1))
	if _, err := admin.ExecContext(context.Background(), "CREATE DATABASE "+db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+db)
		admin.Close()
	})
	return fmt.Sprintf(tmpl, db)
}

func startPostgres() {
	if os.Getenv("KESTIRO_TEST_NO_POSTGRES") != "" {
		pgErr = fmt.Errorf("KESTIRO_TEST_NO_POSTGRES is set")
		return
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	// Same binaries folder and lock file as the Cloud server's dev
	// database, so the binaries are unpacked once per machine.
	binDir := filepath.Join(base, "kestiro-cloud", "postgres-"+string(embeddedpostgres.V17))
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		pgErr = err
		return
	}
	unlock, err := lockDir(binDir + ".lock")
	if err != nil {
		pgErr = err
		return
	}
	defer unlock()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		pgErr = err
		return
	}
	pgPort = uint32(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	pgDataDir, err = os.MkdirTemp("", "kestiro-rewind-pg-")
	if err != nil {
		pgErr = err
		return
	}
	cfg := embeddedpostgres.DefaultConfig().Version(embeddedpostgres.V17).Port(pgPort).
		Username("postgres").Password("postgres").Database("postgres").
		DataPath(filepath.Join(pgDataDir, "data")).RuntimePath(filepath.Join(pgDataDir, "run")).
		BinariesPath(binDir).Locale("C").Encoding("UTF8").StartTimeout(120 * time.Second).Logger(io.Discard).
		StartParameters(map[string]string{"wal_level": "logical"})
	srv := embeddedpostgres.NewDatabase(cfg)
	if err := srv.Start(); err != nil {
		pgErr = err
		return
	}
	// The library looks for bin/pg_ctl without ".exe" on Windows.
	if _, err := os.Stat(filepath.Join(binDir, "bin", "pg_ctl.exe")); err == nil {
		if _, err := os.Stat(filepath.Join(binDir, "bin", "pg_ctl")); os.IsNotExist(err) {
			_ = os.WriteFile(filepath.Join(binDir, "bin", "pg_ctl"), nil, 0o600)
		}
	}
	pgServer = srv
}

func lockDir(lock string) (func(), error) {
	deadline := time.Now().Add(5 * time.Minute)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		if st, serr := os.Stat(lock); serr == nil && time.Since(st.ModTime()) > 5*time.Minute {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("wait for %s: timed out", lock)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
