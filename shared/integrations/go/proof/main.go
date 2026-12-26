// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Runs the same steps with every library this package knows, against real
// databases that Kestiro records. The caller
// (cli/pkg/rewind/helpers_test.go) then checks the recorded changes and
// undoes the agents' work.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	session "github.com/codefreex/kestiro/integrations/go"
	"github.com/codefreex/kestiro/integrations/go/gormsession"
	"github.com/glebarez/sqlite"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/lib/pq"
	gmysql "gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var (
	ctx       = context.Background()
	errFailed = errors.New("the agent's work failed")
)

func insert(who, kind string, n int) string {
	return fmt.Sprintf("INSERT INTO work(who, kind, n) VALUES ('%s', '%s', %d)", who, kind, n)
}

func change(who string, n int) string {
	return fmt.Sprintf("UPDATE work SET n = %d WHERE who = '%s' AND kind = 'person'", n, who)
}

// steps: run and within start the agent's work, X is a transaction.
func steps[X any](who string, run func(id string, work func(X) error) error, within func(tx X, id string, work func(X) error) error, exec func(X, string) error, plain func(string) error) error {
	ses := "proof." + strings.ReplaceAll(who, "/", ".")
	if err := run(ses, func(tx X) error {
		if err := exec(tx, insert(who, "agent", 1)); err != nil {
			return err
		}
		if err := within(tx, ses+".inner", func(tx X) error { return exec(tx, insert(who, "inner", 1)) }); err != nil {
			return err
		}
		return exec(tx, insert(who, "agent", 2))
	}); err != nil {
		return err
	}
	if err := run(ses, func(tx X) error { return errors.Join(exec(tx, insert(who, "lost", 1)), errFailed) }); !errors.Is(err, errFailed) {
		return fmt.Errorf("the failure was hidden: %v", err)
	}
	if err := plain(insert(who, "person", 1)); err != nil {
		return err
	}
	if err := run(ses, func(tx X) error { return exec(tx, change(who, 99)) }); err != nil {
		return err
	}
	if err := plain(insert(who, "person", 1)); err != nil {
		return err
	}
	fmt.Println("proof " + who)
	return nil
}

func withSQL(who, engine string, db *sql.DB) error {
	db.SetMaxOpenConns(1) // people and agents share the connection
	defer db.Close()
	if on, err := session.Recording(ctx, engine, db); err != nil || !on {
		return fmt.Errorf("recording is not on: %v", err)
	}
	// Work that is given up halfway must not leave its mark behind.
	short, cancel := context.WithCancel(ctx)
	if err := session.Run(short, db, "proof.given.up", func(tx *sql.Tx) error { cancel(); time.Sleep(50 * time.Millisecond); return nil }); !errors.Is(err, context.Canceled) {
		return fmt.Errorf("given up: %v", err)
	}
	exec := func(tx *sql.Tx, q string) error { _, err := tx.ExecContext(ctx, q); return err }
	return steps(who,
		func(id string, work func(*sql.Tx) error) error { return session.Run(ctx, db, id, work) },
		func(tx *sql.Tx, id string, work func(*sql.Tx) error) error {
			return session.Within(ctx, engine, tx, id, func() error { return work(tx) })
		},
		exec, func(q string) error { _, err := db.ExecContext(ctx, q); return err })
}

func withConn(who, engine string, db *sql.DB) error {
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return steps(who,
		func(id string, work func(*sql.Tx) error) error { return session.Run(ctx, conn, id, work) },
		func(tx *sql.Tx, id string, work func(*sql.Tx) error) error {
			return session.Within(ctx, engine, tx, id, func() error { return work(tx) })
		},
		func(tx *sql.Tx, q string) error { _, err := tx.ExecContext(ctx, q); return err },
		func(q string) error { _, err := conn.ExecContext(ctx, q); return err })
}

func withPgx(who, address string, pool bool) error {
	exec := func(tx pgx.Tx, q string) error { _, err := tx.Exec(ctx, q); return err }
	within := func(tx pgx.Tx, id string, work func(pgx.Tx) error) error { return session.RunPgx(ctx, tx, id, work) }
	if pool {
		cfg, err := pgxpool.ParseConfig(address)
		if err != nil {
			return err
		}
		cfg.MaxConns = 1
		db, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return err
		}
		defer db.Close()
		return steps(who, func(id string, work func(pgx.Tx) error) error { return session.RunPgx(ctx, db, id, work) }, within, exec,
			func(q string) error { _, err := db.Exec(ctx, q); return err })
	}
	db, err := pgx.Connect(ctx, address)
	if err != nil {
		return err
	}
	defer db.Close(ctx)
	return steps(who, func(id string, work func(pgx.Tx) error) error { return session.RunPgx(ctx, db, id, work) }, within, exec,
		func(q string) error { _, err := db.Exec(ctx, q); return err })
}

type Work struct {
	ID   int
	Who  string
	Kind string
	N    int
}

func (Work) TableName() string { return "work" }

func withGORM(who string, d gorm.Dialector, prepare bool) error {
	db, err := gorm.Open(d, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), PrepareStmt: prepare})
	if err != nil {
		return err
	}
	raw, err := db.DB()
	if err != nil {
		return err
	}
	raw.SetMaxOpenConns(1)
	defer raw.Close()
	ses := "proof." + strings.ReplaceAll(who, "/", ".")
	if err := gormsession.Run(db, ses, func(tx *gorm.DB) error {
		if err := tx.Create(&Work{Who: who, Kind: "agent", N: 1}).Error; err != nil {
			return err
		}
		if err := gormsession.Run(tx, ses+".inner", func(tx *gorm.DB) error { return tx.Create(&Work{Who: who, Kind: "inner", N: 1}).Error }); err != nil {
			return err
		}
		return tx.Create(&Work{Who: who, Kind: "agent", N: 2}).Error
	}); err != nil {
		return err
	}
	short, cancel := context.WithCancel(ctx)
	if err := gormsession.Run(db.WithContext(short), ses, func(tx *gorm.DB) error {
		err := tx.Create(&Work{Who: who, Kind: "lost", N: 1}).Error
		cancel()
		time.Sleep(50 * time.Millisecond)
		return err
	}); !errors.Is(err, context.Canceled) {
		return fmt.Errorf("the failure was hidden: %v", err)
	}
	if err := db.Create(&Work{Who: who, Kind: "person", N: 1}).Error; err != nil {
		return err
	}
	if err := gormsession.Run(db, ses, func(tx *gorm.DB) error {
		return tx.Model(&Work{}).Where("who = ? AND kind = ?", who, "person").Update("n", 99).Error
	}); err != nil {
		return err
	}
	if err := db.Create(&Work{Who: who, Kind: "person", N: 1}).Error; err != nil {
		return err
	}
	fmt.Println("proof " + who)
	return nil
}

func main() {
	run := func(lib, engine string, f func(who string) error) {
		who := "go/" + lib + "/" + engine
		if only := os.Getenv("PROOF_ONLY"); only != "" && !strings.Contains(who, only) {
			return
		}
		if err := f(who); err != nil {
			fmt.Printf("failed %s: %v\n", who, err)
		}
	}
	open := func(driver, address string) *sql.DB {
		db, err := sql.Open(driver, address)
		if err != nil {
			panic(err)
		}
		return db
	}
	if a := os.Getenv("PROOF_PG"); a != "" {
		run("database-sql-pgx", "postgresql", func(who string) error { return withSQL(who, "postgresql", open("pgx", a)) })
		run("database-sql-pq", "postgresql", func(who string) error { return withSQL(who, "postgresql", open("postgres", a)) })
		run("database-sql-conn", "postgresql", func(who string) error { return withConn(who, "postgresql", open("pgx", a)) })
		run("pgx-pool", "postgresql", func(who string) error { return withPgx(who, a, true) })
		run("pgx-conn", "postgresql", func(who string) error { return withPgx(who, a, false) })
		run("gorm", "postgresql", func(who string) error { return withGORM(who, postgres.Open(a), false) })
		run("gorm-prepared", "postgresql", func(who string) error { return withGORM(who, postgres.Open(a), true) })
	}
	for engine, a := range map[string]string{"mysql": os.Getenv("PROOF_MYSQL"), "mariadb": os.Getenv("PROOF_MARIADB")} {
		if a == "" {
			continue
		}
		u, err := url.Parse(a)
		if err != nil {
			panic(err)
		}
		_ = mysql.RegisterTLSConfig("self-signed", &tls.Config{InsecureSkipVerify: true}) // the test servers sign their own certificates
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.User, cfg.DBName, cfg.TLSConfig = "tcp", u.Host, u.User.Username(), u.Path[1:], "self-signed"
		cfg.Passwd, _ = u.User.Password()
		run("database-sql", engine, func(who string) error { return withSQL(who, engine, open("mysql", cfg.FormatDSN())) })
		run("database-sql-conn", engine, func(who string) error { return withConn(who, engine, open("mysql", cfg.FormatDSN())) })
		run("gorm", engine, func(who string) error { return withGORM(who, gmysql.Open(cfg.FormatDSN()), false) })
		run("gorm-prepared", engine, func(who string) error { return withGORM(who, gmysql.Open(cfg.FormatDSN()), true) })
	}
	if a := os.Getenv("PROOF_SQLITE"); a != "" {
		run("database-sql", "sqlite", func(who string) error { return withSQL(who, "sqlite", open("sqlite", a)) })
		run("gorm", "sqlite", func(who string) error { return withGORM(who, sqlite.Open(a), false) })
	}
}
