// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
)

// OpenDB opens a database whose statements are checked before they run.
// dialect is postgres, mysql, sqlite, mssql or "".
//
//	db := p.OpenDB(connector, "postgres")
func (p *Protector) OpenDB(c driver.Connector, dialect string) *sql.DB {
	return sql.OpenDB(&dbConnector{p, c, dialect})
}

// Open works like sql.Open for a driver that is already registered.
func (p *Protector) Open(driverName, dsn, dialect string) (*sql.DB, error) {
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	d := db.Driver()
	_ = db.Close()
	if dc, ok := d.(driver.DriverContext); ok {
		c, err := dc.OpenConnector(dsn)
		if err != nil {
			return nil, err
		}
		return p.OpenDB(c, dialect), nil
	}
	return p.OpenDB(dsnConnector{dsn, d}, dialect), nil
}

type dsnConnector struct {
	dsn string
	d   driver.Driver
}

func (c dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.d.Open(c.dsn) }
func (c dsnConnector) Driver() driver.Driver                        { return c.d }

type dbConnector struct {
	p *Protector
	driver.Connector
	dialect string
}

func (c *dbConnector) Connect(ctx context.Context) (driver.Conn, error) {
	k, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &dbConn{k, c.p, c.dialect}, nil
}

type dbConn struct {
	driver.Conn
	p       *Protector
	dialect string
}

func (c *dbConn) check(ctx context.Context, q string) error {
	return c.p.Check(ctx, Call{Kind: CallSQL, Text: q, Dialect: c.dialect})
}

func (c *dbConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	if err := c.check(ctx, q); err != nil {
		return nil, err
	}
	if k, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return k.PrepareContext(ctx, q)
	}
	return c.Conn.Prepare(q)
}

func (c *dbConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	k, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip // database/sql prepares it, which is checked
	}
	if err := c.check(ctx, q); err != nil {
		return nil, err
	}
	return k.QueryContext(ctx, q, args)
}

func (c *dbConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	k, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if err := c.check(ctx, q); err != nil {
		return nil, err
	}
	return k.ExecContext(ctx, q, args)
}

func (c *dbConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	if k, ok := c.Conn.(driver.ConnBeginTx); ok {
		return k.BeginTx(ctx, o)
	}
	if o.Isolation != driver.IsolationLevel(sql.LevelDefault) || o.ReadOnly {
		return nil, errors.New("this database driver has no transaction options")
	}
	return c.Conn.Begin() //nolint:staticcheck // the only way for an old driver
}

func (c *dbConn) Ping(ctx context.Context) error {
	if k, ok := c.Conn.(driver.Pinger); ok {
		return k.Ping(ctx)
	}
	return nil
}

func (c *dbConn) ResetSession(ctx context.Context) error {
	if k, ok := c.Conn.(driver.SessionResetter); ok {
		return k.ResetSession(ctx)
	}
	return nil
}

func (c *dbConn) IsValid() bool {
	if k, ok := c.Conn.(driver.Validator); ok {
		return k.IsValid()
	}
	return true
}

func (c *dbConn) CheckNamedValue(v *driver.NamedValue) error {
	if k, ok := c.Conn.(driver.NamedValueChecker); ok {
		return k.CheckNamedValue(v)
	}
	return driver.ErrSkip
}
