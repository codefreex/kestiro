// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"

	"net"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dbproxy"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// grgEngine reads --engine.
func grgEngine(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "postgres", "postgresql":
		return dbproxy.EnginePostgres, nil
	case "mysql", "mariadb":
		return dbproxy.EngineMySQL, nil
	}
	return "", core.Usage("%q is not a database Kestiro can guard; use postgres, mysql or mariadb", s)
}

// grgListenAddr is the address a database proxy uses when none is given.
func grgListenAddr(e string) string {
	if e == dbproxy.EngineMySQL {
		return "127.0.0.1:3307"
	}
	return "127.0.0.1:6432"
}

// grgKeeper gives a database proxy the change history kept on this machine:
// to say whose changes code inside the database made, and, on MySQL and
// MariaDB, to save tables before an approved schema change.
func grgKeeper(ctx context.Context, db *store.DB, server string) (*dbproxy.Keeper, error) {
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		return nil, err
	}
	return dbproxy.NewKeeper(local, server), nil
}

// grgRecorded reports whether this Kestiro records the changes of a
// database on that server.
func grgRecorded(ctx context.Context, db *store.DB, eng, server string) bool {
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		return true // nothing is known, so nothing is claimed
	}
	list, err := local.Sources(ctx)
	if err != nil {
		return true
	}
	for _, s := range list {
		rewrite := grgRewriteDBURL
		if eng == dbproxy.EngineMySQL {
			rewrite = grgRewriteMySQLURL
		}
		if _, ok := rewrite(s.DSN, server, "127.0.0.1:1"); ok {
			return true
		}
	}
	return false
}

// grgMySQLEnv points a program's MySQL settings at the proxy. notes says
// which settings were left alone.
func grgMySQLEnv(getenv func(string) string, upstream, proxyAddr string) (env, notes []string) {
	host, port, _ := net.SplitHostPort(proxyAddr)
	env = []string{"MYSQL_HOST=" + host, "MYSQL_TCP_PORT=" + port, "MYSQL_PORT=" + port, "KESTIRO_MYSQL_PROXY=" + proxyAddr}
	for _, k := range []string{"DATABASE_URL", "MYSQL_URL", "MARIADB_URL", "JAWSDB_URL", "CLEARDB_DATABASE_URL"} {
		v := getenv(k)
		if v == "" {
			continue
		}
		if nv, ok := grgRewriteMySQLURL(v, upstream, proxyAddr); ok {
			env = append(env, k+"="+nv)
		} else if grgIsMySQLURL(v) {
			notes = append(notes, k+" points at another server, so it was left alone.")
		}
	}
	return env, notes
}

func grgIsMySQLURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	// SQLAlchemy names the driver too: mysql+pymysql://
	scheme, _, _ := strings.Cut(strings.ToLower(u.Scheme), "+")
	return scheme == "mysql" || scheme == "mysql2" || scheme == "mariadb"
}

// grgRewriteMySQLURL points a mysql:// URL at the proxy when it names the
// upstream server.
func grgRewriteMySQLURL(raw, upstream, proxyAddr string) (string, bool) {
	if !grgIsMySQLURL(raw) {
		return raw, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw, false
	}
	uh, up, _ := net.SplitHostPort(upstream)
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "3306"
	}
	if port != up || !strings.EqualFold(host, uh) {
		return raw, false
	}
	u.Host = proxyAddr
	return u.String(), true
}
