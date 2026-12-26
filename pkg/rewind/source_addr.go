// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"net"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Address returns the server (host:port) and the database a captured source
// connects to. ok is false for files and local sockets.
func (s Source) Address() (server, database string, ok bool) {
	switch s.Engine {
	case MySQL, MariaDB:
		c, err := mysqlDSN(s.DSN)
		if err != nil || c.Net != "tcp" {
			return "", "", false
		}
		return c.Addr, c.DBName, true
	case Postgres:
		c, err := pgx.ParseConfig(s.DSN)
		if err != nil || strings.HasPrefix(c.Host, "/") {
			return "", "", false
		}
		return net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port))), c.Database, true
	}
	return "", "", false
}

// SameServer reports whether two host:port addresses name the same server.
// This machine's own names are equal.
func SameServer(a, b string) bool {
	ha, pa, err1 := net.SplitHostPort(a)
	hb, pb, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	return pa == pb && (strings.EqualFold(ha, hb) || thisMachine(ha) && thisMachine(hb))
}

func thisMachine(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
