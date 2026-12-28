// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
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

// Shown is the address for people: the user, the server and the database, and
// for SQLite the file. It is made from the parts of the address and never
// from its text, which holds the password in one of many forms. When the
// parts are not certain it is only the kind of database.
func (s Source) Shown() string {
	if s.Engine == SQLite {
		return redact.String(s.DSN)
	}
	if text, ok := s.shownParts(); ok {
		return text
	}
	return s.Engine.Label()
}

var (
	hostName = regexp.MustCompile(`^[\p{L}\p{N}_.-]+$`)
	// A password in the options of an address, and after it an option that
	// is shown: it can be the rest of the password.
	optionAfterPassword = regexp.MustCompile(`(?i)[?&][a-z]*password=.*&(host|port|user|dbname|database|socket)=`)
	anyScheme           = regexp.MustCompile(`^\s*[A-Za-z][A-Za-z0-9+.-]*://`)
)

// partMarks are the characters that end a part of an address. In a part itself
// they mean that a password with one of them was cut in the wrong place.
const partMarks = "@:/?#"

// passwordEnds reports whether the driver takes the @ that ends the password
// for the end of it: that is the last one, because what follows it, the
// server and the database, has none.
func (s Source) passwordEnds() bool {
	last := strings.LastIndexByte(s.DSN, '@')
	low := strings.ToLower(s.DSN)
	switch s.family() {
	case Postgres:
		_, rest, isURL := strings.Cut(s.DSN, "://")
		if !strings.HasPrefix(s.DSN, "postgres://") && !strings.HasPrefix(s.DSN, "postgresql://") {
			return !anyScheme.MatchString(s.DSN) // the form host=... names each part
		}
		i := strings.IndexAny(rest, "@/?#")
		return isURL && (last < 0 || rest[i] == '@' && last == len(s.DSN)-len(rest)+i)
	case MySQL:
		if strings.HasPrefix(low, "mysql://") || strings.HasPrefix(low, "mariadb://") {
			_, rest, _ := strings.Cut(s.DSN, "://")
			i := strings.IndexAny(rest, "/?#")
			return last < 0 || i < 0 || last < len(s.DSN)-len(rest)+i
		}
		return last < strings.LastIndexByte(s.DSN, '/')
	}
	return false
}

// shownParts is the address without its password. ok is false when a part of
// it may come from the password.
func (s Source) shownParts() (text string, ok bool) {
	if !s.passwordEnds() || anyScheme.MatchString(s.DSN) && optionAfterPassword.MatchString(s.DSN) {
		return "", false
	}
	scheme, user := "mysql", ""
	switch s.family() {
	case MySQL:
		if s.Engine == MariaDB {
			scheme = "mariadb"
		}
		c, err := mysqlDSN(s.DSN)
		if err != nil || c.Net != "tcp" && c.Net != "unix" {
			return "", false
		}
		user = c.User
	case Postgres:
		scheme = "postgres"
		c, err := pgx.ParseConfig(s.DSN)
		if err != nil {
			return "", false
		}
		user = c.User
	default:
		return "", false
	}
	u := url.URL{Scheme: scheme}
	if user != "" {
		u.User = url.User(redact.String(user))
	}
	socket := ""
	server, database, tcp := s.Address()
	if tcp {
		host, port, err := net.SplitHostPort(server)
		if _, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || !hostName.MatchString(host) && net.ParseIP(host) == nil {
			return "", false
		}
		u.Host = server
	} else {
		if server, database, ok = s.place(); !ok || strings.ContainsAny(server, "@?#") {
			return "", false
		}
		socket = " (" + server + ")"
	}
	if strings.ContainsAny(user, partMarks) || strings.ContainsAny(database, partMarks) {
		return "", false
	}
	u.Path = "/" + database
	return u.String() + socket, true
}

// openErr is what a driver said about an address, for people. Drivers name
// the server and the database, and so a part of the password when the
// address was cut in the wrong place.
func (s Source) openErr(doing string, err error) error {
	if _, ok := s.shownParts(); ok || s.Engine == SQLite {
		return fmt.Errorf("%s: %s", doing, redact.String(err.Error()))
	}
	return fmt.Errorf("%s: the address is not valid, or it is not clear where its password ends, so the answer is not shown. %s", doing, passwordHint(s.family()))
}

// passwordHint says how to write a password that would cut an address.
func passwordHint(e Engine) string {
	scheme := "mysql://"
	if e == Postgres {
		scheme = "postgres://"
	}
	return "In an address that begins with " + scheme + ", write these characters of the password in another way: @ as %40, : as %3A, / as %2F, ? as %3F, # as %23"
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

// SameDatabase reports whether two sources lead to the same database: the
// same file, or the same database on the same server.
func (s Source) SameDatabase(o Source) bool {
	if s.family() != o.family() {
		return false
	}
	if s.Engine == SQLite {
		a, err1 := sqlitePath(s.DSN)
		b, err2 := sqlitePath(o.DSN)
		if err1 != nil || err2 != nil {
			return false
		}
		sa, err1 := os.Stat(a)
		sb, err2 := os.Stat(b)
		if err1 == nil && err2 == nil {
			return os.SameFile(sa, sb)
		}
		return a == b
	}
	if s.DSN == o.DSN {
		return true
	}
	sa, da, ok1 := s.place()
	sb, db, ok2 := o.place()
	return ok1 && ok2 && da == db && SameServer(sa, sb)
}

func (s Source) family() Engine {
	if s.Engine == MariaDB {
		return MySQL
	}
	return s.Engine
}

// place is Address, and for a local socket the socket and the database.
func (s Source) place() (server, database string, ok bool) {
	if server, database, ok = s.Address(); ok {
		return server, database, true
	}
	switch s.family() {
	case MySQL:
		if c, err := mysqlDSN(s.DSN); err == nil {
			return c.Addr, c.DBName, true
		}
	case Postgres:
		if c, err := pgx.ParseConfig(s.DSN); err == nil {
			return c.Host + "/" + strconv.Itoa(int(c.Port)), c.Database, true
		}
	}
	return "", "", false
}
