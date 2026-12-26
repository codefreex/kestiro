// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/codefreex/kestiro/pkg/core"
)

// Database rotates the password of a database user. The credential value is
// the whole address with the password in it, as it stands in the file.
//
// MySQL 8.0.14 and later keep the old password working next to the new one
// until Kestiro ends it. PostgreSQL, MariaDB and older MySQL have one
// password per user, so there the old one stops for new connections the
// moment the new one is set; open connections go on. If anything fails after
// that, Kestiro sets the old password again.
type Database struct {
	opts Options
	old  *Credential
	// dual: the server keeps the old password next to the new one.
	dual        bool
	replacement *Credential
}

var dbURLRe = regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb)://[^\s:/@"'<>]{1,64}:[^\s/@"'<>]{3,200}@[^\s"'<>?]{3,200}(?:\?[^\s"'<>]{1,300})?`)

func (d *Database) Name() string                 { return "database" }
func (d *Database) Label() string                { return "the database" }
func (d *Database) CanCreate() bool              { return true }
func (d *Database) APIRevoke() bool              { return true }
func (d *Database) CreateHelp(Credential) string { return "Set a new password for the database user" }
func (d *Database) RevokeHelp(old Credential) string {
	return "Set a new password for " + old.ID + " in the database."
}

// Notes says which server is contacted and what changes at once.
func (d *Database) Notes(old Credential) []string {
	u, err := url.Parse(old.Value)
	if err != nil {
		return nil
	}
	out := []string{"Kestiro signs in to the database at " + u.Host + "."}
	if strings.HasPrefix(u.Scheme, "postgres") || u.Scheme == "mariadb" {
		out = append(out, "This kind of database keeps one password per user: the old one stops for new connections as soon as the new one is set, a moment before the places above are updated. Open connections go on.")
	}
	return out
}

// DatabaseCredential reads an address such as
// postgres://app:secret@db.example.org:5432/shop.
func DatabaseCredential(addr string) (Credential, bool) {
	u, err := url.Parse(addr)
	if err != nil || u.User == nil || u.Hostname() == "" {
		return Credential{}, false
	}
	pw, _ := u.User.Password()
	if pw == "" || strings.ContainsAny(pw, "${}<>") {
		return Credential{}, false
	}
	kind := "MySQL user"
	if strings.HasPrefix(u.Scheme, "postgres") {
		kind = "PostgreSQL user"
	} else if u.Scheme == "mariadb" {
		kind = "MariaDB user"
	}
	return Credential{Provider: "database", Kind: kind, ID: u.User.Username() + "@" + u.Host + strings.TrimSuffix(u.Path, "/"), Value: addr}, true
}

func (d *Database) parse(c Credential) (*url.URL, error) {
	u, err := url.Parse(c.Value)
	if err != nil || u.User == nil {
		return nil, fmt.Errorf("the database address cannot be read")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ok := host == "localhost" || ip != nil && ip.IsLoopback() || d.opts.AllowHost != nil && d.opts.AllowHost(host); !ok {
		return nil, core.Refused("Kestiro only connects to a database that you name: the address in the code points to %s", host)
	}
	return u, nil
}

// with runs f on a connection and always closes it.
func (d *Database) with(ctx context.Context, c Credential, f func(q querier) error) error {
	u, err := d.parse(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if strings.HasPrefix(u.Scheme, "postgres") {
		cfg, err := pgx.ParseConfig(c.Value)
		if err != nil {
			return fmt.Errorf("the database address cannot be read")
		}
		cfg.RuntimeParams["application_name"] = "kestiro"
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return err
		}
		defer conn.Close(context.WithoutCancel(ctx))
		return f(pgQuerier{conn})
	}
	pw, _ := u.User.Password()
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = u.User.Username(), pw, "tcp", u.Host, strings.Trim(u.Path, "/")
	if u.Port() == "" {
		cfg.Addr = net.JoinHostPort(u.Hostname(), "3306")
	}
	cfg.Timeout = 10 * time.Second
	cfg.AllowNativePasswords = true
	cfg.Logger = quiet{}
	// Prefer an encrypted connection; sql mode "preferred" falls back only
	// when the server has none.
	cfg.TLSConfig = "preferred"
	if m := u.Query().Get("ssl-mode"); m == "VERIFY_IDENTITY" || m == "VERIFY_CA" {
		cfg.TLS = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	}
	cn, err := mysql.NewConnector(cfg)
	if err != nil {
		return fmt.Errorf("the database address cannot be read")
	}
	db := sql.OpenDB(cn)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return err
	}
	return f(myQuerier{db})
}

type quiet struct{}

func (quiet) Print(...any) {}

type querier interface {
	exec(ctx context.Context, q string) error
	list(ctx context.Context, q string) ([][]string, error)
}

type pgQuerier struct{ c *pgx.Conn }

func (p pgQuerier) exec(ctx context.Context, q string) error {
	_, err := p.c.Exec(ctx, q)
	return err
}

func (p pgQuerier) list(ctx context.Context, q string) ([][]string, error) {
	rows, err := p.c.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]string
	for rows.Next() {
		vs, err := rows.Values()
		if err != nil {
			return nil, err
		}
		r := make([]string, len(vs))
		for i, v := range vs {
			r[i] = fmt.Sprint(v)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type myQuerier struct{ db *sql.DB }

func (m myQuerier) exec(ctx context.Context, q string) error {
	_, err := m.db.ExecContext(ctx, q)
	return err
}

func (m myQuerier) list(ctx context.Context, q string) ([][]string, error) {
	rows, err := m.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]string
	for rows.Next() {
		vs := make([]sql.NullString, len(cols))
		ptr := make([]any, len(cols))
		for i := range vs {
			ptr[i] = &vs[i]
		}
		if err := rows.Scan(ptr...); err != nil {
			return nil, err
		}
		r := make([]string, len(cols))
		for i, v := range vs {
			r[i] = v.String
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// rejected reports whether the server refused the user name or password.
func rejected(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code == "28P01" || pe.Code == "28000"
	}
	var me *mysql.MySQLError
	return errors.As(err, &me) && (me.Number == 1045 || me.Number == 1698)
}

// dbErr leaves the address (and so the password) out of an error.
func dbErr(err error) error {
	var pe *pgconn.PgError
	var me *mysql.MySQLError
	var ex *core.ExitError
	switch {
	case errors.As(err, &ex):
		return err
	case errors.As(err, &pe):
		return fmt.Errorf("the database answered %s %s", pe.Code, clip(pe.Message, 160))
	case errors.As(err, &me):
		return fmt.Errorf("the database answered %d %s", me.Number, clip(me.Message, 160))
	}
	return fmt.Errorf("could not reach the database")
}

// Check signs in and does nothing else.
func (d *Database) Check(ctx context.Context, c Credential) (Status, error) {
	err := d.with(ctx, c, func(querier) error { return nil })
	if err == nil {
		return Status{Live: true, Account: c.ID, Detail: "the database accepted the password"}, nil
	}
	if rejected(err) {
		return Status{Detail: "the database rejected the password"}, nil
	}
	return Status{}, dbErr(err)
}

// newPassword has 32 letters and digits, so that it needs no quoting in an
// address, a file or a statement.
func newPassword() string {
	const set = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 0, 32)
	buf := make([]byte, 64)
	for len(b) < 32 {
		_, _ = rand.Read(buf)
		for _, c := range buf {
			if int(c) < 256/len(set)*len(set) && len(b) < 32 {
				b = append(b, set[int(c)%len(set)])
			}
		}
	}
	return "Aa1" + string(b[3:])
}

func quoteSQL(s string, my bool) string {
	s = strings.ReplaceAll(s, "'", "''")
	if my {
		s = strings.ReplaceAll(s, `\`, `\\`)
	}
	return "'" + s + "'"
}

// setPassword signs in as c and gives its user the password pw.
func (d *Database) setPassword(ctx context.Context, c Credential, pw string, keepOld bool) error {
	return d.with(ctx, c, func(q querier) error {
		if p, ok := q.(pgQuerier); ok {
			name := p.c.Config().User
			return p.exec(ctx, "ALTER ROLE "+pgx.Identifier{name}.Sanitize()+" PASSWORD "+quoteSQL(pw, false))
		}
		if keepOld {
			return q.exec(ctx, "ALTER USER CURRENT_USER() IDENTIFIED BY "+quoteSQL(pw, true)+" RETAIN CURRENT PASSWORD")
		}
		if err := q.exec(ctx, "ALTER USER CURRENT_USER() IDENTIFIED BY "+quoteSQL(pw, true)); err == nil {
			return nil
		}
		// MariaDB lets a user without further rights change its own password
		// only this way.
		return q.exec(ctx, "SET PASSWORD = PASSWORD("+quoteSQL(pw, true)+")")
	})
}

func password(c Credential) string {
	u, err := url.Parse(c.Value)
	if err != nil || u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return pw
}

func (d *Database) Create(ctx context.Context, old Credential) (Credential, error) {
	i := strings.Index(old.Value, "://")
	at := strings.LastIndexByte(strings.SplitN(old.Value[i+3:], "/", 2)[0], '@')
	colon := strings.IndexByte(old.Value[i+3:], ':')
	if i < 0 || at < 0 || colon < 0 || colon > at {
		return Credential{}, fmt.Errorf("the database address cannot be read")
	}
	pw := newPassword()
	nc := old
	nc.Value = old.Value[:i+3+colon+1] + pw + old.Value[i+3+at:]
	d.old = &old
	if !strings.HasPrefix(old.Value, "postgres") {
		if err := d.setPassword(ctx, old, pw, true); err == nil {
			d.dual = true
			return nc, nil
		}
	}
	if err := d.setPassword(ctx, old, pw, false); err != nil {
		return Credential{}, dbErr(err)
	}
	return nc, nil
}

// Revoke ends the old password where the server kept it.
func (d *Database) Revoke(ctx context.Context, old Credential) error {
	if !d.dual || d.replacement == nil {
		return nil // it ended when the new one was set
	}
	err := d.with(ctx, *d.replacement, func(q querier) error {
		return q.exec(ctx, "ALTER USER CURRENT_USER() DISCARD OLD PASSWORD")
	})
	if err != nil {
		return dbErr(err)
	}
	return nil
}

func (d *Database) UseReplacement(c Credential) { d.replacement = &c }

// Undo sets the old password again.
func (d *Database) Undo(ctx context.Context, created Credential) error {
	if d.old == nil {
		return nil
	}
	if err := d.setPassword(ctx, created, password(*d.old), false); err != nil {
		return dbErr(err)
	}
	return nil
}

func (d *Database) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataPeople
	r.Calls = append(r.Calls, "sign in to "+c.ID+" and read which tables the user may open")
	err := d.with(ctx, c, func(q querier) error {
		if _, ok := q.(pgQuerier); ok {
			who, err := q.list(ctx, `SELECT rolsuper::text, rolcreaterole::text, rolcreatedb::text FROM pg_roles WHERE rolname = current_user`)
			if err != nil {
				return err
			}
			if len(who) > 0 && who[0][0] == "true" {
				r.add(Access{Kind: "permission", Name: "superuser", Level: "admin", Private: true})
			}
			tabs, err := q.list(ctx, `SELECT schemaname || '.' || tablename,
				(has_table_privilege(quote_ident(schemaname) || '.' || quote_ident(tablename), 'INSERT') OR has_table_privilege(quote_ident(schemaname) || '.' || quote_ident(tablename), 'UPDATE') OR has_table_privilege(quote_ident(schemaname) || '.' || quote_ident(tablename), 'DELETE'))::text
				FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') AND has_schema_privilege(schemaname, 'USAGE')
				AND has_table_privilege(quote_ident(schemaname) || '.' || quote_ident(tablename), 'SELECT,INSERT,UPDATE,DELETE') ORDER BY 1 LIMIT 1000`)
			if err != nil {
				return err
			}
			for _, t := range tabs {
				r.add(Access{Kind: "table", Name: t[0], Level: map[bool]string{true: "write", false: "read"}[t[1] == "true"], Private: true})
			}
			dbs, err := q.list(ctx, `SELECT datname FROM pg_database WHERE NOT datistemplate AND has_database_privilege(datname, 'CONNECT') ORDER BY 1`)
			if err != nil {
				return err
			}
			for _, x := range dbs {
				r.add(Access{Kind: "database", Name: x[0], Private: true})
			}
			return nil
		}
		grants, err := q.list(ctx, "SHOW GRANTS")
		if err != nil {
			return err
		}
		for _, g := range grants {
			// "GRANT SELECT, INSERT ON `shop`.* TO ..."; a hash may follow.
			what, rest, ok := strings.Cut(strings.TrimPrefix(g[0], "GRANT "), " ON ")
			on, _, _ := strings.Cut(rest, " TO ")
			if !ok || what == "USAGE" {
				continue
			}
			level := "read"
			switch {
			case strings.HasPrefix(what, "ALL"), strings.Contains(what, "SUPER"), strings.Contains(what, "CREATE USER"):
				level = "admin"
			case strings.Contains(what, "INSERT"), strings.Contains(what, "UPDATE"), strings.Contains(what, "DELETE"):
				level = "write"
			}
			r.add(Access{Kind: "permission", Name: strings.ToLower(clip(what, 80)) + " on " + strings.ReplaceAll(on, "`", ""), Level: level, Private: true})
		}
		tabs, err := q.list(ctx, "SELECT CONCAT(table_schema, '.', table_name) FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY 1 LIMIT 1000")
		if err != nil {
			return err
		}
		for _, t := range tabs {
			r.add(Access{Kind: "table", Name: t[0], Private: true})
		}
		return nil
	})
	if err != nil {
		return dbErr(err)
	}
	r.Summary = "Anyone who can reach the database can sign in as " + c.ID
	return nil
}
