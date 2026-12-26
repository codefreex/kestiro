// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/codefreex/kestiro/pkg/rewind"
)

const (
	maxTables     = 2000
	maxLogins     = 200
	dbConnectTime = 15 * time.Second
)

// database is one PostgreSQL or MySQL database, opened so that the server
// itself refuses every change.
type database struct {
	db     *sql.DB
	engine string // postgres, mysql
	server string // host:port
	name   string
	user   string
	maria  bool
}

func (d *database) ref() string { return d.server + "/" + d.name }

// openDatabase understands postgres:// and mysql:// addresses.
func openDatabase(ctx context.Context, dsn string) (*database, error) {
	dsn = strings.TrimSpace(dsn)
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return nil, errors.New("write the database as an address, for example postgres://kestiro_read:PASSWORD@db.example.com:5432/shop")
	}
	d := &database{}
	switch strings.ToLower(u.Scheme) {
	case "postgres", "postgresql":
		c, err := pgx.ParseConfig(dsn)
		if err != nil {
			return nil, errors.New("the PostgreSQL address cannot be read")
		}
		if c.Database == "" {
			return nil, errors.New("add the name of the database to the end of the address")
		}
		c.ConnectTimeout = dbConnectTime
		c.RuntimeParams["default_transaction_read_only"] = "on"
		c.RuntimeParams["statement_timeout"] = "20000"
		c.RuntimeParams["lock_timeout"] = "2000"
		c.RuntimeParams["application_name"] = "Kestiro"
		c.DefaultQueryExecMode = pgx.QueryExecModeExec // works through poolers too
		d.engine, d.server, d.name, d.user = "postgres", net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port))), c.Database, c.User
		d.db = stdlib.OpenDB(*c)
	case "mysql", "mariadb":
		c := mysql.NewConfig()
		c.Net, c.Addr = "tcp", u.Host
		if u.Port() == "" {
			c.Addr = net.JoinHostPort(u.Hostname(), "3306")
		}
		c.User = u.User.Username()
		c.Passwd, _ = u.User.Password()
		c.DBName = strings.Trim(u.Path, "/")
		c.Timeout, c.ReadTimeout = dbConnectTime, 30*time.Second
		c.TLSConfig = "preferred"
		if v := u.Query().Get("tls"); v == "true" || v == "skip-verify" || v == "false" {
			c.TLSConfig = v
		}
		// The server refuses changes for the whole session.
		c.Params = map[string]string{"transaction_read_only": "ON"}
		d.engine, d.server, d.name, d.user = "mysql", c.Addr, orElse(c.DBName, "all databases"), c.User
		cn, err := mysql.NewConnector(c)
		if err != nil {
			return nil, errors.New("the MySQL address cannot be read")
		}
		d.db = sql.OpenDB(cn)
	default:
		return nil, errors.New("Kestiro reads PostgreSQL (postgres://) and MySQL or MariaDB (mysql://) databases")
	}
	d.db.SetMaxOpenConns(2)
	cctx, cancel := context.WithTimeout(ctx, dbConnectTime)
	defer cancel()
	err = d.db.PingContext(cctx)
	if err != nil && d.engine == "mysql" && strings.Contains(err.Error(), "transaction_read_only") {
		// MariaDB before 11 calls the setting tx_read_only.
		d.db.Close()
		c, _ := mysql.ParseDSN("/")
		c.Net, c.Addr, c.User = "tcp", d.server, d.user
		c.Passwd, _ = u.User.Password()
		c.DBName = strings.Trim(u.Path, "/")
		c.Timeout, c.ReadTimeout, c.TLSConfig = dbConnectTime, 30*time.Second, orElse(u.Query().Get("tls"), "preferred")
		c.Params = map[string]string{"tx_read_only": "ON"}
		cn, cerr := mysql.NewConnector(c)
		if cerr != nil {
			return nil, cerr
		}
		d.db = sql.OpenDB(cn)
		d.db.SetMaxOpenConns(2)
		err = d.db.PingContext(cctx)
	}
	if err != nil {
		d.db.Close()
		return nil, fmt.Errorf("the database at %s did not let Kestiro in: %s", d.server, dbError(err))
	}
	return d, nil
}

// dbError takes the part of a driver error that helps, without the address.
func dbError(err error) string {
	m := err.Error()
	if i := strings.LastIndex(m, "server error: "); i >= 0 {
		return m[i+len("server error: "):]
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "it did not answer in time"
	}
	if i := strings.LastIndex(m, "): "); i >= 0 {
		m = m[i+3:]
	}
	return clip(m, 200)
}

func (o Options) databaseName(ctx context.Context, _ Account, secret string) (string, error) {
	d, err := openDatabase(ctx, secret)
	if err != nil {
		return "", err
	}
	defer d.db.Close()
	return d.ref(), nil
}

func (o Options) collectDatabase(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if secret == "" {
		return nil, errors.New("the address of the database is missing")
	}
	d, err := openDatabase(ctx, secret)
	if err != nil {
		return nil, err
	}
	defer d.db.Close()
	if a.Ref != "" && !strings.EqualFold(a.Ref, d.ref()) {
		return nil, fmt.Errorf("this address leads to %s, not to %s", d.ref(), a.Ref)
	}
	a.Ref = d.ref()
	s := newSnapshot(a, o.now()())
	r := Resource{ID: s.AccountNode(), Kind: ResDatabase, Name: d.name}
	host, port, _ := net.SplitHostPort(d.server)
	r.attr("host", host)
	r.attr("port", port)
	r.attr("engine", d.engine)
	s.Resources = append(s.Resources, r)
	if d.engine == "postgres" {
		err = d.postgres(ctx, s)
	} else {
		err = d.mysql(ctx, s)
	}
	if err != nil {
		return nil, err
	}
	if o.AgentLogins != nil {
		seen, err := o.AgentLogins(ctx)
		if err != nil {
			s.gap("Which agents work in this database", err)
		}
		addAgents(s, seen, rewind.SameServer)
	}
	return s, nil
}

func (d *database) node(schema, table string) string {
	return "database://" + d.ref() + "/" + schema + "." + table
}

func (d *database) rows(ctx context.Context, s *Snapshot, f func(*sql.Rows) error, q string, args ...any) error {
	s.Calls++
	rows, err := d.db.QueryContext(ctx, q, args...)
	if err != nil {
		return errors.New(dbError(err))
	}
	defer rows.Close()
	for rows.Next() {
		if err := f(rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return errors.New(dbError(err))
	}
	return nil
}

// managedLogins are the accounts that database services keep for themselves.
var managedLogins = map[string]bool{"rdsadmin": true, "rds_superuser": true, "rdsrepladmin": true, "cloudsqladmin": true, "cloudsqlagent": true, "azuresu": true, "azure_superuser": true, "azure_pg_admin": true, "supabase_admin": true,
	"mysql.sys": true, "mysql.session": true, "mysql.infoschema": true, "mariadb.sys": true, "cloudsqlsuperuser": true}

func (d *database) postgres(ctx context.Context, s *Snapshot) error {
	self := s.resource(s.AccountNode())
	var ssl string
	if err := d.rows(ctx, s, func(r *sql.Rows) error { return r.Scan(&ssl) }, `SELECT current_setting('ssl')`); s.done("databases", "Whether connections are encrypted", err) && ssl == "off" {
		self.flag("tls_only", false)
	} else if err == nil {
		// Whether the server insists on encryption is in a file that only a
		// superuser may read. Not being able to read it is not a gap.
		plain := 0
		if d.rows(ctx, s, func(r *sql.Rows) error { return r.Scan(&plain) }, `SELECT count(*) FROM pg_hba_file_rules WHERE type='host' AND auth_method<>'reject' AND address NOT IN ('127.0.0.1','::1','localhost','samehost') AND error IS NULL`) == nil {
			self.flag("tls_only", plain == 0)
		}
	}
	roles := map[string]*Identity{}
	add := func(id Identity) *Identity {
		s.Identities = append(s.Identities, id)
		return &s.Identities[len(s.Identities)-1]
	}
	s.Identities = make([]Identity, 0, maxLogins+500) // pointers into it stay good
	err := d.rows(ctx, s, func(r *sql.Rows) error {
		var name string
		var super, login, bypass, boot bool
		if err := r.Scan(&name, &super, &login, &bypass, &boot); err != nil {
			return err
		}
		if len(s.Identities) == cap(s.Identities) {
			return nil
		}
		id := Identity{ID: "role:" + name, Kind: IDService, Name: name, Active: true}
		if !login {
			id.Kind = IDGroup
		}
		if super {
			id.Admin, id.Standing, id.AdminVia = true, true, []string{"superuser"}
		}
		if boot || managedLogins[name] {
			id.setAttr("built_in", "yes")
		}
		roles[name] = add(id)
		return nil
	}, `SELECT rolname, rolsuper, rolcanlogin, rolbypassrls, oid=10 FROM pg_roles WHERE rolname NOT LIKE 'pg\_%' ORDER BY rolcanlogin DESC, rolname LIMIT 700`)
	if !s.done("rights", "The users of the database", err) {
		return nil
	}
	for _, id := range roles {
		if id.Admin {
			s.access(id.ID, s.AccountNode(), LevelAdmin, "is a superuser of the database")
		}
	}
	if err := d.rows(ctx, s, func(r *sql.Rows) error {
		var g, m string
		if err := r.Scan(&g, &m); err != nil {
			return err
		}
		if roles[g] != nil && roles[m] != nil {
			s.access("role:"+m, "role:"+g, LevelMember, "is a member of the role")
		}
		return nil
	}, `SELECT g.rolname, m.rolname FROM pg_auth_members a JOIN pg_roles g ON g.oid=a.roleid JOIN pg_roles m ON m.oid=a.member`); err != nil {
		s.done("rights", "Which roles belong to which users", err)
	}
	// A superuser that programs work with right now.
	_ = d.rows(ctx, s, func(r *sql.Rows) error {
		var u, app string
		if err := r.Scan(&u, &app); err != nil {
			return err
		}
		if id := roles[u]; id != nil && id.Admin && !managedLogins[u] {
			id.setAttr("in_use_by", clip(orElse(app, "a program"), 80))
		}
		return nil
	}, `SELECT DISTINCT usename::text, coalesce(application_name,'') FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND client_addr IS NOT NULL AND usename IS NOT NULL AND application_name NOT IN ('Kestiro','psql','pgAdmin 4')`)

	n := 0
	err = d.rows(ctx, s, func(r *sql.Rows) error {
		var schema, table, owner string
		var est float64
		var public bool
		if err := r.Scan(&schema, &table, &owner, &est, &public); err != nil {
			return err
		}
		if n++; n > maxTables {
			return nil
		}
		x := Resource{ID: d.node(schema, table), Kind: ResTable, Name: schema + "." + table}
		x.flag("everyone", public)
		x.attr("table_owner", owner)
		x.attr("rows", strconv.FormatInt(int64(max(est, 0)), 10))
		s.Resources = append(s.Resources, x)
		return nil
	}, `SELECT n.nspname, c.relname, pg_get_userbyid(c.relowner), c.reltuples,
 has_schema_privilege('public', n.oid, 'USAGE') AND EXISTS (SELECT 1 FROM aclexplode(c.relacl) a WHERE a.grantee=0 AND a.privilege_type='SELECT')
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r','p','v','m','f') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
 AND NOT EXISTS (SELECT 1 FROM pg_depend x WHERE x.objid=c.oid AND x.deptype='e')
ORDER BY 1,2 LIMIT 2001`)
	if !s.done("tables", "The tables", err) {
		return nil
	}
	if n > maxTables {
		s.gap("Tables", fmt.Errorf("the first %d were read", maxTables))
		s.Read["tables"] = false
	}
	// The server works out who can read what, with groups and schemas.
	err = d.rows(ctx, s, func(r *sql.Rows) error {
		var role, schema, table string
		var read, write bool
		if err := r.Scan(&role, &schema, &table, &read, &write); err != nil {
			return err
		}
		if roles[role] == nil {
			return nil
		}
		to := d.node(schema, table)
		if write {
			s.access("role:"+role, to, LevelWrite, "has the right to change it")
		}
		if read {
			s.access("role:"+role, to, LevelRead, "has the right to read it")
		}
		return nil
	}, `WITH l AS (SELECT oid, rolname FROM pg_roles WHERE rolcanlogin AND NOT rolsuper AND rolname NOT LIKE 'pg\_%' ORDER BY rolname LIMIT 200),
t AS (SELECT c.oid, n.nspname, c.relname, n.oid AS noid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p','v','m','f') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%' ORDER BY n.nspname, c.relname LIMIT 2000)
SELECT rolname, nspname, relname, r, w FROM (
 SELECT l.rolname, t.nspname, t.relname, has_any_column_privilege(l.oid, t.oid, 'SELECT') AS r, has_any_column_privilege(l.oid, t.oid, 'INSERT,UPDATE') OR has_table_privilege(l.oid, t.oid, 'DELETE') AS w
 FROM l CROSS JOIN t WHERE has_schema_privilege(l.oid, t.noid, 'USAGE') AND has_database_privilege(l.oid, current_database(), 'CONNECT')) q WHERE r OR w`)
	s.done("rights", "Who can read each table", err)
	for i := range s.Resources {
		if s.Resources[i].Kind == ResTable {
			s.access(s.AccountNode(), s.Resources[i].ID, LevelAdmin, "everything in the database")
		}
	}
	return nil
}

func quoteIdent(s, q string) string { return q + strings.ReplaceAll(s, q, q+q) + q }

// table reads the rows of any query into maps of text.
func (d *database) table(ctx context.Context, s *Snapshot, q string, args ...any) (cols []string, out [][]sql.NullString, err error) {
	s.Calls++
	rows, err := d.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, errors.New(dbError(err))
	}
	defer rows.Close()
	if cols, err = rows.Columns(); err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		row := make([]sql.NullString, len(cols))
		ptr := make([]any, len(cols))
		for i := range row {
			ptr[i] = &row[i]
		}
		if err := rows.Scan(ptr...); err != nil {
			return cols, out, errors.New(dbError(err))
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return cols, out, errors.New(dbError(err))
	}
	return cols, out, nil
}

func (d *database) maps(ctx context.Context, s *Snapshot, q string, args ...any) ([]map[string]string, error) {
	cols, rows, err := d.table(ctx, s, q, args...)
	var out []map[string]string
	for _, r := range rows {
		m := map[string]string{}
		for i, c := range cols {
			m[strings.ToLower(c)] = r[i].String
		}
		out = append(out, m)
	}
	return out, err
}

func (d *database) mysql(ctx context.Context, s *Snapshot) error {
	self := s.resource(s.AccountNode())
	var version string
	if err := d.rows(ctx, s, func(r *sql.Rows) error { return r.Scan(&version) }, `SELECT VERSION()`); err != nil {
		return err
	}
	d.maria = strings.Contains(strings.ToLower(version), "mariadb")
	self.attr("version", version)
	var secure sql.NullString
	if err := d.rows(ctx, s, func(r *sql.Rows) error { return r.Scan(&secure) }, `SELECT @@require_secure_transport`); s.done("databases", "Whether connections are encrypted", err) {
		self.flag("tls_only", secure.String == "1" || strings.EqualFold(secure.String, "ON"))
	}
	type tab struct{ schema, name string }
	var tabs []tab
	only := ""
	if !strings.HasSuffix(d.ref(), "/all databases") {
		only = d.name
	}
	err := d.rows(ctx, s, func(r *sql.Rows) error {
		var schema, name string
		var n sql.NullInt64
		if err := r.Scan(&schema, &name, &n); err != nil {
			return err
		}
		if len(tabs) >= maxTables {
			return nil
		}
		tabs = append(tabs, tab{schema, name})
		x := Resource{ID: d.node(schema, name), Kind: ResTable, Name: schema + "." + name}
		x.attr("rows", strconv.FormatInt(n.Int64, 10))
		s.Resources = append(s.Resources, x)
		return nil
	}, `SELECT table_schema, table_name, table_rows FROM information_schema.tables WHERE table_schema NOT IN ('mysql','sys','performance_schema','information_schema') AND (?='' OR table_schema=?) ORDER BY 1,2 LIMIT 2001`, only, only)
	if !s.done("tables", "The tables", err) {
		return nil
	}
	users, err := d.maps(ctx, s, `SELECT * FROM mysql.user`)
	if !s.done("rights", "The users of the database", err) {
		return nil
	}
	full := map[string]bool{}
	yes := func(m map[string]string, k string) bool { return strings.EqualFold(m[k], "Y") }
	key := func(m map[string]string) string { return "user:" + m["user"] + "@" + m["host"] }
	for i, u := range users {
		if i >= maxLogins+300 {
			s.gap("The users of the database", errors.New("the first 500 were read"))
			s.Read["rights"] = false
			break
		}
		id := Identity{ID: key(u), Kind: IDService, Name: u["user"] + "@" + u["host"], Active: !yes(u, "account_locked")}
		if yes(u, "is_role") || !d.maria && yes(u, "account_locked") && u["authentication_string"] == "" {
			id.Kind, id.Active = IDGroup, true // a role: it cannot sign in
		}
		if managedLogins[u["user"]] || u["user"] == "root" && (u["host"] == "localhost" || u["host"] == "127.0.0.1" || u["host"] == "::1") {
			id.setAttr("built_in", "yes")
		}
		if yes(u, "super_priv") && yes(u, "grant_priv") || yes(u, "create_user_priv") && yes(u, "grant_priv") {
			id.Admin, id.Standing, id.AdminVia = true, true, []string{"rights on every database"}
			full[id.ID] = true
			s.access(id.ID, s.AccountNode(), LevelAdmin, "has every right in the database server")
		} else {
			w := yes(u, "insert_priv") || yes(u, "update_priv") || yes(u, "delete_priv")
			for _, t := range tabs {
				if w {
					s.access(id.ID, d.node(t.schema, t.name), LevelWrite, "may change every table of the server")
				}
				if yes(u, "select_priv") {
					s.access(id.ID, d.node(t.schema, t.name), LevelRead, "may read every table of the server")
				}
			}
		}
		if u["user"] == "" {
			id.Name = "anybody without a name, from " + u["host"]
		}
		s.Identities = append(s.Identities, id)
	}
	dbs, err := d.maps(ctx, s, `SELECT * FROM mysql.db`)
	if s.done("rights", "Who can use each database", err) {
		for _, m := range dbs {
			if full[key(m)] || s.identity(key(m)) == nil {
				continue
			}
			for _, t := range tabs {
				if !mysqlLike(m["db"], t.schema) {
					continue
				}
				if yes(m, "insert_priv") || yes(m, "update_priv") || yes(m, "delete_priv") {
					s.access(key(m), d.node(t.schema, t.name), LevelWrite, "may change every table of "+t.schema)
				}
				if yes(m, "select_priv") {
					s.access(key(m), d.node(t.schema, t.name), LevelRead, "may read every table of "+t.schema)
				}
			}
		}
	}
	tps, err := d.maps(ctx, s, `SELECT * FROM mysql.tables_priv`)
	if s.done("rights", "Who can use each table", err) {
		for _, m := range tps {
			to := d.node(m["db"], m["table_name"])
			if s.resource(to) == nil || s.identity(key(m)) == nil {
				continue
			}
			p := strings.ToLower(m["table_priv"])
			if strings.Contains(p, "insert") || strings.Contains(p, "update") || strings.Contains(p, "delete") {
				s.access(key(m), to, LevelWrite, "has the right to change it")
			}
			if strings.Contains(p, "select") || strings.Contains(strings.ToLower(m["column_priv"]), "select") {
				s.access(key(m), to, LevelRead, "has the right to read it")
			}
		}
	}
	q := `SELECT from_user AS role, from_host AS role_host, to_user AS user, to_host AS host FROM mysql.role_edges`
	if d.maria {
		q = `SELECT role, '' AS role_host, user, host FROM mysql.roles_mapping`
	}
	if edges, err := d.maps(ctx, s, q); err == nil {
		for _, m := range edges {
			role := "user:" + m["role"] + "@" + m["role_host"]
			if s.identity(role) != nil && s.identity(key(m)) != nil {
				s.access(key(m), role, LevelMember, "has the role")
			}
		}
	}
	for _, t := range tabs {
		s.access(s.AccountNode(), d.node(t.schema, t.name), LevelAdmin, "everything in the database")
	}
	return nil
}

// mysqlLike matches the patterns of mysql.db: % and _ with \ before a real one.
func mysqlLike(p, s string) bool {
	if p == "" {
		return s == ""
	}
	switch p[0] {
	case '%':
		for i := 0; i <= len(s); i++ {
			if mysqlLike(p[1:], s[i:]) {
				return true
			}
		}
		return false
	case '\\':
		if len(p) > 1 {
			return s != "" && s[0] == p[1] && mysqlLike(p[2:], s[1:])
		}
	case '_':
		return s != "" && mysqlLike(p[1:], s[1:])
	}
	return s != "" && strings.EqualFold(p[:1], s[:1]) && mysqlLike(p[1:], s[1:])
}

// sampleDatabase looks at the first rows of every table that Kestiro may read.
func (o Options) sampleDatabase(ctx context.Context, a Account, secret string, sn *Snapshot) error {
	d, err := openDatabase(ctx, secret)
	if err != nil {
		return err
	}
	defer d.db.Close()
	q := `"`
	if d.engine == "mysql" {
		q = "`"
	}
	refused := 0
	var firstErr error
	for i := range sn.Resources {
		r := &sn.Resources[i]
		if r.Kind != ResTable {
			continue
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		schema, table, _ := strings.Cut(strings.TrimPrefix(r.ID, "database://"+d.ref()+"/"), ".")
		cols, rows, err := d.table(ctx, sn, "SELECT * FROM "+quoteIdent(schema, q)+"."+quoteIdent(table, q)+" LIMIT "+strconv.Itoa(sampleRows))
		if err != nil && len(rows) == 0 {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			refused++
			firstErr = orErr(firstErr, err)
			continue
		}
		t := newTally()
		for _, c := range cols {
			t.sampled[c] = len(rows)
		}
		for _, row := range rows {
			for i, v := range row {
				if v.Valid {
					t.cell(cols[i], cols[i], v.String)
				}
			}
		}
		sn.Data = append(sn.Data, t.result(r.ID, true, sn.TakenAt)...)
	}
	if refused > 0 {
		firstErr = fmt.Errorf("%d tables could not be read: %w", refused, firstErr)
	}
	sn.done("data", "Samples of some tables", firstErr)
	return nil
}

// AgentLogin is a database user that an agent works with.
type AgentLogin struct{ Agent, Server, Database, User string }

// AgentLoginsFrom reads which database users agents worked with from the log of
// the protected database connections (kestiro guard db).
func AgentLoginsFrom(db *sql.DB) func(context.Context) ([]AgentLogin, error) {
	return func(ctx context.Context) ([]AgentLogin, error) {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='guard_db_txns'`).Scan(&n); err != nil || n == 0 {
			return nil, err
		}
		rows, err := db.QueryContext(ctx, `SELECT DISTINCT agent, server, database, db_user FROM guard_db_txns WHERE agent<>'' AND server<>'' LIMIT 1000`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []AgentLogin
		for rows.Next() {
			var l AgentLogin
			if err := rows.Scan(&l.Agent, &l.Server, &l.Database, &l.User); err != nil {
				return nil, err
			}
			// The name is written "connection/database".
			if i := strings.LastIndex(l.Database, "/"); i >= 0 {
				l.Database = l.Database[i+1:]
			}
			out = append(out, l)
		}
		return out, rows.Err()
	}
}

// addAgents joins the agents that Kestiro saw working in a database to the
// database users they signed in as.
func addAgents(s *Snapshot, seen []AgentLogin, same func(a, b string) bool) {
	server, name, _ := strings.Cut(s.Ref, "/")
	for _, l := range seen {
		if l.Agent == "" || !same(l.Server, server) || l.Database != name && name != "all databases" {
			continue
		}
		for i := range s.Identities {
			u := &s.Identities[i]
			n, _, _ := strings.Cut(u.Name, "@")
			if n != l.User || u.Kind == IDGroup || u.Kind == IDAgent {
				continue
			}
			id := "agent:" + l.Agent
			if s.identity(id) == nil {
				s.Identities = append(s.Identities, Identity{ID: id, Kind: IDAgent, Name: l.Agent, Active: true, Attrs: map[string]string{"agent": "yes"}})
				u = &s.Identities[i]
			}
			s.access(id, u.ID, LevelAssume, "works in the database as "+l.User)
			break
		}
	}
}
