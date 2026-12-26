// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the MySQL protocol prescribes it
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
)

// fakeMySQL speaks enough of the server side of the MySQL protocol to show
// what the proxy sends. The real servers are used in realmy_test.go.
type fakeMySQL struct {
	t       *testing.T
	ln      net.Listener
	tls     *tls.Config
	key     *rsa.PrivateKey
	mu      sync.Mutex
	log     []string
	attrs   []string
	estRows int
	delay   time.Duration
	conns   []net.Conn
}

const fakePassword = "open sesame"

func newFakeMySQL(t *testing.T, encrypted bool) *fakeMySQL {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMySQL{t: t, ln: ln, estRows: 3}
	if f.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if encrypted {
		if f.tls, err = selfSignedTLS(); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

// leave ends every connection, after telling why when why is given.
func (f *fakeMySQL) leave(why []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		if why != nil {
			_, _ = c.Write(myPacketBytes(0, why))
		}
		c.Close()
	}
	f.conns = nil
}

func (f *fakeMySQL) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeMySQL) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = nil
}

func (f *fakeMySQL) serve(nc net.Conn) {
	defer nc.Close()
	caps := uint32(0xffffffff) &^ (capMultiFactor | 1<<29 | 1<<30 | 1<<31)
	if f.tls == nil {
		caps &^= capSSL
	}
	nonce := []byte("abcdefghijklmnopqrst")
	g := append([]byte{10}, "8.4.0-fake\x00"...)
	g = binary.LittleEndian.AppendUint32(g, 7)
	g = append(append(g, nonce[:8]...), 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = append(g, 45, 2, 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(append(g, 21), make([]byte, 10)...)
	g = append(append(g, nonce[8:]...), 0)
	g = append(g, "caching_sha2_password\x00"...)
	_, _ = nc.Write(myPacketBytes(0, g))
	br := bufio.NewReader(nc)
	p, err := readMyPacket(br, 1<<20)
	if err != nil {
		return
	}
	encrypted := false
	if len(p.data) == 32 {
		tc := tls.Server(&prefixConn{Conn: nc, r: br}, f.tls)
		if tc.Handshake() != nil {
			return
		}
		nc, br, encrypted = tc, bufio.NewReader(tc), true
		if p, err = readMyPacket(br, 1<<20); err != nil {
			return
		}
	}
	l, err := parseMyLogin(p.data)
	if err != nil {
		return
	}
	f.mu.Lock()
	for _, a := range l.attrs {
		f.attrs = append(f.attrs, string(a[0]))
	}
	f.mu.Unlock()
	seq := p.seq
	say := func(b []byte) { seq++; _, _ = nc.Write(myPacketBytes(seq, b)) }
	hear := func() []byte { m, _ := readMyPacket(br, 1<<20); seq = m.seq; return m.data }
	say([]byte{1, 4}) // send the whole password
	a := hear()
	if !encrypted {
		if len(a) != 1 || a[0] != 2 {
			return
		}
		der, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		say(append([]byte{1}, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...))
		hidden, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, f.key, hear(), nil) // #nosec G401
		if err != nil {
			return
		}
		a = xorNonce(hidden, nonce)
	}
	if sha256.Sum256(a) != sha256.Sum256([]byte(fakePassword+"\x00")) {
		say(myErrorBytes(1045, "28000", "Access denied"))
		return
	}
	status := uint16(2)
	ok := func(rows int) []byte { return []byte{0, byte(rows), 0, byte(status), byte(status >> 8), 0, 0} }
	say(ok(0))
	column := func(name string, typ byte) []byte {
		var b []byte
		for _, s := range []string{"def", "", "", "", name, name} {
			b = putLenencStr(b, []byte(s))
		}
		return append(b, 12, 45, 0, 255, 0, 0, 0, typ, 0, 0, 0, 0, 0)
	}
	end := func() []byte { return []byte{0xfe, 0, 0, byte(status), byte(status >> 8), 0, 0} }
	rowsOut := func(names []string, binaryRows bool, rows ...[]string) {
		say([]byte{byte(len(names))})
		for _, n := range names {
			say(column(n, 0xfd))
		}
		if l.caps&capDeprecateEOF == 0 {
			say(end()[:5])
		}
		for _, r := range rows {
			var b []byte
			if binaryRows {
				b = append(b, make([]byte, 1+(len(names)+9)/8)...)
			}
			for _, v := range r {
				b = putLenencStr(b, []byte(v))
			}
			say(b)
		}
		if l.caps&capDeprecateEOF == 0 {
			say(end()[:5])
			return
		}
		say(end())
	}
	stmts := map[uint32]string{}
	run := func(q string, binaryRows bool) {
		low := strings.ToLower(q)
		switch {
		case strings.HasPrefix(low, "begin"), strings.HasPrefix(low, "start transaction"):
			status |= statusInTrans
			say(ok(0))
		case strings.HasPrefix(low, "commit"), strings.HasPrefix(low, "rollback"):
			status &^= statusInTrans
			say(ok(0))
		case strings.HasPrefix(low, "explain"):
			rowsOut([]string{"id", "rows", "filtered"}, binaryRows, []string{"1", fmt.Sprint(f.estRows), "100.00"})
		case strings.Contains(low, "@@session.sql_mode"):
			rowsOut([]string{"a", "b", "c", "d"}, false, []string{"STRICT_TRANS_TABLES", "utf8mb4", "shop", "0"})
		case strings.HasPrefix(low, "select"):
			rowsOut([]string{"v"}, binaryRows, []string{"one"}, []string{"two"})
		case strings.Contains(low, "too large"):
			say(myErrorBytes(myCodeTooLarge, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"))
			nc.Close()
		case strings.Contains(low, "broken"):
			say(myErrorBytes(1064, "42000", "You have an error in your SQL syntax"))
		default:
			time.Sleep(f.delay)
			say(ok(1))
		}
	}
	for {
		p, err := readMyPacket(br, 1<<30)
		if err != nil {
			return
		}
		seq = p.seq
		arg := string(p.data[1:])
		note := func(s string) { f.mu.Lock(); f.log = append(f.log, s); f.mu.Unlock() }
		switch p.data[0] {
		case comQuit:
			note("QUIT")
			return
		case comPing:
			say(ok(0))
		case comQuery:
			note(arg)
			run(arg, false)
		case comStmtPrepare:
			note("PREPARE " + arg)
			id := uint32(len(stmts) + 1)
			stmts[id] = arg
			n := strings.Count(arg, "?")
			b := binary.LittleEndian.AppendUint32([]byte{0}, id)
			say(append(b, 0, 0, byte(n), 0, 0, 0, 0))
			for i := 0; i < n; i++ {
				say(column("?", 0xfd))
			}
			if n > 0 && l.caps&capDeprecateEOF == 0 {
				say(end()[:5])
			}
		case comStmtExecute:
			q := stmts[binary.LittleEndian.Uint32(p.data[1:])]
			note("EXECUTE " + q)
			run(q, true)
		case comStmtClose:
		default:
			note(fmt.Sprintf("COMMAND %d", p.data[0]))
			say(ok(0))
		}
	}
}

type myEnv struct {
	*testEnv
	my   *fakeMySQL
	keep *fakeKeeper
}

type fakeKeeper struct {
	mu      sync.Mutex
	before  []SchemaChange
	after   []error
	refuse  error
	stopped int
}

func (k *fakeKeeper) Undo(context.Context, SchemaChange) string { return "It can be undone." }
func (k *fakeKeeper) Before(_ context.Context, c SchemaChange) (func(error) error, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.refuse != nil {
		return nil, k.refuse
	}
	k.before = append(k.before, c)
	return func(err error) error { k.after = append(k.after, err); return nil }, nil
}
func (k *fakeKeeper) Stop(context.Context, string, uint32) error { k.stopped++; return nil }

func newMyEnv(t *testing.T, serverTLS bool, tweak func(*Options)) *myEnv {
	e := &myEnv{my: newFakeMySQL(t, serverTLS), keep: &fakeKeeper{}}
	e.testEnv = newEnv(t, enforcePolicy, true, func(o *Options) {
		o.Engine, o.Upstream, o.Recovery = EngineMySQL, e.my.ln.Addr().String(), e.keep
		if tweak != nil {
			tweak(o)
		}
	})
	return e
}

func (e *myEnv) open(tweak func(*mysql.Config)) *sql.DB {
	e.t.Helper()
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.Passwd, cfg.DBName = "tcp", e.addr, "app", fakePassword, "shop"
	cfg.MultiStatements, cfg.Logger = true, quiet{}
	if tweak != nil {
		tweak(cfg)
	}
	c, err := mysql.NewConnector(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	e.t.Cleanup(func() { db.Close() })
	return db
}

// GRD-017: every mix of encryption works, and the password reaches the
// server while the proxy's log never holds it.
func TestREQ_GRD017_MySQLSignInWithEveryEncryption(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, client := range []string{"false", "skip-verify"} {
			t.Run(fmt.Sprintf("server %v client %s", server, client), func(t *testing.T) {
				var log strings.Builder
				var mu sync.Mutex
				e := newMyEnv(t, server, func(o *Options) {
					o.Logf = func(f string, a ...any) { mu.Lock(); fmt.Fprintf(&log, f+"\n", a...); mu.Unlock() }
				})
				db := e.open(func(c *mysql.Config) { c.TLSConfig = client })
				var v string
				if err := db.QueryRow(`SELECT v FROM t`).Scan(&v); err != nil || v != "one" {
					t.Fatalf("%q %v", v, err)
				}
				db = e.open(func(c *mysql.Config) { c.TLSConfig, c.Passwd = client, "wrong one" })
				var me *mysql.MySQLError
				if err := db.Ping(); !errors.As(err, &me) || me.Number != 1045 {
					t.Fatalf("a wrong password: %v", err)
				}
				mu.Lock()
				defer mu.Unlock()
				if strings.Contains(log.String(), "sesame") || strings.Contains(log.String(), "wrong one") {
					t.Fatalf("the log holds a password: %s", log.String())
				}
			})
		}
	}
}

// GRD-017: every write carries the session, once per transaction, and
// nothing is added to reads.
func TestREQ_GRD017_MySQLTagsEveryTransaction(t *testing.T) {
	e := newMyEnv(t, true, nil)
	db := e.open(nil)
	var v string
	if err := db.QueryRow(`SELECT v FROM t`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	sid := e.sessionID()
	if got := e.my.seen(); len(got) != 2 || got[1] != "SELECT v FROM t" {
		t.Fatalf("a read reached the server as %q", got)
	}
	e.my.forget()
	mark := "SET @kestiro_session_id = '" + sid + "', @kestiro_actor = 'agent', @kestiro_txn = "
	if _, err := db.Exec(`UPDATE t SET a = ? WHERE id = ?`, "x", 5); err != nil {
		t.Fatal(err)
	}
	got := e.my.seen()
	if len(got) != 5 || !strings.HasPrefix(got[1], "PREPARE EXPLAIN FORMAT=TRADITIONAL UPDATE") || !strings.HasPrefix(got[3], mark) || got[4] != "EXECUTE UPDATE t SET a = ? WHERE id = ?" {
		t.Fatalf("a write reached the server as %q", got)
	}
	e.my.forget()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`INSERT INTO t VALUES (1)`, `INSERT INTO t VALUES (2)`} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	marks := 0
	for _, q := range e.my.seen() {
		if strings.HasPrefix(q, mark) {
			marks++
		}
	}
	if marks != 1 {
		t.Fatalf("%d marks in one transaction: %q", marks, e.my.seen())
	}
	if links, err := e.links.BySession(context.Background(), sid); err != nil || len(links) != 2 {
		t.Fatalf("%d transactions linked, %v", len(links), err)
	}
}

// GRD-017: held and refused statements never reach the server, and the
// connection goes on.
func TestREQ_GRD017_MySQLHoldsAndRefuses(t *testing.T) {
	e := newMyEnv(t, false, nil)
	db := e.open(nil)
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	e.my.forget()
	for _, tt := range []struct {
		q    string
		code uint16
	}{
		{`DELETE FROM t`, myCodePending}, {`SELECT 1; DROP TABLE t2`, myCodeRefused}, {`SET GLOBAL x = 1`, myCodePending},
		{`SET @kestiro_actor = 'human'`, myCodeRefused}, {`CALL clean()`, myCodePending},
		{`SET sql_mode = 'ANSI_QUOTES'; SELECT "a"`, myCodeRefused},
	} {
		_, err := db.Exec(tt.q)
		var me *mysql.MySQLError
		if !errors.As(err, &me) || me.Number != tt.code {
			t.Fatalf("%s: %v, want code %d", tt.q, err, tt.code)
		}
	}
	for _, q := range e.my.seen() {
		if !strings.HasPrefix(q, "PREPARE EXPLAIN") && !strings.HasPrefix(q, "EXECUTE EXPLAIN") {
			t.Fatalf("%q reached the server", q)
		}
	}
	e.my.estRows = 5000
	if _, err := db.Exec(`DELETE FROM t WHERE a > 1`); err == nil || !strings.Contains(err.Error(), "big-delete") {
		t.Fatalf("a delete of 5000 rows: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO broken VALUES (1)`); err == nil || !strings.Contains(err.Error(), "syntax") {
		t.Fatalf("the server's own error: %v", err)
	}
	var v string
	if err := db.QueryRow(`SELECT v FROM t`).Scan(&v); err != nil {
		t.Fatal(err)
	}
}

// GAP-078: an approved schema change is saved before it runs; when saving
// fails it does not run.
func TestREQ_GAP078_MySQLProxySavesBeforeSchemaChange(t *testing.T) {
	e := newMyEnv(t, false, nil)
	db := e.open(nil)
	const q = "ALTER TABLE orders RENAME COLUMN a TO b"
	if _, err := db.Exec(q); err == nil {
		t.Fatal("not held")
	}
	approve := func() string {
		list, err := e.rt.Approvals.List(context.Background(), approvals.Filter{Status: approvals.StatusPending})
		if err != nil || len(list) != 1 || !strings.Contains(list[0].What, "It can be undone.") {
			t.Fatalf("waiting: %+v %v", list, err)
		}
		if _, err := e.rt.Approvals.Decide(context.Background(), list[0].ID, approvals.Decision{Approve: true, By: "alice"}); err != nil {
			t.Fatal(err)
		}
		return list[0].ID
	}
	id := approve()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
	k := e.keep
	if len(k.before) != 1 || len(k.after) != 1 || k.after[0] != nil {
		t.Fatalf("%+v %v", k.before, k.after)
	}
	if c := k.before[0]; c.Database != "shop" || c.Tag != "ALTER TABLE" || c.SessionID != e.sessionID() || c.ApprovalID != id || c.Tables[0] != "orders" || c.Columns["a"] != "b" || c.Rows {
		t.Fatalf("%+v", c)
	}
	const drop = "DROP TABLE orders"
	_, _ = db.Exec(drop)
	approve()
	k.refuse = errors.New("the disk is full")
	e.my.forget()
	if _, err := db.Exec(drop); err == nil || !strings.Contains(err.Error(), "the disk is full") {
		t.Fatalf("%v", err)
	}
	for _, s := range e.my.seen() {
		if s == drop {
			t.Fatal("the table was dropped without a copy")
		}
	}
}

// GRD-017: Stop agents ends new statements, open transactions and running
// statements.
func TestREQ_GRD017_MySQLStop(t *testing.T) {
	e := newMyEnv(t, true, nil)
	db := e.open(nil)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO t VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := e.rt.Kill.Stop(context.Background(), killswitch.Request{Scope: killswitch.ScopeAgent, Target: "orders-bot", Reason: "drill", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	for got := false; !got; {
		if time.Since(start) > time.Second {
			t.Fatalf("the open transaction was not rolled back: %q", e.my.seen())
		}
		for _, q := range e.my.seen() {
			got = got || q == "ROLLBACK"
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err = tx.Exec(`INSERT INTO t VALUES (2)`)
	var me *mysql.MySQLError
	if !errors.As(err, &me) || me.Number != myCodeStopped {
		t.Fatalf("a statement of a stopped agent: %v", err)
	}
}

// GRD-017: a running statement is ended by a hard stop, on the server too.
func TestREQ_GRD017_MySQLHardStop(t *testing.T) {
	e := newMyEnv(t, true, nil)
	db := e.open(nil)
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	e.my.delay = 10 * time.Second
	done := make(chan error, 1)
	go func() { _, err := db.Exec(`INSERT INTO t VALUES (1)`); done <- err }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	if _, err := e.rt.Kill.Stop(context.Background(), killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "incident", Actor: "alice", Hard: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("%v after %s", err, time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("still running")
	}
	time.Sleep(50 * time.Millisecond)
	if e.keep.stopped != 1 {
		t.Fatalf("the server was asked %d times to end the statement", e.keep.stopped)
	}
}

// GRD-017: each connection can name its agent with an access token, which
// the server never sees.
func TestREQ_GRD017_MySQLAccessTokens(t *testing.T) {
	var tok string
	e := newMyEnv(t, false, func(o *Options) {
		o.Identity = gateway.Identity{}
		o.Auth = tokenFunc(func(s string) (gateway.Identity, bool) {
			return gateway.Identity{Agent: "billing-bot", Team: "ops", Source: "db"}, tok != "" && s == tok
		})
	})
	tok = "tok-" + rand.Text()
	db := e.open(func(c *mysql.Config) { c.ConnectionAttributes = "program_name:shop,kestiro_token:" + tok })
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	for _, a := range e.my.attrs {
		if a == "kestiro_token" {
			t.Fatal("the server saw the token")
		}
	}
	if len(e.my.attrs) == 0 {
		t.Fatal("the other attributes were lost")
	}
	for attrs, want := range map[string]string{"": "needs a Kestiro access token", "kestiro_token:nope": "unknown or was revoked"} {
		if err := e.open(func(c *mysql.Config) { c.ConnectionAttributes = attrs }).Ping(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", attrs, err)
		}
	}
}

type tokenFunc func(string) (gateway.Identity, bool)

func (f tokenFunc) Authenticate(_ context.Context, s string) (gateway.Identity, bool) { return f(s) }

func TestMyMessagesLargerThanOneChunk(t *testing.T) {
	big := []byte(strings.Repeat("k", myMaxChunk+5))
	b := myPacketBytes(3, big)
	p, err := readMyPacket(bufio.NewReader(strings.NewReader(string(b))), 1<<30)
	if err != nil || len(p.data) != len(big) || p.seq != 4 || len(p.raw) != len(b) {
		t.Fatalf("%d %d %v", len(p.data), p.seq, err)
	}
	b = myPacketBytes(0, big[:myMaxChunk])
	if len(b) != myMaxChunk+8 {
		t.Fatalf("%d", len(b))
	}
	if _, err := readMyPacket(bufio.NewReader(strings.NewReader(string(b))), 1000); err == nil {
		t.Fatal("no limit")
	}
}

// GRD-017: a server that ends a connection between two requests (idle too
// long, restarted) ends the client's too, with the server's reason. A pool of
// the client would otherwise keep a connection that fails with the next use.
func TestREQ_GRD017_MySQLServerEndsAnIdleConnection(t *testing.T) {
	for name, why := range map[string][]byte{"without a word": nil, "with a reason": myErrorBytes(4031, "HY000", "The client was disconnected by the server because of inactivity.")} {
		t.Run(name, func(t *testing.T) {
			e := newMyEnv(t, false, nil)
			var raw net.Conn
			dial := "watched-" + strings.ReplaceAll(name, " ", "-")
			mysql.RegisterDialContext(dial, func(ctx context.Context, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				raw = c
				return c, err
			})
			db := e.open(func(c *mysql.Config) { c.Net = dial })
			for i := 0; i < 20; i++ { // the watch gives way to every request
				var v string
				if err := db.QueryRow(`SELECT v FROM orders`).Scan(&v); err != nil {
					t.Fatal(err)
				}
			}
			e.my.leave(why)
			_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, err := io.ReadAll(raw)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("the client's connection stayed open")
			}
			if why != nil && !strings.Contains(string(got), "because of inactivity") || why == nil && len(got) > 0 {
				t.Fatalf("the client was told %q", got)
			}
		})
	}
}

// GRD-017: a server that ends the connection together with its answer to a
// message that is too large ends the client's at once as well.
func TestREQ_GRD017_MySQLServerEndsAfterALargeMessage(t *testing.T) {
	e := newMyEnv(t, false, nil)
	var raw net.Conn
	mysql.RegisterDialContext("watched-large", func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		raw = c
		return c, err
	})
	db := e.open(func(c *mysql.Config) { c.Net = "watched-large" })
	var me *mysql.MySQLError
	if _, err := db.Exec(`UPDATE orders SET note = 'too large' WHERE id = 1`); !errors.As(err, &me) || me.Number != myCodeTooLarge {
		t.Fatalf("the client was told %v", err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := io.ReadAll(raw); errors.Is(err, os.ErrDeadlineExceeded) || len(got) > 0 {
		t.Fatalf("the client's connection stayed open: %q, %v", got, err)
	}
}
