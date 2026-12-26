// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Regression tests for problems found in review.

// TestSplitLexReadsStringsLikeTheServer: where a string ends depends on
// standard_conforming_strings and on the client encoding. Reading it
// differently from the server would let a statement hide inside what the
// proxy takes for a string.
func TestSplitLexReadsStringsLikeTheServer(t *testing.T) {
	sjisBackslash := "SELECT E'\x95\x5c'; DROP TABLE t; --'" // 0x95 0x5C is one SJIS character
	tests := []struct {
		name string
		q    string
		lx   Lex
		ops  []string
	}{
		{"default: backslash is plain", `SELECT 'a\'; DROP TABLE t`, Lex{}, []string{"select", "drop"}},
		{"default: doubled quote keeps the string open", `SELECT 'a\''; DROP TABLE t; --'`, Lex{}, []string{"select"}},
		{"conforming strings off: backslash escapes", `SELECT 'a\''; DROP TABLE t; --'`, Lex{BackslashStrings: true}, []string{"select", "drop"}},
		{"conforming strings off: N string too", `SELECT N'a\''; DROP TABLE t; --'`, Lex{BackslashStrings: true}, []string{"select", "drop"}},
		{"conforming strings off: bit string unchanged", `SELECT B'1\'; DROP TABLE t`, Lex{BackslashStrings: true}, []string{"select", "drop"}},
		{"SJIS: second byte is not an escape", sjisBackslash, Lex{Encoding: "SJIS"}, []string{"select", "drop"}},
		{"BIG5: second byte is not an escape", sjisBackslash, Lex{Encoding: "BIG5"}, []string{"select", "drop"}},
		{"UTF8: bytes are what they look like", sjisBackslash, Lex{Encoding: "UTF8"}, []string{"select"}},
		{"SJIS katakana is one byte", "SELECT E'\xb1\\'; DROP TABLE t; --'", Lex{Encoding: "SJIS"}, []string{"select"}},
		{"JOHAB: second byte semicolon does not split", "SELECT \x88;x FROM t; DROP TABLE t", Lex{Encoding: "JOHAB"}, []string{"select", "drop"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ops []string
			for _, s := range SplitLex(tt.q, tt.lx) {
				ops = append(ops, s.Op)
			}
			if !reflect.DeepEqual(ops, tt.ops) {
				t.Fatalf("SplitLex(%q, %+v) ops %v, want %v", tt.q, tt.lx, ops, tt.ops)
			}
		})
	}
}

// TestInspectPrepareJudgedByStatement: PREPARE p AS DELETE ... is judged
// as the DELETE it prepares.
func TestInspectPrepareJudgedByStatement(t *testing.T) {
	tests := []struct {
		q        string
		op       string
		hasWhere bool
		prepares bool
	}{
		{"PREPARE p AS DELETE FROM carts", "delete", false, true},
		{"PREPARE p (int) AS UPDATE orders SET x = $1 WHERE id = 2", "update", true, true},
		{"PREPARE p AS SELECT 1", "prepare", false, false},
		{"PREPARE TRANSACTION 'x'", "commit", false, false},
	}
	for _, tt := range tests {
		s := Inspect(tt.q)
		if s.Op != tt.op || s.HasWhere != tt.hasWhere || s.Prepares != tt.prepares {
			t.Errorf("Inspect(%q) = op %s where %v prepares %v, want %s %v %v", tt.q, s.Op, s.HasWhere, s.Prepares, tt.op, tt.hasWhere, tt.prepares)
		}
	}
}

// TestDBProxyBackslashStringsCannotHideStatement: after an agent turns
// standard_conforming_strings off, the proxy reads strings the server's
// way, so a DROP the server would run cannot pass as part of a string.
func TestDBProxyBackslashStringsCannotHideStatement(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	if r := cl.query("SET standard_conforming_strings = off"); r.err != nil {
		t.Fatalf("SET: %v", r.err)
	}
	r := cl.query(`SELECT 'a\''; DROP TABLE users; --'`)
	if r.err == nil || r.err['C'] != codePending {
		t.Fatalf("hidden DROP was not held for approval: %+v", r)
	}
	if _, ok := env.pg.ran(`^DROP TABLE users`); ok {
		t.Fatal("the server ran a DROP that Guard never checked")
	}
}

// TestDBProxyPrepareCannotSkipRules: PREPARE ... AS DELETE without WHERE
// is held like the DELETE itself, so EXECUTE cannot get round the rule.
func TestDBProxyPrepareCannotSkipRules(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	r := cl.query("PREPARE wipe AS DELETE FROM carts")
	if r.err == nil || r.err['C'] != codePending {
		t.Fatalf("PREPARE of a DELETE without WHERE was not held: %+v", r)
	}
	if _, ok := env.pg.ran(`^PREPARE wipe`); ok {
		t.Fatal("the PREPARE reached the server")
	}
}

// TestDBProxyKeepsClientUnnamedStatement: drivers may parse the unnamed
// statement in one round trip and bind it in the next. The proxy's own
// statements (tagging, estimates) must not destroy it, as a simple Query
// would.
func TestDBProxyKeepsClientUnnamedStatement(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	send := func(msgs ...message) pgResult {
		t.Helper()
		var b bytes.Buffer
		for _, m := range msgs {
			b.Write(m.bytes())
		}
		if _, err := cl.c.Write(b.Bytes()); err != nil {
			t.Fatal(err)
		}
		res, err := cl.collect()
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := send(parseMsg("", "DELETE FROM carts WHERE id = $1", nil), syncMsg()); r.err != nil {
		t.Fatalf("parse: %v", r.err)
	}
	r := send(bindMsg("", "", nil, [][]byte{[]byte("3")}), executeMsg(""), syncMsg())
	if r.err != nil || !reflect.DeepEqual(r.tags, []string{"DELETE 3"}) {
		t.Fatalf("bind of the unnamed statement after Kestiro's own statements: %+v", r)
	}
	rec, ok := env.pg.ran(`^DELETE FROM carts WHERE id`)
	if !ok || rec.Session == "" {
		t.Fatalf("delete not run in a tagged transaction: %+v %v", rec, ok)
	}
	// The second test: inside a transaction the estimate's savepoint is
	// also one of Kestiro's own statements.
	if r := cl.query("BEGIN"); r.err != nil {
		t.Fatal(r.err)
	}
	if r := send(parseMsg("", "UPDATE orders SET note = $1 WHERE id = 1", nil), syncMsg()); r.err != nil {
		t.Fatalf("parse: %v", r.err)
	}
	if r := send(bindMsg("", "", nil, [][]byte{[]byte("x")}), executeMsg(""), syncMsg()); r.err != nil || len(r.tags) != 1 {
		t.Fatalf("bind inside a transaction: %+v", r)
	}
}

// TestDBProxyEstimateIsOneStatement: the EXPLAIN for row estimates goes
// through one Parse, which the server limits to a single statement.
func TestDBProxyEstimateIsOneStatement(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	cl.query("DELETE FROM carts WHERE id = 1")
	rec, ok := env.pg.ran(`^EXPLAIN \(FORMAT JSON\) DELETE FROM carts`)
	if !ok {
		t.Fatal("no estimate was asked for")
	}
	if rec.Simple {
		t.Fatal("the estimate was sent as a simple query, which may hold several statements")
	}
}

// sslAnswer asks the proxy for encryption and returns its answer with the
// still-open connection.
func sslAnswer(t *testing.T, addr string) (byte, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req, 8)
	binary.BigEndian.PutUint32(req[4:], codeSSLRequest)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ans [1]byte
	if _, err := io.ReadFull(c, ans[:]); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Time{})
	return ans[0], c
}

// TestDBProxyDeclinesClientTLSWhenServerHopEncrypted: with the server hop
// encrypted, SCRAM channel binding fails if the client hop is encrypted
// too (each side binds to a different certificate). Without a certificate
// given for clients, the proxy declines encryption on the client hop so
// libpq's default sslmode=prefer signs in.
func TestDBProxyDeclinesClientTLSWhenServerHopEncrypted(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cfg, err := selfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}
	env.pg.tlsCfg = cfg
	ans, c := sslAnswer(t, env.addr)
	if ans != 'N' {
		t.Fatalf("proxy answered %q to SSLRequest with an encrypted server hop, want N", ans)
	}
	cl, err := startPG(t, c, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if r := cl.query("SELECT 1"); r.err != nil {
		t.Fatalf("query after declined encryption: %v", r.err)
	}
	if env.pg.encrypted.Load() == 0 {
		t.Fatal("the server hop was not encrypted")
	}
}

// TestDBProxyOffersClientTLSWithCertificate: a certificate given for
// clients is always offered.
func TestDBProxyOffersClientTLSWithCertificate(t *testing.T) {
	cfg, err := selfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}
	env := newEnv(t, enforcePolicy, true, func(o *Options) { o.ClientTLS = cfg })
	srv, err := selfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}
	env.pg.tlsCfg = srv
	cl := env.tlsClient()
	if r := cl.query("SELECT 1"); r.err != nil {
		t.Fatal(r.err)
	}
}

// TestDBProxyTracksClientEncoding: client_encoding reported by the server
// changes how the proxy reads strings.
func TestDBProxyTracksClientEncoding(t *testing.T) {
	c := &conn{}
	c.noteParam([]byte("client_encoding\x00SJIS\x00"))
	c.noteParam([]byte("standard_conforming_strings\x00off\x00"))
	if lx := c.lex(); lx.Encoding != "SJIS" || !lx.BackslashStrings {
		t.Fatalf("lex %+v", lx)
	}
	c.noteParam([]byte("standard_conforming_strings\x00on\x00"))
	if c.lex().BackslashStrings {
		t.Fatal("standard_conforming_strings on not noted")
	}
	if !strings.EqualFold(c.lex().Encoding, "sjis") {
		t.Fatal("encoding lost")
	}
}

// TestDBProxyWorksWithHotStandby: a read replica cannot assign transaction
// ids, so tagging must not ask for one there; transactions still carry the
// session id and the connection stays usable (simple and extended).
func TestDBProxyWorksWithHotStandby(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	env.pg.standby = true
	cl := env.client(nil)
	for _, q := range []string{"BEGIN", "SELECT * FROM orders", "COMMIT", "BEGIN; SELECT * FROM items; COMMIT"} {
		if r := cl.query(q); r.err != nil {
			t.Fatalf("%s on a standby: %v", q, r.err)
		}
	}
	rec, ok := env.pg.ran(`^SELECT \* FROM items`)
	if !ok || rec.Session == "" {
		t.Fatalf("transaction on a standby not tagged with the session: %+v", rec)
	}
	if r := cl.prepared("", "BEGIN"); r.err != nil || r.status != 'T' {
		t.Fatalf("extended BEGIN on a standby: %+v", r)
	}
	if r := cl.prepared("", "SELECT * FROM orders WHERE id = $1", "1"); r.err != nil {
		t.Fatalf("query in a transaction on a standby: %+v", r)
	}
	if r := cl.prepared("", "COMMIT"); r.err != nil || r.status != 'I' {
		t.Fatalf("COMMIT on a standby: %+v", r)
	}
}
