// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// ---------------------------------------------------------------------------
// A small PostgreSQL server that speaks enough of protocol 3.0 to test the
// proxy: simple and extended queries, transactions, COPY FROM STDIN,
// EXPLAIN (FORMAT JSON), cleartext password sign-in and cancel requests.

type execRecord struct {
	SQL     string
	Session string // kestiro.session_id in effect
	InTxn   bool
	Params  []string
	Simple  bool // sent as a simple Query
}

type fakePG struct {
	t        *testing.T
	ln       net.Listener
	password string            // when set, ask for a cleartext password
	rows     map[string]int64  // table -> EXPLAIN estimate
	startup  map[string]string // last startup parameters
	mu       sync.Mutex
	log      []execRecord
	conns    atomic.Int32
	cancels  atomic.Int32
	nextTxid atomic.Int64
	notice   string // sent as a NoticeResponse after each simple query
	// tlsCfg, when set, accepts SSLRequest (an encrypting server).
	tlsCfg *tls.Config
	// encrypted counts connections that were encrypted.
	encrypted atomic.Int32
	// standby acts as a hot standby: reports in_hot_standby and cannot
	// assign transaction ids.
	standby bool
}

func newFakePG(t *testing.T) *fakePG {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePG{t: t, ln: ln, rows: map[string]int64{}}
	f.nextTxid.Store(700)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakePG) addr() string { return f.ln.Addr().String() }

func (f *fakePG) executed() []execRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]execRecord(nil), f.log...)
}

// ran reports whether a statement matching re was executed.
func (f *fakePG) ran(re string) (execRecord, bool) {
	rx := regexp.MustCompile("(?i)" + re)
	for _, r := range f.executed() {
		if rx.MatchString(r.SQL) {
			return r, true
		}
	}
	return execRecord{}, false
}

type pgSession struct {
	f       *fakePG
	c       net.Conn
	r       *bufio.Reader
	w       *bufio.Writer
	status  byte
	tag     string // SET LOCAL value
	txid    int64
	stmts   map[string]string
	portals map[string][]string // portal -> [stmt name, params...]
	skip    bool                // extended error: skip to Sync
	scsOff  bool                // standard_conforming_strings = off
}

func (s *pgSession) send(typ byte, payload []byte) {
	_, _ = s.w.Write(message{typ: typ, payload: payload}.bytes())
}

func (s *pgSession) cmdComplete(tag string) { s.send('C', append([]byte(tag), 0)) }

func (s *pgSession) errorResp(code, msg string) {
	s.send('E', errorMsg("ERROR", code, msg).payload)
	if s.status == 'T' {
		s.status = 'E'
	}
}

func (s *pgSession) rowDesc(name string) {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	b.WriteString(name)
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, uint32(0))
	_ = binary.Write(&b, binary.BigEndian, uint16(0))
	_ = binary.Write(&b, binary.BigEndian, uint32(25))
	_ = binary.Write(&b, binary.BigEndian, int16(-1))
	_ = binary.Write(&b, binary.BigEndian, int32(-1))
	_ = binary.Write(&b, binary.BigEndian, int16(0))
	s.send('T', b.Bytes())
}

func (s *pgSession) dataRow(v string) {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	_ = binary.Write(&b, binary.BigEndian, int32(len(v)))
	b.WriteString(v)
	s.send('D', b.Bytes())
}

func (f *fakePG) serve(c net.Conn) {
	defer c.Close()
	s := &pgSession{f: f, c: c, r: bufio.NewReader(c), w: bufio.NewWriter(c), status: 'I', stmts: map[string]string{}, portals: map[string][]string{}}
	var body []byte
	for {
		b, err := readStartup(s.r)
		if err != nil {
			return
		}
		switch binary.BigEndian.Uint32(b[:4]) {
		case codeSSLRequest:
			if f.tlsCfg == nil {
				_, _ = c.Write([]byte{'N'})
				continue
			}
			_, _ = c.Write([]byte{'S'})
			tc := tls.Server(c, f.tlsCfg)
			if tc.Handshake() != nil {
				return
			}
			f.encrypted.Add(1)
			c = tc
			s.c, s.r, s.w = tc, bufio.NewReader(tc), bufio.NewWriter(tc)
			continue
		case codeCancel:
			f.cancels.Add(1)
			return
		}
		body = b
		break
	}
	params := parseStartupParams(body)
	f.mu.Lock()
	f.startup = params
	f.mu.Unlock()
	f.conns.Add(1)
	defer f.conns.Add(-1)
	if f.password != "" {
		s.send('R', []byte{0, 0, 0, 3})
		_ = s.w.Flush()
		m, err := readMessage(s.r)
		if err != nil || m.typ != 'p' || string(bytes.TrimSuffix(m.payload, []byte{0})) != f.password {
			s.send('E', errorMsg("FATAL", "28P01", "password authentication failed").payload)
			_ = s.w.Flush()
			return
		}
	}
	s.send('R', []byte{0, 0, 0, 0})
	s.send('S', []byte("server_version\x0016.4\x00"))
	if f.standby {
		s.send('S', []byte("in_hot_standby\x00on\x00"))
	}
	s.send('K', []byte{0, 0, 0, 42, 0, 0, 0, 7})
	s.send('Z', []byte{'I'})
	_ = s.w.Flush()
	for {
		m, err := readMessage(s.r)
		if err != nil {
			return
		}
		if s.skip && m.typ != 'S' {
			continue
		}
		switch m.typ {
		case 'X':
			return
		case 'Q':
			// A simple Query destroys the unnamed prepared statement.
			delete(s.stmts, "")
			delete(s.portals, "")
			q := string(bytes.TrimSuffix(m.payload, []byte{0}))
			ss := SplitLex(q, Lex{BackslashStrings: s.scsOff})
			if len(ss) == 0 {
				s.send('I', nil)
			}
			for _, st := range ss {
				if !s.exec(st.Text, nil, true) {
					break
				}
			}
			if f.notice != "" {
				s.send('N', errorMsg("NOTICE", "00000", f.notice).payload)
			}
			s.send('Z', []byte{s.status})
		case 'P':
			p, _ := readParse(m.payload)
			if _, dup := s.stmts[p.name]; dup && p.name != "" {
				s.errorResp("42P05", fmt.Sprintf("prepared statement %q already exists", p.name))
				s.skip = true
				continue
			}
			if len(SplitLex(p.query, Lex{BackslashStrings: s.scsOff})) > 1 {
				s.errorResp("42601", "cannot insert multiple commands into a prepared statement")
				s.skip = true
				continue
			}
			s.stmts[p.name] = p.query
			s.send('1', nil)
		case 'B':
			b, _ := readBind(m.payload)
			if _, ok := s.stmts[b.stmt]; !ok {
				s.errorResp("26000", fmt.Sprintf("prepared statement %q does not exist", b.stmt))
				s.skip = true
				continue
			}
			ps := []string{b.stmt}
			for _, p := range b.params {
				ps = append(ps, string(p))
			}
			s.portals[b.portal] = ps
			s.send('2', nil)
		case 'D':
			s.send('n', nil)
		case 'E':
			p := s.portals[readExecutePortal(m.payload)]
			if len(p) == 0 {
				s.errorResp("34000", "portal does not exist")
				s.skip = true
				continue
			}
			if !s.exec(s.stmts[p[0]], p[1:], false) {
				s.skip = true
			}
		case 'C':
			switch kind, name := readClose(m.payload); kind {
			case 'S':
				delete(s.stmts, name)
			case 'P':
				delete(s.portals, name)
			}
			s.send('3', nil)
		case 'S':
			s.skip = false
			s.send('Z', []byte{s.status})
		case 'H':
		}
		_ = s.w.Flush()
	}
}

var (
	reSCS     = regexp.MustCompile(`(?i)^SET standard_conforming_strings\s*(?:=|TO)\s*'?(on|off)'?$`)
	reSetTag  = regexp.MustCompile(`(?i)^SET LOCAL kestiro\.session_id = '([^']*)'`)
	reExplain = regexp.MustCompile(`(?i)^EXPLAIN \(FORMAT JSON\) (.*)$`)
)

// exec runs one statement and reports whether processing continues.
func (s *pgSession) exec(q string, params []string, simple bool) bool {
	st := Inspect(q)
	if s.status == 'E' && st.Op != "rollback" && st.Op != "commit" {
		s.errorResp("25P02", "current transaction is aborted, commands ignored until end of transaction block")
		return false
	}
	s.f.mu.Lock()
	s.f.log = append(s.f.log, execRecord{SQL: q, Session: s.tag, InTxn: s.status != 'I', Params: params, Simple: simple})
	s.f.mu.Unlock()
	switch {
	case reSCS.MatchString(q):
		s.scsOff = strings.EqualFold(reSCS.FindStringSubmatch(q)[1], "off")
		val := "on"
		if s.scsOff {
			val = "off"
		}
		s.send('S', []byte("standard_conforming_strings\x00"+val+"\x00"))
		s.cmdComplete("SET")
	case reSetTag.MatchString(q):
		s.tag = reSetTag.FindStringSubmatch(q)[1]
		s.cmdComplete("SET")
	case strings.EqualFold(strings.TrimSpace(q), "SELECT txid_current()") && s.f.standby:
		s.errorResp("XX000", "cannot assign TransactionIds during recovery")
		if s.status == 'T' {
			s.status = 'E'
		}
		return false
	case strings.EqualFold(strings.TrimSpace(q), "SELECT txid_current()"):
		if s.txid == 0 {
			s.txid = s.f.nextTxid.Add(1)
		}
		s.rowDesc("txid_current")
		s.dataRow(fmt.Sprint(s.txid))
		s.cmdComplete("SELECT 1")
	case reExplain.MatchString(q):
		inner := Inspect(reExplain.FindStringSubmatch(q)[1])
		n := int64(10)
		if len(inner.Tables) > 0 {
			if v, ok := s.f.rows[inner.Tables[0]]; ok {
				n = v
			}
		}
		s.rowDesc("QUERY PLAN")
		s.dataRow(fmt.Sprintf(`[{"Plan": {"Node Type": "ModifyTable", "Plan Rows": 0, "Plans": [{"Node Type": "Seq Scan", "Plan Rows": %d}]}}]`, n))
		s.cmdComplete("EXPLAIN")
	case strings.Contains(q, "RAISE EXCEPTION"):
		s.errorResp("P0001", "Kestiro Guard refused a statement in this transaction")
		return false
	case strings.Contains(strings.ToLower(q), "fail_here"):
		s.errorResp("42P01", "relation \"fail_here\" does not exist")
		return false
	case st.Op == "begin":
		if s.status == 'I' {
			s.status = 'T'
		}
		s.cmdComplete("BEGIN")
	case st.Op == "commit":
		tag := "COMMIT"
		if s.status == 'E' {
			tag = "ROLLBACK"
		}
		s.endTxn()
		s.cmdComplete(tag)
	case st.Op == "rollback" && strings.Contains(strings.ToLower(q), "to savepoint"):
		if s.status == 'E' {
			s.status = 'T'
		}
		s.cmdComplete("ROLLBACK")
	case st.Op == "rollback":
		s.endTxn()
		s.cmdComplete("ROLLBACK")
	case st.Op == "savepoint" || st.Op == "release":
		s.cmdComplete(strings.ToUpper(st.Op))
	case st.Op == "copy" && st.CopyIn:
		s.send('G', []byte{0, 0, 0})
		_ = s.w.Flush()
		n := 0
		for {
			m, err := readMessage(s.r)
			if err != nil {
				return false
			}
			if m.typ == 'd' {
				n += bytes.Count(m.payload, []byte("\n"))
				continue
			}
			if m.typ == 'c' {
				break
			}
			s.errorResp("57014", "COPY from stdin failed")
			return false
		}
		s.cmdComplete(fmt.Sprintf("COPY %d", n))
	case st.Op == "select" || st.Op == "show":
		s.rowDesc("?column?")
		s.dataRow("1")
		s.dataRow("2")
		s.cmdComplete("SELECT 2")
	case st.Op == "insert":
		s.cmdComplete("INSERT 0 1")
	case st.Op == "update", st.Op == "delete":
		s.cmdComplete(fmt.Sprintf("%s 3", strings.ToUpper(st.Op)))
	default:
		s.cmdComplete(strings.ToUpper(st.Op))
	}
	if s.status == 'I' {
		// Autocommit: the statement was its own transaction.
		s.tag = ""
		s.txid = 0
	}
	return true
}

func (s *pgSession) endTxn() {
	s.status = 'I'
	s.tag = ""
	s.txid = 0
}

// ---------------------------------------------------------------------------
// A small client.

type pgResult struct {
	tags    []string
	rows    []string
	err     map[byte]string
	notices []string
	status  byte
}

type pgClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialPG(t *testing.T, addr string, params map[string]string, password string) (*pgClient, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return startPG(t, c, params, password)
}

func startPG(t *testing.T, c net.Conn, params map[string]string, password string) (*pgClient, error) {
	if params == nil {
		params = map[string]string{}
	}
	if params["user"] == "" {
		params["user"] = "app"
	}
	if params["database"] == "" {
		params["database"] = "shop"
	}
	if _, err := c.Write(startupBytes(buildStartup(protocolV3, params))); err != nil {
		return nil, err
	}
	cl := &pgClient{t: t, c: c, r: bufio.NewReader(c)}
	t.Cleanup(func() { c.Close() })
	for {
		m, err := cl.read()
		if err != nil {
			return nil, err
		}
		switch m.typ {
		case 'R':
			if binary.BigEndian.Uint32(m.payload) == 3 {
				_, _ = c.Write(message{typ: 'p', payload: append([]byte(password), 0)}.bytes())
			}
		case 'E':
			return nil, fmt.Errorf("sign-in failed: %s", errorFields(m.payload)['M'])
		case 'Z':
			return cl, nil
		}
	}
}

func (cl *pgClient) read() (message, error) {
	_ = cl.c.SetReadDeadline(time.Now().Add(20 * time.Second))
	return readMessage(cl.r)
}

func (cl *pgClient) collect() (pgResult, error) {
	var res pgResult
	for {
		m, err := cl.read()
		if err != nil {
			return res, err
		}
		switch m.typ {
		case 'C':
			tag, _, _ := cstring(m.payload)
			res.tags = append(res.tags, tag)
		case 'D':
			res.rows = append(res.rows, string(dataRowFirst(m.payload)))
		case 'E':
			if res.err == nil {
				res.err = errorFields(m.payload)
			}
		case 'N':
			res.notices = append(res.notices, errorFields(m.payload)['M'])
		case 'Z':
			res.status = m.payload[0]
			return res, nil
		}
	}
}

func (cl *pgClient) query(sql string) pgResult {
	cl.t.Helper()
	if _, err := cl.c.Write(queryMsg(sql).bytes()); err != nil {
		cl.t.Fatalf("send %q: %v", sql, err)
	}
	res, err := cl.collect()
	if err != nil {
		cl.t.Fatalf("read answer to %q: %v", sql, err)
	}
	return res
}

// prepared runs a statement with the extended protocol.
func (cl *pgClient) prepared(name, sql string, params ...string) pgResult {
	cl.t.Helper()
	var ps [][]byte
	for _, p := range params {
		ps = append(ps, []byte(p))
	}
	var b bytes.Buffer
	for _, m := range []message{parseMsg(name, sql, nil), bindMsg("", name, nil, ps), {typ: 'D', payload: []byte{'P', 0}}, executeMsg(""), syncMsg()} {
		b.Write(m.bytes())
	}
	if _, err := cl.c.Write(b.Bytes()); err != nil {
		cl.t.Fatal(err)
	}
	res, err := cl.collect()
	if err != nil {
		cl.t.Fatal(err)
	}
	return res
}

func (cl *pgClient) copyIn(sql, data string) pgResult {
	cl.t.Helper()
	_, _ = cl.c.Write(queryMsg(sql).bytes())
	m, err := cl.read()
	if err != nil || m.typ != 'G' {
		cl.t.Fatalf("expected CopyInResponse, got %q %v", m.typ, err)
	}
	var b bytes.Buffer
	b.Write(message{typ: 'd', payload: []byte(data)}.bytes())
	b.Write(message{typ: 'c'}.bytes())
	_, _ = cl.c.Write(b.Bytes())
	res, err := cl.collect()
	if err != nil {
		cl.t.Fatal(err)
	}
	return res
}

// ---------------------------------------------------------------------------
// Guard runtime for tests.

type testEnv struct {
	t     *testing.T
	db    *store.DB
	rt    *guard.Runtime
	gw    *gateway.Gateway
	pg    *fakePG
	proxy *Proxy
	addr  string
	links *TxnStore
}

const enforcePolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
rules:
  - id: big-delete
    when:
      sql.op: delete
      sql.rows_estimate_gt: 100
    then: deny
`

func newEnv(t *testing.T, pol string, sign bool, tweak func(*Options)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	p := guard.Paths{Dir: filepath.Join(dir, "guard"), KeysDir: filepath.Join(dir, "keys")}
	p.Policy = filepath.Join(p.Dir, "policy.yaml")
	p.PolicySig = guard.SigPath(p.Policy)
	p.Central = filepath.Join(p.Dir, "central.yaml")
	p.CentralSig = guard.SigPath(p.Central)
	p.KillSignal = filepath.Join(p.Dir, "kill.state")
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if pol != "" {
		if err := os.WriteFile(p.Policy, []byte(pol), 0o600); err != nil {
			t.Fatal(err)
		}
		if sign {
			signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := policy.Sign([]byte(pol), signer.Priv, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.PolicySig, sig, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	db, err := store.Open(ctx, filepath.Join(dir, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rt, err := guard.Open(ctx, db, guard.Options{Paths: &p, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	if sign && pol != "" && !rt.Policy().Enforcing() {
		t.Fatalf("signed policy does not enforce: %+v", rt.Layers())
	}
	gw := gateway.New(rt, gateway.Options{ApprovalWait: -1})
	t.Cleanup(gw.Close)
	go gw.Run(ctx)
	env := &testEnv{t: t, db: db, rt: rt, gw: gw, pg: newFakePG(t), links: NewTxnStore(db)}
	o := Options{Upstream: env.pg.addr(), UpstreamTLS: TLSPrefer, Backend: gw.Derive(Layer),
		Identity: gateway.Identity{Agent: "orders-bot", Team: "ops", Source: "db"}, StopPoll: 20 * time.Millisecond,
		OnTxn: func(l TxnLink) { _ = env.links.Record(context.Background(), l) }}
	if tweak != nil {
		tweak(&o)
	}
	px, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = px.Serve(ctx, ln) }()
	t.Cleanup(func() { px.Close() })
	env.proxy, env.addr = px, ln.Addr().String()
	return env
}

func (e *testEnv) client(params map[string]string) *pgClient {
	e.t.Helper()
	cl, err := dialPG(e.t, e.addr, params, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return cl
}

// tlsClient connects asking for encryption, as sslmode=require does.
func (e *testEnv) tlsClient() *pgClient {
	e.t.Helper()
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		e.t.Fatal(err)
	}
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req, 8)
	binary.BigEndian.PutUint32(req[4:], codeSSLRequest)
	_, _ = c.Write(req)
	var ans [1]byte
	if _, err := io.ReadFull(c, ans[:]); err != nil || ans[0] != 'S' {
		e.t.Fatalf("proxy did not offer encryption: %q %v", ans[0], err)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test client, like sslmode=require
	if err := tc.Handshake(); err != nil {
		e.t.Fatal(err)
	}
	cl, err := startPG(e.t, tc, nil, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return cl
}

func waitFor(t *testing.T, d time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
