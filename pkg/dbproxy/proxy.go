// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package dbproxy is Guard's database proxy (GRD-017, 08 A1 and B1). It
// speaks the PostgreSQL wire protocol (version 3), or the MySQL and MariaDB
// one (mysql.go), between an agent and the real server:
//
//   - every statement is checked by Guard before it reaches the server and
//     recorded in the agent's session (DELETE or UPDATE without WHERE and
//     schema changes are held for approval by built-in rules; policies can
//     match sql.op and sql.rows_estimate, which comes from EXPLAIN);
//   - each transaction gets SET LOCAL kestiro.session_id = '<session>' at
//     its start (MySQL: the @kestiro_* variables), and its transaction id is
//     linked to the session, so change history can tell agent changes from
//     human ones;
//   - the kill switch refuses new statements, rolls back open transactions
//     and, for a hard stop, closes the connection.
//
// Results, COPY data, notifications and everything else pass through
// unchanged. Sign-in is passed through too (password, MD5 and SCRAM), so
// the proxy never needs the database password.
package dbproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// TLSMode says how the proxy encrypts its connection to the server. The
// names follow libpq's sslmode.
type TLSMode string

const (
	TLSDisable TLSMode = "disable"
	// TLSPrefer encrypts when the server supports it (the default).
	TLSPrefer TLSMode = "prefer"
	// TLSRequire refuses servers without encryption but does not check the
	// certificate, like libpq's require.
	TLSRequire TLSMode = "require"
	// TLSVerifyFull checks the certificate and the host name.
	TLSVerifyFull TLSMode = "verify-full"
)

// ParseTLSMode reads a --upstream-tls value.
func ParseTLSMode(s string) (TLSMode, error) {
	switch m := TLSMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return TLSPrefer, nil
	case TLSDisable, TLSPrefer, TLSRequire, TLSVerifyFull:
		return m, nil
	case "allow":
		return TLSPrefer, nil
	case "verify-ca":
		return TLSVerifyFull, nil
	}
	return "", fmt.Errorf("%q is not a known encryption setting (use disable, prefer, require or verify-full)", s)
}

// SQLSTATE codes the proxy answers with.
const (
	codeRefused  = "42501" // insufficient_privilege
	codePending  = "55000" // object_not_in_prerequisite_state
	codeStopped  = "57P01" // admin_shutdown
	codeInternal = "XX000"
	codeAuth     = "28000"
	codeProtocol = "08P01"
)

// Options configure a Proxy.
type Options struct {
	// Engine is what runs at Upstream: EnginePostgres (the default) or
	// EngineMySQL, which covers MariaDB.
	Engine string
	// Recovery saves tables before approved schema changes on MySQL and
	// MariaDB. On PostgreSQL the database does it when asked.
	Recovery SchemaKeeper
	// History learns what code inside the database changed, which may have
	// cleared the mark of the session.
	History History
	// Upstream is the real server, host:port.
	Upstream string
	// UpstreamTLS is how the connection to Upstream is encrypted.
	UpstreamTLS TLSMode
	// UpstreamTLSConfig overrides the TLS settings for Upstream.
	UpstreamTLSConfig *tls.Config
	// ClientTLS is offered to clients that ask for encryption. Nil: a
	// throwaway self-signed certificate, offered only while the connection
	// to the server is not encrypted (pass-through SCRAM sign-in cannot
	// work with both hops encrypted; see handle).
	ClientTLS *tls.Config
	// Backend decides and records statements. Use a gateway derived with
	// Layer so the built-in rules apply.
	Backend gateway.Backend
	// Identity is the agent connections speak for.
	Identity gateway.Identity
	// Auth, when set, lets each connection name its agent with an access
	// token in the kestiro_token startup parameter (removed before the
	// server sees it). Without a token the connection uses Identity.
	Auth gateway.Authenticator
	// SessionID records every statement in this session (empty: the
	// gateway's session for the identity).
	SessionID string
	// Name is the server name used in policies and records (default: the
	// engine).
	Name string
	// NoEstimate turns off EXPLAIN row estimates for UPDATE and DELETE.
	NoEstimate bool
	// Wait overrides how long a held statement waits for approval.
	Wait *time.Duration
	// OnTxn receives each transaction linked to a session.
	OnTxn func(TxnLink)
	// Logf receives operational messages (never statements or secrets).
	Logf func(format string, args ...any)
	// Dial connects to Upstream (default net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// StopPoll is how often idle transactions are checked against the kill
	// switch (default 250 ms).
	StopPoll time.Duration
}

// Proxy accepts database clients and relays them to the server.
type Proxy struct {
	o         Options
	clientTLS *tls.Config

	mu     sync.Mutex
	lns    map[net.Listener]struct{}
	conns  map[closer]struct{}
	closed bool
	wg     sync.WaitGroup

	keyOnce sync.Once
	key     *rsa.PrivateKey
	keyPEM  []byte
	keyErr  error
}

type closer interface{ close() }

// track notes an open connection; false means the proxy is closing.
func (p *Proxy) track(c closer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c closer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.conns, c)
}

// New checks the options and builds a proxy.
func New(o Options) (*Proxy, error) {
	if _, err := BuiltinRules(); err != nil {
		return nil, err // Layer would leave the rules out
	}
	if o.Backend == nil {
		return nil, errors.New("the database proxy needs a Guard backend")
	}
	if strings.TrimSpace(o.Upstream) == "" {
		return nil, errors.New("say which database server to protect (host:port)")
	}
	if _, _, err := net.SplitHostPort(o.Upstream); err != nil {
		return nil, fmt.Errorf("the database address %q is not host:port", o.Upstream)
	}
	if o.Identity.Agent == "" && o.Auth == nil {
		return nil, errors.New("say which agent uses this database address")
	}
	if o.Engine == "" {
		o.Engine = EnginePostgres
	}
	if o.Engine != EnginePostgres && o.Engine != EngineMySQL {
		return nil, fmt.Errorf("the database proxy does not know the engine %q (use %s or %s)", o.Engine, EnginePostgres, EngineMySQL)
	}
	if o.Name == "" {
		o.Name = o.Engine
	}
	if o.UpstreamTLS == "" {
		o.UpstreamTLS = TLSPrefer
	}
	if o.StopPoll <= 0 {
		o.StopPoll = 250 * time.Millisecond
	}
	if o.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		o.Dial = d.DialContext
	}
	p := &Proxy{o: o, lns: map[net.Listener]struct{}{}, conns: map[closer]struct{}{}}
	p.clientTLS = o.ClientTLS
	if p.clientTLS == nil {
		cfg, err := selfSignedTLS()
		if err != nil {
			return nil, err
		}
		p.clientTLS = cfg
	}
	return p, nil
}

func (p *Proxy) logf(format string, args ...any) {
	if p.o.Logf != nil {
		p.o.Logf(format, args...)
	}
}

// Serve accepts connections on ln until ctx ends or Close is called.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		ln.Close()
		return net.ErrClosed
	}
	p.lns[ln] = struct{}{}
	p.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var delay time.Duration
	for {
		nc, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			delete(p.lns, ln)
			p.mu.Unlock()
			if closed || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				delay = min(max(delay*2, 5*time.Millisecond), time.Second)
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			if p.o.Engine == EngineMySQL {
				p.handleMySQL(ctx, nc)
				return
			}
			p.handle(ctx, nc)
		}()
	}
}

// Close stops accepting, closes every connection and waits for them.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for ln := range p.lns {
		ln.Close()
	}
	for c := range p.conns {
		c.close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	return nil
}

// Connections returns the number of open client connections.
func (p *Proxy) Connections() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// ---------------------------------------------------------------------------
// Startup

func writeRaw(w io.Writer, b []byte) error {
	_, err := w.Write(b)
	return err
}

// fatal sends an ErrorResponse during startup and gives up.
func fatal(w io.Writer, code, text string) {
	_ = writeRaw(w, errorMsg("FATAL", code, text).bytes())
}

func (p *Proxy) handle(ctx context.Context, nc net.Conn) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(time.Minute))
	var client net.Conn = nc
	br := bufio.NewReaderSize(nc, 32<<10)
	tlsOn := false
	// PostgreSQL 17 clients may start TLS directly (sslnegotiation=direct).
	if b, err := br.Peek(1); err == nil && b[0] == 0x16 {
		tc := tls.Server(&prefixConn{Conn: nc, r: br}, p.clientTLS)
		if err := tc.HandshakeContext(ctx); err != nil {
			return
		}
		client, br, tlsOn = tc, bufio.NewReaderSize(tc, 32<<10), true
	}
	var startup []byte
	// early is the server connection, opened while answering SSLRequest.
	var early net.Conn
	defer func() {
		if early != nil {
			early.Close()
		}
	}()
	for {
		body, err := readStartup(br)
		if err != nil {
			return
		}
		code := binary.BigEndian.Uint32(body[:4])
		switch {
		case code == codeSSLRequest:
			if tlsOn {
				_ = writeRaw(client, []byte{'N'})
				continue
			}
			if p.o.ClientTLS == nil {
				// Sign-in passes through, so SCRAM channel binding only works
				// when at most one hop is encrypted: with both encrypted the
				// client binds to the proxy's certificate and the server to its
				// own, and the server refuses. When the server hop is
				// encrypted and no certificate was given for clients, decline
				// encryption on the client hop (this machine or a network
				// the operator chose with --listen).
				if early == nil {
					if sc, derr := p.dialUpstream(ctx); derr == nil {
						early = sc
					}
				}
				if _, enc := early.(*tls.Conn); enc {
					if err := writeRaw(client, []byte{'N'}); err != nil {
						return
					}
					continue
				}
			}
			if err := writeRaw(client, []byte{'S'}); err != nil {
				return
			}
			tc := tls.Server(client, p.clientTLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				return
			}
			client, br, tlsOn = tc, bufio.NewReaderSize(tc, 32<<10), true
			continue
		case code == codeGSSENC:
			_ = writeRaw(client, []byte{'N'})
			continue
		case code == codeCancel:
			p.forwardCancel(ctx, body)
			return
		case code>>16 != 3:
			fatal(client, codeProtocol, "This client uses a PostgreSQL protocol version the Kestiro database proxy does not support.")
			return
		}
		startup = body
		break
	}
	params := parseStartupParams(startup)
	id := p.o.Identity
	if tok, ok := params["kestiro_token"]; ok {
		delete(params, "kestiro_token")
		startup = buildStartup(binary.BigEndian.Uint32(startup[:4]), params)
		if p.o.Auth == nil {
			fatal(client, codeAuth, "This database address does not take Kestiro access tokens. Remove kestiro_token from the connection settings.")
			return
		}
		who, ok := p.o.Auth.Authenticate(ctx, tok)
		if !ok {
			fatal(client, codeAuth, "The Kestiro access token is unknown or was revoked.")
			return
		}
		id = who
	}
	if id.Agent == "" {
		fatal(client, codeAuth, "This database address needs a Kestiro access token. Add kestiro_token=<token> to the connection settings. Create one with: kestiro guard tokens create --agent <name>")
		return
	}
	server := early
	early = nil
	var err error
	if server == nil {
		server, err = p.dialUpstream(ctx)
	}
	if err != nil {
		fatal(client, "08006", "Kestiro could not reach the database server: "+redact.String(err.Error()))
		p.logf("database proxy: reach %s: %v", p.o.Upstream, redact.String(err.Error()))
		return
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(time.Minute))
	c := &conn{p: p, id: id, client: client, cr: br, cw: bufio.NewWriterSize(client, 32<<10), server: server,
		sr: bufio.NewReaderSize(server, 64<<10), sw: bufio.NewWriterSize(server, 32<<10), gone: make(chan struct{}),
		stmts: map[string]prepared{}, portals: map[string]portalInfo{}, dbName: params["database"], user: params["user"], clientTLS: tlsOn}
	if c.dbName == "" {
		c.dbName = c.user
	}
	c.status.Store(uint32('I'))
	if err := writeRaw(server, startupBytes(startup)); err != nil {
		fatal(client, "08006", "Kestiro could not reach the database server.")
		return
	}
	if !c.authenticate() {
		return
	}
	_ = nc.SetDeadline(time.Time{})
	_ = client.SetDeadline(time.Time{})
	_ = server.SetDeadline(time.Time{})
	if !p.track(c) {
		return
	}
	defer p.untrack(c)
	c.run(ctx)
}

func buildStartup(version uint32, params map[string]string) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, version)
	// Keep user and database first, as libpq does.
	for _, k := range []string{"user", "database"} {
		if v, ok := params[k]; ok {
			b.WriteString(k)
			b.WriteByte(0)
			b.WriteString(v)
			b.WriteByte(0)
		}
	}
	for k, v := range params {
		if k == "user" || k == "database" {
			continue
		}
		b.WriteString(k)
		b.WriteByte(0)
		b.WriteString(v)
		b.WriteByte(0)
	}
	b.WriteByte(0)
	return b.Bytes()
}

// dialUpstream connects to the server and negotiates TLS.
func (p *Proxy) dialUpstream(ctx context.Context) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	nc, err := p.o.Dial(dctx, "tcp", p.o.Upstream)
	if err != nil {
		return nil, err
	}
	if p.o.UpstreamTLS == TLSDisable {
		return nc, nil
	}
	_ = nc.SetDeadline(time.Now().Add(15 * time.Second))
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req, 8)
	binary.BigEndian.PutUint32(req[4:], codeSSLRequest)
	if _, err := nc.Write(req); err != nil {
		nc.Close()
		return nil, err
	}
	var ans [1]byte
	if _, err := io.ReadFull(nc, ans[:]); err != nil {
		nc.Close()
		return nil, err
	}
	switch ans[0] {
	case 'S':
		tc := tls.Client(nc, p.upstreamTLSConfig())
		if err := tc.HandshakeContext(dctx); err != nil {
			nc.Close()
			return nil, fmt.Errorf("encrypt the connection: %w", err)
		}
		_ = nc.SetDeadline(time.Time{})
		return tc, nil
	case 'N':
		if p.o.UpstreamTLS == TLSRequire || p.o.UpstreamTLS == TLSVerifyFull {
			nc.Close()
			return nil, errors.New("the database server does not accept encrypted connections; use --upstream-tls prefer or disable")
		}
		_ = nc.SetDeadline(time.Time{})
		return nc, nil
	}
	nc.Close()
	return nil, errors.New("the database server answered the encryption request in an unknown way")
}

// forwardCancel passes a CancelRequest to the server. The server's
// BackendKeyData reached the client unchanged, so the key is valid there.
func (p *Proxy) forwardCancel(ctx context.Context, body []byte) {
	server, err := p.dialUpstream(ctx)
	if err != nil {
		return
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	_ = writeRaw(server, startupBytes(body))
	// The server closes the connection after reading the request.
	_, _ = io.Copy(io.Discard, server)
}

// scramPlus is SCRAM sign-in tied to the server's certificate.
const scramPlus = "SCRAM-SHA-256-PLUS"

// withoutChannelBinding takes the methods tied to a certificate out of the
// server's list. A server offers them on an encrypted connection; the
// client's hop is not encrypted, and psql and every other program built on
// libpq refuse to sign in when they see such an offer there.
func withoutChannelBinding(payload []byte) []byte {
	out := append([]byte{}, payload[:4]...)
	for rest := payload[4:]; ; {
		name, r, ok := cstring(rest)
		if !ok || name == "" {
			break
		}
		if name != scramPlus {
			out = append(append(out, name...), 0)
		}
		rest = r
	}
	return append(out, 0)
}

// authenticate relays the sign-in exchange until the server is ready.
func (c *conn) authenticate() bool {
	for {
		m, err := readMessage(c.sr)
		if err != nil {
			fatal(c.client, "08006", "The database server closed the connection during sign-in.")
			return false
		}
		if m.typ == 'R' && len(m.payload) >= 4 {
			switch binary.BigEndian.Uint32(m.payload) {
			case 7, 8, 9: // GSSAPI, SSPI
				fatal(c.client, codeAuth, "Kerberos and SSPI sign-in cannot pass through the Kestiro database proxy. Use password or SCRAM sign-in for this database user.")
				return false
			case 10: // the sign-in methods the server offers
				if !c.clientTLS {
					m.payload = withoutChannelBinding(m.payload)
				}
			}
		}
		if m.typ == 'S' {
			c.noteParam(m.payload)
		}
		if m.typ == 'K' && len(m.payload) >= 4 {
			c.serverPID = binary.BigEndian.Uint32(m.payload)
		}
		if err := writeRaw(c.client, m.bytes()); err != nil {
			return false
		}
		switch m.typ {
		case 'E':
			return false
		case 'Z':
			if len(m.payload) > 0 {
				c.status.Store(uint32(m.payload[0]))
			}
			return true
		case 'R':
			if len(m.payload) < 4 {
				return false
			}
			switch binary.BigEndian.Uint32(m.payload) {
			case 3, 5, 10, 11: // password, MD5, SASL start and continue
				cm, err := readMessage(c.cr)
				if err != nil || cm.typ != 'p' {
					return false
				}
				if name, _, ok := cstring(cm.payload); ok && name == scramPlus && binary.BigEndian.Uint32(m.payload) == 10 {
					fatal(c.client, codeAuth, "This client ties its sign-in to the certificate it sees (channel binding), which cannot pass through the Kestiro database proxy. Add channel_binding=disable to the client's connection settings.")
					return false
				}
				if err := writeRaw(c.server, cm.bytes()); err != nil {
					return false
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Connections

type prepared struct {
	query string
	oids  []uint32
	stmt  Statement
}

type portalInfo struct {
	stmt    string
	formats []int16
	params  [][]byte
}

// conn is one client connection and its server connection.
type conn struct {
	p      *Proxy
	id     gateway.Identity
	client net.Conn
	cr     *bufio.Reader
	cwMu   sync.Mutex
	cw     *bufio.Writer
	server net.Conn
	sr     *bufio.Reader
	sw     *bufio.Writer

	dbName, user string
	clientTLS    bool // the client's own hop is encrypted

	// unitMu is held while the client goroutine, or the kill switch
	// watcher, has a request outstanding on the server.
	unitMu sync.Mutex
	cur    atomic.Pointer[unit]
	status atomic.Uint32 // ReadyForQuery status: 'I', 'T' or 'E'

	stmts      map[string]prepared
	portals    map[string]portalInfo
	batch      []message
	skipToSync bool
	tagged     bool   // the open transaction carries the session id
	wrapped    bool   // an open pipeline runs in a transaction the proxy opened
	sid        string // the Guard session of this connection
	approval   string // the approval of the request being run

	serverPID           uint32 // the server process named at sign-in
	poolKnown, isPooled bool
	recSchema           string // where this database keeps its change history

	txid   int64    // the last transaction the proxy linked
	code   *watched // code whose changes were not looked at yet
	codeTx []int64  // the transactions it ran in

	gone     chan struct{}
	goneOnce sync.Once
	hard     atomic.Bool

	// The server's string settings, from its ParameterStatus reports, so
	// statements are split exactly where the server splits them.
	scsOff atomic.Bool
	enc    atomic.Pointer[string]
	// standby is set when the server is a hot standby (in_hot_standby,
	// PostgreSQL 14 and later), which cannot assign transaction ids.
	standby atomic.Bool
	// pathShifted is set after the client changes search_path, so later
	// unqualified function names are not treated as built-in read-only.
	pathShifted atomic.Bool
}

// lex returns how the server currently reads query text.
func (c *conn) lex() Lex {
	lx := Lex{BackslashStrings: c.scsOff.Load()}
	if e := c.enc.Load(); e != nil {
		lx.Encoding = *e
	}
	return lx
}

// noteParam keeps the string settings in step with a ParameterStatus.
func (c *conn) noteParam(payload []byte) {
	name, rest, ok := cstring(payload)
	if !ok {
		return
	}
	val, _, _ := cstring(rest)
	switch strings.ToLower(name) {
	case "standard_conforming_strings":
		c.scsOff.Store(strings.EqualFold(val, "off"))
	case "client_encoding":
		c.enc.Store(&val)
	case "in_hot_standby":
		c.standby.Store(strings.EqualFold(val, "on"))
	}
}

func (c *conn) txStatus() byte { return byte(c.status.Load()) }

func (c *conn) close() {
	c.goneOnce.Do(func() {
		close(c.gone)
		c.client.Close()
		c.server.Close()
	})
}

func (c *conn) writeClient(m message, flush bool) {
	c.cwMu.Lock()
	defer c.cwMu.Unlock()
	if _, err := c.cw.Write(m.bytes()); err != nil {
		go c.close()
		return
	}
	if flush {
		if err := c.cw.Flush(); err != nil {
			go c.close()
		}
	}
}

func (c *conn) writeServer(msgs ...message) error {
	for _, m := range msgs {
		if _, err := c.sw.Write(m.bytes()); err != nil {
			return err
		}
	}
	return c.sw.Flush()
}

func (c *conn) run(ctx context.Context) {
	defer c.endCode(ctx)
	defer c.close()
	go c.readServer()
	go c.watchStops()
	c.readClient(ctx)
}

var errClosed = errors.New("the connection closed")

// readServer relays the server's messages, sorting out the proxy's own.
func (c *conn) readServer() {
	defer c.close()
	for {
		m, err := readMessage(c.sr)
		if err != nil {
			return
		}
		if m.typ == 'S' {
			c.noteParam(m.payload)
		}
		u := c.cur.Load()
		if u == nil {
			// Notifications, notices and parameter changes while idle.
			c.writeClient(m, c.sr.Buffered() == 0)
			continue
		}
		relay := true
		switch m.typ {
		case 'Z':
			st := byte('I')
			if len(m.payload) > 0 {
				st = m.payload[0]
			}
			c.status.Store(uint32(st))
			if !u.internal && !u.holdZ.Load() {
				if u.last != nil {
					c.writeClient(*u.last, false)
					u.last = nil
				}
				c.writeClient(m, true)
			}
			c.cur.CompareAndSwap(u, nil)
			u.done <- st
			continue
		case 'C', 'I':
			if m.typ == 'C' {
				tag, _, _ := cstring(m.payload)
				u.tags = append(u.tags, tag)
			}
			relay = !u.internal && !u.drop[u.ord]
			u.ord++
			u.answered()
			if relay && u.holdZ.Load() {
				if u.last != nil {
					c.writeClient(*u.last, false)
				}
				held := m
				u.last = &held
				continue
			}
		case 's':
			relay = !u.internal
			u.answered()
		case 'E':
			u.errs = append(u.errs, errorFields(m.payload))
			relay = !u.internal
			u.failed.Store(true)
			u.nudge()
		case 'T', 'n':
			relay = !u.internal && !u.drop[u.ord]
			u.answered()
		case 'D':
			if u.internal || u.capture[u.ord] {
				u.captured = append(u.captured, string(dataRowFirst(m.payload)))
			}
			relay = !u.internal && !u.drop[u.ord]
		case 'G', 'W':
			if !u.internal {
				c.writeClient(m, true)
			}
			select {
			case u.copyIn <- struct{}{}:
			default:
			}
			continue
		case '1', '2', '3':
			relay = !u.internal
			u.answered()
		case 't', 'N':
			relay = !u.internal
		}
		if relay {
			if u.last != nil {
				c.writeClient(*u.last, false)
				u.last = nil
			}
			c.writeClient(m, c.sr.Buffered() == 0)
		}
	}
}

// exchange sends msgs and waits for ReadyForQuery, relaying COPY FROM
// STDIN data from the client when the server asks for it.
func (c *conn) exchange(u *unit, msgs ...message) (byte, error) {
	c.cur.Store(u)
	if err := c.writeServer(msgs...); err != nil {
		c.cur.CompareAndSwap(u, nil)
		c.close()
		return 0, err
	}
	for {
		select {
		case st := <-u.done:
			return st, nil
		case <-u.copyIn:
			if err := c.relayCopyIn(); err != nil {
				c.close()
				return 0, err
			}
		case <-c.gone:
			return 0, errClosed
		}
	}
}

// relayCopyIn forwards COPY data until the client ends it.
func (c *conn) relayCopyIn() error {
	for {
		m, err := readMessage(c.cr)
		if err != nil {
			return err
		}
		if _, err := c.sw.Write(m.bytes()); err != nil {
			return err
		}
		switch m.typ {
		case 'd':
			if c.cr.Buffered() == 0 {
				if err := c.sw.Flush(); err != nil {
					return err
				}
			}
			continue
		case 'H':
			if err := c.sw.Flush(); err != nil {
				return err
			}
			continue
		}
		// CopyDone, CopyFail, Sync or anything else ends copy mode.
		return c.sw.Flush()
	}
}

// internalName names the prepared statement and portal of the proxy's own
// queries.
const internalName = "kestiro_internal"

// internalMsgs runs each statement as its own named prepared statement:
// the extended protocol takes exactly one statement per Parse, and unlike a
// simple Query it leaves the client's unnamed prepared statement alone
// (drivers that parse in one round trip and bind in the next rely on it).
// Each group closes the name first, in case an earlier error left it open.
func internalMsgs(stmts []string, oids []uint32, formats []int16, params [][]byte) []message {
	var msgs []message
	for _, q := range stmts {
		msgs = append(msgs, closeMsg('P', internalName), closeMsg('S', internalName), parseMsg(internalName, q, oids),
			bindMsg(internalName, internalName, formats, params), executeMsg(internalName),
			closeMsg('P', internalName), closeMsg('S', internalName))
	}
	return append(msgs, syncMsg())
}

// internal runs statements of the proxy's own; their answers never reach
// the client.
func (c *conn) internal(sql string) (*unit, byte, error) {
	var stmts []string
	for _, s := range Split(sql) {
		stmts = append(stmts, s.Text)
	}
	u := newUnit()
	u.internal = true
	st, err := c.exchange(u, internalMsgs(stmts, nil, nil, nil)...)
	return u, st, err
}

// ---------------------------------------------------------------------------
// Client messages

func (c *conn) readClient(ctx context.Context) {
	for {
		m, err := readMessage(c.cr)
		if err != nil {
			return
		}
		if c.hard.Load() {
			return
		}
		c.unitMu.Lock()
		err = c.clientMessage(ctx, m)
		c.unitMu.Unlock()
		if err != nil {
			return
		}
	}
}

func (c *conn) clientMessage(ctx context.Context, m message) error {
	if c.skipToSync {
		if m.typ == 'S' {
			c.skipToSync = false
			c.writeClient(message{typ: 'Z', payload: []byte{c.txStatus()}}, true)
		}
		return nil
	}
	m = withoutHelper(m)
	switch m.typ {
	case 'X':
		_ = c.writeServer(m)
		return io.EOF
	case 'Q':
		return c.simpleQuery(ctx, m)
	case 'P', 'B', 'D', 'E', 'C':
		c.batch = append(c.batch, m)
		return nil
	case 'S', 'H':
		c.batch = append(c.batch, m)
		b := c.batch
		c.batch = nil
		return c.extended(ctx, b, m.typ == 'S')
	case 'F':
		return c.functionCall(ctx, m)
	default:
		// Stray COPY messages and anything new: the server decides.
		return c.writeServer(m)
	}
}

// outcome is what the proxy records as the statement's result.
type outcome struct {
	Tags   []string `json:"command_tags,omitempty"`
	Error  string   `json:"error,omitempty"`
	Code   string   `json:"sqlstate,omitempty"`
	TxID   string   `json:"txid,omitempty"`
	Rows   *int64   `json:"rows_estimate,omitempty"`
	Tagged bool     `json:"session_tagged,omitempty"`
}

func outcomeOf(units ...*unit) outcome {
	var o outcome
	for _, u := range units {
		if u == nil {
			continue
		}
		o.Tags = append(o.Tags, u.tags...)
		if len(u.errs) > 0 && o.Error == "" {
			o.Error = redact.String(u.errs[0]['M'])
			o.Code = u.errs[0]['C']
		}
	}
	return o
}

func (o *outcome) estimated(est int64) {
	if est >= 0 && est != rowsUnknown {
		o.Rows = &est
	}
}

func (o outcome) json() []byte {
	b, _ := json.Marshal(o)
	return b
}

// call builds the Guard call for a group of statements.
func (c *conn) call(all []Statement, est int64, params [][]byte, formats []int16, undo string) gateway.CallRequest {
	var vals []any
	for i, p := range params {
		switch {
		case p == nil:
			vals = append(vals, nil)
		case formatOf(formats, i) == 0:
			vals = append(vals, shortened(string(p), 512))
		default:
			vals = append(vals, binaryValue(p))
		}
	}
	req := c.p.request(c.id, c.dbName, c.user, all, est, vals, undo)
	if req.SessionID == "" && c.txStatus() != 'I' {
		req.SessionID = c.sid // one transaction belongs to one session
	}
	return req
}

// request builds the Guard call for a group of statements, judged by the
// riskiest one. est is the planner's row estimate (-1: there is none, or
// rowsUnknown), vals are the parameters, undo says whether Recovery can undo
// it.
func (p *Proxy) request(id gateway.Identity, dbName, user string, all []Statement, est int64, vals []any, undo string) gateway.CallRequest {
	judge := all[0]
	kind := policy.KindRead
	for _, s := range all {
		if Riskier(s, judge) {
			judge = s
		}
		if s.Writes() {
			kind = policy.KindWrite
		}
	}
	masked := shortened(judge.shown(), 8192)
	args := map[string]any{"statement": masked, "op": judge.Op, "has_where": judge.HasWhere,
		"temporary": judge.Temporary, "database": dbName, "db_user": user}
	if len(judge.Tables) > 0 {
		args["tables"] = judge.Tables
		args["table"] = judge.Tables[0]
	}
	var funcs []string
	for _, s := range all {
		funcs = append(funcs, s.Functions...)
	}
	if len(funcs) > 0 {
		// Functions a read calls that may change data: the read is judged
		// as a write.
		args["functions"] = funcs
	}
	if len(all) > 1 {
		texts := make([]string, 0, min(len(all), 20))
		for _, s := range all[:min(len(all), 20)] {
			texts = append(texts, shortened(s.shown(), 1024))
		}
		if len(all) > 20 {
			var rest []string
			for _, s := range all[20:] {
				rest = append(rest, s.shown())
			}
			texts = append(texts, fmt.Sprintf("(%d more statements, fingerprint %s)", len(rest), fingerprint(rest...)))
		}
		args["statements"] = texts
	}
	if est == rowsUnknown {
		args["rows_estimate"] = "unknown"
	} else if est >= 0 {
		args["rows_estimate"] = est
	}
	if undo != "" {
		args["undo"] = undo
	}
	if len(vals) > 0 {
		if len(vals) > 32 {
			rest, _ := json.Marshal(vals[32:])
			vals = append(vals[:32:32], fmt.Sprintf("(%d more values, fingerprint %s)", len(vals)-32, fingerprint(string(rest))))
		}
		args["params"] = vals
	}
	sq := &engine.SQL{Op: judge.Op, Statement: masked}
	if est > 0 {
		sq.RowsEstimate = est
	}
	return gateway.CallRequest{Identity: id, SessionID: p.o.SessionID, Server: p.o.Name, Tool: "sql." + judge.Op,
		Kind: kind, Args: args, SQL: sq, Wait: p.o.Wait}
}

func formatOf(formats []int16, i int) int16 {
	switch {
	case len(formats) == 0:
		return 0
	case len(formats) == 1:
		return formats[0]
	case i < len(formats):
		return formats[i]
	}
	return 0
}

// fingerprint names exactly these texts.
func fingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// shortened cuts a long text for display. An approval counts for what the
// person was shown, so the part that is cut is there as a fingerprint:
// otherwise the approval of one statement would let another through that
// differs only further on.
func shortened(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s (%d more characters, fingerprint %s)", clip(s, n), len(s)-n, fingerprint(s))
}

// binaryValue shows a value that is not text.
func binaryValue(p []byte) string {
	if len(p) <= 32 {
		return fmt.Sprintf("(binary value 0x%x)", p)
	}
	return fmt.Sprintf("(binary value, %d bytes, fingerprint %s)", len(p), fingerprint(string(p)))
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Why a statement did not run.
type refusedWhy int

const (
	refusedByPolicy refusedWhy = iota
	refusedPending
	refusedStopped
	refusedInternal
)

const checkFailed = "Kestiro could not check this statement, so it did not run. Try again, or run: kestiro guard status"

// refusalText puts a Guard result into words.
func (p *Proxy) refusalText(req gateway.CallRequest, res gateway.Result) (refusedWhy, string) {
	id := req.Identity
	msg, why := res.UserMessage, refusedByPolicy
	switch res.Status {
	case engine.StatusPending:
		why = refusedPending
		if msg == "" {
			msg = "This statement is waiting for a person's approval."
		}
		if res.ApprovalID != "" {
			msg += fmt.Sprintf(" Approval request %s. Approve it with: kestiro guard approvals approve %s, then run the statement again.", res.ApprovalID, res.ApprovalID)
		}
	case engine.StatusError:
		why = refusedInternal
	}
	if _, stopped := p.o.Backend.Stopped(id); stopped {
		why = refusedStopped
	}
	if msg == "" {
		msg = "Kestiro Guard did not let this statement run."
	}
	if req.SQL != nil && req.SQL.RowsEstimate == rowsUnknown && (why == refusedByPolicy || why == refusedPending) {
		msg += " " + rowsUnknownText
	}
	return why, msg
}

// refuseResult turns a Guard result into the client's error.
func (c *conn) refuseResult(req gateway.CallRequest, res gateway.Result, ready bool) error {
	why, msg := c.p.refusalText(req, res)
	code := codeRefused
	switch why {
	case refusedPending:
		code = codePending
	case refusedStopped:
		code = codeStopped
	case refusedInternal:
		code = codeInternal
	}
	return c.refusal(code, msg, ready)
}

// decide runs the statements through Guard. run is called only when they
// may run; its error means the connection broke.
func (c *conn) decide(ctx context.Context, req gateway.CallRequest, ready bool, run func(sid string) (outcome, error), onRefuse func() error) error {
	var ran bool
	var runErr error
	res, err := c.p.o.Backend.Call(ctx, req, func(ctx context.Context, call *engine.Call) ([]byte, error) {
		ran = true
		c.approval = ""
		if call != nil {
			if call.SessionID != "" {
				c.sid = call.SessionID
			}
			c.approval = call.ApprovalID
		}
		out, err := run(c.sid)
		runErr = err
		if err != nil {
			return nil, err
		}
		return out.json(), nil
	})
	if ran {
		return runErr
	}
	if res.SessionID != "" {
		c.sid = res.SessionID
	}
	if onRefuse != nil {
		if rerr := onRefuse(); rerr != nil {
			return rerr
		}
	}
	if err != nil {
		c.p.logf("database proxy: check a statement: %v", redact.String(err.Error()))
		return c.refusal(codeInternal, checkFailed, ready)
	}
	return c.refuseResult(req, res, ready)
}

// rowsUnknown is the estimate of a statement whose rows the planner did not
// count. It is over every limit on rows, so a limit never fails open.
const rowsUnknown int64 = math.MaxInt64

const rowsUnknownText = "Kestiro could not tell how many rows this statement touches, so it counts as over any limit on rows. Send the statement on its own."

// counts reports whether the planner is asked about a statement.
func (s Statement) counts() bool {
	return s.Class == ClassWrite && (s.Op == "update" || s.Op == "delete" || s.Op == "merge")
}

// shifts reports whether a statement may change what the next one in the
// same request means, so that asking about that one now says nothing: SET
// search_path, USE, a new table, a function call.
func (s Statement) shifts() bool {
	return !s.Prepares && (s.Class == ClassSession || s.Class == ClassSchema || s.Alone || s.Rereads || len(s.Functions) > 0)
}

// bound is the prepared statement and the parameters a statement runs with.
type bound struct {
	pr *prepared
	pi *portalInfo
}

// estimate asks the planner how many rows UPDATE, DELETE and MERGE
// statements touch: -1 when there is nothing to ask, rowsUnknown when the
// planner cannot be asked. bs holds what each statement runs with; open says
// that a pipeline is open, where a question of the proxy's own could end the
// client's work.
func (c *conn) estimate(ss []Statement, bs []bound, open bool) int64 {
	if c.p.o.NoEstimate {
		return -1
	}
	var best int64 = -1
	failed, shifted := c.txStatus() == 'E', false
	if failed && len(ss) == 1 {
		return -1 // the server refuses it
	}
	for i, s := range ss {
		if s.counts() {
			n, text := rowsUnknown, s.Text
			if s.Prepares {
				text = s.Inner
			}
			if !open && !failed && !shifted && text != "" {
				var b bound
				if i < len(bs) {
					b = bs[i]
				}
				n = c.explain(text, b, len(ss) == 1)
			}
			best = max(best, n)
		}
		shifted = shifted || s.shifts()
	}
	return best
}

// explain asks about one statement. alone says that it is all the client
// sent: when the server says that it cannot run at all, the client gets that
// answer from the server.
func (c *conn) explain(text string, b bound, alone bool) int64 {
	inTxn := c.txStatus() == 'T'
	if inTxn {
		if u, _, err := c.internal("SAVEPOINT kestiro_estimate"); err != nil || len(u.errs) > 0 {
			return rowsUnknown
		}
	}
	// One Parse holds one statement, so text that the server would read as
	// more than one statement fails here instead of running unchecked.
	q := "EXPLAIN (FORMAT JSON) " + text
	var oids []uint32
	var formats []int16
	var params [][]byte
	if b.pr != nil && b.pi != nil && len(b.pi.params) > 0 {
		oids, formats, params = b.pr.oids, b.pi.formats, b.pi.params
	}
	u := newUnit()
	u.internal = true
	_, err := c.exchange(u, internalMsgs([]string{q}, oids, formats, params)...)
	if err != nil {
		return rowsUnknown
	}
	if inTxn {
		undo := "RELEASE SAVEPOINT kestiro_estimate"
		if len(u.errs) > 0 {
			undo = "ROLLBACK TO SAVEPOINT kestiro_estimate; RELEASE SAVEPOINT kestiro_estimate"
		}
		if _, _, err := c.internal(undo); err != nil {
			return rowsUnknown
		}
	}
	if len(u.errs) > 0 && alone && cannotRun(u.errs[0]['C']) {
		return -1
	}
	if len(u.errs) > 0 || len(u.captured) == 0 {
		return rowsUnknown
	}
	return planRows([]byte(u.captured[0]))
}

// cannotRun reports whether the server's error means that the statement
// itself fails too: wrong text, an unknown table, a value that does not fit.
func cannotRun(code string) bool {
	return code != "42501" && (strings.HasPrefix(code, "42") || strings.HasPrefix(code, "22"))
}

type planNode struct {
	Type   string     `json:"Node Type"`
	Parent string     `json:"Parent Relationship"`
	Rows   float64    `json:"Plan Rows"`
	Plans  []planNode `json:"Plans"`
}

// changed is the largest number of rows a node or one below it writes: what
// goes into a ModifyTable node. A WITH query can hold several of them.
func (n planNode) changed() (float64, bool) {
	most, found := 0.0, n.Type == "ModifyTable"
	into := 0.0
	for _, p := range n.Plans {
		if p.Parent != "InitPlan" && p.Parent != "SubPlan" {
			into += p.Rows
		}
		if m, ok := p.changed(); ok {
			most, found = max(most, m), true
		}
	}
	if n.Type == "ModifyTable" {
		most = max(most, into, n.Rows)
	}
	return most, found
}

// planRows reads the estimate from EXPLAIN (FORMAT JSON).
func planRows(b []byte) int64 {
	var doc []struct {
		Plan planNode `json:"Plan"`
	}
	if json.Unmarshal(b, &doc) != nil || len(doc) == 0 {
		return rowsUnknown
	}
	most := 0.0
	for _, d := range doc { // a rule can turn one statement into several
		n, ok := d.Plan.changed()
		if !ok {
			n = d.Plan.Rows
		}
		most = max(most, n)
	}
	if most >= math.MaxInt64 {
		return rowsUnknown
	}
	return int64(most)
}

// settingsRefusal returns why statements that set Kestiro's own settings
// are refused, or "". kestiro.session_id and kestiro.actor tell Recovery
// which agent session made a change; only the proxy sets them, so a client
// can neither forge another session nor clear its own (RESET ALL inside a
// transaction clears the proxy's tag). RESET ALL is refused in an open
// pipeline too, which the server treats as one transaction, and next to any
// statement that could change data: the proxy runs a batch of changes in a
// tagged transaction of its own ("UPDATE a ...; RESET ALL; DELETE ..."),
// and a batch can open one itself ("BEGIN; RESET ALL; ..."). This holds in
// every policy mode. open says that a pipeline is open.
func (c *conn) settingsRefusal(ss []Statement, open bool) string {
	for _, s := range ss {
		if s.SetsKestiro || (s.ResetsAll && (open || c.wrapped || c.txStatus() != 'I' || !onlyCleansUp(ss))) {
			c.p.logf("database proxy: refused a statement from %s that changes Kestiro's session settings", c.id.Agent)
			return "Settings named kestiro.* and the change history are set only by Kestiro: they record which agent session made each change, and nothing an agent runs may switch that recording off. This statement was refused."
		}
	}
	return ""
}

var unlockAllRe = regexp.MustCompile(`(?i)^select\s+pg_advisory_unlock_all\s*\(\s*\)$`)

// onlyCleansUp reports whether a batch does nothing but clean the
// connection for its next user, with RESET ALL at the end, as connection
// pools do (asyncpg sends "SELECT pg_advisory_unlock_all(); CLOSE ALL;
// UNLISTEN *; RESET ALL;").
func onlyCleansUp(ss []Statement) bool {
	for i, s := range ss {
		switch {
		case s.ResetsAll && i == len(ss)-1:
		case s.Op == "close", s.Op == "unlisten", s.Op == "deallocate":
		case unlockAllRe.MatchString(s.Text):
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Kill switch

func (c *conn) watchStops() {
	hs, cancel := c.p.o.Backend.HardStops(c.id)
	defer cancel()
	t := time.NewTicker(c.p.o.StopPoll)
	defer t.Stop()
	for {
		select {
		case <-c.gone:
			return
		case msg, ok := <-hs:
			if !ok {
				hs = nil
				continue
			}
			c.hardStop(msg)
			return
		case <-t.C:
			if c.txStatus() == 'I' {
				continue
			}
			if _, stopped := c.p.o.Backend.Stopped(c.id); !stopped {
				continue
			}
			if !c.unitMu.TryLock() {
				continue
			}
			if c.txStatus() != 'I' && c.cur.Load() == nil {
				if _, st, err := c.internal("ROLLBACK"); err == nil {
					c.noteStatus(st)
					c.p.logf("database proxy: rolled back an open transaction of stopped agent %s", c.id.Agent)
				}
			}
			c.unitMu.Unlock()
		}
	}
}

// hardStop ends the connection; the server rolls back what was open.
func (c *conn) hardStop(msg string) {
	c.hard.Store(true)
	if msg == "" {
		msg = "This agent was stopped."
	}
	c.writeClient(errorMsg("FATAL", codeStopped, msg), true)
	c.p.logf("database proxy: closed a connection of stopped agent %s", c.id.Agent)
	c.close()
}
