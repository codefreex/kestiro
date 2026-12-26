// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the MySQL protocol prescribes OAEP with SHA-1
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"hash"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Engines a proxy can stand in front of.
const (
	EnginePostgres = "postgres"
	EngineMySQL    = "mysql" // MySQL and MariaDB
)

// SchemaChange is an approved statement that changes the structure of
// tables or empties them.
type SchemaChange struct {
	Database   string // the database the connection works in
	Tag        string // "DROP TABLE", "ALTER TABLE", "TRUNCATE" ...
	Statement  string
	SessionID  string
	ApprovalID string
	Tables     []string
	// Rows is set when values can be lost, not only structure.
	Rows bool
	// Renames and Columns map old to new names of tables and columns.
	Renames, Columns map[string]string
}

// SchemaKeeper saves tables before a schema change on MySQL and MariaDB,
// where the proxy cannot ask the database itself to do it.
type SchemaKeeper interface {
	// Undo says in a sentence whether Recovery can undo the change. The
	// person who is asked to approve it reads this.
	Undo(ctx context.Context, c SchemaChange) string
	// Before saves the tables. The statement does not run when it returns
	// an error; otherwise done is called once it ran, with its error.
	Before(ctx context.Context, c SchemaChange) (done func(failed error) error, err error)
	// Stop ends what a connection is running right now.
	Stop(ctx context.Context, database string, connection uint32) error
}

// Error codes the proxy answers MySQL clients with.
const (
	myCodeRefused  = 1142 // command denied
	myCodePending  = 1644 // raised by a signal
	myCodeStopped  = 1317 // query execution was interrupted
	myCodeInternal = 1105
	myCodeAuth     = 1045
	myCodeReach    = 2003
)

// myCodeTooLarge is the server's answer to a message larger than it takes.
const myCodeTooLarge = 1153

// myStmt is a prepared statement of the client.
type myStmt struct {
	ss      []Statement
	count   int
	params  int
	types   []byte
	long    map[int]hash.Hash // values sent ahead in pieces
	explain uint32            // the proxy's statement that asks the planner
	tried   bool
	refused uint16 // the server's error, when it cannot be asked
}

// myConn is one MySQL client connection and its server connection.
type myConn struct {
	p      *Proxy
	id     gateway.Identity
	client net.Conn
	cr     *bufio.Reader
	cw     *bufio.Writer
	server net.Conn
	sr     *bufio.Reader

	caps         uint32
	threadID     uint32
	nonce        []byte
	plugin       string
	clientTLS    bool
	serverTLS    bool
	dbName, user string

	mu       sync.Mutex    // held while a request is outstanding
	watch    chan struct{} // open while the server is watched between requests
	inTxn    atomic.Bool
	lx       myLex
	sid      string
	approv   string
	tagged   bool     // the open transaction carries the session
	txn      string   // the number Kestiro gave the open transaction
	code     *watched // code whose changes were not looked at yet
	codeConn int64    // the server's connection it ran on
	hold     bool     // the answer waits until a schema change is on record
	// performed is set once the client's request went to the server.
	performed bool
	stmts     map[uint32]*myStmt
	names     map[string][]Statement // PREPARE name FROM ...; no entry: not known
	buf       []byte

	gone     chan struct{}
	goneOnce sync.Once
	hard     atomic.Bool
}

func (c *myConn) close() {
	c.goneOnce.Do(func() {
		close(c.gone)
		c.client.Close()
		c.server.Close()
	})
}

// ---------------------------------------------------------------------------
// Sign-in

func (p *Proxy) handleMySQL(ctx context.Context, nc net.Conn) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(time.Minute))
	fail := func(seq byte, code uint16, state, text string) {
		_, _ = nc.Write(myPacketBytes(seq, myErrorBytes(code, state, text)))
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	server, err := p.o.Dial(dctx, "tcp", p.o.Upstream)
	cancel()
	if err != nil {
		p.logf("database proxy: reach %s: %v", p.o.Upstream, redact.String(err.Error()))
		fail(0, myCodeReach, "HY000", "Kestiro could not reach the database server: "+redact.String(err.Error()))
		return
	}
	defer func() { server.Close() }()
	_ = server.SetDeadline(time.Now().Add(time.Minute))
	sr := bufio.NewReaderSize(server, 64<<10)
	first, err := readMyPacket(sr, 1<<16)
	if err != nil {
		fail(0, myCodeReach, "HY000", "The database server closed the connection during sign-in.")
		return
	}
	if len(first.data) > 0 && first.data[0] == 0xff {
		_, _ = nc.Write(first.raw) // too many connections, host not allowed ...
		return
	}
	g, err := parseMyGreeting(first.data)
	if err != nil {
		fail(0, myCodeInternal, "08004", err.Error())
		return
	}
	useTLS := p.o.UpstreamTLS != TLSDisable && g.caps&capSSL != 0
	if !useTLS && (p.o.UpstreamTLS == TLSRequire || p.o.UpstreamTLS == TLSVerifyFull) {
		fail(0, myCodeReach, "HY000", "The database server does not accept encrypted connections. Use --upstream-tls prefer or disable.")
		return
	}
	if _, err := nc.Write(myPacketBytes(first.seq, g.forClient())); err != nil {
		return
	}
	c := &myConn{p: p, id: p.o.Identity, client: nc, cr: bufio.NewReaderSize(nc, 32<<10), server: server, sr: sr,
		threadID: g.threadID, nonce: g.nonce, gone: make(chan struct{}), stmts: map[uint32]*myStmt{}, names: map[string][]Statement{}}
	pkt, err := readMyPacket(c.cr, 1<<20)
	if err != nil {
		return
	}
	if len(pkt.data) >= 32 && len(pkt.data) <= 36 && binary.LittleEndian.Uint32(pkt.data)&capSSL != 0 {
		tc := tls.Server(&prefixConn{Conn: nc, r: c.cr}, p.clientTLS)
		if err := tc.HandshakeContext(ctx); err != nil {
			p.logf("database proxy: a client refused the proxy's certificate: %v", err)
			return
		}
		c.client, c.cr, c.clientTLS = tc, bufio.NewReaderSize(tc, 32<<10), true
		if pkt, err = readMyPacket(c.cr, 1<<20); err != nil {
			return
		}
	}
	c.cw = bufio.NewWriterSize(c.client, 64<<10)
	refuse := func(text string) { c.sendError(pkt.seq, myCodeAuth, "28000", text) }
	login, err := parseMyLogin(pkt.data)
	if err != nil {
		refuse(err.Error())
		return
	}
	if !p.whoIs(ctx, c, &login, refuse) {
		return
	}
	login.caps &^= capHidden
	login.caps &= g.caps
	c.caps, c.user, c.dbName, c.plugin = login.caps, login.user, login.db, login.plugin
	seq := byte(1)
	if useTLS {
		login.caps |= capSSL
		if _, err := server.Write(myPacketBytes(seq, login.sslRequest())); err != nil {
			return
		}
		seq++
		tc := tls.Client(&prefixConn{Conn: server, r: sr}, p.upstreamTLSConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			refuse("Kestiro could not encrypt the connection to the database server: " + redact.String(err.Error()))
			return
		}
		server = tc
		c.server, c.sr, c.serverTLS = tc, bufio.NewReaderSize(tc, 64<<10), true
	}
	if _, err := c.server.Write(myPacketBytes(seq, login.bytes())); err != nil {
		return
	}
	if ok, err := c.authenticate(pkt.seq); !ok {
		if err != nil {
			p.logf("database proxy: sign-in: %v", redact.String(err.Error()))
		}
		return
	}
	_ = c.client.SetDeadline(time.Time{})
	_ = c.server.SetDeadline(time.Time{})
	if err := c.readSettings(); err != nil {
		return
	}
	if !p.track(c) {
		return
	}
	defer p.untrack(c)
	defer c.endCode(ctx)
	defer c.close()
	go c.watchStops()
	c.run(ctx)
}

// whoIs reads the agent's access token from the connection attributes.
func (p *Proxy) whoIs(ctx context.Context, c *myConn, l *myLogin, refuse func(string)) bool {
	tok, given := "", false
	var kept [][2][]byte
	for _, a := range l.attrs {
		if string(a[0]) == "kestiro_token" {
			tok, given = string(a[1]), true
			continue
		}
		kept = append(kept, a)
	}
	l.attrs = kept
	if given {
		if p.o.Auth == nil {
			refuse("This database address does not take Kestiro access tokens. Remove kestiro_token from the connection attributes.")
			return false
		}
		who, ok := p.o.Auth.Authenticate(ctx, tok)
		if !ok {
			refuse("The Kestiro access token is unknown or was revoked.")
			return false
		}
		c.id = who
	}
	if c.id.Agent == "" {
		refuse("This database address needs a Kestiro access token. Add the connection attribute kestiro_token=<token>. Create one with: kestiro guard tokens create --agent <name>")
		return false
	}
	return true
}

func (p *Proxy) upstreamTLSConfig() *tls.Config {
	if p.o.UpstreamTLSConfig != nil {
		return p.o.UpstreamTLSConfig.Clone()
	}
	host, _, _ := net.SplitHostPort(p.o.Upstream)
	// prefer and require encrypt without checking the certificate, as
	// client libraries do; verify-full checks it.
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host,
		InsecureSkipVerify: p.o.UpstreamTLS != TLSVerifyFull} // #nosec G402 -- documented setting
}

func (c *myConn) sendError(lastSeq byte, code uint16, state, text string) {
	_, _ = c.cw.Write(myPacketBytes(lastSeq+1, myErrorBytes(code, state, text)))
	_ = c.cw.Flush()
}

// authenticate relays the sign-in exchange until the server accepts or
// refuses it. seq is the sequence number of the client's last message.
// Password checks pass through; the proxy never needs the password. Only
// when one side is encrypted and the other is not does a password cross the
// proxy in clear, between the two connections; it is never kept or logged.
func (c *myConn) authenticate(seq byte) (bool, error) {
	toClient := func(data []byte) error {
		seq++
		_, err := c.client.Write(myPacketBytes(seq, data))
		return err
	}
	fromClient := func() ([]byte, error) {
		p, err := readMyPacket(c.cr, 1<<20)
		seq = p.seq
		return p.data, err
	}
	for {
		m, err := readMyPacket(c.sr, 1<<20)
		if err != nil {
			c.sendError(seq, myCodeReach, "HY000", "The database server closed the connection during sign-in.")
			return false, err
		}
		if len(m.data) == 0 {
			return false, errBadMessage
		}
		if err := toClient(m.data); err != nil {
			return false, err
		}
		switch m.data[0] {
		case 0x00:
			c.inTxn.Store(parseMyOK(m.data).status&statusInTrans != 0)
			return true, nil
		case 0xff:
			return false, nil
		case 0xfe: // another way to sign in, with a new nonce
			if name, rest, ok := cstring(m.data[1:]); ok {
				c.plugin = name
				if n := strings.TrimRight(string(rest), "\x00"); len(n) >= 20 {
					c.nonce = []byte(n[:20])
				}
			}
		case 0x01:
			if c.plugin == "caching_sha2_password" && len(m.data) == 2 {
				if m.data[1] == 0x03 {
					continue // the server knew the password; OK follows
				}
				if m.data[1] == 0x04 && c.clientTLS != c.serverTLS {
					out, err := c.bridgePassword(toClient, fromClient, m.seq)
					if err != nil {
						c.sendError(seq, myCodeAuth, "28000", "Kestiro could not pass the sign-in on: "+redact.String(err.Error()))
						return false, err
					}
					if _, err := c.server.Write(out); err != nil {
						return false, err
					}
					continue
				}
			}
		}
		a, err := fromClient()
		if err != nil {
			return false, err
		}
		if _, err := c.server.Write(myPacketBytes(m.seq+1, a)); err != nil {
			return false, err
		}
	}
}

// bridgePassword finishes a full caching_sha2_password sign-in when only
// one of the two connections is encrypted: each side sends the password the
// way its own connection asks for.
func (c *myConn) bridgePassword(toClient func([]byte) error, fromClient func() ([]byte, error), seq byte) ([]byte, error) {
	a, err := fromClient()
	if err != nil {
		return nil, err
	}
	if c.serverTLS {
		// The client asks for a key to encrypt with; it gets the proxy's.
		key, pemKey, err := c.p.passwordKey()
		if err != nil {
			return nil, err
		}
		if len(a) != 1 || a[0] != 0x02 {
			return nil, errors.New("this client did not ask for the server's public key; connect with encryption, or allow public key retrieval")
		}
		if err := toClient(append([]byte{0x01}, pemKey...)); err != nil {
			return nil, err
		}
		if a, err = fromClient(); err != nil {
			return nil, err
		}
		hidden, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, key, a, nil) // #nosec G401
		if err != nil {
			return nil, errors.New("the client encrypted its password with another key")
		}
		return myPacketBytes(seq+1, xorNonce(hidden, c.nonce)), nil
	}
	if _, err := c.server.Write(myPacketBytes(seq+1, []byte{0x02})); err != nil {
		return nil, err
	}
	k, err := readMyPacket(c.sr, 1<<16)
	if err != nil {
		return nil, err
	}
	if len(k.data) < 2 || k.data[0] != 0x01 {
		return nil, errors.New("the server did not send its public key")
	}
	out, err := myEncryptPassword(a, c.nonce, k.data[1:])
	if err != nil {
		return nil, err
	}
	return myPacketBytes(k.seq+1, out), nil
}

// passwordKey is the proxy's own key for bridgePassword, made when first
// needed and never stored.
func (p *Proxy) passwordKey() (*rsa.PrivateKey, []byte, error) {
	p.keyOnce.Do(func() {
		if p.key, p.keyErr = rsa.GenerateKey(rand.Reader, 2048); p.keyErr != nil {
			return
		}
		der, err := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
		if err != nil {
			p.keyErr = err
			return
		}
		p.keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	})
	return p.key, p.keyPEM, p.keyErr
}

// ---------------------------------------------------------------------------
// Answers

// myResult is what a command did.
type myResult struct {
	affected uint64
	sent     int64 // rows returned
	oks      int
	err      *myError
	status   uint16
}

// myReader receives a result the proxy asked for itself.
type myReader struct {
	cols []myColumn
	rows [][]string
}

// readChunk reads one chunk into the connection's buffer: header and
// payload. The next call overwrites it.
func (c *myConn) readChunk() ([]byte, error) {
	if cap(c.buf) < 4 {
		c.buf = make([]byte, 0, 16<<10)
	}
	b := c.buf[:4]
	if _, err := io.ReadFull(c.sr, b); err != nil {
		return nil, err
	}
	n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if cap(b) < 4+n {
		nb := make([]byte, 4, 4+n+n/2)
		copy(nb, b)
		b = nb
	}
	b = b[:4+n]
	c.buf = b
	if _, err := io.ReadFull(c.sr, b[4:]); err != nil {
		return nil, err
	}
	return b, nil
}

// answer reads the server's answer to one command, passing it to the client
// unless into is set. binaryRows says rows are in the prepared-statement
// format.
func (c *myConn) answer(into *myReader, binaryRows bool) (myResult, error) {
	var r myResult
	next := func() ([]byte, error) {
		b, err := c.readChunk()
		if err != nil || into != nil {
			return b, err
		}
		left := c.serverLeaves(b)
		if _, err := c.cw.Write(b); err != nil {
			return nil, err
		}
		if left {
			// The client must see the end before it uses the connection again,
			// so this does not wait until the call is on record.
			_ = c.cw.Flush()
			c.close()
			return nil, io.EOF
		}
		if c.sr.Buffered() == 0 && !c.hold {
			return b, c.cw.Flush()
		}
		return b, nil
	}
	done := func() (myResult, error) {
		if into != nil || c.hold {
			return r, nil
		}
		return r, c.cw.Flush()
	}
	deprecated := c.caps&capDeprecateEOF != 0
	endStatus := func(p []byte) uint16 {
		if deprecated {
			return parseMyOK(p).status
		}
		if len(p) >= 5 {
			return binary.LittleEndian.Uint16(p[3:])
		}
		return 0
	}
	for {
		b, err := next()
		if err != nil {
			return r, err
		}
		p := b[4:]
		if len(p) == 0 {
			return done()
		}
		switch p[0] {
		case 0x00:
			ok := parseMyOK(p)
			r.affected += ok.affected
			r.status = ok.status
			r.oks++
			if ok.status&statusMoreResults != 0 {
				continue
			}
			return done()
		case 0xff:
			r.err = parseMyError(p)
			return done()
		case 0xfb: // LOAD DATA LOCAL: the client sends the file
			if into != nil {
				return r, errBadMessage
			}
			if err := c.cw.Flush(); err != nil {
				return r, err
			}
			if err := c.sendFile(); err != nil {
				return r, err
			}
			continue
		}
		n, _, ok := lenencInt(p)
		if !ok || n > 1<<16 {
			return r, errBadMessage
		}
		var cols []myColumn
		for i := uint64(0); i < n; i++ {
			if b, err = next(); err != nil {
				return r, err
			}
			if into != nil {
				cols = append(cols, parseMyColumn(b[4:]))
			}
		}
		if !deprecated {
			if b, err = next(); err != nil {
				return r, err
			}
			if r.status = endStatus(b[4:]); r.status&statusCursorExists != 0 {
				return done()
			}
		}
		if into != nil {
			into.cols, into.rows = cols, nil
		}
		continued := false // this chunk belongs to the row before it
		more := false
		for {
			if b, err = next(); err != nil {
				return r, err
			}
			p := b[4:]
			was := continued
			continued = len(p) == myMaxChunk
			if was {
				continue
			}
			if len(p) > 0 && p[0] == 0xfe && (len(p) < 9 || deprecated && !continued) {
				r.status = endStatus(p)
				more = r.status&statusMoreResults != 0
				break
			}
			if len(p) > 0 && p[0] == 0xff && !continued {
				r.err = parseMyError(p)
				break
			}
			r.sent++
			if into == nil || len(into.rows) >= 1000 {
				continue
			}
			if binaryRows {
				into.rows = append(into.rows, myBinaryRow(p, cols))
			} else {
				into.rows = append(into.rows, myTextRow(p, len(cols)))
			}
		}
		if !more {
			return done()
		}
	}
}

// sendFile passes the file of LOAD DATA LOCAL on; an empty message ends it.
func (c *myConn) sendFile() error {
	w := bufio.NewWriterSize(c.server, 64<<10)
	for {
		p, err := readMyPacket(c.cr, myMaxCommand)
		if err != nil {
			return err
		}
		if _, err := w.Write(p.raw); err != nil {
			return err
		}
		if len(p.data) == 0 {
			return w.Flush()
		}
	}
}

// serverLeaves tells whether the server ended the connection together with
// this answer. It may do so after a message larger than it takes.
func (c *myConn) serverLeaves(b []byte) bool {
	if len(b) < 7 || b[4] != 0xff || binary.LittleEndian.Uint16(b[5:]) != myCodeTooLarge || c.sr.Buffered() > 0 {
		return false
	}
	_ = c.server.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, err := c.sr.Peek(1)
	_ = c.server.SetReadDeadline(time.Time{})
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

// send runs a command as it came from the client and relays the answer.
func (c *myConn) send(raw []byte) (myResult, error) {
	if _, err := c.server.Write(raw); err != nil {
		// The server may have said why before it left, for example that the
		// message is too large for it.
		_ = c.server.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		r, _ := c.answer(nil, false)
		_ = c.cw.Flush()
		return r, err
	}
	r, err := c.answer(nil, false)
	if err == nil {
		c.note(r)
	}
	return r, err
}

// note keeps the transaction state in step with the server's answer.
func (c *myConn) note(r myResult) {
	if r.err != nil {
		if r.err.Code == 1213 { // a deadlock rolled everything back
			c.inTxn.Store(false)
			c.tagged = false
		}
		return
	}
	c.lx.noBackslash = r.status&statusNoBackslash != 0
	c.inTxn.Store(r.status&statusInTrans != 0)
	if r.status&statusInTrans == 0 {
		c.tagged = false
	}
}

// own runs a query of the proxy's own.
func (c *myConn) own(q string) (*myReader, myResult, error) {
	if _, err := c.server.Write(myPacketBytes(0, append([]byte{comQuery}, q...))); err != nil {
		return nil, myResult{}, err
	}
	var rd myReader
	r, err := c.answer(&rd, false)
	if err == nil {
		c.note(r)
	}
	return &rd, r, err
}

// readSettings asks how the server reads query text on this connection.
func (c *myConn) readSettings() error {
	rd, r, err := c.own("SELECT @@session.sql_mode, @@session.character_set_client, DATABASE(), @@lower_case_table_names")
	if err != nil {
		return err
	}
	if r.err != nil || len(rd.rows) != 1 || len(rd.rows[0]) != 4 {
		return nil // for example an expired password; every statement fails then
	}
	mode := "," + strings.ToUpper(rd.rows[0][0]) + ","
	c.lx.ansiQuotes = strings.Contains(mode, ",ANSI_QUOTES,")
	c.lx.noBackslash = strings.Contains(mode, ",NO_BACKSLASH_ESCAPES,")
	c.lx.charset = rd.rows[0][1]
	c.lx.foldNames = rd.rows[0][3] != "0"
	if d := rd.rows[0][2]; d != "NULL" {
		c.dbName = d
	}
	return nil
}

// ---------------------------------------------------------------------------
// Commands

func (c *myConn) run(ctx context.Context) {
	for {
		if c.cr.Buffered() == 0 {
			c.mu.Lock()
			c.watchServer()
			c.mu.Unlock()
		}
		p, err := readMyPacket(c.cr, myMaxCommand)
		if err != nil {
			return
		}
		if c.hard.Load() {
			return
		}
		c.mu.Lock()
		c.endWatch()
		err = c.command(ctx, p)
		c.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// watchServer notices, while no request is outstanding, that the server ended
// the connection (idle too long, restarted, a message it could not take), and
// ends the client's too. Without it a client's pool would keep a connection
// that looks fine and fails with the next request. c.mu is held.
func (c *myConn) watchServer() {
	if c.watch != nil {
		return
	}
	done := make(chan struct{})
	c.watch = done
	go func() {
		defer close(done)
		_, err := c.sr.Peek(1)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return // endWatch: a request comes
		}
		// Newer servers say why before they leave.
		if err == nil && c.mu.TryLock() {
			_ = c.server.SetReadDeadline(time.Now().Add(5 * time.Second))
			_ = c.client.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if p, err := readMyPacket(c.sr, 1<<16); err == nil {
				_, _ = c.cw.Write(p.raw)
				_ = c.cw.Flush()
			}
			c.mu.Unlock()
		}
		c.close()
	}()
}

// endWatch gives the server's side back to whoever holds c.mu.
func (c *myConn) endWatch() {
	if c.watch == nil {
		return
	}
	_ = c.server.SetReadDeadline(time.Unix(1, 0))
	<-c.watch
	_ = c.server.SetReadDeadline(time.Time{})
	c.watch = nil
}

func (c *myConn) command(ctx context.Context, p myPacket) error {
	if len(p.data) == 0 {
		return errBadMessage
	}
	p = withoutMyHelper(p)
	arg := p.data[1:]
	switch p.data[0] {
	case comQuit:
		_, _ = c.server.Write(p.raw)
		return io.EOF
	case comQuery:
		ss, n := mySplit(string(arg), c.lx)
		return c.query(ctx, p, ss, n, nil)
	case comInitDB:
		r, err := c.send(p.raw)
		if err == nil && r.err == nil {
			c.dbName = string(arg)
		}
		return err
	case comCreateDB, comDropDB:
		op := "create"
		if p.data[0] == comDropDB {
			op = "drop"
		}
		tag := strings.ToUpper(op) + " DATABASE"
		return c.query(ctx, p, []Statement{{Op: op, Class: ClassSchema, Tag: tag, Text: tag + " `" + string(arg) + "`"}}, 1, nil)
	case comProcessKill:
		return c.query(ctx, p, []Statement{{Op: "kill", Class: ClassWrite, Text: "KILL a connection"}}, 1, nil)
	case comStmtPrepare:
		return c.prepare(p)
	case comStmtExecute:
		return c.execute(ctx, p)
	case comStmtLongData:
		if len(arg) >= 6 {
			if s := c.stmts[binary.LittleEndian.Uint32(arg)]; s != nil {
				n := int(binary.LittleEndian.Uint16(arg[4:]))
				if s.long[n] == nil {
					s.long[n] = sha256.New()
				}
				s.long[n].Write(arg[6:])
			}
		}
		_, err := c.server.Write(p.raw)
		return err // no answer
	case comStmtClose:
		if len(arg) >= 4 {
			id := binary.LittleEndian.Uint32(arg)
			if s := c.stmts[id]; s != nil && s.explain != 0 {
				if err := c.closeStmt(s.explain); err != nil {
					return err
				}
			}
			delete(c.stmts, id)
		}
		_, err := c.server.Write(p.raw)
		return err // no answer
	case comStmtReset:
		if len(arg) >= 4 {
			if s := c.stmts[binary.LittleEndian.Uint32(arg)]; s != nil {
				s.long = map[int]hash.Hash{}
			}
		}
		_, err := c.send(p.raw)
		return err
	case comStmtFetch, comFieldList:
		return c.relayRows(p)
	case comStatistics, comSetOption:
		return c.relayOne(p)
	case comPing, comProcessInfo:
		_, err := c.send(p.raw)
		return err
	case comResetConn:
		if _, err := c.send(p.raw); err != nil {
			return err
		}
		return c.fresh()
	case comChangeUser:
		return c.changeUser(p)
	}
	c.sendError(p.seq, myCodeRefused, "42000", "The Kestiro database proxy does not pass this kind of request on.")
	return nil
}

// relayOne relays a command whose answer is one message.
func (c *myConn) relayOne(p myPacket) error {
	if _, err := c.server.Write(p.raw); err != nil {
		return err
	}
	b, err := c.readChunk()
	if err != nil {
		return err
	}
	if _, err := c.cw.Write(b); err != nil {
		return err
	}
	return c.cw.Flush()
}

// relayRows relays a command answered by rows (or columns) up to an end
// marker.
func (c *myConn) relayRows(p myPacket) error {
	if _, err := c.server.Write(p.raw); err != nil {
		return err
	}
	continued := false
	for {
		b, err := c.readChunk()
		if err != nil {
			return err
		}
		if _, err := c.cw.Write(b); err != nil {
			return err
		}
		m := b[4:]
		was := continued
		continued = len(m) == myMaxChunk
		if !was && !continued && len(m) > 0 && (m[0] == 0xff || m[0] == 0xfe && (len(m) < 9 || c.caps&capDeprecateEOF != 0)) {
			return c.cw.Flush()
		}
	}
}

// fresh forgets what the server forgot when a session starts over.
func (c *myConn) fresh() error {
	c.tagged = false
	c.stmts = map[uint32]*myStmt{}
	c.names = map[string][]Statement{}
	return c.readSettings()
}

func (c *myConn) changeUser(p myPacket) error {
	user, rest, ok := cstring(p.data[1:])
	if !ok || len(rest) < 1 || len(rest) < 1+int(rest[0]) {
		return errBadMessage
	}
	db, rest, _ := cstring(rest[1+int(rest[0]):])
	if len(rest) > 2 && c.caps&capPluginAuth != 0 {
		c.plugin, _, _ = cstring(rest[2:])
	}
	if _, err := c.server.Write(p.raw); err != nil {
		return err
	}
	ok, err := c.authenticate(p.seq)
	if err != nil {
		return err
	}
	if !ok {
		return io.EOF // the server closes the connection too
	}
	c.user, c.dbName = user, db
	return c.fresh()
}

// ---------------------------------------------------------------------------
// Statements

// resolve puts the text behind EXECUTE name in its place, so it is judged
// as what it runs. A statement built at run time cannot be read. prepared
// holds what the request itself prepares; the names in it are forgotten
// until it ran.
func (c *myConn) resolve(ss []Statement) (out []Statement, prepared map[string][]Statement) {
	prepared = map[string][]Statement{}
	for _, s := range ss {
		switch {
		case s.Prepares:
			delete(c.names, s.Name)
			prepared[s.Name] = nil
			if s.Known {
				prepared[s.Name], _ = mySplit(s.Inner, c.lx)
			}
			out = append(out, s)
		case s.Op == "execute":
			inner, ok := prepared[s.Name]
			if !ok {
				inner = c.names[s.Name]
			}
			if len(inner) == 0 {
				s.Op = "dynamic"
				out = append(out, s)
				continue
			}
			for _, x := range inner {
				x.Rereads = true
				out = append(out, x)
			}
		default:
			out = append(out, s)
		}
	}
	return out, prepared
}

// hiddenText reports whether a query string changes how text is read and
// then goes on with text that depends on it.
func hiddenText(q string, ss []Statement) bool {
	for i, s := range ss {
		if s.Rereads && s.Op == "set" && i+1 < len(ss) && s.End < len(q) &&
			strings.IndexFunc(q[s.End:], func(r rune) bool { return r == '"' || r == '\\' || r >= 0x80 }) >= 0 {
			return true
		}
	}
	return false
}

func (c *myConn) query(ctx context.Context, p myPacket, ss []Statement, count int, exec *myExecute) error {
	if len(ss) == 0 {
		_, err := c.send(p.raw)
		return err
	}
	if p.data[0] == comQuery && hiddenText(string(p.data[1:]), ss) {
		c.sendError(p.seq, myCodeRefused, "42000", "This changes how the server reads text and then sends more text in the same request. Send the SET statement on its own first.")
		return nil
	}
	ss, prepared := c.resolve(ss)
	var changes []SchemaChange
	saved := false
	undo := ""
	for _, s := range ss {
		if s.SetsKestiro {
			c.p.logf("database proxy: refused a statement from %s that changes Kestiro's session settings", c.id.Agent)
			c.sendError(p.seq, myCodeRefused, "42000", "Variables and tables named kestiro_* belong to Kestiro: they record which agent session made each change. This statement was refused.")
			return nil
		}
		if s.Class != ClassSchema || s.Temporary || s.Op == "admin" {
			continue
		}
		x := SchemaChange{Database: c.dbName, Tag: s.Tag, Statement: s.shown()}
		switch {
		case s.Saveable():
			saved = true
			x.Tables, x.Rows, x.Renames, x.Columns = s.Tables, s.Rows, s.Renames, s.Columns
			undo = undoNever
			if c.p.o.Recovery != nil {
				undo = c.p.o.Recovery.Undo(ctx, x)
			}
		case s.Tag == "DROP DATABASE":
			undo = "Recovery cannot undo this statement. The change history of the database is deleted with it."
			continue // there is no history left to keep it in
		case undo == "" && (s.Op == "drop" || s.Op == "alter"):
			undo = "Recovery cannot undo this statement."
		}
		changes = append(changes, x)
	}
	if saved && count > 1 {
		c.sendError(p.seq, myCodeRefused, "42000", "Send a statement that changes the structure of tables on its own, so Kestiro can save the tables first and undo it later.")
		return nil
	}
	est, err := c.estimate(ss, exec)
	if err != nil {
		return err
	}
	var vals []any
	if exec != nil {
		vals = exec.values
	}
	req := c.p.request(c.id, c.dbName, c.user, ss, est, vals, undo)
	if req.SessionID == "" && c.inTxn.Load() {
		req.SessionID = c.sid // one transaction belongs to one session
	}
	return c.decide(ctx, req, p.seq, func() (outcome, error) {
		o, err := c.withCode(ctx, ss, func() (outcome, error) { return c.perform(ctx, p, ss, changes) })
		o.estimated(est)
		if err == nil && o.Error == "" {
			for name, inner := range prepared {
				c.names[name] = inner
			}
		}
		return o, err
	})
}

// perform runs an allowed request.
func (c *myConn) perform(ctx context.Context, p myPacket, ss []Statement, changes []SchemaChange) (outcome, error) {
	var o outcome
	writes, rereads := false, false
	for _, s := range ss {
		writes = writes || s.Writes()
		rereads = rereads || s.Rereads
	}
	var done []func(error) error
	finish := func(failed error) {
		for _, d := range done {
			if err := d(failed); err != nil {
				c.p.logf("database proxy: finish recording a schema change: %v", redact.String(err.Error()))
			}
		}
	}
	if c.p.o.Recovery == nil {
		changes = nil
	}
	for i := range changes {
		x := &changes[i]
		save := len(x.Tables) > 0
		if save && c.inTxn.Load() {
			// The server commits the open transaction before a schema change
			// anyway; committed now, the saved copy holds everything in it.
			_, r, err := c.own("COMMIT")
			if err != nil {
				return o, err
			}
			if r.err != nil {
				o.Error = redact.String(r.err.Text)
				c.sendError(p.seq, r.err.Code, r.err.State, r.err.Text)
				return o, nil
			}
		}
		x.SessionID, x.ApprovalID = c.sid, c.approv
		d, err := c.p.o.Recovery.Before(ctx, *x)
		switch {
		case err == nil:
			done = append(done, d)
		case save:
			finish(err)
			o.Error = redact.String(err.Error())
			c.sendError(p.seq, myCodeInternal, "HY000", "Kestiro could not save the data first, so this statement did not run: "+o.Error)
			return o, nil
		default: // nothing is lost by it; only the record is missing
			c.p.logf("database proxy: record a schema change: %v", redact.String(err.Error()))
		}
	}
	if writes && !c.tagged {
		known := c.txn != "" && c.inTxn.Load()
		txn, err := c.txn, error(nil)
		if !known {
			txn, err = newTxn()
		}
		if err != nil {
			finish(err)
			return o, err
		}
		_, r, err := c.own("SET @kestiro_session_id = " + quoteLiteral(c.sid) + ", @kestiro_actor = 'agent', @kestiro_txn = " + txn)
		if err == nil && r.err != nil {
			c.p.logf("database proxy: mark a change: %v", redact.String(r.err.Error()))
			finish(r.err)
			c.sendError(p.seq, myCodeInternal, "HY000", "Kestiro could not tag this change with the agent session, so it did not run.")
			return outcome{Error: redact.String(r.err.Error())}, nil
		}
		if err != nil {
			finish(err)
			return o, err
		}
		c.tagged, c.txn = true, txn
		o.TxID = txn
		if c.p.o.OnTxn != nil && !known {
			c.p.o.OnTxn(TxnLink{Database: c.p.o.Name + "/" + c.dbName, Server: c.p.o.Upstream, TxID: txn, SessionID: c.sid, Agent: c.id.Agent,
				Team: c.id.Team, DBUser: c.user, StartedAt: time.Now()})
		}
	}
	c.hold = len(done) > 0 // other connections must not run before recording follows
	c.performed = true
	r, err := c.send(p.raw)
	c.hold = false
	o.Tagged = writes
	if r.oks > 0 {
		o.Tags = []string{strconv.FormatUint(r.affected, 10) + " rows changed"}
	}
	switch {
	case err != nil:
		finish(err)
		return o, err
	case r.err != nil:
		o.Error, o.Code = redact.String(r.err.Text), r.err.State
		finish(r.err)
	default:
		finish(nil)
	}
	if err := c.cw.Flush(); err != nil {
		return o, err
	}
	for _, s := range ss {
		if s.Op == "use" && r.err == nil && len(s.Tables) == 1 {
			c.dbName = s.Tables[0]
		}
		if s.Ends || s.Begins {
			c.tagged, c.txn = false, "" // COMMIT AND CHAIN goes on with a new transaction
		}
	}
	if rereads {
		return o, c.readSettings()
	}
	return o, nil
}

// newTxn makes the number that groups the changes of one transaction.
func newTxn() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return strconv.FormatUint(binary.LittleEndian.Uint64(b[:])>>12|1, 10), nil
}

func (c *myConn) decide(ctx context.Context, req gateway.CallRequest, seq byte, run func() (outcome, error)) error {
	ran := false
	var runErr error
	res, err := c.p.o.Backend.Call(ctx, req, func(_ context.Context, call *engine.Call) ([]byte, error) {
		ran = true
		c.approv = ""
		if call != nil {
			if call.SessionID != "" && call.SessionID != c.sid {
				c.sid, c.tagged = call.SessionID, false
			}
			c.approv = call.ApprovalID
		}
		out, err := run()
		runErr = err
		if err != nil {
			return nil, err
		}
		return out.json(), nil
	})
	if ran {
		return runErr
	}
	if _, stopped := c.p.o.Backend.Stopped(c.id); stopped && c.inTxn.Load() {
		if _, _, rerr := c.own("ROLLBACK"); rerr != nil {
			return rerr
		}
	}
	if err != nil {
		c.p.logf("database proxy: check a statement: %v", redact.String(err.Error()))
		c.sendError(seq, myCodeInternal, "HY000", checkFailed)
		return nil
	}
	why, text := c.p.refusalText(req, res)
	code, state := uint16(myCodeRefused), "42000"
	switch why {
	case refusedPending:
		code, state = myCodePending, "45000"
	case refusedStopped:
		code, state = myCodeStopped, "70100"
	case refusedInternal:
		code, state = myCodeInternal, "HY000"
	}
	c.sendError(seq, code, state, text)
	return nil
}

// ---------------------------------------------------------------------------
// Prepared statements

type myPrepared struct {
	id     uint32
	params int
	err    uint16 // the server's error, when it refused it
}

// ownPrepare prepares a statement of the proxy's own.
func (c *myConn) ownPrepare(q string) (*myPrepared, error) {
	if _, err := c.server.Write(myPacketBytes(0, append([]byte{comStmtPrepare}, q...))); err != nil {
		return nil, err
	}
	return c.readPrepared(false)
}

// readPrepared reads the answer to COM_STMT_PREPARE. id is 0 when the server
// refused it.
func (c *myConn) readPrepared(relay bool) (*myPrepared, error) {
	next := func() ([]byte, error) {
		b, err := c.readChunk()
		if err != nil {
			return nil, err
		}
		if relay {
			if _, err := c.cw.Write(b); err != nil {
				return nil, err
			}
		}
		return b[4:], nil
	}
	m, err := next()
	if err != nil {
		return nil, err
	}
	if len(m) < 12 || m[0] != 0 {
		s := &myPrepared{}
		if len(m) >= 3 && m[0] == 0xff {
			s.err = binary.LittleEndian.Uint16(m[1:])
		}
		return s, nil
	}
	s := &myPrepared{id: binary.LittleEndian.Uint32(m[1:]), params: int(binary.LittleEndian.Uint16(m[7:]))}
	cols := int(binary.LittleEndian.Uint16(m[5:]))
	for _, n := range []int{s.params, cols} {
		if n == 0 {
			continue
		}
		if c.caps&capDeprecateEOF == 0 {
			n++
		}
		for ; n > 0; n-- {
			if _, err := next(); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (c *myConn) prepare(p myPacket) error {
	if _, err := c.server.Write(p.raw); err != nil {
		return err
	}
	s, err := c.readPrepared(true)
	if err != nil {
		return err
	}
	if s.id != 0 {
		ss, n := mySplit(string(p.data[1:]), c.lx)
		c.stmts[s.id] = &myStmt{ss: ss, count: n, params: s.params, long: map[int]hash.Hash{}}
	}
	return c.cw.Flush()
}

func (c *myConn) execute(ctx context.Context, p myPacket) error {
	if len(p.data) < 5 {
		return errBadMessage
	}
	st := c.stmts[binary.LittleEndian.Uint32(p.data[1:])]
	if st == nil || len(st.ss) == 0 {
		c.sendError(p.seq, 1243, "HY000", "Unknown prepared statement handler")
		return nil
	}
	e, ok := parseMyExecute(p.data, st.params, st.types, st.long)
	if ok {
		st.types = e.types
	}
	c.performed = false
	err := c.query(ctx, p, st.ss, st.count, &e)
	if c.performed { // otherwise the server still has the values
		st.long = map[int]hash.Hash{}
	}
	return err
}

func (c *myConn) closeStmt(id uint32) error {
	_, err := c.server.Write(myPacketBytes(0, binary.LittleEndian.AppendUint32([]byte{comStmtClose}, id)))
	return err
}

// myExplain asks for the plan as a table, whatever explain_format is set to:
// MySQL 9 shows a tree without rows by default.
const myExplain = "EXPLAIN FORMAT=TRADITIONAL "

// estimate asks the planner how many rows an UPDATE or DELETE touches: -1
// when there is nothing to ask, rowsUnknown when the planner cannot tell.
// The question goes through a prepared statement, which holds exactly one
// statement whatever its text is.
func (c *myConn) estimate(ss []Statement, exec *myExecute) (int64, error) {
	if c.p.o.NoEstimate {
		return -1, nil
	}
	best, shifted := int64(-1), false
	for _, s := range ss {
		if s.counts() && !s.Prepares { // EXECUTE is judged by what it runs
			n := rowsUnknown
			if !shifted && s.Text != "" {
				var err error
				if n, err = c.explain(s, exec, len(ss) == 1); err != nil {
					return best, err
				}
			}
			best = max(best, n)
		}
		shifted = shifted || s.shifts()
	}
	return best, nil
}

// explain asks about one statement. alone says that it is all the client
// sent: when the server says that it cannot run at all, the client gets that
// answer from the server.
func (c *myConn) explain(s Statement, exec *myExecute, alone bool) (int64, error) {
	refused := func(code uint16) (int64, error) {
		if alone && myCannotRun[code] {
			return -1, nil
		}
		return rowsUnknown, nil
	}
	var id uint32
	var body []byte
	if exec != nil {
		st := c.stmts[exec.id]
		if st == nil || len(st.long) > 0 || len(exec.values) != st.params {
			return rowsUnknown, nil
		}
		if !st.tried {
			own, err := c.ownPrepare(myExplain + s.Text)
			if err != nil {
				return -1, err
			}
			st.tried, st.refused = true, own.err
			if own.id != 0 && own.params == st.params {
				st.explain = own.id
			}
		}
		if id = st.explain; id == 0 {
			return refused(st.refused)
		}
		body = exec.rebind(id, st.params)
	} else {
		own, err := c.ownPrepare(myExplain + s.Text)
		if err != nil {
			return -1, err
		}
		if own.id == 0 {
			return refused(own.err)
		}
		id = own.id
		if own.params != 0 {
			return rowsUnknown, c.closeStmt(id)
		}
		body = myExecute{}.rebind(id, 0)
	}
	if _, err := c.server.Write(myPacketBytes(0, body)); err != nil {
		return -1, err
	}
	var rd myReader
	r, err := c.answer(&rd, true)
	if err != nil {
		return -1, err
	}
	if exec == nil {
		if err := c.closeStmt(id); err != nil {
			return -1, err
		}
	}
	if r.err != nil {
		return refused(r.err.Code)
	}
	return planned(rd), nil
}

// myCannotRun are the errors that mean the statement itself fails too: no
// database chosen, an unknown database, table, column or function, a table
// named twice, wrong text.
var myCannotRun = map[uint16]bool{1046: true, 1049: true, 1051: true, 1054: true, 1064: true, 1065: true, 1066: true, 1109: true, 1146: true, 1305: true}

// planned reads the row estimate from EXPLAIN. The steps of one query are
// joined, so their rows multiply; the largest query of the statement counts.
func planned(rd myReader) int64 {
	at := map[string]int{}
	for i, c := range rd.cols {
		at[strings.ToLower(c.name)] = i
	}
	rows, ok := at["rows"]
	if !ok || len(rd.rows) == 0 {
		return rowsUnknown
	}
	number := func(r []string, name string) (float64, bool) {
		i, ok := at[name]
		if !ok || i >= len(r) {
			return 0, false
		}
		n, err := strconv.ParseFloat(r[i], 64)
		return n, err == nil
	}
	queries := map[float64]float64{}
	for _, r := range rd.rows {
		if rows >= len(r) {
			return rowsUnknown
		}
		n, ok := number(r, "rows")
		if !ok {
			// "Impossible WHERE" and the like: nothing is touched. Deleting
			// every row can come without a number.
			if i, ok := at["extra"]; ok && i < len(r) && strings.Contains(strings.ToLower(r[i]), "deleting all rows") {
				return rowsUnknown
			}
			continue
		}
		if f, ok := number(r, "filtered"); ok && f > 0 {
			n = n * f / 100
		}
		id, _ := number(r, "id")
		if before, ok := queries[id]; ok {
			n = max(n, 1) * max(before, 1)
		}
		queries[id] = n
	}
	best := 0.0
	for _, n := range queries {
		best = max(best, n)
	}
	if best >= math.MaxInt64/2 {
		return rowsUnknown
	}
	return int64(best + 0.999)
}

// ---------------------------------------------------------------------------
// Stop agents

func (c *myConn) watchStops() {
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
			if !c.inTxn.Load() {
				continue
			}
			if _, stopped := c.p.o.Backend.Stopped(c.id); !stopped || !c.mu.TryLock() {
				continue
			}
			if c.inTxn.Load() {
				c.endWatch()
				if _, _, err := c.own("ROLLBACK"); err == nil {
					c.p.logf("database proxy: rolled back an open transaction of stopped agent %s", c.id.Agent)
				}
				c.watchServer()
			}
			c.mu.Unlock()
		}
	}
}

// hardStop ends the connection. The server rolls back what was open; a
// statement that is still running is ended too when Recovery knows the
// server (the proxy itself has no password to connect with).
func (c *myConn) hardStop(msg string) {
	c.hard.Store(true)
	if msg == "" {
		msg = "This agent was stopped."
	}
	idle := c.mu.TryLock()
	if idle {
		c.sendError(255, myCodeStopped, "70100", msg)
		c.mu.Unlock()
	}
	c.p.logf("database proxy: closed a connection of stopped agent %s", c.id.Agent)
	c.close()
	if !idle && c.p.o.Recovery != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.p.o.Recovery.Stop(ctx, c.dbName, c.threadID); err != nil {
			c.p.logf("database proxy: end a running statement of stopped agent %s: %v", c.id.Agent, redact.String(err.Error()))
		}
	}
}
