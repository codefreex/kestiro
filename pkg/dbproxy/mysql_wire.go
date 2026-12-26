// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the MySQL protocol prescribes OAEP with SHA-1
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"strconv"
	"strings"
)

// MySQL client/server protocol framing (MySQL and MariaDB).

const (
	myMaxChunk = 0xffffff
	// myMaxCommand is the largest command the proxy accepts, the server's
	// own upper limit for max_allowed_packet.
	myMaxCommand = 1 << 30
)

// Capability flags.
const (
	capConnectWithDB    = 1 << 3
	capCompress         = 1 << 5
	capProtocol41       = 1 << 9
	capSSL              = 1 << 11
	capSecureConnection = 1 << 15
	capPluginAuth       = 1 << 19
	capConnectAttrs     = 1 << 20
	capPluginAuthLenenc = 1 << 21
	capDeprecateEOF     = 1 << 24
	capOptionalMetadata = 1 << 25
	capZstd             = 1 << 26
	capQueryAttributes  = 1 << 27
	capMultiFactor      = 1 << 28
	// capHidden are offers of the server the proxy does not pass on: they
	// change the format of messages it has to read.
	capHidden = capCompress | capSSL | capOptionalMetadata | capZstd | capQueryAttributes | capMultiFactor
)

// Server status flags.
const (
	statusInTrans      = 0x0001
	statusMoreResults  = 0x0008
	statusCursorExists = 0x0040
	statusNoBackslash  = 0x0200
)

// Commands.
const (
	comQuit         = 0x01
	comInitDB       = 0x02
	comQuery        = 0x03
	comFieldList    = 0x04
	comCreateDB     = 0x05
	comDropDB       = 0x06
	comStatistics   = 0x09
	comProcessInfo  = 0x0a
	comProcessKill  = 0x0c
	comPing         = 0x0e
	comChangeUser   = 0x11
	comStmtPrepare  = 0x16
	comStmtExecute  = 0x17
	comStmtLongData = 0x18
	comStmtClose    = 0x19
	comStmtReset    = 0x1a
	comSetOption    = 0x1b
	comStmtFetch    = 0x1c
	comResetConn    = 0x1f
)

// myPacket is one message: the chunks as they arrived, and their payload.
type myPacket struct {
	raw  []byte
	data []byte
	seq  byte // sequence number of the last chunk
}

// readMyPacket reads a whole message, joining chunks.
func readMyPacket(r *bufio.Reader, limit int) (myPacket, error) {
	var p myPacket
	for {
		var h [4]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return p, err
		}
		n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
		if len(p.data)+n > limit {
			return p, fmt.Errorf("a message of more than %d bytes", limit)
		}
		at := len(p.raw)
		p.raw = append(p.raw, h[:]...)
		p.raw = append(p.raw, make([]byte, n)...)
		if _, err := io.ReadFull(r, p.raw[at+4:]); err != nil {
			return p, err
		}
		p.seq = h[3]
		if at == 0 {
			p.data = p.raw[4:]
		} else {
			p.data = append(p.data[:len(p.data):len(p.data)], p.raw[at+4:]...)
		}
		if n < myMaxChunk {
			return p, nil
		}
	}
}

// myPacketBytes frames data, starting with sequence number seq.
func myPacketBytes(seq byte, data []byte) []byte {
	var out []byte
	for {
		n := min(len(data), myMaxChunk)
		out = append(out, byte(n), byte(n>>8), byte(n>>16), seq)
		out = append(out, data[:n]...)
		data = data[n:]
		seq++
		if n < myMaxChunk {
			return out
		}
	}
}

func lenencInt(b []byte) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	n := 0
	switch b[0] {
	case 0xfc:
		n = 2
	case 0xfd:
		n = 3
	case 0xfe:
		n = 8
	case 0xfb, 0xff:
		return 0, nil, false
	default:
		return uint64(b[0]), b[1:], true
	}
	if len(b) < 1+n {
		return 0, nil, false
	}
	var v uint64
	for i := n; i > 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, b[1+n:], true
}

func lenencBytes(b []byte) ([]byte, []byte, bool) {
	n, rest, ok := lenencInt(b)
	if !ok || uint64(len(rest)) < n {
		return nil, nil, false
	}
	return rest[:n], rest[n:], true
}

func putLenenc(b []byte, n int) []byte {
	switch {
	case n < 251:
		return append(b, byte(n))
	case n < 1<<16:
		return append(b, 0xfc, byte(n), byte(n>>8))
	default:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
}

func putLenencStr(b []byte, s []byte) []byte { return append(putLenenc(b, len(s)), s...) }

// ---------------------------------------------------------------------------
// Greeting and sign-in

// myGreeting is the server's first message.
type myGreeting struct {
	payload  []byte
	capLow   int // offsets of the parts the proxy changes
	capHigh  int
	reserved int
	caps     uint32
	version  string
	threadID uint32
	nonce    []byte
	plugin   string
	status   uint16
}

func parseMyGreeting(p []byte) (myGreeting, error) {
	g := myGreeting{payload: append([]byte(nil), p...)}
	bad := errors.New("the database server does not speak the MySQL protocol the Kestiro proxy supports")
	if len(p) < 1 || p[0] != 10 {
		return g, bad
	}
	v, rest, ok := cstring(p[1:])
	if !ok || len(rest) < 4+8+1+2+1+2+2+1+10 {
		return g, bad
	}
	g.version = v
	at := len(p) - len(rest)
	g.threadID = binary.LittleEndian.Uint32(p[at:])
	g.nonce = append(g.nonce, p[at+4:at+12]...)
	g.capLow = at + 13
	g.status = binary.LittleEndian.Uint16(p[at+16:])
	g.capHigh = at + 18
	g.caps = uint32(binary.LittleEndian.Uint16(p[g.capLow:])) | uint32(binary.LittleEndian.Uint16(p[g.capHigh:]))<<16
	authLen := int(p[at+20])
	g.reserved = at + 21
	rest = p[at+31:]
	n := max(13, authLen-8)
	if len(rest) >= n {
		g.nonce = append(g.nonce, bytes.TrimRight(rest[:n], "\x00")...)
		rest = rest[n:]
	}
	if len(g.nonce) > 20 {
		g.nonce = g.nonce[:20]
	}
	if g.caps&capPluginAuth != 0 {
		g.plugin, _, ok = cstring(rest)
		if !ok {
			g.plugin = string(rest)
		}
	}
	if g.caps&capProtocol41 == 0 {
		return g, bad
	}
	return g, nil
}

// forClient is the greeting the client gets: without the offers the proxy
// cannot pass on, and with encryption to the proxy itself.
func (g myGreeting) forClient() []byte {
	out := append([]byte(nil), g.payload...)
	caps := g.caps&^capHidden | capSSL
	binary.LittleEndian.PutUint16(out[g.capLow:], uint16(caps))
	binary.LittleEndian.PutUint16(out[g.capHigh:], uint16(caps>>16))
	copy(out[g.reserved+6:g.reserved+10], []byte{0, 0, 0, 0}) // MariaDB's extended offers
	return out
}

// myLogin is the client's sign-in message.
type myLogin struct {
	caps    uint32
	packet  uint32
	charset byte
	user    string
	auth    []byte
	db      string
	plugin  string
	attrs   [][2][]byte
}

func parseMyLogin(p []byte) (myLogin, error) {
	var l myLogin
	if len(p) < 32 {
		return l, errBadMessage
	}
	l.caps = binary.LittleEndian.Uint32(p)
	l.packet = binary.LittleEndian.Uint32(p[4:])
	l.charset = p[8]
	if l.caps&capProtocol41 == 0 {
		return l, errors.New("this client uses a MySQL protocol version the Kestiro database proxy does not support")
	}
	user, rest, ok := cstring(p[32:])
	if !ok {
		return l, errBadMessage
	}
	l.user = user
	switch {
	case l.caps&capPluginAuthLenenc != 0:
		if l.auth, rest, ok = lenencBytes(rest); !ok {
			return l, errBadMessage
		}
	case l.caps&capSecureConnection != 0:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return l, errBadMessage
		}
		l.auth, rest = rest[1:1+int(rest[0])], rest[1+int(rest[0]):]
	default:
		var s string
		if s, rest, ok = cstring(rest); !ok {
			return l, errBadMessage
		}
		l.auth = []byte(s)
	}
	if l.caps&capConnectWithDB != 0 {
		if s, r, ok := cstring(rest); ok {
			l.db, rest = s, r
		} else {
			l.db, rest = string(rest), nil
		}
	}
	if l.caps&capPluginAuth != 0 {
		if s, r, ok := cstring(rest); ok {
			l.plugin, rest = s, r
		} else {
			l.plugin, rest = string(rest), nil
		}
	}
	if l.caps&capConnectAttrs != 0 && len(rest) > 0 {
		if all, _, ok := lenencBytes(rest); ok {
			l.attrs = parseMyAttrs(all)
		}
	}
	return l, nil
}

func parseMyAttrs(all []byte) [][2][]byte {
	var out [][2][]byte
	for len(all) > 0 {
		k, r, ok := lenencBytes(all)
		if !ok {
			break
		}
		v, r, ok := lenencBytes(r)
		if !ok {
			break
		}
		out = append(out, [2][]byte{k, v})
		all = r
	}
	return out
}

func (l *myLogin) bytes() []byte {
	b := binary.LittleEndian.AppendUint32(nil, l.caps)
	b = binary.LittleEndian.AppendUint32(b, l.packet)
	b = append(b, l.charset)
	b = append(b, make([]byte, 23)...)
	b = append(append(b, l.user...), 0)
	switch {
	case l.caps&capPluginAuthLenenc != 0:
		b = putLenencStr(b, l.auth)
	case l.caps&capSecureConnection != 0:
		b = append(append(b, byte(len(l.auth))), l.auth...)
	default:
		b = append(append(b, l.auth...), 0)
	}
	if l.caps&capConnectWithDB != 0 {
		b = append(append(b, l.db...), 0)
	}
	if l.caps&capPluginAuth != 0 {
		b = append(append(b, l.plugin...), 0)
	}
	if l.caps&capConnectAttrs != 0 {
		var all []byte
		for _, a := range l.attrs {
			all = putLenencStr(putLenencStr(all, a[0]), a[1])
		}
		b = putLenencStr(b, all)
	}
	return b
}

// sslRequest asks the server for encryption.
func (l *myLogin) sslRequest() []byte {
	b := binary.LittleEndian.AppendUint32(nil, l.caps)
	b = binary.LittleEndian.AppendUint32(b, l.packet)
	b = append(b, l.charset)
	return append(b, make([]byte, 23)...)
}

// xorNonce hides or uncovers a password for the RSA exchange.
func xorNonce(pw, nonce []byte) []byte {
	out := make([]byte, len(pw))
	for i := range pw {
		out[i] = pw[i] ^ nonce[i%len(nonce)]
	}
	return out
}

func myEncryptPassword(pw, nonce, pemKey []byte) ([]byte, error) {
	block, _ := pem.Decode(pemKey)
	if block == nil {
		return nil, errors.New("the server's public key cannot be read")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read the server's public key: %w", err)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the server's public key is not an RSA key")
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, xorNonce(pw, nonce), nil) // #nosec G401
}

// ---------------------------------------------------------------------------
// Answers

type myOK struct {
	affected uint64
	status   uint16
}

// parseMyOK reads an OK message (also the one that ends rows).
func parseMyOK(p []byte) myOK {
	var o myOK
	if len(p) < 1 {
		return o
	}
	n, rest, ok := lenencInt(p[1:])
	if !ok {
		return o
	}
	o.affected = n
	if _, rest, ok = lenencInt(rest); ok && len(rest) >= 2 {
		o.status = binary.LittleEndian.Uint16(rest)
	}
	return o
}

type myError struct {
	Code  uint16
	State string
	Text  string
}

func (e *myError) Error() string { return fmt.Sprintf("Error %d (%s): %s", e.Code, e.State, e.Text) }

func parseMyError(p []byte) *myError {
	e := &myError{State: "HY000"}
	if len(p) < 3 {
		return e
	}
	e.Code = binary.LittleEndian.Uint16(p[1:])
	p = p[3:]
	if len(p) >= 6 && p[0] == '#' {
		e.State, p = string(p[1:6]), p[6:]
	}
	e.Text = string(p)
	return e
}

func myErrorBytes(code uint16, state, text string) []byte {
	b := []byte{0xff, byte(code), byte(code >> 8), '#'}
	b = append(b, state...)
	// Client libraries keep at most 511 bytes.
	return append(b, clip(text, 500)...)
}

// ---------------------------------------------------------------------------
// Column values

// Column types.
const (
	typeTiny      = 0x01
	typeShort     = 0x02
	typeLong      = 0x03
	typeFloat     = 0x04
	typeDouble    = 0x05
	typeNull      = 0x06
	typeTimestamp = 0x07
	typeLongLong  = 0x08
	typeInt24     = 0x09
	typeDate      = 0x0a
	typeTime      = 0x0b
	typeDateTime  = 0x0c
	typeYear      = 0x0d
)

// myValue reads one binary value of type t. ok is false when the message
// ends early.
func myValue(t byte, unsigned bool, b []byte) (string, []byte, bool) {
	take := func(n int) ([]byte, bool) {
		if len(b) < n {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	num := func(n int) (string, []byte, bool) {
		v, ok := take(n)
		if !ok {
			return "", nil, false
		}
		var u uint64
		for i := n - 1; i >= 0; i-- {
			u = u<<8 | uint64(v[i])
		}
		if unsigned {
			return strconv.FormatUint(u, 10), b, true
		}
		shift := 64 - 8*n
		return strconv.FormatInt(int64(u<<shift)>>shift, 10), b, true
	}
	switch t {
	case typeNull:
		return "NULL", b, true
	case typeTiny:
		return num(1)
	case typeShort, typeYear:
		return num(2)
	case typeLong, typeInt24:
		return num(4)
	case typeLongLong:
		return num(8)
	case typeFloat:
		v, ok := take(4)
		if !ok {
			return "", nil, false
		}
		return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(v))), 'g', -1, 32), b, true
	case typeDouble:
		v, ok := take(8)
		if !ok {
			return "", nil, false
		}
		return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(v)), 'g', -1, 64), b, true
	case typeDate, typeDateTime, typeTimestamp:
		n, ok := take(1)
		if !ok {
			return "", nil, false
		}
		v, ok := take(int(n[0]))
		if !ok {
			return "", nil, false
		}
		s := "0000-00-00"
		if len(v) >= 4 {
			s = fmt.Sprintf("%04d-%02d-%02d", binary.LittleEndian.Uint16(v), v[2], v[3])
		}
		if len(v) >= 7 {
			s += fmt.Sprintf(" %02d:%02d:%02d", v[4], v[5], v[6])
		}
		if len(v) >= 11 {
			s += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(v[7:]))
		}
		return s, b, true
	case typeTime:
		n, ok := take(1)
		if !ok {
			return "", nil, false
		}
		v, ok := take(int(n[0]))
		if !ok {
			return "", nil, false
		}
		if len(v) < 8 {
			return "00:00:00", b, true
		}
		sign := ""
		if v[0] == 1 {
			sign = "-"
		}
		s := fmt.Sprintf("%s%02d:%02d:%02d", sign, uint32(v[5])+24*binary.LittleEndian.Uint32(v[1:]), v[6], v[7])
		if len(v) >= 12 {
			s += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(v[8:]))
		}
		return s, b, true
	}
	v, rest, ok := lenencBytes(b)
	if !ok {
		return "", nil, false
	}
	return string(v), rest, true
}

// myColumn is one column of a result.
type myColumn struct {
	name     string
	typ      byte
	unsigned bool
}

func parseMyColumn(p []byte) myColumn {
	var c myColumn
	var v []byte
	ok := true
	for i := 0; i < 6 && ok; i++ { // catalog, schema, table, org_table, name, org_name
		if v, p, ok = lenencBytes(p); ok && i == 4 {
			c.name = string(v)
		}
	}
	if ok && len(p) >= 11 {
		c.typ = p[7]
		c.unsigned = binary.LittleEndian.Uint16(p[8:])&0x20 != 0
	}
	return c
}

// myTextRow reads a row of a text result; NULL is "NULL".
func myTextRow(p []byte, n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n && len(p) > 0; i++ {
		if p[0] == 0xfb {
			out, p = append(out, "NULL"), p[1:]
			continue
		}
		v, rest, ok := lenencBytes(p)
		if !ok {
			break
		}
		out, p = append(out, string(v)), rest
	}
	return out
}

// myBinaryRow reads a row of a prepared statement's result.
func myBinaryRow(p []byte, cols []myColumn) []string {
	nulls := (len(cols) + 9) / 8
	if len(p) < 1+nulls {
		return nil
	}
	mask, rest := p[1:1+nulls], p[1+nulls:]
	out := make([]string, 0, len(cols))
	for i, c := range cols {
		if mask[(i+2)/8]&(1<<((i+2)%8)) != 0 {
			out = append(out, "NULL")
			continue
		}
		v, r, ok := myValue(c.typ, c.unsigned, rest)
		if !ok {
			return out
		}
		out, rest = append(out, v), r
	}
	return out
}

// myExecute is a decoded COM_STMT_EXECUTE.
type myExecute struct {
	id     uint32
	body   []byte // after the statement id, flags and iteration count
	types  []byte // two bytes per parameter
	values []any
}

// parseMyExecute reads the parameters of a prepared statement. types are
// the types sent with an earlier run, used when this one repeats them; long
// says which parameters were sent ahead in pieces.
func parseMyExecute(p []byte, params int, types []byte, long map[int]hash.Hash) (myExecute, bool) {
	var e myExecute
	if len(p) < 10 {
		return e, false
	}
	e.id = binary.LittleEndian.Uint32(p[1:])
	e.body = p[10:]
	if params == 0 {
		return e, true
	}
	nulls := (params + 7) / 8
	b := e.body
	if len(b) < nulls+1 {
		return e, false
	}
	mask := b[:nulls]
	bound := b[nulls]
	b = b[nulls+1:]
	if bound == 1 {
		if len(b) < 2*params {
			return e, false
		}
		types, b = b[:2*params], b[2*params:]
	}
	if len(types) < 2*params {
		return e, false
	}
	e.types = append([]byte(nil), types...)
	for i := 0; i < params; i++ {
		if h := long[i]; h != nil {
			e.values = append(e.values, fmt.Sprintf("(long value, fingerprint %x)", h.Sum(nil)[:16]))
			continue
		}
		if mask[i/8]&(1<<(i%8)) != 0 {
			e.values = append(e.values, nil)
			continue
		}
		v, rest, ok := myValue(types[2*i], types[2*i+1]&0x80 != 0, b)
		if !ok {
			return e, false
		}
		b = rest
		if strings.ContainsRune(v, 0) {
			v = binaryValue([]byte(v))
		}
		e.values = append(e.values, shortened(v, 512))
	}
	return e, true
}

// rebind builds the message that runs statement id with the same
// parameters.
func (e myExecute) rebind(id uint32, params int) []byte {
	b := []byte{comStmtExecute}
	b = binary.LittleEndian.AppendUint32(b, id)
	b = append(b, 0) // no cursor
	b = binary.LittleEndian.AppendUint32(b, 1)
	if params == 0 {
		return b
	}
	nulls := (params + 7) / 8
	b = append(b, e.body[:nulls]...)
	b = append(b, 1)
	b = append(b, e.types...)
	rest := e.body[nulls+1:]
	if e.body[nulls] == 1 {
		rest = rest[2*params:]
	}
	return append(b, rest...)
}
