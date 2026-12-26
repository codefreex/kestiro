// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// PostgreSQL frontend/backend protocol 3.0 framing.

const (
	maxMessage      = 1 << 30 // the server's own limit
	maxStartup      = 10000
	codeSSLRequest  = 80877103
	codeGSSENC      = 80877104
	codeCancel      = 80877102
	protocolV3      = 196608
	protocolV3Minor = 0xFFFF
)

// message is one typed protocol message.
type message struct {
	typ     byte
	payload []byte
}

func (m message) bytes() []byte {
	b := make([]byte, 5+len(m.payload))
	b[0] = m.typ
	binary.BigEndian.PutUint32(b[1:5], uint32(4+len(m.payload)))
	copy(b[5:], m.payload)
	return b
}

func readMessage(r io.Reader) (message, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return message{}, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n < 4 || n > maxMessage {
		return message{}, fmt.Errorf("protocol message of %d bytes", n)
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return message{}, err
	}
	return message{typ: hdr[0], payload: payload}, nil
}

// readStartup reads an untyped startup-phase message (length + body).
func readStartup(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 8 || n > maxStartup {
		return nil, fmt.Errorf("startup message of %d bytes", n)
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func startupBytes(body []byte) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(4+len(body)))
	copy(b[4:], body)
	return b
}

// parseStartupParams reads the key/value pairs after the protocol number.
func parseStartupParams(body []byte) map[string]string {
	out := map[string]string{}
	rest := body[4:]
	for len(rest) > 1 {
		k, r1, ok := cstring(rest)
		if !ok || k == "" {
			break
		}
		v, r2, ok := cstring(r1)
		if !ok {
			break
		}
		out[k] = v
		rest = r2
	}
	return out
}

func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// Builders for messages the proxy sends itself.

func queryMsg(sql string) message {
	return message{typ: 'Q', payload: append([]byte(sql), 0)}
}

func parseMsg(name, query string, oids []uint32) message {
	var b bytes.Buffer
	b.WriteString(name)
	b.WriteByte(0)
	b.WriteString(query)
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(oids)))
	for _, o := range oids {
		_ = binary.Write(&b, binary.BigEndian, o)
	}
	return message{typ: 'P', payload: b.Bytes()}
}

func bindMsg(portal, stmt string, formats []int16, params [][]byte) message {
	var b bytes.Buffer
	b.WriteString(portal)
	b.WriteByte(0)
	b.WriteString(stmt)
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(formats)))
	for _, f := range formats {
		_ = binary.Write(&b, binary.BigEndian, f)
	}
	_ = binary.Write(&b, binary.BigEndian, uint16(len(params)))
	for _, p := range params {
		if p == nil {
			_ = binary.Write(&b, binary.BigEndian, int32(-1))
			continue
		}
		_ = binary.Write(&b, binary.BigEndian, int32(len(p)))
		b.Write(p)
	}
	_ = binary.Write(&b, binary.BigEndian, uint16(1)) // one result format
	_ = binary.Write(&b, binary.BigEndian, int16(0))  // text
	return message{typ: 'B', payload: b.Bytes()}
}

func executeMsg(portal string) message {
	p := append([]byte(portal), 0, 0, 0, 0, 0)
	return message{typ: 'E', payload: p}
}

func closeMsg(kind byte, name string) message {
	return message{typ: 'C', payload: append(append([]byte{kind}, name...), 0)}
}

func syncMsg() message { return message{typ: 'S'} }

// errorMsg builds an ErrorResponse.
func errorMsg(severity, code, text string) message {
	var b bytes.Buffer
	for _, f := range []struct {
		k byte
		v string
	}{{'S', severity}, {'V', severity}, {'C', code}, {'M', text}} {
		b.WriteByte(f.k)
		b.WriteString(f.v)
		b.WriteByte(0)
	}
	b.WriteByte(0)
	return message{typ: 'E', payload: b.Bytes()}
}

// errorFields reads an ErrorResponse or NoticeResponse.
func errorFields(payload []byte) map[byte]string {
	out := map[byte]string{}
	for len(payload) > 1 {
		k := payload[0]
		v, rest, ok := cstring(payload[1:])
		if !ok {
			break
		}
		out[k] = v
		payload = rest
	}
	return out
}

// Parsers for client messages.

type parseInfo struct {
	name  string
	query string
	oids  []uint32
}

func readParse(p []byte) (parseInfo, error) {
	name, rest, ok := cstring(p)
	if !ok {
		return parseInfo{}, errBadMessage
	}
	q, rest, ok := cstring(rest)
	if !ok || len(rest) < 2 {
		return parseInfo{}, errBadMessage
	}
	n := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < 4*n {
		return parseInfo{}, errBadMessage
	}
	oids := make([]uint32, n)
	for i := range oids {
		oids[i] = binary.BigEndian.Uint32(rest[4*i:])
	}
	return parseInfo{name: name, query: q, oids: oids}, nil
}

type bindInfo struct {
	portal  string
	stmt    string
	formats []int16
	params  [][]byte
}

var errBadMessage = errors.New("malformed protocol message")

func readBind(p []byte) (bindInfo, error) {
	var b bindInfo
	var ok bool
	var rest []byte
	if b.portal, rest, ok = cstring(p); !ok {
		return b, errBadMessage
	}
	if b.stmt, rest, ok = cstring(rest); !ok {
		return b, errBadMessage
	}
	u16 := func() (int, bool) {
		if len(rest) < 2 {
			return 0, false
		}
		v := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		return v, true
	}
	nf, ok := u16()
	if !ok || len(rest) < 2*nf {
		return b, errBadMessage
	}
	for i := 0; i < nf; i++ {
		b.formats = append(b.formats, int16(binary.BigEndian.Uint16(rest[2*i:])))
	}
	rest = rest[2*nf:]
	np, ok := u16()
	if !ok {
		return b, errBadMessage
	}
	for i := 0; i < np; i++ {
		if len(rest) < 4 {
			return b, errBadMessage
		}
		n := int32(binary.BigEndian.Uint32(rest))
		rest = rest[4:]
		if n < 0 {
			b.params = append(b.params, nil)
			continue
		}
		if len(rest) < int(n) {
			return b, errBadMessage
		}
		b.params = append(b.params, append([]byte(nil), rest[:n]...))
		rest = rest[n:]
	}
	return b, nil
}

func readExecutePortal(p []byte) string {
	s, _, _ := cstring(p)
	return s
}

func readClose(p []byte) (byte, string) {
	if len(p) < 2 {
		return 0, ""
	}
	s, _, _ := cstring(p[1:])
	return p[0], s
}

// dataRowFirst returns the first column of a DataRow.
func dataRowFirst(p []byte) []byte {
	if len(p) < 6 {
		return nil
	}
	if binary.BigEndian.Uint16(p) == 0 {
		return nil
	}
	n := int32(binary.BigEndian.Uint32(p[2:]))
	if n < 0 || len(p) < 6+int(n) {
		return nil
	}
	return p[6 : 6+n]
}
