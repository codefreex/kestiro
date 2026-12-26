// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// signIn runs the proxy's sign-in between a server that offers SCRAM with
// and without channel binding, as PostgreSQL does on an encrypted
// connection, and a client that answers with method. It returns what the
// client was offered, what the server received and the client's last message.
func signIn(t *testing.T, clientTLS bool, method string) (offered []string, got []byte, last message) {
	t.Helper()
	cl, clProxy := net.Pipe()
	srv, srvProxy := net.Pipe()
	c := &conn{p: &Proxy{}, client: clProxy, cr: bufio.NewReader(clProxy), server: srvProxy, sr: bufio.NewReader(srvProxy), clientTLS: clientTLS}
	go func() {
		c.authenticate()
		clProxy.Close()
		srvProxy.Close()
	}()
	offer := append([]byte{0, 0, 0, 10}, "SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"...)
	reply := make(chan []byte, 1)
	go func() {
		_ = writeRaw(srv, message{typ: 'R', payload: offer}.bytes())
		m, err := readMessage(srv)
		if err != nil {
			reply <- nil
			return
		}
		reply <- m.payload
		_ = writeRaw(srv, message{typ: 'R', payload: []byte{0, 0, 0, 0}}.bytes())
		_ = writeRaw(srv, message{typ: 'Z', payload: []byte{'I'}}.bytes())
	}()
	r := bufio.NewReader(cl)
	m, err := readMessage(r)
	if err != nil || m.typ != 'R' || binary.BigEndian.Uint32(m.payload) != 10 {
		t.Fatalf("no sign-in offer: %+v %v", m, err)
	}
	if !bytes.HasSuffix(m.payload, []byte{0, 0}) {
		t.Fatalf("the offer does not end as the protocol asks: %q", m.payload)
	}
	offered = strings.Split(strings.TrimRight(string(m.payload[4:]), "\x00"), "\x00")
	if err := writeRaw(cl, message{typ: 'p', payload: append([]byte(method), 0, 0, 0, 0, 0)}.bytes()); err != nil {
		t.Fatal(err)
	}
	for {
		m, err := readMessage(r)
		if err != nil {
			break
		}
		last = m
	}
	return offered, <-reply, last
}

// TestREQ_GRD017_ScramOverAnEncryptedServerHop: psql, psycopg and every
// other libpq program end the connection when channel binding is offered
// without encryption, so the proxy must not pass that offer on.
func TestREQ_GRD017_ScramOverAnEncryptedServerHop(t *testing.T) {
	offered, got, last := signIn(t, false, "SCRAM-SHA-256")
	if len(offered) != 1 || offered[0] != "SCRAM-SHA-256" {
		t.Fatalf("a client without encryption was offered %q", offered)
	}
	if !bytes.HasPrefix(got, []byte("SCRAM-SHA-256\x00")) || last.typ != 'Z' {
		t.Fatalf("sign-in did not go through: server got %q, client got %q", got, last.typ)
	}
}

// With both hops encrypted the methods stay as the server sent them, and a
// client that insists on channel binding is told what to change instead of
// getting the server's "channel binding check failed".
func TestDBProxyExplainsChannelBinding(t *testing.T) {
	offered, got, last := signIn(t, true, "SCRAM-SHA-256-PLUS")
	if len(offered) != 2 {
		t.Fatalf("offered %q", offered)
	}
	if got != nil || last.typ != 'E' || !strings.Contains(errorFields(last.payload)['M'], "channel_binding=disable") {
		t.Fatalf("server got %q, client got %q %q", got, last.typ, last.payload)
	}
	if _, got, last = signIn(t, true, "SCRAM-SHA-256"); got == nil || last.typ != 'Z' {
		t.Fatalf("sign-in without channel binding: server got %q, client got %q", got, last.typ)
	}
}
