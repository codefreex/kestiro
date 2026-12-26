// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"strings"
	"testing"
	"time"
)

// mailServer answers one mail after the other. rcpt and end are its answers
// to the recipient and to the end of the message; empty hangs up.
func mailServer(t *testing.T, rcpt, end string) *Email {
	t.Helper()
	cert, roots := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(c)
				say := func(s string) bool { _, _ = io.WriteString(c, s+"\r\n"); return s != "" }
				say("220 test.local ESMTP")
				data := false
				for {
					line, err := r.ReadString('\n')
					switch {
					case err != nil:
						return
					case data:
						if line != ".\r\n" {
							continue
						}
						if data = false; end == "" || !say(end) {
							return
						}
					case strings.HasPrefix(line, "RCPT"):
						if rcpt == "" || !say(rcpt) {
							return
						}
					case strings.HasPrefix(line, "DATA"):
						data = say("354 go")
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	h, p := splitHostPort(t, ln.Addr().String())
	return &Email{Host: h, Port: p, Mode: TLSImplicit, TLSConfig: &tls.Config{RootCAs: roots}, From: "me@mail.example", To: []string{"me@mail.example"}}
}

// TestSendMessage_SaysWhetherItMayHaveArrived: only a missing answer after the
// whole message leaves it open whether the mail arrived.
func TestSendMessage_SaysWhetherItMayHaveArrived(t *testing.T) {
	for name, x := range map[string]struct {
		rcpt, end     string
		failed, maybe bool
	}{
		"delivered":                         {"250 ok", "250 queued", false, false},
		"no answer after the message":       {"250 ok", "", true, true},
		"the message was refused":           {"250 ok", "554 not wanted", true, false},
		"the message was refused for now":   {"250 ok", "451 try later", true, false},
		"the recipient was refused":         {"550 unknown", "250 queued", true, false},
		"no answer to the recipient at all": {"", "", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := mailServer(t, x.rcpt, x.end).SendMessage(context.Background(), []string{"security@acme.example"}, []byte("Subject: x\r\n\r\ntext\r\n"))
			if (err != nil) != x.failed || MayHaveArrived(err) != x.maybe {
				t.Fatalf("%v, may have arrived: %t", err, MayHaveArrived(err))
			}
		})
	}
	m := &Email{Host: "127.0.0.1", Port: 1, From: "me@mail.example", To: []string{"me@mail.example"}}
	if err := m.SendMessage(context.Background(), []string{"security@acme.example"}, []byte("x")); err == nil || MayHaveArrived(err) {
		t.Fatalf("without a server: %v", err)
	}
}
