// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

// got is one message a service received.
type got struct {
	place  string // slack, teams, discord, pagerduty, webhook, slackapi, email, desktop
	path   string
	header http.Header
	body   string
	to     []string
}

// places are local servers that follow the published interfaces of the
// services alerts go to.
type places struct {
	t    *testing.T
	mu   sync.Mutex
	list []got
	http *httptest.Server
	mail net.Listener
	tls  *tls.Config
	down bool
	sent int
}

func newPlaces(t *testing.T) *places {
	t.Helper()
	p := &places{t: t}
	p.http = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.http.Close)
	cert, pool := mailCert(t)
	p.tls = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	p.mail = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.smtp(c)
		}
	}()
	return p
}

func (p *places) add(g got) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.list = append(p.list, g)
}

func (p *places) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	place := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
	p.mu.Lock()
	down := p.down
	p.mu.Unlock()
	if down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !json.Valid(b) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch place {
	case "slack":
		p.add(got{place: place, path: r.URL.Path, header: r.Header, body: string(b)})
		fmt.Fprint(w, "ok")
	case "teams":
		p.add(got{place: place, path: r.URL.Path, header: r.Header, body: string(b)})
		w.WriteHeader(http.StatusAccepted)
	case "discord":
		p.add(got{place: place, path: r.URL.Path, header: r.Header, body: string(b)})
		w.WriteHeader(http.StatusNoContent)
	case "pagerduty":
		var m struct {
			Key    string `json:"routing_key"`
			Action string `json:"event_action"`
			Dedup  string `json:"dedup_key"`
		}
		_ = json.Unmarshal(b, &m)
		if len(m.Key) != 32 || (m.Action != "trigger" && m.Action != "resolve") || (m.Action == "resolve" && m.Dedup == "") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"status":"invalid event","message":"Event object is invalid","errors":["bad"]}`)
			return
		}
		p.add(got{place: place, path: r.URL.Path, header: r.Header, body: string(b)})
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"status":"success","message":"Event processed","dedup_key":%q}`, m.Dedup)
	case "hook":
		p.add(got{place: "webhook", path: r.URL.Path, header: r.Header, body: string(b)})
		w.WriteHeader(http.StatusOK)
	case "api": // Slack Web API
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer xoxb-test-bot" {
			fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
			return
		}
		p.add(got{place: "slackapi", path: r.URL.Path, header: r.Header, body: string(b)})
		p.mu.Lock()
		p.sent++
		n := p.sent
		p.mu.Unlock()
		fmt.Fprintf(w, `{"ok":true,"channel":"C0123456789","ts":"1700000000.%06d"}`, n)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (p *places) smtp(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(conn)
	say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
	say("220 mail.test ESMTP")
	var to []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		switch strings.ToUpper(strings.SplitN(line, " ", 2)[0]) {
		case "EHLO", "HELO":
			say("250-mail.test")
			say("250 AUTH PLAIN")
		case "AUTH":
			say("235 ok")
		case "RCPT":
			to = append(to, strings.Trim(line[strings.Index(line, ":")+1:], " <>"))
			say("250 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			p.add(got{place: "email", body: b.String(), to: to})
			to = nil
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// desktop takes the place of the program that shows a notification.
func (p *places) desktop(_ context.Context, env []string, name string, args ...string) error {
	p.add(got{place: "desktop", path: name, body: strings.Join(append(append([]string(nil), args...), env...), "\n")})
	return nil
}

func (p *places) of(place string) []got {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []got
	for _, g := range p.list {
		if g.place == place {
			out = append(out, g)
		}
	}
	return out
}

func (p *places) all() []got {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]got(nil), p.list...)
}

func (p *places) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.list = nil
}

func mailCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// memKeys is a key store in memory.
type memKeys struct {
	mu sync.Mutex
	m  map[string]string
}

func (k *memKeys) Set(name, secret string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = map[string]string{}
	}
	k.m[name] = secret
	return nil
}

func (k *memKeys) Delete(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, name)
	return nil
}

func (k *memKeys) Lookup(name string, _ ...string) (string, string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if v, ok := k.m[name]; ok {
		return v, "test", nil
	}
	return "", "", errors.New("not found")
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const testKey = "0123456789abcdef0123456789abcdef"

// world is a Kestiro with a hub and the places alerts go to.
type world struct {
	t    *testing.T
	ctx  context.Context
	dir  string
	db   *store.DB
	clk  *clock
	p    *places
	keys *memKeys
	ch   *notify.ChannelStore
	appr *approvals.Service
	hub  *Hub
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), dir: t.TempDir(), clk: &clock{t: time.Now().UTC().Truncate(time.Second)}, p: newPlaces(t), keys: &memKeys{}}
	db, err := store.Open(w.ctx, filepath.Join(w.dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w.db = db
	w.ch = w.channels()
	w.appr = approvals.New(db, approvals.Options{Now: w.clk.now})
	w.hub = &Hub{DB: db, Channels: w.ch, Approvals: w.appr, Now: w.clk.now, Logf: t.Logf}
	return w
}

func (w *world) channels() *notify.ChannelStore {
	return &notify.ChannelStore{DB: w.db, Keys: w.keys, Now: w.clk.now, MailTLS: w.p.tls, DesktopRun: w.p.desktop}
}

func (w *world) channel(c notify.Channel, secrets map[string]string) notify.Channel {
	w.t.Helper()
	c.Enabled = true
	out, err := w.ch.Save(w.ctx, c, secrets, "pat")
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

const hookSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"

// everywhere sets up one channel of every kind.
func (w *world) everywhere() {
	w.t.Helper()
	u := w.p.http.URL
	host, port, _ := net.SplitHostPort(w.p.mail.Addr().String())
	n, _ := strconv.Atoi(port)
	w.channel(notify.Channel{Kind: notify.KindSlack}, map[string]string{"url": u + "/slack/services/T0/B0/hook"})
	w.channel(notify.Channel{Kind: notify.KindSlackApp, Settings: notify.ChannelSettings{SlackChannel: "#security", SlackAPI: u + "/api"}}, map[string]string{"bot_token": "xoxb-test-bot"})
	w.channel(notify.Channel{Kind: notify.KindTeams}, map[string]string{"url": u + "/teams/workflows/x"})
	w.channel(notify.Channel{Kind: notify.KindDiscord}, map[string]string{"url": u + "/discord/webhooks/1/x"})
	w.channel(notify.Channel{Kind: notify.KindPagerDuty, Settings: notify.ChannelSettings{URL: u + "/pagerduty/v2/enqueue"}}, map[string]string{"routing_key": testKey})
	w.channel(notify.Channel{Kind: notify.KindWebhook, Settings: notify.ChannelSettings{URL: u + "/hook"}}, map[string]string{"secret": hookSecret})
	w.channel(notify.Channel{Kind: notify.KindEmail, Settings: notify.ChannelSettings{Host: host, Port: n, Security: "tls", From: "kestiro@example.com", To: []string{"security@example.com"}}}, nil)
	w.channel(notify.Channel{Kind: notify.KindDesktop}, nil)
}

var everyPlace = []string{"slack", "slackapi", "teams", "discord", "pagerduty", "webhook", "email", "desktop"}

func (w *world) step() int {
	w.t.Helper()
	n, err := w.hub.Step(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) settings(f func(*notify.Settings)) {
	w.t.Helper()
	s, err := w.hub.Center().Settings(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	f(&s)
	if err := w.hub.Center().SaveSettings(w.ctx, s, "pat"); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.ExecContext(w.ctx, q, args...); err != nil {
		w.t.Fatal(err)
	}
}
