// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package slackapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

// slack is a local server that follows Slack's published interface for
// Socket Mode, chat.postMessage, chat.update and chat.postEphemeral.
type slack struct {
	t     *testing.T
	srv   *httptest.Server
	mu    sync.Mutex
	conns []*websocket.Conn
	acks  []string
	said  []map[string]string // chat.postEphemeral
	posts []string            // chat.postMessage and chat.update bodies
	opens int
	bad   string // error for apps.connections.open
}

func newSlack(t *testing.T) *slack {
	s := &slack{t: t}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *slack) serve(w http.ResponseWriter, r *http.Request) {
	reply := func(v string) { w.Header().Set("Content-Type", "application/json"); fmt.Fprint(w, v) }
	want := "Bearer xoxb-1"
	if r.URL.Path == "/api/apps.connections.open" {
		want = "Bearer xapp-1"
	}
	if r.URL.Path != "/link" && r.Header.Get("Authorization") != want {
		reply(`{"ok":false,"error":"invalid_auth"}`)
		return
	}
	b, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/api/apps.connections.open":
		s.mu.Lock()
		s.opens++
		bad := s.bad
		s.mu.Unlock()
		if bad != "" {
			reply(`{"ok":false,"error":"` + bad + `"}`)
			return
		}
		reply(`{"ok":true,"url":"ws` + strings.TrimPrefix(s.srv.URL, "http") + `/link?ticket=secret-ticket"}`)
	case "/link":
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"hello","num_connections":1}`))
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		for {
			_, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var a struct {
				ID string `json:"envelope_id"`
			}
			_ = json.Unmarshal(b, &a)
			s.mu.Lock()
			s.acks = append(s.acks, a.ID)
			s.mu.Unlock()
		}
	case "/api/chat.postEphemeral":
		var m map[string]string
		_ = json.Unmarshal(b, &m)
		s.mu.Lock()
		s.said = append(s.said, m)
		s.mu.Unlock()
		reply(`{"ok":true,"message_ts":"1.1"}`)
	case "/api/chat.postMessage", "/api/chat.update":
		s.mu.Lock()
		s.posts = append(s.posts, r.URL.Path+" "+string(b))
		n := len(s.posts)
		s.mu.Unlock()
		reply(fmt.Sprintf(`{"ok":true,"channel":"C0123456789","ts":"1700000000.%06d"}`, n))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *slack) wait(what string, ok func() bool) {
	s.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		done := ok()
		s.mu.Unlock()
		if done {
			return
		}
	}
	s.t.Fatalf("waited too long for %s", what)
}

func payload(user, action, value, ts string) string {
	b, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]string{"id": "T0001"}, "user": map[string]string{"id": user, "team_id": "T0001"},
		"container": map[string]string{"channel_id": "C0123456789", "message_ts": "1.1"},
		"actions":   []map[string]string{{"action_id": action, "value": value, "action_ts": ts, "type": "button"}}})
	return string(b)
}

// click sends a pressed button through the open connection and returns what
// the person who pressed it was told.
func (s *slack) click(env, user, action, value, ts string) string {
	s.t.Helper()
	s.mu.Lock()
	c := s.conns[len(s.conns)-1]
	n := len(s.said)
	s.mu.Unlock()
	msg := `{"type":"interactive","envelope_id":"` + env + `","accepts_response_payload":true,"payload":` + payload(user, action, value, ts) + `}`
	if err := c.Write(context.Background(), websocket.MessageText, []byte(msg)); err != nil {
		s.t.Fatal(err)
	}
	s.wait("an answer to "+env, func() bool { return len(s.said) > n })
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.said[len(s.said)-1]
	if m["user"] != user || m["channel"] != "C0123456789" {
		s.t.Fatalf("told %v", m)
	}
	return m["text"]
}

type desk struct {
	ctx  context.Context
	db   *store.DB
	appr *approvals.Service
	kill *killswitch.Switch
	l    *Listener
}

func newDesk(t *testing.T, s *slack) *desk {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: filepath.Join(dir, "kill.state")})
	if err != nil {
		t.Fatal(err)
	}
	a := approvals.New(db, approvals.Options{})
	for _, p := range []approvals.Person{{Name: "ana", SlackTeam: "T0001", SlackUser: "U0ANA0001", Roles: []string{"dba"}}, {Name: "ben", SlackTeam: "T0001", SlackUser: "U0BEN0001"}} {
		if _, err := a.SavePerson(ctx, p, "pat"); err != nil {
			t.Fatal(err)
		}
	}
	l := &Listener{Approvals: a, AppToken: "xapp-1", BotToken: "xoxb-1", SigningSecret: "8f742231b10e8888abcd99yyyzzz85a5", API: s.srv.URL + "/api", Logf: t.Logf, Retry: 10 * time.Millisecond,
		Stop: func(ctx context.Context, by, reason string) error {
			_, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Actor: by, Reason: reason, Source: "slack"})
			return err
		}}
	return &desk{ctx: ctx, db: db, appr: a, kill: ks, l: l}
}

func (d *desk) ask(t *testing.T, gate bool, approvers ...string) approvals.Record {
	t.Helper()
	r, err := d.appr.Request(d.ctx, approvals.Request{Source: approvals.SourceGuard, Kind: "tool_call", What: "Refund 40 euros", Target: "payments", Who: "support-bot", Approvers: approvers, Gate: gate, Timeout: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (d *desk) status(t *testing.T, id string) approvals.Record {
	t.Helper()
	r, err := d.appr.Get(d.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestREQ_MON012_ApproveDenyAndStopFromSlackOverSocketMode(t *testing.T) {
	s := newSlack(t)
	d := newDesk(t, s)
	ctx, cancel := context.WithCancel(d.ctx)
	done := make(chan error, 1)
	go func() { done <- d.l.Run(ctx) }()
	s.wait("the connection", func() bool { return len(s.conns) == 1 })

	r := d.ask(t, false)
	if got := s.click("e1", "U0ANA0001", notify.SlackApprove, r.ID, "1"); !strings.HasPrefix(got, "Approved") {
		t.Fatal(got)
	}
	if x := d.status(t, r.ID); x.Status != approvals.StatusApproved || x.DecidedBy != "ana" {
		t.Fatalf("%+v", x)
	}
	if got := s.click("e2", "U0BEN0001", notify.SlackDeny, r.ID, "2"); !strings.Contains(got, "already approved by ana") {
		t.Fatal(got)
	}
	s.wait("the receipts", func() bool { return len(s.acks) == 2 && s.acks[0] == "e1" })

	r = d.ask(t, false)
	if got := s.click("e3", "U0BEN0001", notify.SlackDeny, r.ID, "3"); !strings.HasPrefix(got, "Denied") {
		t.Fatal(got)
	}
	if x := d.status(t, r.ID); x.Status != approvals.StatusDenied || x.DecidedBy != "ben" {
		t.Fatalf("%+v", x)
	}

	// Somebody Kestiro does not know cannot do anything, whatever their
	// name in Slack is.
	r = d.ask(t, false)
	for _, a := range []string{notify.SlackApprove, notify.SlackDeny, notify.SlackStop} {
		if got := s.click("x"+a, "U0EVE0001", a, r.ID, "4"); !strings.Contains(got, "not on the list of approvers") {
			t.Fatal(got)
		}
	}
	if x := d.status(t, r.ID); x.Status != approvals.StatusPending {
		t.Fatalf("a stranger changed it: %+v", x)
	}
	if _, stopped := d.kill.Stopped("a", ""); stopped {
		t.Fatal("a stranger stopped the agents")
	}
	// A person without the role is refused.
	r = d.ask(t, false, "role:dba")
	if got := s.click("e5", "U0BEN0001", notify.SlackApprove, r.ID, "5"); !strings.Contains(got, "not one of the approvers") {
		t.Fatal(got)
	}
	// An action with a gate needs a registered device: Slack can deny it,
	// not approve it.
	r = d.ask(t, true)
	if got := s.click("e6", "U0ANA0001", notify.SlackApprove, r.ID, "6"); !strings.Contains(got, "cannot be approved in Slack") {
		t.Fatal(got)
	}
	if x := d.status(t, r.ID); x.Status != approvals.StatusPending {
		t.Fatalf("a gate was passed in Slack: %+v", x)
	}
	if got := s.click("e7", "U0ANA0001", notify.SlackDeny, r.ID, "7"); !strings.HasPrefix(got, "Denied") {
		t.Fatal(got)
	}

	// Slack says that the connection ends: a new one opens, buttons work on.
	s.mu.Lock()
	c := s.conns[0]
	s.mu.Unlock()
	_ = c.Write(ctx, websocket.MessageText, []byte(`{"type":"disconnect","reason":"refresh_requested"}`))
	s.wait("a second connection", func() bool { return len(s.conns) == 2 })

	began := time.Now()
	if got := s.click("e8", "U0ANA0001", notify.SlackStop, r.ID, "8"); !strings.HasPrefix(got, "All agents are stopped") {
		t.Fatal(got)
	}
	if took := time.Since(began); took > time.Second {
		t.Fatalf("Stop agents took %s", took)
	}
	if e, stopped := d.kill.Stopped("support-bot", ""); !stopped || e.Actor != "ana" {
		t.Fatalf("%+v %v", e, stopped)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the listener did not end")
	}
}

func sign(secret string, at time.Time, body string) http.Header {
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "v0:%d:%s", at.Unix(), body)
	h := http.Header{}
	h.Set("X-Slack-Request-Timestamp", fmt.Sprint(at.Unix()))
	h.Set("X-Slack-Signature", "v0="+hex.EncodeToString(m.Sum(nil)))
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	return h
}

// The example of Slack's own documentation ("Verifying requests from
// Slack") pins the way a signature is made.
func TestSignatureMatchesSlacksExample(t *testing.T) {
	body := "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
	h := http.Header{}
	h.Set("X-Slack-Request-Timestamp", "1531420618")
	h.Set("X-Slack-Signature", "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503")
	if err := VerifySignature("8f742231b10e8888abcd99yyyzzz85a5", h, []byte(body), time.Unix(1531420620, 0)); err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature("8f742231b10e8888abcd99yyyzzz85a5", h, []byte(body+"x"), time.Unix(1531420620, 0)); err == nil {
		t.Fatal("a changed body passed")
	}
	if err := VerifySignature("8f742231b10e8888abcd99yyyzzz85a5", h, []byte(body), time.Unix(1531420620+400, 0)); err == nil {
		t.Fatal("an old request passed")
	}
	if err := VerifySignature("", h, []byte(body), time.Unix(1531420620, 0)); err == nil {
		t.Fatal("passed without a secret")
	}
}

func TestREQ_MON012_SignedSlackRequests(t *testing.T) {
	s := newSlack(t)
	d := newDesk(t, s)
	srv := httptest.NewServer(d.l.Handler())
	defer srv.Close()
	post := func(h http.Header, body string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
		req.Header = h
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	r := d.ask(t, false)
	body := "payload=" + url.QueryEscape(payload("U0ANA0001", notify.SlackApprove, r.ID, "1"))
	if c := post(sign("wrong secret", time.Now(), body), body); c != http.StatusUnauthorized {
		t.Fatalf("forged request: %d", c)
	}
	if c := post(sign(d.l.SigningSecret, time.Now().Add(-10*time.Minute), body), body); c != http.StatusUnauthorized {
		t.Fatalf("old request: %d", c)
	}
	if c := post(http.Header{}, body); c != http.StatusUnauthorized {
		t.Fatalf("unsigned request: %d", c)
	}
	if x := d.status(t, r.ID); x.Status != approvals.StatusPending {
		t.Fatalf("a forged request approved it: %+v", x)
	}
	h := sign(d.l.SigningSecret, time.Now(), body)
	if c := post(h, body); c != http.StatusOK {
		t.Fatalf("signed request: %d", c)
	}
	s.wait("the answer", func() bool { return len(s.said) == 1 })
	if x := d.status(t, r.ID); x.Status != approvals.StatusApproved || x.DecidedBy != "ana" {
		t.Fatalf("%+v", x)
	}
	// The same request again (Slack repeats when it hears nothing, or
	// somebody recorded it) does nothing.
	if c := post(h, body); c != http.StatusOK {
		t.Fatalf("repeated request: %d", c)
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.said) != 1 {
		t.Fatalf("handled twice: %v", s.said)
	}
}

func TestListenerEndsWhenSlackRefusesTheToken(t *testing.T) {
	s := newSlack(t)
	d := newDesk(t, s)
	s.bad = "invalid_auth"
	ctx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	if err := d.l.Run(ctx); err == nil || !strings.Contains(err.Error(), "invalid_auth") {
		t.Fatalf("%v", err)
	}
	d.l.AppToken = "xoxb-1"
	if err := d.l.Run(ctx); err == nil || !strings.Contains(err.Error(), "xapp-") {
		t.Fatalf("%v", err)
	}
}
