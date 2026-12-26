// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package slackapp takes answers from Slack: a button under an alert
// approves, denies, or uses Stop agents. Clicks arrive in one of two ways.
//
// Socket Mode needs no public address: this computer opens a connection to
// Slack with the app-level token and Slack sends the clicks over it. For a
// team that runs Kestiro behind its own HTTPS address, Handler takes the
// signed requests Slack posts, and refuses any whose signature or time is
// wrong.
//
// A click counts only when the Slack member is on the list of approvers
// (approvals.Person). The answer goes through approvals.Service.Decide like
// every other one: the approver list, no self-approval, time limits and
// answer-once hold here too. An action that needs a confirmation on a
// registered device cannot be approved in Slack; it can be denied there.
package slackapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
)

// maxAge is how old a signed request may be, as Slack recommends.
const maxAge = 5 * time.Minute

// Listener answers the clicks for one Slack app.
type Listener struct {
	Approvals *approvals.Service
	// Stop uses Stop agents. It returns once agents are stopped.
	Stop func(ctx context.Context, by, reason string) error
	// AppToken (xapp-...) opens the Socket Mode connection, BotToken
	// (xoxb-...) answers the person who clicked.
	AppToken, BotToken string
	// SigningSecret checks requests that Slack posts to Handler.
	SigningSecret string
	API           string // default notify.SlackAPI
	Client        *http.Client
	Now           func() time.Time
	Logf          func(format string, args ...any)
	// Retry is the first wait before the connection is opened again.
	Retry time.Duration

	mu   sync.Mutex
	seen map[string]time.Time
}

type interaction struct {
	Type string `json:"type"`
	Team struct {
		ID string `json:"id"`
	} `json:"team"`
	User struct {
		ID     string `json:"id"`
		TeamID string `json:"team_id"`
	} `json:"user"`
	Container struct {
		ChannelID string `json:"channel_id"`
		MessageTS string `json:"message_ts"`
	} `json:"container"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
		ActionTS string `json:"action_ts"`
	} `json:"actions"`
}

type envelope struct {
	Type       string          `json:"type"`
	EnvelopeID string          `json:"envelope_id"`
	Reason     string          `json:"reason"`
	Payload    json.RawMessage `json:"payload"`
}

func (l *Listener) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Listener) logf(f string, a ...any) {
	if l.Logf != nil {
		l.Logf("%s", redact.String(fmt.Sprintf(f, a...)))
	}
}

func (l *Listener) api() string {
	if l.API == "" {
		return notify.SlackAPI
	}
	return strings.TrimRight(l.API, "/")
}

// Run keeps a Socket Mode connection open until ctx ends. It returns early
// only when Slack refuses the token for good.
func (l *Listener) Run(ctx context.Context) error {
	if !strings.HasPrefix(l.AppToken, "xapp-") {
		return errors.New("the Slack app-level token starts with xapp-")
	}
	first := l.Retry
	if first <= 0 {
		first = time.Second
	}
	wait := first
	for {
		began := time.Now()
		err := l.connect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && notify.IsPermanent(err) {
			return err
		}
		if time.Since(began) > time.Minute {
			wait = first // it worked for a while
		}
		if err != nil {
			l.logf("Slack connection: %v; trying again", err)
		} else {
			wait = 0 // Slack asked for a fresh connection
		}
		if wait > 0 {
			t := time.NewTimer(wait + rand.N(wait/2+1))
			select {
			case <-ctx.Done():
				t.Stop()
				return nil
			case <-t.C:
			}
		}
		wait = min(max(wait, first)*2, time.Minute)
	}
}

// connect opens one connection and reads it until it ends. Nil means that
// Slack announced the end.
func (l *Listener) connect(ctx context.Context) error {
	var open struct {
		URL string `json:"url"`
	}
	if err := notify.CallSlack(ctx, l.Client, l.api(), "apps.connections.open", l.AppToken, []byte("{}"), &open); err != nil {
		return err
	}
	u, err := url.Parse(open.URL)
	if err != nil || (u.Scheme != "wss" && !(u.Scheme == "ws" && loopback(u.Hostname()))) {
		return errors.New("Slack gave an address that cannot be used")
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	c, _, err := websocket.Dial(dctx, open.URL, &websocket.DialOptions{HTTPClient: l.Client})
	cancel()
	if err != nil {
		return errors.New("Slack could not be reached for button clicks") // the address holds a ticket
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 20)
	// Slack pings; a dead line is noticed by our own ping.
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-pctx.Done():
				return
			case <-t.C:
				one, cancel := context.WithTimeout(pctx, 15*time.Second)
				err := c.Ping(one)
				cancel()
				if err != nil {
					c.CloseNow()
					return
				}
			}
		}
	}()
	var work sync.WaitGroup
	defer work.Wait()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
				return nil
			}
			return errors.New("the connection ended")
		}
		var e envelope
		if json.Unmarshal(b, &e) != nil {
			continue
		}
		if e.EnvelopeID != "" {
			// Slack shows a warning sign unless it hears back within 3 seconds.
			ack, _ := json.Marshal(map[string]string{"envelope_id": e.EnvelopeID})
			if err := c.Write(ctx, websocket.MessageText, ack); err != nil {
				return errors.New("the connection ended")
			}
		}
		switch e.Type {
		case "disconnect":
			if e.Reason == "link_disabled" {
				return errors.New("Socket Mode is turned off for this app in Slack")
			}
			return nil
		case "interactive":
			var in interaction
			if json.Unmarshal(e.Payload, &in) == nil {
				work.Add(1)
				go func() { defer work.Done(); l.handle(ctx, in) }()
			}
		}
	}
}

func loopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// Handler takes the requests Slack posts to an app without Socket Mode.
func (l *Listener) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err != nil || len(body) > 1<<20 {
			http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		if err := VerifySignature(l.SigningSecret, r.Header, body, l.now()); err != nil {
			l.logf("Slack request refused: %v", err)
			http.Error(w, "the signature is not valid", http.StatusUnauthorized)
			return
		}
		form, err := url.ParseQuery(string(body))
		var in interaction
		if err != nil || json.Unmarshal([]byte(form.Get("payload")), &in) != nil {
			http.Error(w, "the request cannot be read", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK) // within Slack's 3 seconds
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		defer cancel()
		l.handle(ctx, in)
	})
}

// VerifySignature checks a request from Slack: the v0 signature over the
// time and the body, and a time within five minutes.
func VerifySignature(secret string, h http.Header, body []byte, now time.Time) error {
	if secret == "" {
		return errors.New("no signing secret is set for this Slack app")
	}
	at, err := strconv.ParseInt(h.Get("X-Slack-Request-Timestamp"), 10, 64)
	if err != nil {
		return errors.New("the request has no time")
	}
	if d := now.Sub(time.Unix(at, 0)); d > maxAge || d < -maxAge {
		return errors.New("the request is too old")
	}
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "v0:%d:", at)
	m.Write(body)
	want := "v0=" + hex.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(h.Get("X-Slack-Signature"))) {
		return errors.New("the signature does not match")
	}
	return nil
}

// once is false for a click that was handled already: Slack sends one again
// when it did not hear back in time.
func (l *Listener) once(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]time.Time{}
	}
	now := time.Now()
	for k, at := range l.seen {
		if now.Sub(at) > 10*time.Minute {
			delete(l.seen, k)
		}
	}
	if _, dup := l.seen[key]; dup {
		return false
	}
	l.seen[key] = now
	return true
}

func (l *Listener) handle(ctx context.Context, in interaction) {
	if in.Type != "block_actions" {
		return
	}
	team := in.User.TeamID
	if team == "" {
		team = in.Team.ID
	}
	for _, a := range in.Actions {
		if a.ActionID != notify.SlackApprove && a.ActionID != notify.SlackDeny && a.ActionID != notify.SlackStop {
			continue // "Open" is a plain link
		}
		if !l.once(team + "/" + in.User.ID + "/" + a.ActionID + "/" + a.Value + "/" + a.ActionTS) {
			continue
		}
		text := l.act(ctx, team, in.User.ID, a.ActionID, a.Value)
		l.logf("Slack: member %s of %s used %s on %s: %s", in.User.ID, team, a.ActionID, a.Value, text)
		l.answer(ctx, in, text)
	}
}

// act does what a button says and returns the words shown to the person.
func (l *Listener) act(ctx context.Context, team, user, action, id string) string {
	p, err := l.Approvals.SlackPerson(ctx, team, user)
	if err != nil {
		if errors.Is(err, approvals.ErrNoPerson) {
			return fmt.Sprintf("Nothing changed. You are not on the list of approvers on this computer. Someone with access can add you: kestiro alerts people add <name> --slack-team %s --slack-member %s", team, user)
		}
		return "Nothing changed. The list of approvers could not be read."
	}
	switch action {
	case notify.SlackStop:
		if l.Stop == nil {
			return "Nothing changed. Stop agents cannot be used from here."
		}
		if err := l.Stop(ctx, p.Name, "Stop agents was pressed in Slack"); err != nil {
			return "Stop agents did not work: " + redact.String(err.Error()) + ". Use kestiro guard kill on the computer."
		}
		return "All agents are stopped. Nothing runs until a person lets them work again in Kestiro."
	case notify.SlackApprove, notify.SlackDeny:
	default:
		return "Nothing changed."
	}
	ok := action == notify.SlackApprove
	r, err := l.Approvals.Decide(ctx, id, approvals.Decision{Approve: ok, By: p.Name, Roles: p.Roles, Reason: "Answered in Slack"})
	switch {
	case err == nil && ok:
		return "Approved. The action may go on now, once."
	case err == nil:
		return "Denied. The action does not run."
	case errors.Is(err, approvals.ErrStepUp):
		return "Nothing changed. This action needs your confirmation on a registered device, so it cannot be approved in Slack. Open it in Kestiro, or press Deny."
	case errors.Is(err, approvals.ErrExpired):
		return "Too late: nobody answered in time, so it was denied."
	case errors.Is(err, approvals.ErrAlreadyDecided):
		word := string(r.Status)
		if r.DecidedBy != "" {
			word += " by " + r.DecidedBy
		}
		return "Nothing changed. It was already " + word + "."
	case errors.Is(err, approvals.ErrNotApprover):
		return "Nothing changed. You are not one of the approvers for this action."
	case errors.Is(err, approvals.ErrSelfApproval):
		return "Nothing changed. Whoever asks cannot approve it."
	case errors.Is(err, approvals.ErrNotFound):
		return "Nothing changed. This request is not on this computer any more."
	}
	return "Nothing changed: " + redact.String(err.Error())
}

// answer tells only the person who clicked.
func (l *Listener) answer(ctx context.Context, in interaction, text string) {
	if l.BotToken == "" || in.Container.ChannelID == "" {
		return
	}
	b, _ := json.Marshal(map[string]string{"channel": in.Container.ChannelID, "user": in.User.ID, "text": text})
	if err := notify.CallSlack(ctx, l.Client, l.api(), "chat.postEphemeral", l.BotToken, b, nil); err != nil {
		l.logf("Slack: could not answer the person who clicked: %v", err)
	}
}
