// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package protect watches a Go app from the inside. It checks each request
// and each dangerous call (database, shell, file, outgoing web, template),
// and links the call to the request value that changed it. It starts in
// monitor mode, takes its settings from Kestiro without a restart, and
// keeps the app running when Kestiro cannot be reached.
package protect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Version is the version of this library.
const Version = "0.1.0"

// releaseKey checks rule updates. Only Kestiro can sign them.
const releaseKey = "gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4="

// Options sets up a Protector. Every field may be left empty.
type Options struct {
	// URL is where Kestiro listens (KESTIRO_APP_URL), for example
	// http://127.0.0.1:7415.
	URL string
	// Token connects this app (KESTIRO_APP_TOKEN).
	Token string
	// Mode is used until the first settings arrive (KESTIRO_APP_MODE).
	Mode Mode
	// CacheFile keeps the last signed settings for the next start
	// (KESTIRO_APP_CACHE). Empty keeps nothing on disk.
	CacheFile string
	// RuleKeys replaces the key that rule updates must be signed with.
	RuleKeys []ed25519.PublicKey
	// Logf receives short notes about the connection.
	Logf func(format string, args ...any)
	// OnEvent is called for every event, before it is sent.
	OnEvent func(Event)
}

// Event is one thing the library saw.
type Event struct {
	ID         string      `json:"id"`
	At         time.Time   `json:"at"`
	Rule       string      `json:"rule"`
	Category   string      `json:"category"`
	Severity   string      `json:"severity"`
	Title      string      `json:"title"`
	Action     string      `json:"action"` // blocked or logged
	Mode       Mode        `json:"mode"`
	Call       string      `json:"call,omitempty"`
	Method     string      `json:"method,omitempty"`
	Host       string      `json:"host,omitempty"`
	Path       string      `json:"path,omitempty"`
	Where      string      `json:"where,omitempty"`
	Param      string      `json:"param,omitempty"`
	Sample     string      `json:"sample,omitempty"`
	ClientIP   string      `json:"client_ip,omitempty"`
	UserAgent  string      `json:"user_agent,omitempty"`
	AgentID    string      `json:"agent_id,omitempty"`
	SessionID  string      `json:"session_id,omitempty"`
	User       string      `json:"user,omitempty"`
	Credential *Credential `json:"credential,omitempty"`
	RequestID  string      `json:"request_id,omitempty"`
	TempRule   string      `json:"temp_rule,omitempty"`
}

// Blocked is the error a blocked request or call returns.
type Blocked struct{ Event Event }

func (b *Blocked) Error() string {
	return "blocked by Kestiro: " + b.Event.Title + " (event " + b.Event.ID + ")"
}

type state struct {
	rules  *Rules
	config *Config
}

// Protector checks requests and calls.
type Protector struct {
	o       Options
	tok     token
	hasTok  bool
	keys    []ed25519.PublicKey
	st      atomic.Pointer[state]
	lastOK  atomic.Int64 // unix time of the last answer from Kestiro
	events  chan Event
	dropped atomic.Int64
	counts  struct{ requests, calls, blocked, micros atomic.Int64 }
	hc      *http.Client
	ctx     context.Context
	cancel  context.CancelFunc
	done    sync.WaitGroup
	off     bool
}

// New starts a Protector. It never fails because Kestiro is not reachable:
// it returns an error only for a token that is not complete.
func New(o Options) (*Protector, error) {
	env := func(v *string, name string) {
		if *v == "" {
			*v = os.Getenv(name)
		}
	}
	env(&o.URL, "KESTIRO_APP_URL")
	env(&o.Token, "KESTIRO_APP_TOKEN")
	env(&o.CacheFile, "KESTIRO_APP_CACHE")
	mode := string(o.Mode)
	env(&mode, "KESTIRO_APP_MODE")
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	r, err := ParseRules(builtinRules)
	if err != nil {
		return nil, err
	}
	c := &Config{Format: configFormat, Mode: Mode(mode)}
	if err := c.compile(); err != nil {
		return nil, err
	}
	p := &Protector{o: o, events: make(chan Event, 1000), hc: &http.Client{Transport: &http.Transport{Proxy: nil, IdleConnTimeout: time.Minute}},
		off: strings.EqualFold(os.Getenv("KESTIRO_APP_PROTECT"), "off")}
	p.keys = o.RuleKeys
	if len(p.keys) == 0 {
		k, err := base64.StdEncoding.DecodeString(releaseKey)
		if err != nil {
			return nil, err
		}
		p.keys = []ed25519.PublicKey{k}
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.st.Store(&state{rules: r, config: c})
	p.lastOK.Store(time.Now().Unix())
	if p.off || o.Token == "" {
		return p, nil
	}
	if p.tok, err = parseToken(o.Token); err != nil {
		return nil, err
	}
	if o.URL == "" {
		return nil, errors.New("set KESTIRO_APP_URL to the address Kestiro listens on")
	}
	o.URL = strings.TrimRight(o.URL, "/")
	p.o.URL, p.hasTok = o.URL, true
	p.loadCache()
	p.done.Add(2)
	go p.follow()
	go p.send()
	return p, nil
}

// Close sends what is left and stops the background work.
func (p *Protector) Close() {
	p.cancel()
	p.done.Wait()
	p.hc.CloseIdleConnections()
}

// Config returns the settings in use.
func (p *Protector) Config() Config { return *p.st.Load().config }

// RulesVersion returns the version of the rules in use.
func (p *Protector) RulesVersion() int64 { return p.st.Load().rules.Version }

type configAnswer struct {
	Config *Envelope `json:"config"`
	Rules  *Envelope `json:"rules"`
}

func (p *Protector) loadCache() {
	if p.o.CacheFile == "" {
		return
	}
	b, err := os.ReadFile(p.o.CacheFile)
	if err != nil {
		return
	}
	var a configAnswer
	if json.Unmarshal(b, &a) == nil {
		if err := p.apply(&a); err != nil {
			p.o.Logf("kestiro: the saved settings were not used: %v", err)
		}
	}
}

// apply checks and takes over new settings and rules. An older version is
// never accepted.
func (p *Protector) apply(a *configAnswer) error {
	cur := p.st.Load()
	next := *cur
	if a.Rules != nil {
		r, err := OpenRules(a.Rules, p.keys)
		if err != nil {
			return err
		}
		if r.Version > cur.rules.Version {
			next.rules = r
		}
	}
	if a.Config != nil {
		c, err := OpenConfig(a.Config, p.tok.key)
		if err != nil {
			return err
		}
		if c.App != "" && c.App != p.tok.id {
			return errors.New("the settings are for another app")
		}
		if c.Version >= cur.config.Version {
			next.config = c
		}
	}
	p.st.Store(&next)
	return nil
}

func (p *Protector) request(method, path string, body []byte, timeout time.Duration) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(p.ctx, timeout)
	if method == http.MethodPost {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.o.URL+path, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.tok.id+"."+p.tok.secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Kestiro-Library", "go/"+Version)
	res, err := p.hc.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	res.Body.Close()
	cancel()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	return res, nil
}

// follow keeps one waiting request open to Kestiro, so a new mode or Stop
// agents arrives at once.
func (p *Protector) follow() {
	defer p.done.Done()
	wait := time.Second
	var kept configAnswer
	first := true
	for p.ctx.Err() == nil {
		st := p.st.Load()
		q := url.Values{"after": {strconv.FormatInt(st.config.Version, 10)}, "rules_after": {strconv.FormatInt(st.rules.Version, 10)}, "wait": {"25"}}
		if first {
			q.Set("wait", "0")
			q.Set("after", "0")
		}
		res, err := p.request(http.MethodGet, "/v1/app/config?"+q.Encode(), nil, 40*time.Second)
		if err == nil && res.StatusCode == http.StatusOK {
			var a configAnswer
			if err = json.NewDecoder(res.Body).Decode(&a); err == nil {
				if err = p.apply(&a); err == nil {
					if a.Config != nil {
						kept.Config = a.Config
					}
					if a.Rules != nil {
						kept.Rules = a.Rules
					}
					p.saveCache(&kept)
				}
			}
		} else if err == nil && res.StatusCode != http.StatusNoContent {
			err = fmt.Errorf("answer %d", res.StatusCode)
		}
		if err != nil {
			if p.ctx.Err() == nil {
				p.o.Logf("kestiro: could not read the settings: %v", err)
			}
			select {
			case <-p.ctx.Done():
			case <-time.After(wait):
			}
			wait = min(2*wait, 15*time.Second)
			continue
		}
		first = false
		wait = time.Second
		p.lastOK.Store(time.Now().Unix())
	}
}

func (p *Protector) saveCache(a *configAnswer) {
	if p.o.CacheFile == "" {
		return
	}
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	tmp := p.o.CacheFile + ".new"
	if os.MkdirAll(filepath.Dir(tmp), 0o700) != nil || os.WriteFile(tmp, b, 0o600) != nil {
		return
	}
	_ = os.Rename(tmp, p.o.CacheFile)
}

// send posts events in small batches. Events wait in memory while Kestiro
// is away; when the queue is full, new ones are counted and dropped.
func (p *Protector) send() {
	defer p.done.Done()
	var batch []Event
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	lastStats := time.Now()
	flush := func() {
		stats := time.Since(lastStats) > 15*time.Second || p.ctx.Err() != nil
		if len(batch) == 0 && !stats {
			return
		}
		b, err := json.Marshal(map[string]any{"library": "go/" + Version, "pid": os.Getpid(), "program": filepath.Base(os.Args[0]),
			"dropped": p.dropped.Load(), "requests": p.counts.requests.Load(), "calls": p.counts.calls.Load(),
			"blocked": p.counts.blocked.Load(), "micros": p.counts.micros.Load(), "events": batch})
		if err != nil {
			batch = nil
			return
		}
		res, err := p.request(http.MethodPost, "/v1/app/events", b, 5*time.Second)
		if err != nil || res.StatusCode >= 500 {
			return
		}
		batch, lastStats = nil, time.Now()
	}
	for {
		in := p.events
		if len(batch) >= 200 {
			in = nil
		}
		select {
		case e := <-in:
			batch = append(batch, e)
			if e.Action == "blocked" {
				for more := true; more && len(batch) < 200; {
					select {
					case e := <-p.events:
						batch = append(batch, e)
					default:
						more = false
					}
				}
				flush()
			}
		case <-tick.C:
			flush()
		case <-p.ctx.Done():
			for more := true; more && len(batch) < 1000; {
				select {
				case e := <-p.events:
					batch = append(batch, e)
				default:
					more = false
				}
			}
			flush()
			return
		}
	}
}

// lost reports that blocking falls back to monitoring because Kestiro has
// been away longer than the customer allows.
func (p *Protector) lost(c *Config) bool {
	if !p.hasTok || c.OnLoss != "monitor" {
		return false
	}
	after := c.LossAfter
	if after <= 0 {
		after = 60
	}
	return time.Now().Unix()-p.lastOK.Load() > int64(after)
}

func newEventID() string {
	var b [9]byte
	_, _ = rand.Read(b[:])
	return "evt_" + hex.EncodeToString(b[:])
}

var hiddenNames = []string{"pass", "secret", "token", "key", "auth", "card", "cvv", "ssn", "pin"}

func sampleFor(h Hit) string {
	n := asciiLower(h.Name)
	for _, s := range hiddenNames {
		if strings.Contains(n, s) {
			return "[hidden]"
		}
	}
	return h.Sample
}

// decide records hits and returns an error when one of them blocks.
func (p *Protector) decide(st *state, rq *Request, call string, hits []Hit) *Blocked {
	var stop *Blocked
	lost := p.lost(st.config)
	for _, h := range hits {
		var m Mode
		if h.TempRule != "" {
			m = Block
			if h.MonitorOnly {
				m = Monitor
			}
			if st.config.Off {
				m = Off
			}
		} else {
			m = st.config.ModeFor(rq.Method, rq.Path, call, h.Rule, h.Category)
		}
		if m == Off {
			continue
		}
		e := Event{ID: newEventID(), At: time.Now().UTC(), Rule: h.Rule, Category: h.Category, Severity: h.Severity, Title: h.Title,
			Action: "logged", Mode: m, Call: call, Method: rq.Method, Host: rq.Host, Path: rq.Path, Where: h.Where, Param: h.Name,
			Sample: sampleFor(h), ClientIP: rq.ClientIP, UserAgent: clip(rq.UserAgent, 300), AgentID: rq.AgentID, SessionID: rq.SessionID,
			User: rq.user(), Credential: rq.Credential, RequestID: rq.ID, TempRule: h.TempRule}
		if m == Block && !h.MonitorOnly && !lost {
			e.Action = "blocked"
		}
		// One request often opens the same file or sends the same statement
		// twice. That is one event.
		if first := rq.remember(h, e); first != nil {
			if stop == nil && first.Action == "blocked" {
				stop = &Blocked{Event: *first}
			}
			continue
		}
		if e.Action == "blocked" {
			p.counts.blocked.Add(1)
			if stop == nil {
				stop = &Blocked{Event: e}
			}
		}
		if p.o.OnEvent != nil {
			p.o.OnEvent(e)
		}
		if p.hasTok {
			select {
			case p.events <- e:
			default:
				p.dropped.Add(1)
			}
		}
	}
	return stop
}

// Stopped reports whether Stop agents is on.
func (p *Protector) Stopped() bool { return p.st.Load().config.Stopped }

// Check looks at one dangerous call made while handling the request in ctx.
// It returns *Blocked when the call must not happen. A call that belongs to
// no request is not checked.
func (p *Protector) Check(ctx context.Context, c Call) error {
	rq := RequestFrom(ctx)
	if p == nil || p.off || rq == nil {
		return nil
	}
	st := p.st.Load()
	if st.config.Off {
		return nil
	}
	start := time.Now()
	defer func() {
		p.counts.calls.Add(1)
		p.counts.micros.Add(time.Since(start).Microseconds())
	}()
	c.AllowHosts = st.config.AllowHosts
	h := st.rules.CheckCall(rq.inputs(), c)
	if h == nil {
		return nil
	}
	if b := p.decide(st, rq, c.Kind, []Hit{*h}); b != nil {
		return b
	}
	return nil
}
