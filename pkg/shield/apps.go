// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// appRulesFile is the rule file every library ships with. The original is
// sdks/spec/rules.json.
//
//go:embed apprules.json
var appRulesFile []byte

// The two kinds of signed file a library accepts. The name is part of what
// is signed, so one can never be passed off as the other.
const (
	AppRulesFormat  = "kestiro-app-rules/1"
	AppConfigFormat = "kestiro-app-config/1"
)

type appRuleHead struct {
	Format  string `json:"format"`
	Version int64  `json:"version"`
	Request []struct {
		ID string `json:"id"`
	} `json:"request"`
	Calls []struct {
		ID string `json:"id"`
	} `json:"calls"`
}

var appRules = sync.OnceValue(func() appRuleHead {
	var h appRuleHead
	if err := json.Unmarshal(appRulesFile, &h); err != nil {
		panic("read built-in app rules: " + err.Error())
	}
	return h
})

// knownRule reports whether id is a rule of the proxy or of the libraries.
func knownRule(id string) bool {
	if _, ok := RuleByID(id); ok {
		return true
	}
	if _, ok := HostRules[id]; ok {
		return true
	}
	h := appRules()
	for _, l := range [][]struct {
		ID string `json:"id"`
	}{h.Request, h.Calls} {
		for _, r := range l {
			if r.ID == id {
				return true
			}
		}
	}
	return false
}

// Envelope is a signed file.
type Envelope struct {
	Payload string `json:"payload"`
	Key     string `json:"key"`
	Sig     string `json:"sig"`
}

// SealAppFile signs payload for one purpose.
func SealAppFile(purpose string, payload []byte, key ed25519.PrivateKey) Envelope {
	sum := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return Envelope{Payload: base64.StdEncoding.EncodeToString(payload), Key: hex.EncodeToString(sum[:8]),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(purpose+"\n"), payload...)))}
}

func (e Envelope) open(purpose string, key ed25519.PublicKey) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("read signed file: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil || !ed25519.Verify(key, append([]byte(purpose+"\n"), b...), sig) {
		return nil, errors.New("read signed file: the signature does not match")
	}
	return b, nil
}

// ---------------------------------------------------------------------------
// Connected apps

// Kinds of connection.
const (
	// KindApp is an app with a Kestiro library inside.
	KindApp = "app"
	// KindLogs is a source that sends logs or traces.
	KindLogs = "logs"
)

// App is one app whose library talks to Kestiro, or one source of logs.
type App struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Mode      Mode       `json:"mode,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy string     `json:"created_by,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	secret    string
}

// ErrNoApp means that no connected app has the given ID or name.
var ErrNoApp = errors.New("there is no connected app with this name or ID")

// AppStore keeps the connected apps. Only a hash of each app's secret is kept.
type AppStore struct{ DB *sql.DB }

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("make a secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Add connects an app. The token is returned once and cannot be read again.
// It carries the public key that signs this app's settings.
func (s *AppStore) Add(ctx context.Context, name, actor string, pub ed25519.PublicKey) (App, string, error) {
	a, secret, err := s.add(ctx, KindApp, name, actor)
	return a, "kapp1." + a.ID + "." + secret + "." + hex.EncodeToString(pub), err
}

// AddLogs connects a source of logs and traces. The key is returned once.
func (s *AppStore) AddLogs(ctx context.Context, name, actor string) (App, string, error) {
	a, secret, err := s.add(ctx, KindLogs, name, actor)
	return a, a.ID + "." + secret, err
}

func (s *AppStore) add(ctx context.Context, kind, name, actor string) (App, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return App{}, "", errors.New("give it a name of at most 80 characters")
	}
	if a, err := s.Get(ctx, name); err == nil && a.RevokedAt == nil {
		return App{}, "", fmt.Errorf("%q is connected already", name)
	}
	id, err := randomHex(6)
	if err != nil {
		return App{}, "", err
	}
	secret, err := randomHex(24)
	if err != nil {
		return App{}, "", err
	}
	prefix := "app_"
	if kind == KindLogs {
		prefix = "log_"
	}
	a := App{ID: prefix + id, Name: name, Kind: kind, CreatedAt: time.Now().UTC(), CreatedBy: actor}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO shield_apps(id, name, kind, secret_hash, created_at, created_by) VALUES(?,?,?,?,?,?)`,
		a.ID, a.Name, kind, hashSecret(secret), a.CreatedAt.Format(time.RFC3339Nano), actor); err != nil {
		return App{}, "", fmt.Errorf("connect app: %w", err)
	}
	return a, secret, s.changed(ctx)
}

func (s *AppStore) changed(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `UPDATE shield_meta SET value=value+1 WHERE key='apps_version'`); err != nil {
		return fmt.Errorf("save connected apps: %w", err)
	}
	return nil
}

func (s *AppStore) query(ctx context.Context, where string, args ...any) ([]App, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, kind, secret_hash, mode, created_at, created_by, revoked_at FROM shield_apps `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read connected apps: %w", err)
	}
	defer rows.Close()
	out := []App{}
	for rows.Next() {
		var a App
		var created, revoked string
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.secret, &a.Mode, &created, &a.CreatedBy, &revoked); err != nil {
			return nil, fmt.Errorf("read connected apps: %w", err)
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if t, err := time.Parse(time.RFC3339Nano, revoked); err == nil {
			a.RevokedAt = &t
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// List returns the connected apps; with all, disconnected ones too.
func (s *AppStore) List(ctx context.Context, all bool) ([]App, error) {
	if all {
		return s.query(ctx, `ORDER BY created_at`)
	}
	return s.query(ctx, `WHERE revoked_at='' ORDER BY created_at`)
}

// Get finds an app by ID or name; connected apps come first.
func (s *AppStore) Get(ctx context.Context, ref string) (App, error) {
	l, err := s.query(ctx, `WHERE id=? OR name=? ORDER BY revoked_at<>'', created_at DESC LIMIT 1`, ref, ref)
	if err != nil {
		return App{}, err
	}
	if len(l) == 0 {
		return App{}, ErrNoApp
	}
	return l[0], nil
}

// Revoke disconnects an app: its token stops working at once. The app
// itself goes on running.
func (s *AppStore) Revoke(ctx context.Context, ref, actor string) (App, error) {
	a, err := s.Get(ctx, ref)
	if err != nil {
		return a, err
	}
	if a.RevokedAt != nil {
		return a, fmt.Errorf("%s is disconnected already", a.Name)
	}
	now := time.Now().UTC()
	if _, err := s.DB.ExecContext(ctx, `UPDATE shield_apps SET revoked_at=?, revoked_by=? WHERE id=?`, now.Format(time.RFC3339Nano), actor, a.ID); err != nil {
		return a, fmt.Errorf("disconnect app: %w", err)
	}
	a.RevokedAt = &now
	return a, s.changed(ctx)
}

// SetMode gives one app its own default mode. An empty mode follows the
// setting of the layer again.
func (s *AppStore) SetMode(ctx context.Context, ref string, m Mode) (App, error) {
	if m != "" && !m.valid() {
		return App{}, fmt.Errorf("unknown mode %q", m)
	}
	a, err := s.Get(ctx, ref)
	if err != nil {
		return a, err
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE shield_apps SET mode=? WHERE id=?`, string(m), a.ID); err != nil {
		return a, fmt.Errorf("save app mode: %w", err)
	}
	a.Mode = m
	return a, s.changed(ctx)
}

// AddRules stores a newer rule file signed by Kestiro. Connected apps get it
// at once.
func (s *AppStore) AddRules(ctx context.Context, file []byte, key ed25519.PublicKey, actor string) (int64, error) {
	var env Envelope
	if err := json.Unmarshal(file, &env); err != nil {
		return 0, fmt.Errorf("read rule file: %w", err)
	}
	b, err := env.open(AppRulesFormat, key)
	if err != nil {
		return 0, err
	}
	var h appRuleHead
	if err := json.Unmarshal(b, &h); err != nil || h.Format != AppRulesFormat || len(h.Request) == 0 || len(h.Calls) == 0 {
		return 0, errors.New("read rule file: it is not a complete rule file for apps")
	}
	cur, _, err := s.latestRules(ctx)
	if err != nil {
		return 0, err
	}
	if h.Version <= cur {
		return 0, fmt.Errorf("rule version %d is not newer than version %d, which is in use", h.Version, cur)
	}
	text, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO shield_app_rules(version, envelope, added_at, added_by) VALUES(?,?,?,?)`,
		h.Version, string(text), time.Now().UTC().Format(time.RFC3339Nano), actor); err != nil {
		return 0, fmt.Errorf("save rule file: %w", err)
	}
	return h.Version, s.changed(ctx)
}

// latestRules returns the rule version in use and its signed file, which is
// nil when it is the version that ships with every library.
func (s *AppStore) latestRules(ctx context.Context) (int64, *Envelope, error) {
	var v int64
	var text string
	err := s.DB.QueryRowContext(ctx, `SELECT version, envelope FROM shield_app_rules ORDER BY version DESC LIMIT 1`).Scan(&v, &text)
	built := appRules().Version
	if errors.Is(err, sql.ErrNoRows) || err == nil && v <= built {
		return built, nil, nil
	}
	if err != nil {
		return 0, nil, fmt.Errorf("read rule file: %w", err)
	}
	var env Envelope
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return 0, nil, fmt.Errorf("read rule file: %w", err)
	}
	return v, &env, nil
}

// ---------------------------------------------------------------------------
// Settings for the libraries

type appRoute struct {
	Path   string          `json:"path"`
	Method string          `json:"method,omitempty"`
	Mode   Mode            `json:"mode,omitempty"`
	Calls  map[string]Mode `json:"calls,omitempty"`
}

type appTempRule struct {
	ID           string     `json:"id"`
	Title        string     `json:"title"`
	Attack       Category   `json:"attack"`
	Method       string     `json:"method,omitempty"`
	Path         string     `json:"path"`
	PathMatch    string     `json:"path_match"`
	Param        string     `json:"param,omitempty"`
	AllowPattern string     `json:"allow_pattern,omitempty"`
	Mode         Mode       `json:"mode"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

type appConfig struct {
	Format        string          `json:"format"`
	Version       int64           `json:"version"`
	App           string          `json:"app"`
	Mode          Mode            `json:"mode"`
	Calls         map[string]Mode `json:"calls,omitempty"`
	Routes        []appRoute      `json:"routes,omitempty"`
	Rules         map[string]Mode `json:"rules,omitempty"`
	TempRules     []appTempRule   `json:"temp_rules,omitempty"`
	AllowHosts    []string        `json:"allow_hosts,omitempty"`
	MaxBody       int64           `json:"max_body"`
	OnLoss        string          `json:"on_loss"`
	LossAfter     int             `json:"loss_after"`
	Stopped       bool            `json:"stopped"`
	StoppedAgents []string        `json:"stopped_agents,omitempty"`
	Off           bool            `json:"off"`
}

// StopState says which agents are stopped.
type StopState struct {
	All    bool
	Agents []string
}

func (p *Policy) appConfig(a App, rules []TempRule, stop StopState) appConfig {
	layer := p.LayerSetting(LayerApp)
	c := appConfig{Format: AppConfigFormat, App: a.ID, Mode: layer.Mode, Calls: p.Calls, Rules: p.Rules, AllowHosts: p.AllowHosts,
		MaxBody: p.MaxBodyInspect, OnLoss: layer.WhenAway, LossAfter: int(AwayAfter / time.Second), Stopped: stop.All, StoppedAgents: stop.Agents}
	if a.Mode != "" {
		c.Mode = a.Mode
	}
	if c.Mode == ModeOff {
		// "Off" for one app or for the layer wins over every route.
		c.Mode, c.Off = ModeMonitor, true
	}
	for _, r := range p.Routes {
		c.Routes = append(c.Routes, appRoute(r))
	}
	for _, t := range rules {
		c.TempRules = append(c.TempRules, appTempRule{ID: t.ID, Title: t.Title, Attack: t.Attack, Method: t.Method, Path: t.Path,
			PathMatch: t.PathMatch, Param: t.Param, AllowPattern: t.AllowPattern, Mode: t.Mode, ExpiresAt: t.ExpiresAt})
	}
	return c
}

// ---------------------------------------------------------------------------
// Receiver

// AppReceiver gives the libraries inside apps their signed settings and
// takes in what they saw.
type AppReceiver struct {
	Policies *PolicyStore
	Rules    *RuleStore
	Apps     *AppStore
	Running  *RunningStore
	// Sink stores events (normally a Recorder).
	Sink Sink
	// Key signs the settings. Its public half is part of every app token.
	Key ed25519.PrivateKey
	// Stops says which agents are stopped. May be nil.
	Stops func() StopState
	// Every is how often the settings are read (default 500 ms).
	Every time.Duration
	// ErrorLog is told about problems. May be nil.
	ErrorLog func(error)

	mu       sync.Mutex
	apps     map[string]App
	configs  map[string]Envelope
	seen     []byte // what the settings were made of
	version  int64
	rulesVer int64
	rulesEnv *Envelope
	changed  chan struct{}
	stats    map[string]Running
	logs     map[string]*logSource
	// Google checks the sender of Pub/Sub messages. Nil refuses them unless
	// they carry a log key.
	Google *GoogleSender
}

func (a *AppReceiver) logf(format string, args ...any) {
	if a.ErrorLog != nil {
		a.ErrorLog(fmt.Errorf(format, args...))
	}
}

// Refresh reads the settings and wakes waiting libraries when they changed.
func (a *AppReceiver) Refresh(ctx context.Context) error {
	p, err := a.Policies.Load(ctx)
	if err != nil {
		return err
	}
	rules, err := a.Rules.Active(ctx)
	if err != nil {
		return err
	}
	apps, err := a.Apps.List(ctx, false)
	if err != nil {
		return err
	}
	rulesVer, rulesEnv, err := a.Apps.latestRules(ctx)
	if err != nil {
		return err
	}
	var stop StopState
	if a.Stops != nil {
		stop = a.Stops()
	}
	var configs []appConfig
	for _, x := range apps {
		if x.Kind == KindApp {
			configs = append(configs, p.appConfig(x, rules, stop))
		}
	}
	seen, err := json.Marshal([]any{configs, rulesVer})
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	known := make(map[string]App, len(apps))
	for _, x := range apps {
		known[x.ID] = x
	}
	a.apps = known // the hashes may differ even when the settings do not
	if bytes.Equal(seen, a.seen) {
		return nil
	}
	// Libraries never take older settings, so the number must grow across
	// restarts and when several receivers share a database.
	v := time.Now().UnixMilli()
	if err := a.Policies.DB.QueryRowContext(ctx, `UPDATE shield_meta SET value=MAX(value+1, ?) WHERE key='app_config_version' RETURNING value`, v).Scan(&v); err != nil {
		return fmt.Errorf("save settings version: %w", err)
	}
	sealed := make(map[string]Envelope, len(configs))
	for _, c := range configs {
		c.Version = v
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		sealed[c.App] = SealAppFile(AppConfigFormat, b, a.Key)
	}
	a.seen, a.configs, a.version, a.rulesVer, a.rulesEnv = seen, sealed, v, rulesVer, rulesEnv
	if a.changed != nil {
		close(a.changed)
	}
	a.changed = make(chan struct{})
	return nil
}

// Run reads the settings until ctx ends. Send on wake to read them at once
// (used for Stop agents).
func (a *AppReceiver) Run(ctx context.Context, wake <-chan struct{}) {
	every := a.Every
	if every <= 0 {
		every = 500 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	report := time.NewTicker(5 * time.Second)
	defer report.Stop()
	for {
		select {
		case <-ctx.Done():
			a.saveStats(context.Background())
			return
		case <-report.C:
			a.saveStats(ctx)
			continue
		case <-t.C:
		case <-wake:
		}
		if err := a.Refresh(ctx); err != nil && ctx.Err() == nil {
			a.logf("read the settings: %w", err)
		}
	}
}

func (a *AppReceiver) saveStats(ctx context.Context) {
	if a.Running == nil {
		return
	}
	a.mu.Lock()
	stats := a.stats
	a.stats = nil
	a.mu.Unlock()
	for _, r := range stats {
		if err := a.Running.Seen(ctx, r); err != nil {
			a.logf("%w", err)
		}
	}
}

// Handler serves the libraries.
func (a *AppReceiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/app/config", a.serveConfig)
	mux.HandleFunc("POST /v1/app/events", a.serveEvents)
	a.mountLogs(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

// auth finds the app of a request.
func (a *AppReceiver) auth(w http.ResponseWriter, r *http.Request) (App, bool) {
	x, ok := a.find(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), KindApp)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "The app token is not known here. Connect the app again with kestiro runtime apps add.", http.StatusUnauthorized)
	}
	return x, ok
}

// find returns the connection that key belongs to. The comparison takes the
// same time for every wrong secret.
func (a *AppReceiver) find(key, kind string) (App, bool) {
	id, secret, _ := strings.Cut(key, ".")
	a.mu.Lock()
	x, ok := a.apps[id]
	a.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(x.secret)) != 1 || !ok || x.Kind != kind {
		return App{}, false
	}
	return x, true
}

const maxWait = 30 * time.Second

func (a *AppReceiver) serveConfig(w http.ResponseWriter, r *http.Request) {
	app, ok := a.auth(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	rulesAfter, _ := strconv.ParseInt(q.Get("rules_after"), 10, 64)
	wait, _ := strconv.Atoi(q.Get("wait"))
	timeout := time.NewTimer(min(time.Duration(max(wait, 0))*time.Second, maxWait))
	defer timeout.Stop()
	for {
		a.mu.Lock()
		changed, version := a.changed, a.version
		env, have := a.configs[app.ID]
		answer := struct {
			Config *Envelope `json:"config,omitempty"`
			Rules  *Envelope `json:"rules,omitempty"`
		}{}
		if have && version > after {
			answer.Config = &env
		}
		if a.rulesVer > rulesAfter {
			answer.Rules = a.rulesEnv
		}
		a.mu.Unlock()
		if answer.Config != nil || answer.Rules != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		if !have {
			// The app was disconnected while it waited.
			http.Error(w, "The app is not connected any more.", http.StatusUnauthorized)
			return
		}
		select {
		case <-timeout.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		case <-changed:
		}
	}
}

type appEvent struct {
	ID         string      `json:"id"`
	At         time.Time   `json:"at"`
	Rule       string      `json:"rule"`
	Category   string      `json:"category"`
	Severity   string      `json:"severity"`
	Title      string      `json:"title"`
	Action     string      `json:"action"`
	Mode       string      `json:"mode"`
	Call       string      `json:"call"`
	Method     string      `json:"method"`
	Host       string      `json:"host"`
	Path       string      `json:"path"`
	Where      string      `json:"where"`
	Param      string      `json:"param"`
	Sample     string      `json:"sample"`
	ClientIP   string      `json:"client_ip"`
	UserAgent  string      `json:"user_agent"`
	AgentID    string      `json:"agent_id"`
	SessionID  string      `json:"session_id"`
	User       string      `json:"user"`
	Credential *Credential `json:"credential"`
	RequestID  string      `json:"request_id"`
	TempRule   string      `json:"temp_rule"`
}

type appReport struct {
	Library string `json:"library"`
	PID     int    `json:"pid"`
	// Instance names what was counted together when that is more than one
	// process, such as all PHP workers of a server.
	Instance string     `json:"instance"`
	Program  string     `json:"program"`
	Dropped  int64      `json:"dropped"`
	Requests int64      `json:"requests"`
	Calls    int64      `json:"calls"`
	Blocked  int64      `json:"blocked"`
	Micros   int64      `json:"micros"`
	Events   []appEvent `json:"events"`
}

var eventID = regexp.MustCompile(`^evt_[0-9a-f]{12,40}$`)

// maxReport bounds one report of a library.
const maxReport = 2 << 20

func (a *AppReceiver) serveEvents(w http.ResponseWriter, r *http.Request) {
	app, ok := a.auth(w, r)
	if !ok {
		return
	}
	var rep appReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReport)).Decode(&rep); err != nil {
		http.Error(w, "The report could not be read.", http.StatusBadRequest)
		return
	}
	if len(rep.Events) > 500 {
		http.Error(w, "A report holds at most 500 events.", http.StatusRequestEntityTooLarge)
		return
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	lib := clip(rep.Library, 40)
	for _, e := range rep.Events {
		if ev, ok := e.event(app, lib, rep); ok && a.Sink != nil {
			a.Sink.Record(ev)
		}
	}
	perRequest := 0.0
	if rep.Requests > 0 {
		perRequest = float64(rep.Micros) / float64(rep.Requests)
	}
	who := clip(rep.Instance, 40)
	if who == "" {
		who = strconv.Itoa(rep.PID)
	}
	run := Running{Layer: LayerApp, Instance: app.ID + "/" + from + "/" + who, About: app.Name,
		Stats: map[string]any{"app": app.ID, "library": lib, "program": clip(rep.Program, 100), "requests": rep.Requests, "calls": rep.Calls,
			"blocked": rep.Blocked, "dropped": rep.Dropped, "micros_per_request": perRequest}}
	a.mu.Lock()
	if a.stats == nil {
		a.stats = map[string]Running{}
	}
	a.stats[run.Instance] = run
	a.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// event turns a library's report into a stored event. The library runs in
// the customer's app, so everything it says is checked and cut.
func (e appEvent) event(app App, library string, rep appReport) (Event, bool) {
	sev, err := core.ParseSeverity(e.Severity)
	cat, known := categoryByName(e.Category)
	if e.Category == "temporary_rule" {
		cat, known = CatTempRule, true
	}
	if err != nil || !known || !eventID.MatchString(e.ID) || e.Action != ActionBlocked && e.Action != ActionLogged {
		return Event{}, false
	}
	now := time.Now().UTC()
	if e.At.After(now.Add(5*time.Minute)) || e.At.Before(now.Add(-7*24*time.Hour)) {
		e.At = now
	}
	m, _ := ParseMode(e.Mode)
	detail := map[string]any{"app": app.Name, "library": library, "process_id": rep.PID, "program": clip(rep.Program, 100)}
	set := func(k, v string) {
		if v != "" {
			detail[k] = clip(v, 200)
		}
	}
	set("call", e.Call)
	set("session_id", e.SessionID)
	set("user", account(e.User))
	ev := Event{UID: e.ID, At: e.At, Source: SourceApp, Category: cat, RuleID: clip(e.Rule, 100), Title: e.Title, Severity: sev, Action: e.Action, Mode: m,
		Method: clip(e.Method, 20), Host: e.Host, Path: e.Path, Location: clip(e.Where, 40), Param: e.Param, Sample: e.Sample,
		ClientIP: clip(e.ClientIP, 64), UserAgent: e.UserAgent, RequestID: clip(e.RequestID, 100),
		TempRuleID: clip(e.TempRule, 60), Detail: detail}
	var cred *Credential
	if c := e.Credential; c != nil {
		cred = &Credential{Kind: clip(c.Kind, 20), Fingerprint: clip(c.Fingerprint, 20), Subject: clip(c.Subject, 100)}
	}
	browser := strings.HasPrefix(e.UserAgent, "Mozilla/") && cred != nil && cred.Kind == "session"
	identify(clip(e.AgentID, 100), e.UserAgent, browser, nil, cred).apply(&ev)
	return ev, true
}

// PublicKey returns the public half that goes into app tokens.
func PublicKey(key ed25519.PrivateKey) ed25519.PublicKey {
	pub, _ := key.Public().(ed25519.PublicKey)
	return pub
}
