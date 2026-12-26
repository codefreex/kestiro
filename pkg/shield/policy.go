// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("shield", 1, `
CREATE TABLE shield_policy(
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	version    INTEGER NOT NULL,
	body       TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE shield_policy_history(
	version    INTEGER PRIMARY KEY,
	body       TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE shield_rules(
	id             TEXT PRIMARY KEY,
	source         TEXT NOT NULL,
	finding_uid    TEXT NOT NULL DEFAULT '',
	finding_ref    TEXT NOT NULL DEFAULT '',
	project_id     TEXT NOT NULL DEFAULT '',
	title          TEXT NOT NULL,
	category       TEXT NOT NULL,
	method         TEXT NOT NULL DEFAULT '',
	path           TEXT NOT NULL,
	path_match     TEXT NOT NULL DEFAULT 'prefix',
	param          TEXT NOT NULL DEFAULT '',
	allow_pattern  TEXT NOT NULL DEFAULT '',
	mode           TEXT NOT NULL,
	created_at     TEXT NOT NULL,
	created_by     TEXT NOT NULL DEFAULT '',
	expires_at     TEXT NOT NULL DEFAULT '',
	removed_at     TEXT NOT NULL DEFAULT '',
	removed_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX shield_rules_finding ON shield_rules(finding_uid);
CREATE TABLE shield_meta(
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
);
INSERT INTO shield_meta(key, value) VALUES ('rules_version', 0);
CREATE TABLE shield_events(
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	uid          TEXT NOT NULL UNIQUE,
	at           TEXT NOT NULL,
	source       TEXT NOT NULL,
	category     TEXT NOT NULL,
	rule_id      TEXT NOT NULL,
	title        TEXT NOT NULL,
	severity     TEXT NOT NULL,
	action       TEXT NOT NULL,
	mode         TEXT NOT NULL DEFAULT '',
	method       TEXT NOT NULL DEFAULT '',
	host         TEXT NOT NULL DEFAULT '',
	path         TEXT NOT NULL DEFAULT '',
	location     TEXT NOT NULL DEFAULT '',
	param        TEXT NOT NULL DEFAULT '',
	sample       TEXT NOT NULL DEFAULT '',
	client_ip    TEXT NOT NULL DEFAULT '',
	user_agent   TEXT NOT NULL DEFAULT '',
	actor_kind   TEXT NOT NULL DEFAULT 'unknown',
	agent_id     TEXT NOT NULL DEFAULT '',
	request_id   TEXT NOT NULL DEFAULT '',
	temp_rule_id TEXT NOT NULL DEFAULT '',
	finding_ref  TEXT NOT NULL DEFAULT '',
	detail       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX shield_events_at ON shield_events(at);
CREATE INDEX shield_events_category ON shield_events(category);
`)
}

// Mode says what happens when a rule matches.
type Mode string

const (
	// ModeMonitor records the attack and lets the request through.
	ModeMonitor Mode = "monitor"
	// ModeBlock records the attack and refuses the request.
	ModeBlock Mode = "block"
	// ModeOff turns a rule off (only valid for rule settings).
	ModeOff Mode = "off"
)

// ParseMode reads monitor, block or off.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case ModeMonitor, "watch", "record":
		return ModeMonitor, nil
	case ModeBlock:
		return ModeBlock, nil
	case ModeOff, "disabled":
		return ModeOff, nil
	}
	return "", fmt.Errorf("unknown mode %q (use monitor or block)", s)
}

// Label is the customer-facing name of a mode.
func (m Mode) Label() string {
	switch m {
	case ModeMonitor:
		return "Monitor (record only)"
	case ModeBlock:
		return "Block"
	case ModeOff:
		return "Off"
	}
	return string(m)
}

// RouteMode sets the mode for every rule on one route, for one kind of
// dangerous call on that route, or both.
type RouteMode struct {
	Path   string `json:"path"`
	Method string `json:"method,omitempty"`
	Mode   Mode   `json:"mode,omitempty"`
	// Calls sets the mode of one kind of dangerous call (see CallKinds) that
	// the libraries inside the app watch on this route.
	Calls map[string]Mode `json:"calls,omitempty"`
}

// RateLimit bounds requests per client address.
type RateLimit struct {
	Enabled   bool    `json:"enabled"`
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

// Policy is the live configuration of the proxy. It is stored in the local
// database and re-read by running proxies, so a mode change takes effect
// without a restart (MON-003).
type Policy struct {
	Version int64 `json:"version"`
	// Mode is the default for every rule.
	Mode Mode `json:"mode"`
	// Routes override the mode for a path prefix (longest match wins).
	Routes []RouteMode `json:"routes,omitempty"`
	// Rules override the mode for a rule ID or a category. "off" disables.
	Rules map[string]Mode `json:"rules,omitempty"`
	// RateLimit is applied per client address.
	RateLimit RateLimit `json:"rate_limit"`
	// MaxBodyInspect is how many body bytes are inspected.
	MaxBodyInspect int64 `json:"max_body_inspect"`
	// FailClosed refuses requests that could not be inspected in full
	// (body over the limit, unreadable body) when the mode is block.
	FailClosed bool `json:"fail_closed"`
	// TrustedProxies are addresses or prefixes whose X-Forwarded-For header
	// is believed when finding the client address.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// Calls sets the mode of one kind of dangerous call for the whole app.
	Calls map[string]Mode `json:"calls,omitempty"`
	// AllowHosts are internal hosts (host or host:port) that the app may
	// call even when a request names them.
	AllowHosts []string `json:"allow_hosts,omitempty"`
	// Layers holds the settings of each protection layer (see Layers).
	Layers map[Layer]LayerSetting `json:"layers,omitempty"`
}

// DefaultMaxBody is the default number of body bytes inspected.
const DefaultMaxBody = 1 << 20

// DefaultPolicy starts in monitor mode (18 §5: monitor first).
func DefaultPolicy() Policy {
	return Policy{
		Mode:           ModeMonitor,
		RateLimit:      RateLimit{Enabled: true, PerSecond: 50, Burst: 100},
		MaxBodyInspect: DefaultMaxBody,
	}
}

// Validate checks a policy before it is saved.
func (p *Policy) Validate() error {
	var errs []string
	if p.Mode != ModeMonitor && p.Mode != ModeBlock {
		errs = append(errs, fmt.Sprintf("default mode must be monitor or block, not %q", p.Mode))
	}
	for i, r := range p.Routes {
		if !strings.HasPrefix(r.Path, "/") {
			errs = append(errs, fmt.Sprintf("route %d: the path must start with /", i+1))
		}
		if r.Mode == "" && len(r.Calls) == 0 || r.Mode != "" && !r.Mode.valid() {
			errs = append(errs, fmt.Sprintf("route %s: unknown mode %q", r.Path, r.Mode))
		}
		errs = append(errs, checkCalls("route "+r.Path+": ", r.Calls)...)
	}
	errs = append(errs, checkCalls("", p.Calls)...)
	errs = append(errs, checkLayers(p.Layers)...)
	for _, h := range p.AllowHosts {
		if h == "" || strings.ContainsAny(h, "/ @") {
			errs = append(errs, fmt.Sprintf("allowed host %q must be a host or host:port", h))
		}
	}
	normalizeRuleKeys(p)
	for k, m := range p.Rules {
		if m != ModeMonitor && m != ModeBlock && m != ModeOff {
			errs = append(errs, fmt.Sprintf("rule %s: unknown mode %q", k, m))
		}
		if !knownRule(k) {
			if _, ok := categoryByName(k); !ok {
				errs = append(errs, fmt.Sprintf("%q is not a rule or a category", k))
			}
		}
	}
	if p.RateLimit.Enabled && (p.RateLimit.PerSecond <= 0 || p.RateLimit.Burst < 1) {
		errs = append(errs, "rate limit needs a positive rate and a burst of at least 1")
	}
	if p.MaxBodyInspect <= 0 {
		p.MaxBodyInspect = DefaultMaxBody
	}
	if p.MaxBodyInspect > 64<<20 {
		errs = append(errs, "body inspection limit is at most 64 MiB")
	}
	for _, t := range p.TrustedProxies {
		if _, err := parsePrefix(t); err != nil {
			errs = append(errs, fmt.Sprintf("trusted proxy %q is not an address or prefix", t))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// normalizeRuleKeys stores short names (sqli, xss, ...) under the category
// name the engine looks up, so a hand-edited "sqli": "block" is not
// silently ignored.
func normalizeRuleKeys(p *Policy) {
	for k, m := range p.Rules {
		if c, ok := ParseCategory(k); ok && string(c) != k {
			if _, dup := p.Rules[string(c)]; !dup {
				p.Rules[string(c)] = m
			}
			delete(p.Rules, k)
		}
	}
}

func categoryByName(s string) (Category, bool) {
	for _, c := range Categories {
		if string(c) == s {
			return c, true
		}
	}
	return ParseCategory(s)
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// routeCovers reports whether a route setting applies to path. "/admin" and
// "/admin/" both cover /admin itself and everything under it.
func routeCovers(route, path string) bool {
	r := strings.TrimSuffix(route, "/")
	if r == "" || route == path {
		return true
	}
	return path == r || strings.HasPrefix(path, r+"/")
}

// routeMode returns the most specific route override for a request.
func (p *Policy) routeMode(method, path string) (Mode, bool) {
	best, bestLen := Mode(""), -1
	for _, r := range p.Routes {
		if r.Mode == "" || r.Method != "" && !strings.EqualFold(r.Method, method) {
			continue
		}
		if routeCovers(r.Path, path) && len(r.Path) > bestLen {
			best, bestLen = r.Mode, len(r.Path)
		}
	}
	return best, bestLen >= 0
}

// ruleMode returns the rule-level override (rule ID wins over category).
func (p *Policy) ruleMode(ruleID string, cat Category) (Mode, bool) {
	if m, ok := p.Rules[ruleID]; ok {
		return m, true
	}
	if m, ok := p.Rules[string(cat)]; ok {
		return m, true
	}
	return "", false
}

// disabled returns the rule IDs and categories turned off.
func (p *Policy) disabled() map[string]bool {
	out := map[string]bool{}
	for k, m := range p.Rules {
		if m == ModeOff {
			if c, ok := ParseCategory(k); ok {
				k = string(c)
			}
			out[k] = true
		}
	}
	return out
}

// ModeFor is the effective mode of a rule on a request. A route override
// wins over a rule override, which wins over the default. A route set to
// off means nothing is checked there.
func (p *Policy) ModeFor(method, path, ruleID string, cat Category) Mode {
	if m, ok := p.routeMode(method, path); ok {
		return m
	}
	if m, ok := p.ruleMode(ruleID, cat); ok {
		return m
	}
	return p.Mode
}

// ---------------------------------------------------------------------------
// Storage

// PolicyStore keeps the policy in the local database.
type PolicyStore struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *PolicyStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Load returns the stored policy or the default one.
func (s *PolicyStore) Load(ctx context.Context) (Policy, error) {
	var body string
	var version int64
	err := s.DB.QueryRowContext(ctx, `SELECT version, body FROM shield_policy WHERE id=1`).Scan(&version, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultPolicy(), nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("read monitoring policy: %w", err)
	}
	p := DefaultPolicy()
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return Policy{}, fmt.Errorf("read monitoring policy: %w", err)
	}
	normalizeRuleKeys(&p)
	p.Version = version
	return p, nil
}

// Version returns the stored policy version (0 when none is stored).
func (s *PolicyStore) Version(ctx context.Context) (int64, error) {
	var v int64
	err := s.DB.QueryRowContext(ctx, `SELECT version FROM shield_policy WHERE id=1`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read monitoring policy version: %w", err)
	}
	return v, nil
}

// Save validates and stores p with the next version number. Every saved
// version is kept in the history table.
func (s *PolicyStore) Save(ctx context.Context, p Policy, actor string) (Policy, error) {
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	sort.SliceStable(p.Routes, func(i, j int) bool { return p.Routes[i].Path < p.Routes[j].Path })
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, fmt.Errorf("save monitoring policy: %w", err)
	}
	defer tx.Rollback()
	var cur int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM shield_policy WHERE id=1`).Scan(&cur); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Policy{}, fmt.Errorf("save monitoring policy: %w", err)
	}
	p.Version = cur + 1
	b, err := json.Marshal(p)
	if err != nil {
		return Policy{}, err
	}
	at := s.now().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO shield_policy(id, version, body, updated_at, updated_by) VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET version=excluded.version, body=excluded.body, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		p.Version, string(b), at, actor); err != nil {
		return Policy{}, fmt.Errorf("save monitoring policy: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO shield_policy_history(version, body, updated_at, updated_by) VALUES(?,?,?,?)`,
		p.Version, string(b), at, actor); err != nil {
		return Policy{}, fmt.Errorf("save monitoring policy: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, fmt.Errorf("save monitoring policy: %w", err)
	}
	return p, nil
}

// Update loads the policy, applies change and saves it.
func (s *PolicyStore) Update(ctx context.Context, actor string, change func(*Policy) error) (Policy, error) {
	p, err := s.Load(ctx)
	if err != nil {
		return Policy{}, err
	}
	if err := change(&p); err != nil {
		return Policy{}, err
	}
	return s.Save(ctx, p, actor)
}

// SetMode changes the default, a route or a rule. scope is "" for the
// default, a path starting with / for a route, or a rule ID or category.
func SetMode(p *Policy, scope, method string, m Mode) error {
	switch {
	case scope == "":
		if m == ModeOff {
			return errors.New("the default mode must be monitor or block")
		}
		p.Mode = m
	case strings.HasPrefix(scope, "/"):
		for i, r := range p.Routes {
			if r.Path == scope && strings.EqualFold(r.Method, method) {
				p.Routes[i].Mode = m
				return nil
			}
		}
		p.Routes = append(p.Routes, RouteMode{Path: scope, Method: strings.ToUpper(method), Mode: m})
	default:
		key := scope
		if c, ok := ParseCategory(scope); ok {
			key = string(c)
		} else if !knownRule(scope) {
			if _, ok := categoryByName(scope); !ok {
				return fmt.Errorf("%q is not a rule, a category or a route (routes start with /)", scope)
			}
		}
		if p.Rules == nil {
			p.Rules = map[string]Mode{}
		}
		p.Rules[key] = m
	}
	return nil
}

// ClearMode removes a route or rule override.
func ClearMode(p *Policy, scope, method string) bool {
	if strings.HasPrefix(scope, "/") {
		for i, r := range p.Routes {
			if r.Path == scope && strings.EqualFold(r.Method, method) && r.Mode != "" {
				if len(r.Calls) > 0 {
					p.Routes[i].Mode = "" // the calls on this route keep their modes
				} else {
					p.Routes = append(p.Routes[:i], p.Routes[i+1:]...)
				}
				return true
			}
		}
		return false
	}
	key := scope
	if c, ok := ParseCategory(scope); ok {
		key = string(c)
	}
	if _, ok := p.Rules[key]; ok {
		delete(p.Rules, key)
		return true
	}
	return false
}

// CallKinds are the dangerous calls the libraries inside an app watch.
var CallKinds = []string{"sql", "shell", "file", "web", "deserialize", "template"}

// CallLabel is the customer-facing name of a kind of dangerous call.
func CallLabel(kind string) string {
	switch kind {
	case "sql":
		return "Database statements"
	case "shell":
		return "Programs and shell commands"
	case "file":
		return "File access"
	case "web":
		return "Outgoing web requests"
	case "deserialize":
		return "Loading stored objects"
	case "template":
		return "Templates"
	}
	return kind
}

// ParseCallKind reads a kind of dangerous call.
func ParseCallKind(s string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(s))
	switch k {
	case "database":
		k = "sql"
	case "command", "program":
		k = "shell"
	case "http", "url":
		k = "web"
	case "deserialise", "object":
		k = "deserialize"
	}
	if !slices.Contains(CallKinds, k) {
		return "", fmt.Errorf("unknown kind of call %q (use %s)", s, strings.Join(CallKinds, ", "))
	}
	return k, nil
}

func (m Mode) valid() bool { return m == ModeMonitor || m == ModeBlock || m == ModeOff }

func checkCalls(where string, calls map[string]Mode) []string {
	var errs []string
	for k, m := range calls {
		if !slices.Contains(CallKinds, k) {
			errs = append(errs, fmt.Sprintf("%sunknown kind of call %q", where, k))
		}
		if !m.valid() {
			errs = append(errs, fmt.Sprintf("%s%s: unknown mode %q", where, k, m))
		}
	}
	return errs
}

// SetCallMode sets the mode of one kind of dangerous call, for the whole app
// or for one route.
func SetCallMode(p *Policy, kind, route, method string, m Mode) error {
	kind, err := ParseCallKind(kind)
	if err != nil {
		return err
	}
	if route == "" {
		p.Calls = withMode(p.Calls, kind, m)
		return nil
	}
	for i, r := range p.Routes {
		if r.Path == route && strings.EqualFold(r.Method, method) {
			p.Routes[i].Calls = withMode(r.Calls, kind, m)
			return nil
		}
	}
	p.Routes = append(p.Routes, RouteMode{Path: route, Method: strings.ToUpper(method), Calls: map[string]Mode{kind: m}})
	return nil
}

func withMode(calls map[string]Mode, kind string, m Mode) map[string]Mode {
	out := map[string]Mode{kind: m}
	for k, v := range calls {
		if k != kind {
			out[k] = v
		}
	}
	return out
}

// ClearCallMode removes the setting of one kind of dangerous call.
func ClearCallMode(p *Policy, kind, route, method string) bool {
	kind, err := ParseCallKind(kind)
	if err != nil {
		return false
	}
	if route == "" {
		_, ok := p.Calls[kind]
		delete(p.Calls, kind)
		return ok
	}
	for i, r := range p.Routes {
		if r.Path != route || !strings.EqualFold(r.Method, method) {
			continue
		}
		if _, ok := r.Calls[kind]; !ok {
			return false
		}
		delete(r.Calls, kind)
		if r.Mode == "" && len(r.Calls) == 0 {
			p.Routes = append(p.Routes[:i], p.Routes[i+1:]...)
		}
		return true
	}
	return false
}
