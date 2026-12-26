// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Mode says what happens when an attack is seen.
type Mode string

const (
	Monitor Mode = "monitor" // record it
	Block   Mode = "block"   // record it and stop it
	Off     Mode = "off"
)

const configFormat = "kestiro-app-config/1"

// Route sets modes for one route and everything below it.
type Route struct {
	Path   string          `json:"path"`
	Method string          `json:"method,omitempty"`
	Mode   Mode            `json:"mode,omitempty"`
	Calls  map[string]Mode `json:"calls,omitempty"`
}

// TempRule is a temporary block rule that stands in for a fix.
type TempRule struct {
	ID           string     `json:"id"`
	Title        string     `json:"title"`
	Attack       string     `json:"attack"`
	Method       string     `json:"method,omitempty"`
	Path         string     `json:"path"`
	PathMatch    string     `json:"path_match,omitempty"`
	Param        string     `json:"param,omitempty"`
	AllowPattern string     `json:"allow_pattern,omitempty"`
	Mode         Mode       `json:"mode"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`

	allow *regexp.Regexp
}

// Config is the signed set of choices a customer made in Kestiro.
type Config struct {
	Format     string          `json:"format"`
	Version    int64           `json:"version"`
	App        string          `json:"app"`
	Mode       Mode            `json:"mode"`
	Calls      map[string]Mode `json:"calls,omitempty"`
	Routes     []Route         `json:"routes,omitempty"`
	Rules      map[string]Mode `json:"rules,omitempty"`
	TempRules  []*TempRule     `json:"temp_rules,omitempty"`
	AllowHosts []string        `json:"allow_hosts,omitempty"`
	MaxBody    int64           `json:"max_body,omitempty"`
	// OnLoss says what blocking does when Kestiro cannot be reached for
	// LossAfter seconds: keep (keep the last settings) or monitor.
	OnLoss    string `json:"on_loss,omitempty"`
	LossAfter int    `json:"loss_after,omitempty"`
	// Stopped is set while Stop agents is on.
	Stopped bool `json:"stopped,omitempty"`
	// StoppedAgents are the agents that were stopped one by one.
	StoppedAgents []string `json:"stopped_agents,omitempty"`
	// Off turns the library off without a restart.
	Off bool `json:"off,omitempty"`
}

func (c *Config) compile() error {
	if c.Format != configFormat {
		return fmt.Errorf("read settings: unknown format %q", c.Format)
	}
	if c.Mode != Block && c.Mode != Off {
		c.Mode = Monitor
	}
	for _, t := range c.TempRules {
		if t.AllowPattern != "" {
			re, err := regexp.Compile("^(?:" + t.AllowPattern + ")$")
			if err != nil {
				return fmt.Errorf("read settings: rule %s: %w", t.ID, err)
			}
			t.allow = re
		}
	}
	return nil
}

func covers(route, path string) bool {
	r := strings.TrimSuffix(route, "/")
	return r == "" || route == path || path == r || strings.HasPrefix(path, r+"/")
}

// ModeFor returns the mode for a rule on a route. call is empty for a check
// of the request itself. The most specific choice wins: this kind of call
// on this route, the route, this kind of call, the rule, its category, then
// the default. Turning a kind of call off applies everywhere except where a
// route says otherwise for that same kind.
func (c *Config) ModeFor(method, path, call, rule, category string) Mode {
	if c.Off {
		return Off
	}
	var routeMode, routeCall Mode
	bestMode, bestCall := -1, -1
	for _, r := range c.Routes {
		if r.Method != "" && !strings.EqualFold(r.Method, method) || !covers(r.Path, path) {
			continue
		}
		if r.Mode != "" && len(r.Path) > bestMode {
			routeMode, bestMode = r.Mode, len(r.Path)
		}
		if m := r.Calls[call]; call != "" && m != "" && len(r.Path) > bestCall {
			routeCall, bestCall = m, len(r.Path)
		}
	}
	if routeCall != "" {
		return routeCall
	}
	m := c.Calls[call]
	switch {
	case call != "" && m == Off:
		return Off
	case routeMode != "":
		return routeMode
	case call != "" && m != "":
		return m
	}
	if m := c.Rules[rule]; m != "" {
		return m
	}
	if m := c.Rules[category]; m != "" {
		return m
	}
	return c.Mode
}

// matchTemp returns the temporary block rules the request breaks.
func (c *Config) matchTemp(r *Rules, method, path string, inputs []Input, now time.Time) []Hit {
	var out []Hit
	for _, t := range c.TempRules {
		if t.Mode == Off || t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) || t.Method != "" && !strings.EqualFold(t.Method, method) {
			continue
		}
		if t.PathMatch == "exact" && path != t.Path && path != strings.TrimSuffix(t.Path, "/") || t.PathMatch != "exact" && !covers(t.Path, path) {
			continue
		}
		h := Hit{Rule: "temporary:" + t.ID, Category: "temporary_rule", Severity: "high", Title: t.Title, TempRule: t.ID, MonitorOnly: t.Mode != Block}
		switch {
		case t.Attack == "all":
			h.Where = "path"
			out = append(out, h)
			continue
		case t.Param == "":
			for _, m := range r.ScanRequest(inputs) {
				if m.Category == t.Attack {
					h.Where, h.Name, h.Sample = m.Where, m.Name, m.Sample
					out = append(out, h)
					break
				}
			}
			continue
		}
		for _, in := range inputs {
			if in.Where == "header" || in.Where == "path" || in.Where == "query_name" || in.Where == "body" || !namesParam(in.Name, t.Param) {
				continue
			}
			bad := t.allow != nil && !t.allow.MatchString(in.Value)
			if !bad {
				n := r.normalize(in.Value)
				if s := r.Strict[t.Attack]; s != nil {
					bad = s.re.MatchString(n.form(s.Form)) || t.Attack == "path_traversal" && n.hadNUL
				} else if t.Attack == "server_side_request_forgery" {
					kind, _ := r.addressIn(in.Name, n.decoded)
					bad = kind != ""
				}
			}
			if bad {
				h.Where, h.Name, h.Sample = in.Where, in.Name, clip(in.Value, 200)
				out = append(out, h)
				break
			}
		}
	}
	return out
}

// Envelope is a signed file.
type Envelope struct {
	Payload string `json:"payload"`
	Key     string `json:"key"`
	Sig     string `json:"sig"`
}

// open checks the signature and returns the signed bytes. The purpose is
// part of what is signed, so rules can never be passed off as settings.
func (e *Envelope) open(purpose string, key ed25519.PublicKey) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("read signed file: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return nil, fmt.Errorf("read signed file: %w", err)
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(purpose+"\n"), b...), sig) {
		return nil, errors.New("read signed file: the signature does not match")
	}
	return b, nil
}

// OpenConfig checks and reads signed settings.
func OpenConfig(e *Envelope, key ed25519.PublicKey) (*Config, error) {
	b, err := e.open(configFormat, key)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	return &c, c.compile()
}

// OpenRules checks and reads a signed rule file.
func OpenRules(e *Envelope, keys []ed25519.PublicKey) (*Rules, error) {
	err := errors.New("read signed file: no key")
	for _, k := range keys {
		var b []byte
		if b, err = e.open(rulesFormat, k); err == nil {
			return ParseRules(b)
		}
	}
	return nil, err
}

// token is what an app needs to connect: kapp1.<id>.<secret>.<public key>.
type token struct {
	id, secret string
	key        ed25519.PublicKey
}

func parseToken(s string) (token, error) {
	p := strings.Split(strings.TrimSpace(s), ".")
	if len(p) != 4 || p[0] != "kapp1" || p[1] == "" || p[2] == "" {
		return token{}, errors.New("the Kestiro app token is not complete")
	}
	k, err := hex.DecodeString(p[3])
	if err != nil || len(k) != ed25519.PublicKeySize {
		return token{}, errors.New("the Kestiro app token is not complete")
	}
	return token{p[1], p[2], k}, nil
}

// namesParam reports whether an input is the parameter a rule is about. A
// nested JSON field counts by its last name too.
func namesParam(name, param string) bool {
	n, p := asciiLower(name), asciiLower(param)
	return n == p || strings.HasSuffix(n, "."+p)
}
