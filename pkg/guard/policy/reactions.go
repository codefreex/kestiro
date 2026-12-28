// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Reaction is what Guard does when one of its own checks notices something
// that is not proof of harm: unusual behaviour, two agents changing the same
// thing, an id nobody showed the agent, an instruction saved in memory.
type Reaction string

const (
	// ReactOff does not look.
	ReactOff Reaction = "off"
	// ReactAlert records it and tells people; the call goes ahead.
	ReactAlert Reaction = "alert"
	// ReactHold asks a person first.
	ReactHold Reaction = "hold"
	// ReactBlock refuses the call.
	ReactBlock Reaction = "block"
)

// Reactions lists the accepted values, weakest first.
var Reactions = []Reaction{ReactOff, ReactAlert, ReactHold, ReactBlock}

// Valid reports whether r is one of Reactions.
func (r Reaction) Valid() bool { return r.rank() >= 0 }

func (r Reaction) rank() int {
	for i, k := range Reactions {
		if r == k {
			return i
		}
	}
	return -1
}

// Action is what the reaction means for a call.
func (r Reaction) Action() Action {
	switch r {
	case ReactHold:
		return RequireApproval
	case ReactBlock:
		return Deny
	}
	return Allow
}

// Defaults of the checks in "detect" when a policy does not name them. A
// check starts only when a policy asks for it; naming a tool's ids or memory
// asks for being told.
const (
	DefaultUnusualBehavior = ReactOff
	DefaultConflicts       = ReactOff
	DefaultUnseenIDs       = ReactAlert // only for arguments listed in tools.*.ids
	DefaultMemory          = ReactOff
)

// LearnDays and LearnCalls are what Guard must have seen of an agent before
// it can say what is unusual.
const (
	LearnDays  = 3
	LearnCalls = 50
)

// MemoryReaction is detect.memory, or an alert when a tool is marked as an
// agent's memory and detect.memory is not named.
func (p *Policy) MemoryReaction() Reaction {
	if p.Detect.Memory == "" {
		for _, t := range p.Tools {
			if t.Memory != "" {
				return ReactAlert
			}
		}
	}
	return p.Detect.Memory
}

// Monitored is the set with every layer only watching.
func (s *Set) Monitored() *Set {
	out := &Set{Layers: make([]*Compiled, len(s.Layers))}
	for i, l := range s.Layers {
		cp := *l
		cp.Mode = Monitor
		out.Layers[i] = &cp
	}
	return out
}

// WatchesBrowser reports whether a layer has browser rules or a rule that
// asks about a browser.
func (s *Set) WatchesBrowser() bool {
	for _, l := range s.Layers {
		if l.Policy.Browser != nil || l.browserRules {
			return true
		}
	}
	return false
}

func namesBrowser(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if strings.HasPrefix(k, "browser.") || namesBrowser(e) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(t, namesBrowser)
	}
	return false
}

// HasLimits reports whether a layer limits calls, spending, tokens or money.
func (s *Set) HasLimits() bool {
	for _, l := range s.Layers {
		if l.Policy.Limits != (Limits{}) || slices.ContainsFunc(l.rules, func(r compiledRule) bool { return r.then.Rate != nil }) {
			return true
		}
	}
	return false
}

// Reaction combines what the layers say about one check. Every layer that
// does not name it has the default, and the strictest layer counts, so a
// local policy cannot switch off what a central one checks. With
// enforcingOnly only the layers that enforce are asked; none gives "".
func (s *Set) Reaction(enforcingOnly bool, pick func(*Policy) Reaction, def Reaction) Reaction {
	out := Reaction("")
	for _, l := range s.Layers {
		if enforcingOnly && l.Mode != Enforce {
			continue
		}
		r := pick(l.Policy)
		if !r.Valid() {
			r = def
		}
		if r.rank() > out.rank() {
			out = r
		}
	}
	if out == "" && !enforcingOnly {
		return def
	}
	return out
}

// RateLimit is a limit that belongs to one rule: the calls the rule matches
// may run Calls times in any window of Per.
type RateLimit struct {
	Calls int           `json:"calls"`
	Per   time.Duration `json:"per"`
	// Over is what happens to further calls: deny (default) or
	// require_approval.
	Over Action `json:"over"`
	// By says whose calls count together: agent (default), user, session or
	// all.
	By string `json:"by"`
}

// MaxRateWindow bounds how far back a rule may count.
const MaxRateWindow = 24 * time.Hour

// Text says the limit in words, e.g. "10 in 1 hour".
func (r RateLimit) Text() string { return fmt.Sprintf("%d in %s", r.Calls, windowText(r.Per)) }

func windowText(d time.Duration) string {
	n, unit := int64(d/time.Second), "second"
	switch {
	case d%(24*time.Hour) == 0:
		n, unit = int64(d/(24*time.Hour)), "day"
	case d%time.Hour == 0:
		n, unit = int64(d/time.Hour), "hour"
	case d%time.Minute == 0:
		n, unit = int64(d/time.Minute), "minute"
	}
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

func compileRate(v any) (*RateLimit, string, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("rate_limit must be a block with calls and per, for example { calls: 10, per: 1h }")
	}
	r := &RateLimit{Over: Deny, By: "agent"}
	msg := ""
	for k, val := range m {
		switch k {
		case "calls":
			f, ok := toFloat(val)
			if !ok || f < 1 || f != float64(int(f)) {
				return nil, "", fmt.Errorf("rate_limit.calls must be a whole number of at least 1")
			}
			r.Calls = int(f)
		case "per":
			s, _ := val.(string)
			d, err := parseWindow(s)
			if err != nil {
				return nil, "", err
			}
			r.Per = d
		case "over":
			s, _ := val.(string)
			if a := Action(s); a == Deny || a == RequireApproval {
				r.Over = a
			} else {
				return nil, "", fmt.Errorf("rate_limit.over must be deny or require_approval")
			}
		case "by":
			s, _ := val.(string)
			switch s {
			case "agent", "user", "session", "all":
				r.By = s
			default:
				return nil, "", fmt.Errorf("rate_limit.by must be agent, user, session or all")
			}
		case "message":
			s, ok := val.(string)
			if !ok {
				return nil, "", fmt.Errorf("rate_limit.message must be text")
			}
			msg = s
		default:
			return nil, "", fmt.Errorf("rate_limit does not take %q (use calls, per, over, by or message)", k)
		}
	}
	if r.Calls == 0 {
		return nil, "", fmt.Errorf("rate_limit.calls is missing")
	}
	if r.Per == 0 {
		return nil, "", fmt.Errorf("rate_limit.per is missing, for example per: 1h")
	}
	return r, msg, nil
}

func parseWindow(s string) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "second":
		return time.Second, nil
	case "minute":
		return time.Minute, nil
	case "hour":
		return time.Hour, nil
	case "day", "24h", "1d":
		return 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil || d < time.Second {
		return 0, fmt.Errorf("rate_limit.per %q is not a time such as 1m, 1h or day", s)
	}
	if d > MaxRateWindow {
		return 0, fmt.Errorf("rate_limit.per %s is longer than one day", s)
	}
	return d, nil
}

func compileRedact(v any) ([]string, error) {
	names, err := stringList(v)
	if err != nil {
		return nil, fmt.Errorf("redact: %w", err)
	}
	for _, n := range names {
		if !knownDataType(n) {
			return nil, fmt.Errorf("redact: %q is not a known data type (use %s, or a kind such as aws_key)", n, dataTypeList())
		}
	}
	return names, nil
}

// BrowserRules say what an agent that drives a browser or a desktop may do
// (GRD-021). A check that is not named has the default of its line.
type BrowserRules struct {
	// AllowedSites, when set, are the only sites the agent may open. A site
	// covers its subdomains.
	AllowedSites []string `yaml:"allowed_sites,omitempty" json:"allowed_sites,omitempty"`
	BlockedSites []string `yaml:"blocked_sites,omitempty" json:"blocked_sites,omitempty"`
	Forms        Action   `yaml:"forms,omitempty" json:"forms,omitempty"`         // default allow
	Payments     Action   `yaml:"payments,omitempty" json:"payments,omitempty"`   // default deny
	SignIns      Action   `yaml:"sign_ins,omitempty" json:"sign_ins,omitempty"`   // default require_approval
	Downloads    Action   `yaml:"downloads,omitempty" json:"downloads,omitempty"` // default require_approval
	Uploads      Action   `yaml:"uploads,omitempty" json:"uploads,omitempty"`     // default require_approval
	Clipboard    Action   `yaml:"clipboard,omitempty" json:"clipboard,omitempty"` // default require_approval
	Scripts      Action   `yaml:"scripts,omitempty" json:"scripts,omitempty"`     // default require_approval
	// Screenshots is show, mask (default) or withhold.
	Screenshots string `yaml:"screenshots,omitempty" json:"screenshots,omitempty"`
}

// Screenshot settings.
const (
	ScreenshotsShow     = "show"
	ScreenshotsMask     = "mask"
	ScreenshotsWithhold = "withhold"
)

// For returns the action for one kind of browser step, with its default.
func (b *BrowserRules) For(kind string) Action {
	pick := func(a, def Action) Action {
		if a == "" {
			return def
		}
		return a
	}
	switch kind {
	case BrowserForm:
		return pick(b.Forms, Allow)
	case BrowserPayment:
		return pick(b.Payments, Deny)
	case BrowserSignIn:
		return pick(b.SignIns, RequireApproval)
	case BrowserDownload:
		return pick(b.Downloads, RequireApproval)
	case BrowserUpload:
		return pick(b.Uploads, RequireApproval)
	case BrowserClipboard:
		return pick(b.Clipboard, RequireApproval)
	case BrowserScript:
		return pick(b.Scripts, RequireApproval)
	}
	return Allow
}

// Kinds of browser steps (browser.action conditions use the same names).
const (
	BrowserOpen      = "open"
	BrowserClick     = "click"
	BrowserType      = "type"
	BrowserForm      = "form"
	BrowserPayment   = "payment"
	BrowserSignIn    = "sign_in"
	BrowserDownload  = "download"
	BrowserUpload    = "upload"
	BrowserClipboard = "clipboard"
	BrowserScript    = "script"
	BrowserLook      = "look"
)

// BrowserActions lists the kinds of steps a rule can name.
var BrowserActions = []string{BrowserOpen, BrowserClick, BrowserType, BrowserForm, BrowserPayment, BrowserSignIn,
	BrowserDownload, BrowserUpload, BrowserClipboard, BrowserScript, BrowserLook}

func (b *BrowserRules) check() error {
	for _, f := range []struct {
		name string
		a    Action
	}{{"forms", b.Forms}, {"payments", b.Payments}, {"sign_ins", b.SignIns}, {"downloads", b.Downloads},
		{"uploads", b.Uploads}, {"clipboard", b.Clipboard}, {"scripts", b.Scripts}} {
		if f.a != "" && f.a != Allow && f.a != RequireApproval && f.a != Deny {
			return fmt.Errorf("browser.%s: %q is not valid (use allow, require_approval or deny)", f.name, f.a)
		}
	}
	switch b.Screenshots {
	case "", ScreenshotsShow, ScreenshotsMask, ScreenshotsWithhold:
	default:
		return fmt.Errorf("browser.screenshots: %q is not valid (use show, mask or withhold)", b.Screenshots)
	}
	if b.AllowedSites != nil && len(b.AllowedSites) == 0 {
		return errors.New("browser.allowed_sites: " + noAllowedSites)
	}
	for _, l := range [][]string{b.AllowedSites, b.BlockedSites} {
		for _, s := range l {
			if err := checkSite(s); err != nil {
				return fmt.Errorf("browser: %w", err)
			}
		}
	}
	return nil
}

const noAllowedSites = "the list is empty, which would allow every site; name the sites, or leave it out"

// checkSite refuses what no address of a browser can match.
func checkSite(s string) error {
	h := siteHost(s)
	if slices.Contains(strings.Split(h, "."), "") || strings.ContainsFunc(h, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
	}) {
		return fmt.Errorf("%q is not a site such as example.com (it covers its subdomains; \"*\" can only stand in front, as in *.example.com)", s)
	}
	return nil
}

// siteHost is the host of a listed site or an address, written the way
// browsers write it: bücher.example is xn--bcher-kva.example.
func siteHost(s string) string {
	h := strings.TrimPrefix(domainOf(s), "*.")
	if a, err := idna.Lookup.ToASCII(h); err == nil {
		return a
	}
	return h // names such as my_host
}

// SiteIn reports whether a host or address is one of the listed sites or a
// subdomain of one.
func SiteIn(site string, list []string) bool {
	d := siteHost(site)
	return slices.ContainsFunc(list, func(s string) bool { return domainIn(d, []string{siteHost(s)}) })
}

// SiteOf is the lower-case host of an address, or "".
func SiteOf(address string) string { return domainOf(address) }

// BrowserLayers returns the browser rules of every layer that has some.
func (s *Set) BrowserLayers() []BrowserLayer {
	var out []BrowserLayer
	for _, l := range s.Layers {
		if l.Policy.Browser != nil {
			out = append(out, BrowserLayer{Rules: l.Policy.Browser, Enforcing: l.Mode == Enforce, Source: l.Source})
		}
	}
	return out
}

// BrowserLayer is the browser part of one policy layer.
type BrowserLayer struct {
	Rules     *BrowserRules
	Enforcing bool
	Source    string
}
