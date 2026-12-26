// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
)

// The one gate in front of every request to a programme's systems (GAP-048,
// DSK-003, DSK-009). It answers from what is written down here; it sends
// nothing to the target. Everything that is not clearly allowed is refused.

// Permission is a passed check: what may be tested, how fast, and how
// Kestiro has to identify itself.
type Permission struct {
	Decision *assets.Decision `json:"decision"`
	Program  *Program         `json:"-"`
	Match    ScopeItem        `json:"match"`
	Rate     float64          `json:"rate_per_second"`
	// UserAgent and Headers are sent with every request.
	UserAgent string            `json:"user_agent"`
	Headers   map[string]string `json:"headers,omitempty"`
	Until     time.Time         `json:"until"`
}

// DefaultRate is used when a programme names no rate.
const DefaultRate = 2.0

// ScopeAnswer explains a check to a person.
type ScopeAnswer struct {
	Target  string     `json:"target"`
	Allowed bool       `json:"allowed"`
	Why     string     `json:"why"`
	Match   *ScopeItem `json:"match,omitempty"`
}

// CheckTarget decides whether target may be tested in the programme now.
// A refusal has exit code 3 and is written to the log.
func (s *Service) CheckTarget(ctx context.Context, programID, target string) (*Permission, error) {
	perm, err := s.checkTarget(ctx, programID, target)
	if err != nil {
		if core.CodeOf(err) == core.ExitRefused {
			_ = s.record(ctx, requester, "target_refused", programID, map[string]any{"target": oneLine(target, 300), "why": err.Error()})
		}
		return nil, err
	}
	return perm, s.record(ctx, requester, "target_allowed", programID, map[string]any{"target": perm.Decision.Target.String(), "entry": perm.Match.Value, "address": perm.Decision.PinnedIP.String()})
}

// ExplainTarget is CheckTarget for a person who asks: a no is an answer
// here, not an error.
func (s *Service) ExplainTarget(ctx context.Context, programID, target string) (*ScopeAnswer, error) {
	a := &ScopeAnswer{Target: oneLine(target, 300)}
	perm, err := s.CheckTarget(ctx, programID, target)
	switch {
	case err == nil:
		a.Allowed, a.Match = true, &perm.Match
		a.Why = fmt.Sprintf("In scope through %s. At most %g requests a second, until %s.", perm.Match.Value, perm.Rate, perm.Until.Format("2 January 2006 15:04 UTC"))
	case core.CodeOf(err) == core.ExitRefused || core.CodeOf(err) == core.ExitUsage:
		a.Why = err.Error()
	default:
		return nil, err
	}
	return a, nil
}

func (s *Service) checkTarget(ctx context.Context, programID, target string) (*Permission, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, programID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	a := p.Authorization
	switch {
	case p.State != ProgramActive:
		return nil, core.Refused("%s is %s, so nothing is tested there", p.Name, p.State)
	case p.Rules.Automation.Answer == No:
		return nil, core.Refused("%s does not allow automated tools, so Kestiro sends it nothing", p.Name)
	case p.Rules.Automation.Answer != Yes:
		return nil, core.Refused("it is not written down that %s allows automated tools. Unknown counts as no", p.Name)
	case p.Rules.SafeHarbour != HarbourFull && p.Rules.SafeHarbour != HarbourPartial:
		return nil, core.Refused("%s has no written safe harbour on record", p.Name)
	case p.ExpiresAt != nil && !now.Before(*p.ExpiresAt):
		return nil, core.Refused("the policy of %s expired on %s", p.Name, p.ExpiresAt.Format("2 January 2006"))
	case p.Change != nil:
		return nil, core.Refused("the rules or scope of %s changed. A person has to look at the change first", p.Name)
	case a == nil:
		return nil, core.Refused("nobody has confirmed yet that %s allows testing with Kestiro", p.Name)
	case !now.Before(a.ExpiresAt):
		return nil, core.Refused("the confirmation for %s ran out on %s. Read the rules again and confirm again", p.Name, a.ExpiresAt.Format("2 January 2006"))
	case a.ScopeDigest != p.digest():
		return nil, core.Refused("the scope or rules of %s are not the ones that were confirmed", p.Name)
	case p.SyncedAt == nil || now.Sub(*p.SyncedAt) > SyncEvery:
		return nil, core.Refused("the scope of %s was last read more than a day ago. Read it again first", p.Name)
	}
	t, err := assets.ParseTarget(target)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	if t.Host == "" || t.Ident != "" {
		return nil, core.Usage("give a web address or a host name")
	}
	if t.HadCredentials {
		return nil, core.Refused("the address contains a user name or password. Leave them out")
	}
	host := strings.TrimSuffix(strings.ToLower(t.Host), ".")
	if assets.IsMetadataHost(host) {
		return nil, core.Refused("%s is a cloud metadata address and is never tested", host)
	}
	match, why := p.match(t)
	if match == nil {
		return nil, core.Refused("%s is outside the scope of %s: %s", t.String(), p.Name, why)
	}
	ips, err := s.resolve(ctx, host)
	if err != nil {
		return nil, core.Refused("%s has no address to test: %v", host, err)
	}
	for _, ip := range ips {
		if c := assets.ClassifyIP(ip); c != assets.ClassPublic {
			return nil, core.Refused("%s leads to %s, which is never tested in a programme", host, c.Label())
		}
		if out := p.excludedIP(ip); out != "" {
			return nil, core.Refused("%s leads to %s, which %s names as out of scope", host, ip, p.Name)
		}
	}
	d := &assets.Decision{Target: t, Env: assets.EnvProduction, IPs: ips, PinnedIP: ips[0], NonDestructiveOnly: true, CheckedAt: now, ProofExpiresAt: a.ExpiresAt,
		Asset: assets.Asset{ID: "programme:" + p.ID, Kind: assets.KindHost, Value: host, Env: assets.EnvProduction, Scheme: t.Scheme, Host: host, Port: t.Port, Path: t.Path, VerifiedAt: a.At, CreatedAt: p.CreatedAt}}
	perm := &Permission{Decision: d, Program: p, Match: *match, Rate: p.Rules.RatePerSecond, UserAgent: p.Rules.UserAgent, Headers: p.Rules.Headers, Until: a.ExpiresAt}
	if perm.Rate <= 0 {
		perm.Rate = DefaultRate
	}
	if perm.UserAgent == "" {
		perm.UserAgent = "Kestiro/" + core.Version + " (automated security research; programme " + string(p.Platform) + "/" + p.Handle + "; +https://kestiro.io/research)"
	}
	return perm, nil
}

func (s *Service) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return []net.IP{ip}, nil
	}
	var r assets.Resolver = net.DefaultResolver
	if s.o.Resolver != nil {
		r = s.o.Resolver
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("the name cannot be looked up")
	}
	var out []net.IP
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the name has no address")
	}
	return out, nil
}

// match finds the entry that allows t. An out-of-scope entry always wins.
func (p *Program) match(t assets.Target) (*ScopeItem, string) {
	for i := range p.Scope {
		if it := &p.Scope[i]; !it.InScope && it.forbids(t) {
			return nil, "the programme names " + it.Value + " as out of scope"
		}
	}
	for i := range p.Scope {
		if it := &p.Scope[i]; it.InScope && it.covers(t) {
			return it, ""
		}
	}
	return nil, "no entry of the programme covers it"
}

func (p *Program) excludedIP(ip net.IP) string {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "unknown"
	}
	for _, it := range p.Scope {
		if !it.InScope && it.forbidsIP(a.Unmap()) {
			return it.Value
		}
	}
	return ""
}

// forbids reports whether an out-of-scope entry names the target. People
// write exclusions as text ("dev-*.example.com", "the shop at
// shop.example.com, and forum.example.com"), so every address in the entry
// counts and a star stands for anything. covers, which allows, guesses
// nothing.
func (i ScopeItem) forbids(t assets.Target) bool {
	if i.covers(t) {
		return true
	}
	host := strings.TrimSuffix(strings.ToLower(t.Host), ".")
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && i.forbidsIP(a.Unmap()) {
		return true
	}
	for _, w := range words(i.Value) {
		if _, rest, ok := strings.Cut(w, "://"); ok {
			w = rest
		}
		addr, p, _ := strings.Cut(w, "/")
		_, h, port, _ := splitEntry(addr)
		if strings.HasPrefix(h, ".") {
			h = "*" + h
		}
		if !strings.Contains(h, ".") || !glob(h, host) || port != "" && port != targetPort(t) {
			continue
		}
		p, _, _ = strings.Cut(p, "?")
		p, _, _ = strings.Cut(p, "#")
		if p = strings.TrimSuffix(p, "/"); p == "" || p == "*" {
			return true
		}
		at, err := url.PathUnescape(t.Path)
		if err != nil {
			return true // a path nobody can read is not asked for on such a host
		}
		p, at = "/"+p, strings.ToLower(path.Clean("/"+at))
		if glob(p, at) || glob(p+"/*", at) {
			return true
		}
	}
	return false
}

// ipRange reads "192.0.2.10 - 192.0.2.20" and "192.0.2.10-20".
var ipRange = regexp.MustCompile(`\b((?:\d{1,3}\.){3})(\d{1,3})\s*(?:-|\x{2013}|to|until)\s*((?:\d{1,3}\.){3})?(\d{1,3})\b`)

// forbidsIP reports whether the entry names the address, a network or a
// range it is in.
func (i ScopeItem) forbidsIP(a netip.Addr) bool {
	for _, w := range append(words(i.Value), i.Value) {
		if inCIDR(w, a) || strings.Contains(w, "*") && strings.Count(w, ".") == 3 && glob(w, a.String()) {
			return true
		}
	}
	for _, m := range ipRange.FindAllStringSubmatch(i.Value, -1) {
		from, err := netip.ParseAddr(m[1] + m[2])
		if m[3] == "" {
			m[3] = m[1]
		}
		to, err2 := netip.ParseAddr(m[3] + m[4])
		if err == nil && err2 == nil && from.Compare(a) <= 0 && a.Compare(to) <= 0 {
			return true
		}
	}
	return false
}

// words splits an entry into what may be addresses, in small letters.
func words(v string) []string {
	out := strings.FieldsFunc(strings.ToLower(v), func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;|()<>[]{}\"'`\u2018\u2019\u201c\u201d", r)
	})
	for i := range out {
		out[i] = strings.TrimRight(out[i], ".:!?")
	}
	return out
}

// glob matches v with a pattern in which a star stands for anything.
func glob(pattern, v string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == v
	}
	if !strings.HasPrefix(v, parts[0]) {
		return false
	}
	v = v[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		n := strings.Index(v, p)
		if n < 0 {
			return false
		}
		v = v[n+len(p):]
	}
	return strings.HasSuffix(v, parts[len(parts)-1])
}

// covers reports whether an entry names the target.
func (i ScopeItem) covers(t assets.Target) bool {
	host := strings.TrimSuffix(strings.ToLower(t.Host), ".")
	switch i.Kind {
	case "wildcard", "host", "url":
		scheme, h, port, p := splitEntry(i.Value)
		if !hostCovers(h, host) || port != "" && port != targetPort(t) {
			return false
		}
		if i.InScope {
			if port == "" && t.Port != 0 && t.Port != 80 && t.Port != 443 {
				return false // a port nobody named
			}
			if scheme != "" && t.Scheme != "" && scheme != t.Scheme && !(scheme == "http" && t.Scheme == "https") {
				return false
			}
		}
		return pathCovers(p, t.Path, !i.InScope)
	case "cidr":
		a, err := netip.ParseAddr(strings.Trim(host, "[]"))
		return err == nil && inCIDR(i.Value, a.Unmap())
	}
	return false
}

func targetPort(t assets.Target) string {
	switch {
	case t.Port != 0:
		return fmt.Sprint(t.Port)
	case t.Scheme == "http":
		return "80"
	}
	return "443"
}

// splitEntry reads "https://*.example.com:8443/app/*".
func splitEntry(v string) (scheme, host, port, p string) {
	v = strings.TrimSpace(v)
	if a, b, ok := strings.Cut(v, "://"); ok {
		scheme, v = strings.ToLower(a), b
	}
	if scheme == "*" {
		scheme = ""
	}
	host, p, _ = strings.Cut(v, "/")
	host = strings.ToLower(host)
	if h, pt, err := net.SplitHostPort(host); err == nil {
		host, port = h, pt
	}
	if port == "*" {
		port = ""
	}
	if p = strings.TrimSuffix(strings.TrimSuffix("/"+p, "*"), "/"); p == "/" {
		p = ""
	}
	return scheme, strings.TrimSuffix(host, "."), port, p
}

// hostCovers matches a host against an entry. "*.example.com" covers names
// below example.com and not example.com itself, unless the programme names
// that too. A star is only read as a whole first label.
func hostCovers(entry, host string) bool {
	if entry == "" || host == "" {
		return false
	}
	if base, ok := strings.CutPrefix(entry, "*."); ok {
		return strings.Contains(base, ".") && !strings.Contains(base, "*") && strings.HasSuffix(host, "."+base)
	}
	return entry == host
}

// pathCovers compares a path with an entry. Capitals are only ignored where
// the entry forbids something: /App is not what a programme allows with /app.
func pathCovers(entry, target string, anyCase bool) bool {
	if entry == "" {
		return true
	}
	target, err := url.PathUnescape(target)
	if err != nil {
		return false
	}
	target = path.Clean("/" + target)
	if anyCase {
		entry, target = strings.ToLower(entry), strings.ToLower(target)
	}
	return target == entry || strings.HasPrefix(target, entry+"/")
}

func inCIDR(v string, a netip.Addr) bool {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().Contains(a)
	}
	x, err := netip.ParseAddr(v)
	return err == nil && x.Unmap() == a
}

// scopeKind guesses what an entry is.
func scopeKind(v string) string {
	v = strings.TrimSpace(v)
	low := strings.ToLower(v)
	if _, err := netip.ParsePrefix(v); err == nil {
		return "cidr"
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return "cidr"
	}
	if _, ok := repoKey(v); ok {
		return "repo"
	}
	_, host, _, p := splitEntry(low)
	switch {
	case strings.ContainsAny(low, " \t"):
		return "other"
	case strings.HasPrefix(host, "*."):
		return "wildcard"
	case strings.Contains(low, "://") || p != "":
		return "url"
	case strings.Contains(host, ".") && !strings.Contains(host, "*"):
		return "host"
	}
	return "other"
}

// repoHosts are the code hosts whose addresses name a repository.
var repoHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true}

// repoKey turns the address of a repository into "host/owner/name".
func repoKey(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "git+")
	if rest, ok := strings.CutPrefix(v, "git@"); ok {
		v = "https://" + strings.Replace(rest, ":", "/", 1)
	}
	if !strings.Contains(v, "://") {
		v = "https://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", false
	}
	host := strings.TrimPrefix(u.Hostname(), "www.")
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	if !repoHosts[host] && !strings.HasSuffix(u.Path, ".git") {
		return "", false
	}
	return host + "/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git"), true
}

// SameRepo reports whether two addresses name the same repository.
func SameRepo(a, b string) bool {
	x, ok := repoKey(a)
	y, ok2 := repoKey(b)
	return ok && ok2 && x == y
}

// checkRepo decides whether research on a repository fits the programme it
// was chosen for. The programme has to name the repository.
func (p *Program) checkRepo(repo string) (*ScopeItem, error) {
	want, ok := repoKey(repo)
	if !ok {
		return nil, core.Usage("%q is not the address of a repository", clip(repo, 200))
	}
	if p.State != ProgramActive {
		return nil, core.Refused("%s is %s", p.Name, p.State)
	}
	var found *ScopeItem
	for i := range p.Scope {
		it := &p.Scope[i]
		if !it.InScope {
			for _, w := range words(it.Value) {
				if k, ok := repoKey(w); ok && glob(k, want) {
					return nil, core.Refused("%s names this repository as out of scope", p.Name)
				}
			}
			continue
		}
		if k, ok := repoKey(it.Value); ok && k == want {
			found = it
		}
	}
	if found == nil {
		return nil, core.Refused("the scope of %s does not name this repository", p.Name)
	}
	return found, nil
}

// Transport puts the programme's rules on every request of a test: an address
// it names as out of scope is never asked for, also not after a redirect, and
// each request carries the identification the programme wants.
func (p *Permission) Transport(next http.RoundTripper) http.RoundTripper {
	return &scopeTransport{perm: p, next: next}
}

type scopeTransport struct {
	perm *Permission
	next http.RoundTripper
}

func (t *scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	if t.perm == nil || t.perm.Program == nil {
		return refuse(core.Refused("no programme allows this request"))
	}
	target, err := assets.ParseTarget(req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath())
	if err != nil {
		return refuse(core.Refused("this address cannot be checked against the scope: %v", err))
	}
	if match, why := t.perm.Program.match(target); match == nil {
		return refuse(core.Refused("%s is outside the scope of %s: %s", target.String(), t.perm.Program.Name, why))
	}
	r := req.Clone(req.Context())
	r.Header.Set("User-Agent", t.perm.UserAgent)
	for k, v := range t.perm.Headers {
		r.Header.Set(k, v)
	}
	return t.next.RoundTrip(r)
}
