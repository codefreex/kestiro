// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package redact removes secrets and personal data before text leaves the
// machine (model calls, logs, UI). INT-004, ENT-009.
//
// Two modes:
//   - String: one-way masking for logs and UI ("[REDACTED:aws_key]").
//   - Session: reversible placeholders for model calls. The mapping stays in
//     memory on the local machine; Restore puts real values back into the
//     model's answer locally.
package redact

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Kind of sensitive value.
type Kind string

const (
	KindAWSKey     Kind = "aws_key"
	KindGitHub     Kind = "github_token"
	KindSlack      Kind = "slack_token"
	KindStripe     Kind = "stripe_key"
	KindOpenAI     Kind = "openai_key"
	KindAnthropic  Kind = "anthropic_key"
	KindGoogle     Kind = "google_key"
	KindPrivateKey Kind = "private_key"
	KindJWT        Kind = "jwt"
	KindPassword   Kind = "password"
	KindBearer     Kind = "bearer_token"
	KindConnURL    Kind = "connection_url"
	KindEmail      Kind = "email"
	KindCard       Kind = "card_number"
	KindIPv4       Kind = "ip" // IPv6 too
	KindGeneric    Kind = "secret"
)

type rule struct {
	kind Kind
	*search
	// group selects the submatch to replace (0 = whole match).
	group int
	check func(string) bool
	// from, when set, says where in a match the value starts, or -1.
	from func(s string, start, end int) int
	// need are words, in lower case, of which a text must hold one. Looking
	// for a word is far quicker than running the pattern.
	need []string
}

var rules = []rule{
	{kind: KindPrivateKey, search: anywhere(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----`), need: []string{"private key-----"}},
	// The start of a key whose end is not in the text, as in a few lines of a file.
	{kind: KindPrivateKey, search: anywhere(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----(?:(?:\s|\\[nr]|["'+,])*[A-Za-z0-9+/=]{16,})+`), need: []string{"private key-----"}},
	{kind: KindAnthropic, search: anywhere(`sk-ant-[A-Za-z0-9_\-]{20,}`), need: []string{"sk-ant-"}},
	{kind: KindOpenAI, search: anywhere(`sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}`), from: keyStart, need: []string{"sk-"}},
	{kind: KindAWSKey, search: within(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b`, 0, ""), need: []string{"akia", "asia", "agpa", "aida", "aroa"}},
	{kind: KindAWSKey, search: starting(`(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`, "aws_secret_access_key"), group: 1, need: []string{"aws_secret_access_key"}},
	{kind: KindGitHub, search: within(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b`, 0, "_"), need: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
	{kind: KindSlack, search: within(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`, 0, "xox"), need: []string{"xox"}},
	{kind: KindStripe, search: within(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`, 0, "k_"), need: []string{"sk_", "rk_"}},
	{kind: KindGoogle, search: within(`\bAIza[0-9A-Za-z_\-]{35}\b`, 0, "AIza"), need: []string{"aiza"}},
	{kind: KindJWT, search: within(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`, 0, "eyJ"), need: []string{"eyj"}},
	{kind: KindConnURL, search: within(`\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@`, 0, "://"), group: 1, need: []string{"://"}},
	{kind: KindBearer, search: starting(`(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)`, "bearer"), group: 1, need: []string{"bearer"}},
	{kind: KindPassword, search: starting(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s]{6,})["']`, "password", "passwd", "pwd", "secret", "api", "access", "client"), group: 1, need: []string{"passw", "pwd", "secret", "key", "token"}},
	{kind: KindPassword, search: starting(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*=\s*([^\s"'#;]{6,})`, "password", "passwd", "pwd", "secret", "api", "access", "client"), group: 1, need: []string{"passw", "pwd", "secret", "key", "token"}},
	{kind: KindEmail, search: within(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`, 0, "@"), need: []string{"@"}},
	{kind: KindCard, search: within(`\b(?:\d[ \-]?){13,19}\b`, 13, ""), check: luhn},
	{kind: KindIPv4, search: within(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`, 4, "."), check: notLoopbackOrZero},
}

// Match is one sensitive value found in text.
type Match struct {
	Kind  Kind `json:"kind"`
	Start int  `json:"start"`
	End   int  `json:"end"`
}

// Options select what to redact. The zero value finds credentials, e-mail
// addresses and card numbers.
type Options struct {
	// IncludeIPs adds IPv4 and IPv6 addresses.
	IncludeIPs bool
	// Personal adds names, phone numbers, national identity numbers and bank
	// accounts. String and the masking of model calls always use it.
	Personal bool
	Skip     map[Kind]bool
	// Own leaves out what AddFinder added.
	Own bool
}

var finders []func(string) []Match

// AddFinder adds a way to find credentials to every function of this package.
// pkg/scan adds the key formats of all services that it knows, so what a scan
// reports is also masked in model calls, logs and on screens. Call it from an
// init function.
func AddFinder(f func(string) []Match) { finders = append(finders, f) }

// Find returns non-overlapping matches, earliest and longest first.
func Find(s string, o Options) []Match {
	var ms []Match
	t := newText(s)
	for _, r := range rules {
		if o.Skip[r.kind] || (r.kind == KindIPv4 && !o.IncludeIPs) || !holds(t.lower, r.need) {
			continue
		}
		for _, loc := range r.all(t) {
			a, b := loc[0], loc[1]
			if r.group > 0 && len(loc) > 2*r.group+1 && loc[2*r.group] >= 0 {
				a, b = loc[2*r.group], loc[2*r.group+1]
			}
			if r.check != nil && !r.check(s[a:b]) {
				continue
			}
			if r.from != nil {
				if a = r.from(s, a, b); a < 0 {
					continue
				}
			}
			ms = append(ms, Match{Kind: r.kind, Start: a, End: b})
		}
	}
	if !o.Own && !o.Skip[KindGeneric] {
		for _, f := range finders {
			ms = append(ms, f(s)...)
		}
	}
	if o.IncludeIPs && !o.Skip[KindIPv4] {
		ms = append(ms, ipv6(t)...)
	}
	if o.Personal {
		ms = append(ms, personal(t, o.Skip)...)
	}
	sort.Slice(ms, func(i, j int) bool {
		if ms[i].Start != ms[j].Start {
			return ms[i].Start < ms[j].Start
		}
		return ms[i].End > ms[j].End
	})
	out := ms[:0]
	last := -1
	for _, m := range ms {
		if m.Start < last {
			// Two values that overlap: hide both, not only the first. A
			// password in user:password@host also looks like the start of an
			// e-mail address: together they are a secret.
			p := &out[len(out)-1]
			if m.End > last {
				p.End, last = m.End, m.End
			}
			if m.Kind.Secret() && (!p.Kind.Secret() || p.Kind == KindGeneric) {
				p.Kind = m.Kind
			}
			continue
		}
		out = append(out, m)
		last = m.End
	}
	return out
}

// holds reports whether s has one of the words; no words are always there.
func holds(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return len(words) == 0
}

// String masks every sensitive value one-way. Safe for logs and UI.
func String(s string) string {
	return replace(s, Find(s, Options{Personal: true}), func(m Match, _ string) string {
		return "[REDACTED:" + string(m.Kind) + "]"
	})
}

// Secrets masks keys and passwords only. It is for the names of the people on
// record: who approved something, who did it. Everything else goes through
// String, which also masks personal data.
func Secrets(s string) string {
	return replace(s, slices.DeleteFunc(Find(s, Options{}), func(m Match) bool { return !m.Kind.Secret() }), func(m Match, _ string) string {
		return "[REDACTED:" + string(m.Kind) + "]"
	})
}

// Contains reports whether s holds any sensitive value.
func Contains(s string) bool { return len(Find(s, Options{})) > 0 }

func replace(s string, ms []Match, f func(Match, string) string) string {
	if len(ms) == 0 {
		return s
	}
	var b strings.Builder
	prev := 0
	for _, m := range ms {
		b.WriteString(s[prev:m.Start])
		b.WriteString(f(m, s[m.Start:m.End]))
		prev = m.End
	}
	b.WriteString(s[prev:])
	return b.String()
}

// Session holds reversible placeholders for one model conversation.
// The same value always maps to the same placeholder within a session.
type Session struct {
	mu      sync.Mutex
	opts    Options
	byValue map[string]string
	byPH    map[string]string
	counter map[Kind]int
}

// NewSession creates a reversible redaction session.
func NewSession(o Options) *Session {
	return &Session{opts: o, byValue: map[string]string{}, byPH: map[string]string{}, counter: map[Kind]int{}}
}

// Redact replaces sensitive values with placeholders like «KST_EMAIL_1».
func (s *Session) Redact(text string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return replace(text, Find(text, s.opts), func(m Match, v string) string {
		if ph, ok := s.byValue[v]; ok {
			return ph
		}
		s.counter[m.Kind]++
		ph := fmt.Sprintf("«KST_%s_%d»", strings.ToUpper(string(m.Kind)), s.counter[m.Kind])
		s.byValue[v] = ph
		s.byPH[ph] = v
		return ph
	})
}

var phRe = regexp.MustCompile(`«KST_[A-Z_]+_\d+»`)

// Restore puts the real values back. Call only on the local machine.
func (s *Session) Restore(text string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return phRe.ReplaceAllStringFunc(text, func(ph string) string {
		if v, ok := s.byPH[ph]; ok {
			return v
		}
		return ph
	})
}

// Count returns how many distinct values were redacted.
func (s *Session) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byValue)
}

func luhn(s string) bool {
	var digits []int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

func notLoopbackOrZero(s string) bool {
	return !strings.HasPrefix(s, "127.") && s != "0.0.0.0" && !strings.HasPrefix(s, "255.")
}

// skWords are the words that end in "sk" and are followed by a dash in names,
// such as task-list-item or schibsted-grotesk-latin.
var skWords = []string{"task", "desk", "disk", "risk", "ask", "mask", "flask", "kiosk", "grotesk", "asterisk", "obelisk", "brisk", "dusk", "husk", "musk", "tusk"}

// keyStart returns where the key stands in a match of the sk- pattern, or -1.
// The "sk-" of a longer word is dropped, and a key can follow after it.
func keyStart(s string, a, b int) int {
	long := lastLongPart(s, a, b)
	for insideWord(s, a, long) {
		next := strings.Index(s[a+1:b], "sk-")
		if next < 0 {
			return -1
		}
		a += 1 + next
		if b-a < len("sk-")+20 { // too short for a key
			return -1
		}
	}
	return a
}

// lastLongPart returns where the last part between dashes of 16 characters or
// more starts in s[a:b], or -1. A key has a long unbroken part, names have
// short ones.
func lastLongPart(s string, a, b int) int {
	end := b
	for i := b - 1; i >= a; i-- {
		if s[i] == '-' {
			end = i
		} else if end-i >= 16 && (i == a || s[i-1] == '-') {
			return i
		}
	}
	return -1
}

// insideWord is true when the "sk-" at start is the end of a longer word and
// what follows, where the last long part starts at long, reads like more
// words. A key right after an escaped line break (\nsk-...) or glued to other
// text still counts.
func insideWord(s string, start, long int) bool {
	i := start
	for i > 0 && (s[i-1]|0x20 >= 'a' && s[i-1]|0x20 <= 'z') {
		i--
	}
	if i == start {
		return false
	}
	if i > 0 && s[i-1] == '\\' {
		if i++; i == start { // only the letter of the escape stands before the key
			return false
		}
	}
	word := strings.ToLower(s[i:start]) + "sk"
	for _, w := range skWords {
		if strings.HasSuffix(word, w) {
			return true
		}
	}
	return long <= start
}
