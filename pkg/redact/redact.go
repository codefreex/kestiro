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
	re   *regexp.Regexp
	// group selects the submatch to replace (0 = whole match).
	group int
	check func(string) bool
	// at, when set, looks at the text around a match and drops it when false.
	at func(s string, start, end int) bool
	// need are words, in lower case, of which a text must hold one. Looking
	// for a word is far quicker than running the pattern.
	need []string
}

var rules = []rule{
	{kind: KindPrivateKey, re: regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----`), need: []string{"private key-----"}},
	// The start of a key whose end is not in the text, as in a few lines of a file.
	{kind: KindPrivateKey, re: regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----(?:(?:\s|\\[nr]|["'+,])*[A-Za-z0-9+/=]{16,})+`), need: []string{"private key-----"}},
	{kind: KindAnthropic, re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{20,}`), need: []string{"sk-ant-"}},
	{kind: KindOpenAI, re: regexp.MustCompile(`sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}`), at: notInsideWord, need: []string{"sk-"}},
	{kind: KindAWSKey, re: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b`), need: []string{"akia", "asia", "agpa", "aida", "aroa"}},
	{kind: KindAWSKey, re: regexp.MustCompile(`(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`), group: 1, need: []string{"aws_secret_access_key"}},
	{kind: KindGitHub, re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b`), need: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
	{kind: KindSlack, re: regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`), need: []string{"xox"}},
	{kind: KindStripe, re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), need: []string{"sk_", "rk_"}},
	{kind: KindGoogle, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), need: []string{"aiza"}},
	{kind: KindJWT, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`), need: []string{"eyj"}},
	{kind: KindConnURL, re: regexp.MustCompile(`\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@`), group: 1, need: []string{"://"}},
	{kind: KindBearer, re: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)`), group: 1, need: []string{"bearer"}},
	{kind: KindPassword, re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s]{6,})["']`), group: 1, need: []string{"passw", "pwd", "secret", "key", "token"}},
	{kind: KindPassword, re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*=\s*([^\s"'#;]{6,})`), group: 1, need: []string{"passw", "pwd", "secret", "key", "token"}},
	{kind: KindEmail, re: regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), need: []string{"@"}},
	{kind: KindCard, re: regexp.MustCompile(`\b(?:\d[ \-]?){13,19}\b`), check: luhn},
	{kind: KindIPv4, re: regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`), check: notLoopbackOrZero},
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
	lower := strings.ToLower(s)
	for _, r := range rules {
		if o.Skip[r.kind] || (r.kind == KindIPv4 && !o.IncludeIPs) || !holds(lower, r.need) {
			continue
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(s, -1) {
			a, b := loc[0], loc[1]
			if r.group > 0 && len(loc) > 2*r.group+1 && loc[2*r.group] >= 0 {
				a, b = loc[2*r.group], loc[2*r.group+1]
			}
			if r.check != nil && !r.check(s[a:b]) {
				continue
			}
			// A key can follow inside the text that was dropped: look on from there.
			for r.at != nil && !r.at(s, a, b) {
				next := r.re.FindStringIndex(s[a+1 : b])
				if next == nil {
					b = -1
					break
				}
				a, b = a+1+next[0], a+1+next[1]
			}
			if b < 0 {
				continue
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
		ms = append(ms, ipv6(s)...)
	}
	if o.Personal {
		ms = append(ms, personal(s, lower, o.Skip)...)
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

// notInsideWord is false when the "sk-" of a match is the end of a longer word
// and what follows reads like more words. A key right after an escaped line
// break (\nsk-...) or glued to other text still counts.
func notInsideWord(s string, start, end int) bool {
	i := start
	for i > 0 && (s[i-1]|0x20 >= 'a' && s[i-1]|0x20 <= 'z') {
		i--
	}
	if i == start {
		return true
	}
	if i > 0 && s[i-1] == '\\' {
		if i++; i == start { // only the letter of the escape stands before the key
			return true
		}
	}
	word := strings.ToLower(s[i:start]) + "sk"
	for _, w := range skWords {
		if strings.HasSuffix(word, w) {
			return false
		}
	}
	// Another word: a key has a long unbroken part, names have short ones.
	longest, run := 0, 0
	for _, c := range []byte(s[start:end]) {
		if c == '-' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest >= 16
}
