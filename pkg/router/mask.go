// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// privacy wraps one redact.Session with the user's own extra rules (host name
// suffixes and exact terms from redaction in the config). Values are swapped
// for placeholders before a request leaves the machine and put back in the
// answer locally.
type privacy struct {
	sess    *redact.Session
	rules   []*maskRule
	byValue map[string]string
	byPH    map[string]string
	counter map[string]int
}

type maskRule struct {
	label string // HOST or TERM
	re    *regexp.Regexp
	// group is the submatch to hide (0 = the whole match).
	group int
	// keep leaves a match alone when it returns true.
	keep func(string) bool
	// tldOnly keeps a match only when its last label ends the host name, so
	// code such as jdk.internal.misc is left alone.
	tldOnly bool
}

// internalTLDs are suffixes reserved or widely used for private networks.
// Host names ending in them are internal by definition and are always
// hidden, even when the user configured no host_suffixes. Other host names in
// web addresses are hidden too, unless they belong to a public service
// (publichosts.go).
var internalTLDs = []string{"internal", "intranet", "corp", "lan", "localdomain", "home.arpa"}

var internalHostRule = &maskRule{label: "HOST", tldOnly: true, re: regexp.MustCompile(
	`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:` + strings.Join(quoteAll(internalTLDs), "|") + `)\b`)}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = regexp.QuoteMeta(s)
	}
	return out
}

// compileMasks builds the extra rules once per router.
func compileMasks(r config.Redaction) []*maskRule {
	out := []*maskRule{internalHostRule}
	if len(r.HostSuffixes) > 0 {
		var alts []string
		for _, s := range r.HostSuffixes {
			s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
			if s != "" {
				alts = append(alts, regexp.QuoteMeta(s))
			}
		}
		if len(alts) > 0 {
			sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
			out = append(out, &maskRule{label: "HOST", re: regexp.MustCompile(
				`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)*(?:` + strings.Join(alts, "|") + `)\b`)})
		}
	}
	if len(r.Terms) > 0 {
		var alts []string
		for _, t := range r.Terms {
			if t = strings.TrimSpace(t); t != "" {
				alts = append(alts, regexp.QuoteMeta(t))
			}
		}
		if len(alts) > 0 {
			sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
			out = append(out, &maskRule{label: "TERM", re: regexp.MustCompile(`(?i)(?:` + strings.Join(alts, "|") + `)`)})
		}
	}
	if !r.ShowHosts {
		out = append(out, webHostRule)
	}
	return out
}

func newPrivacy(rules []*maskRule) *privacy {
	return &privacy{
		// IPs are included for model calls (INT-004: hosts and IPs too), and so
		// are names, phone numbers and the like.
		sess:    redact.NewSession(redact.Options{IncludeIPs: true, Personal: true}),
		rules:   rules,
		byValue: map[string]string{},
		byPH:    map[string]string{},
		counter: map[string]int{},
	}
}

// Redact runs the built-in detectors first (so an e-mail address on an
// internal domain is hidden whole), then the user's rules.
func (p *privacy) Redact(s string) string {
	s = p.sess.Redact(s)
	for _, r := range p.rules {
		s = outsidePlaceholders(s, func(seg string) string {
			locs := r.re.FindAllStringSubmatchIndex(seg, -1)
			if len(locs) == 0 {
				return seg
			}
			var b strings.Builder
			prev := 0
			for _, l := range locs {
				l = l[2*r.group : 2*r.group+2]
				if l[0] < prev || r.tldOnly && continuesAfter(seg, l[1]) || r.keep != nil && r.keep(seg[l[0]:l[1]]) {
					continue
				}
				b.WriteString(seg[prev:l[0]])
				b.WriteString(p.placeholder(r.label, seg[l[0]:l[1]]))
				prev = l[1]
			}
			b.WriteString(seg[prev:])
			return b.String()
		})
	}
	return s
}

// continuesAfter reports whether a dotted name goes on after end (".x"),
// meaning the match was not the end of a host name.
func continuesAfter(s string, end int) bool {
	if end+1 >= len(s) || s[end] != '.' {
		return false
	}
	c := s[end+1]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *privacy) placeholder(label, v string) string {
	if ph, ok := p.byValue[v]; ok {
		return ph
	}
	p.counter[label]++
	ph := fmt.Sprintf("«KST_%s_%d»", label, p.counter[label])
	p.byValue[v] = ph
	p.byPH[ph] = v
	return ph
}

var anyPH = regexp.MustCompile(`«KST_[A-Z_]+_\d+»`)

// outsidePlaceholders applies f only to text between placeholders, so a user
// term can never rewrite part of an existing placeholder.
func outsidePlaceholders(s string, f func(string) string) string {
	locs := anyPH.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return f(s)
	}
	var b strings.Builder
	prev := 0
	for _, l := range locs {
		b.WriteString(f(s[prev:l[0]]))
		b.WriteString(s[l[0]:l[1]])
		prev = l[1]
	}
	b.WriteString(f(s[prev:]))
	return b.String()
}

var extraPH = regexp.MustCompile(`«KST_(?:HOST|TERM)_\d+»`)

// Restore puts real values back. Only ever called on this machine.
func (p *privacy) Restore(s string) string {
	if len(p.byPH) > 0 {
		s = extraPH.ReplaceAllStringFunc(s, func(ph string) string {
			if v, ok := p.byPH[ph]; ok {
				return v
			}
			return ph
		})
	}
	return p.sess.Restore(s)
}

// Count is how many distinct values were hidden.
func (p *privacy) Count() int { return p.sess.Count() + len(p.byValue) }
