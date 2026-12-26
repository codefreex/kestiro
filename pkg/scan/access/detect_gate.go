// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"strings"
)

// A check that asks for a key or a token and never looks at it: whoever sends
// any text at all gets in.

// gate is a refusal because one of these keys or tokens is missing.
type gate struct {
	keys []string
	at   place
}

// ticket returns the key or token of the caller that v is, if it is one.
func ticket(v *val) string {
	if v == nil || v.src&(srcHeader|srcCookie) == 0 || v.src&^(srcHeader|srcCookie) != 0 || v.whole || v.id != idNone || v.op != nil {
		return ""
	}
	k := plain(v.key)
	if !hasAny(k, "auth", "key", "secret", "token", "session", "jwt", "credential", "bearer") || hasAny(k, "csrf", "xsrf", "idempot", "cachekey", "language", "theme", "author") && k != "authorization" {
		return ""
	}
	return k
}

// missing notes that a condition asks whether there is a key or token.
func (e *ev) missing(v *val) {
	if e.quiet || v == nil || len(e.there) > 40 {
		return
	}
	if k := ticket(v.leaf(func(x *val) bool { return ticket(x) != "" })); k != "" {
		e.there = append(e.there, k)
	}
}

// shapeOnly are functions that only cut a text to size or look at its form.
var shapeOnly = set("trim strip lstrip rstrip split splitn explode startswith startwith hasprefix trimprefix trimleft trimstart removeprefix cutprefix cut substring substr slice replace replaceall sub gsub deleteprefix tolowercase lower toupper touppercase tostring string str length len count indexof preg_replace pregreplace strreplace strstartswith strpos str_starts_with get header headers getheader next status json send sendstatus end isnullorempty isnullorwhitespace isempty empty isblank isset hastext log info debug warn error printf println print test match pregmatch matches partition set")

// examine notes the keys and tokens that go into a function which could look at
// them.
func (e *ev) examine(c *callSite) {
	if e.quiet || shapeOnly[plain(c.name)] {
		return
	}
	note := func(v *val) {
		if v == nil || v.lit && len(v.parts) == 0 {
			return
		}
		v.leaf(func(x *val) bool {
			if k := ticket(x); k != "" {
				if e.examined == nil {
					e.examined = map[string]bool{}
				}
				e.examined[k] = true
			}
			return false
		})
	}
	for _, a := range c.args {
		note(a)
	}
	for _, k := range c.order {
		note(c.named[k])
	}
	note(c.recv)
}

// anyKey reports checks that are content with any key.
func (d *detector) anyKey(r *route) {
	if r.loose || r.signedIn() || authRoute(r) || r.start.has(fSig) || r.start.has(fProof) || len(r.ev.gates) == 0 {
		return
	}
	var o *dataOp
	for _, x := range r.work() {
		if x.res == "" || x.facts.has(fSignIn) || x.facts.has(fRole) || x.facts.has(fAuthz) || x.facts.has(fSig) || x.facts.has(fProof) || x.scoped() || secretPick(x) {
			continue
		}
		if x.write() || x.shown && (d.private(x.res) || !publicResource(x.res)) {
			o = x
			break
		}
	}
	if o == nil {
		return
	}
	for _, g := range r.ev.gates {
		key := ""
		for _, k := range g.keys {
			if r.ev.weighed[k] || r.ev.examined[k] {
				key = ""
				break
			}
			key = k
		}
		if key == "" {
			continue
		}
		d.signIn = true
		what := "a token"
		if hasAny(key, "key") {
			what = "a key"
		}
		d.report(Finding{Rule: RuleHollowCheck, Likely: true, Severity: "high", Private: d.private(o.res), Case: "any",
			Title:  "Any " + strings.TrimPrefix(what, "a ") + " at all is accepted",
			Detail: fmt.Sprintf("Anyone can %s: the check in front of %s only looks whether the request has %s, and nothing ever compares it with the real one. Any text will do.", o.deed()+" "+plural(noun(o.res)), r.title(), what),
			Fix:    "Compare the value with the one you gave out, in constant time, or check its signature, and refuse everything else.",
			Flow:   append([]string{"The caller sends any text as " + what, "The check only sees that there is one" + suffix(g.at)}, steps(nil, o)...),
		}, r, g.at)
		return
	}
}
