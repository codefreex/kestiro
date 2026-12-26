// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"regexp"
	"strings"
)

// compare works out "l op r": conditions of a query, or facts about the
// caller, the record and the request.
func (e *ev) compare(op string, l, r *val, line int32) *val {
	l, r = typeOf(l, r)
	// A column in a query condition.
	if l != nil && l.col || r != nil && r.col {
		c, v := l, r
		if l == nil || !l.col || r != nil && r.col && r.op == nil && l.op != nil {
			c, v = r, l
		}
		if v != nil && v.col {
			return &val{line: line}
		}
		o := ""
		switch op {
		case "!=", "!==", "notin", "!~":
			o = "not"
		case "<", ">", "<=", ">=":
			o = op
		}
		f := c.field
		if f == "" {
			f = "id"
		}
		return &val{conds: []cond{{field: f, v: v, op: o}}, line: line}
	}
	if v := e.askedWhere(op, l, r); v != nil {
		return v
	}
	if v := askedRow(op, l, r); v != nil {
		return v
	}
	e.wonder(l)
	e.wonder(r)
	e.weigh(l, r)
	e.weigh(r, l)
	if none := func(v *val) bool { return v != nil && (v.isnull || v.lit && v.text == "" && v.truth <= 0) }; none(r) {
		e.missing(l)
	} else if none(l) {
		e.missing(r)
	}
	e.noteTest(l, r, op, line)
	e.noteTest(r, l, op, line)
	if (op == "==" || op == "===" || op == "!=" || op == "!==") && (l != nil && l.absent && r != nil && r.lit || r != nil && r.absent && l != nil && l.lit) {
		same := l.text == "" && r.text == "" && l.truth <= 0 && r.truth <= 0 && len(l.parts)+len(r.parts) == 0 // no header is "" or null
		return yes(same == (op[0] == '='))
	}
	out := &val{line: line}
	if (op == "in" || op == "notin") && l != nil && l.leaf(func(x *val) bool { return x.ai }) != nil && r != nil && e.picked(r, l) == nil {
		// What the model wrote is held against a list.
		f := facts{{k: fType, key: "model", at: place{e.file, line, ""}}}
		out.pos, out.neg = f, f
	}
	if op == "<" || op == ">" || op == "<=" || op == ">=" {
		return e.ordered(op, l, r, out)
	}
	if (op == "in" || op == "notin") && l != nil && l.lit && l.text != "" && r != nil && r.lib == "session" { // "user_id" in session
		pos, neg := e.sessMember(l.text, line).truthy()
		if op == "notin" {
			pos, neg = neg, pos
		}
		out.pos, out.neg = pos, neg
		return out
	}
	swap := op == "!=" || op == "!==" || op == "notin" || op == "!~"
	if yesNo(l) && yesNo(r) && op != "in" && op != "notin" {
		if (l.truth == r.truth) != swap {
			return &val{lit: true, truth: 1, text: "true", line: line}
		}
		return &val{lit: true, truth: -1, text: "false", line: line}
	}
	// x == null, x == true, rows.length == 0
	for _, p := range [2][2]*val{{l, r}, {r, l}} {
		a, b := p[0], p[1]
		if b == nil || !b.lit || op == "in" || op == "notin" {
			continue
		}
		zero := b.isnull || b.truth < 0 || (b.text == "0" || b.text == "" || b.text == "-1") && len(b.parts) == 0 && b.truth == 0 && len(b.list) == 0
		one := b.truth > 0 || b.text == "1" && a != nil && a.id == 0
		if !zero && !one {
			continue
		}
		pos, neg := a.truthy()
		if a != nil && a.src != 0 && a.id == 0 && !b.isnull {
			break
		}
		if zero == swap {
			out.pos, out.neg = pos, neg
		} else {
			out.pos, out.neg = neg, pos
		}
		return out
	}
	eq := e.same(l, r, op, line)
	if len(eq) == 0 {
		eq = e.same(r, l, op, line)
	}
	if len(eq) == 0 {
		eq = oneOf(l, r, op, e.at(line, ""))
	}
	if len(eq) == 0 && l != nil && l.each && (op == "in" || op == "notin") {
		if eq = namesIn(r, e.at(line, "")); eq[0].key[0] == '+' {
			not := facts{{k: fNames, key: "-" + eq[0].key[1:], at: eq[0].at}}
			if swap {
				out.pos = not
			} else {
				out.neg = not
			}
		}
	}
	if len(eq) == 0 {
		// The caller is looked at in a way the analysis cannot read.
		pos, neg := derive(l, r).truthy()
		if len(pos) > 0 && len(neg) > 0 {
			out.pos, out.neg = pos, neg
		}
		return out
	}
	if swap {
		out.neg = eq
	} else {
		out.pos = eq
	}
	return out
}

func (e *ev) noteTest(a, b *val, op string, line int32) {
	if a == nil {
		return
	}
	if r := a.record(); r != nil && r.field != "" && len(r.op.tests) < 40 {
		r.op.tests = append(r.op.tests, test{r.field, b, line, op})
	} else if r == nil && len(e.mine) < 40 && !e.mineLocked() {
		if me := a.leafID(idTrusted); me != nil && me.op == nil && countField(me.field) {
			e.mine = append(e.mine, test{me.field, b, line, op})
		}
	}
}

// mineLocked: the account of the caller was read with a lock before, so what is
// asked now stays true until the change is stored.
func (e *ev) mineLocked() bool {
	if e.lk > 0 || e.held {
		return true
	}
	for _, o := range e.ops {
		if o.lock && !o.write() && (userResource(o.res) || o.byCaller()) {
			return true
		}
	}
	return false
}

// holdMine notices session.refresh(current_user, with_for_update=True).
func (e *ev) holdMine(c *callSite) {
	if v := c.named["with_for_update"]; v != nil && v.truth >= 0 && !v.isnull && plain(c.name) == "refresh" {
		if a := argAt(c.args, 0); a != nil && a.id == idTrusted {
			e.held = true
		}
	}
}

// asked1 notes that code asks whether a field of a record is set:
// if (coupon.used).
func (e *ev) asked1(v *val, line int32) {
	e.wonder(v)
	e.missing(v)
	if v != nil && v.id == idClaimed && roleField(v.field) { // if (cookie.is_admin)
		e.claim(v, line)
	}
	if v != nil && v.op != nil && v.field != "" && !v.col && countField(v.field) && len(v.op.tests) < 40 {
		v.op.tests = append(v.op.tests, test{v.field, nil, line, "?"})
	}
}

// typeOf: typeof x === 'undefined' asks whether there is an x.
func typeOf(l, r *val) (*val, *val) {
	is := func(v *val) bool { return v != nil && v.lib == "typeof" }
	if is(r) {
		l, r = r, l
	}
	if !is(l) {
		return l, r
	}
	if r != nil && r.lit && r.text == "undefined" {
		return l.parts[0], &val{lit: true, isnull: true, truth: -1}
	}
	return nil, r
}

func (e *ev) ordered(op string, l, r, out *val) *val {
	for i, p := range [2][2]*val{{l, r}, {r, l}} {
		a, b := p[0], p[1]
		if a == nil {
			continue
		}
		if a.lib == "answerstatus" && b != nil && b.lit && len(b.text) == 3 && b.text >= "299" { // status >= 400
			f := facts{{k: fSignIn, at: a.from}}
			e.vouched(a)
			if less := (op == "<" || op == "<=") == (i == 0); less {
				out.pos = out.pos.and(f)
			} else {
				out.neg = out.neg.and(f)
			}
			return out
		}
		if q := a.request(); q != nil && q.key != "" && !q.size && b != nil && b.lit {
			// Only a lower limit keeps numbers below zero out: "n > 1000" and
			// "n < -1000" do not.
			if f := (facts{{k: fRange, key: q.key}}); strings.HasPrefix(b.text, "-") {
			} else if more := (op == ">" || op == ">=") == (i == 0); more {
				out.pos = f
			} else {
				out.neg = f
			}
		}
		if rec := a.record(); rec != nil && hasAny(plain(rec.field), "expir", "createdat", "validuntil", "issuedat", "sentat", "requestedat") {
			f := facts{{k: fFresh}}
			out.pos, out.neg = out.pos.and(f), out.neg.and(f)
		}
		// rows.length > 0, user.level >= 2
		if b != nil && b.lit && a.id == 0 {
			pos, neg := a.truthy()
			if len(pos)+len(neg) > 0 && a.src == 0 {
				more := op == ">" || op == ">="
				if i == 1 {
					more = !more
				}
				if b.text == "1" && (op == "<" && i == 0) { // length < 1
					more = false
				}
				if more {
					out.pos, out.neg = out.pos.and(pos), out.neg.and(neg)
				} else {
					out.pos, out.neg = out.pos.and(neg), out.neg.and(pos)
				}
			}
		}
		if c := a.caller(); c != nil && roleField(c.field) || a.caller() != nil && hasAny(plain(a.caller().field), "level", "type") {
			f := facts{{k: fRole, at: e.at(0, a.caller().field)}, {k: fSignIn}}
			out.pos, out.neg = out.pos.and(f), out.neg.and(f)
		} else if f := roleHere(a); f != nil { // ranks[membership.role] < ranks.admin
			out.pos, out.neg = out.pos.and(f), out.neg.and(f)
		}
	}
	return out
}

var adminText = set("admin administrator superadmin super root staff moderator manager owner superuser adminuser roleadmin editor support operator")

func adminWord(v *val) bool {
	if v == nil {
		return false
	}
	if v.lit {
		return adminText[plain(v.text)] || hasAny(plain(v.text), "admin", "staff", "moderator", "superuser")
	}
	for _, x := range v.list {
		if adminWord(x) {
			return true
		}
	}
	return false
}

// oneOf: a field of the request is one of some values written in the code.
func oneOf(l, r *val, op string, at place) facts {
	if l == nil || r == nil {
		return nil
	}
	with := members(r)
	if op != "in" && op != "notin" {
		if l.lit {
			l, r = r, l
		}
		with = []*val{r}
	}
	if l.src&(srcBody|srcQuery|srcPath) == 0 || l.whole || l.key == "" || len(with) == 0 || len(with) > 50 {
		return nil
	}
	for _, w := range with {
		if w == nil || !w.lit || w.text == "" || w.isnull || len(w.parts) > 0 || paidWord(w.text) {
			return nil
		}
	}
	return facts{{k: fRange, key: l.key, at: at}}
}

// namesIn: the names of the fields in the request are looked up in a list.
func namesIn(list *val, at place) facts {
	var names []string
	for _, w := range members(list) {
		if w == nil || !w.lit || w.text == "" || len(names) == 100 {
			names = nil
			break
		}
		names = append(names, w.text)
	}
	if len(names) == 0 {
		return facts{{k: fNames, key: "?", at: at}}
	}
	return facts{{k: fNames, key: "+" + strings.Join(names, "\x00"), at: at}}
}

// confirmed: the answer PayPal gives when a message sent back to it is its own.
func (e *ev) confirmed(v *val) bool { return e.p.askBack && v.lit && v.text == "VERIFIED" }

// same gives the facts that hold when a equals b (or is one of b).
func (e *ev) same(a, b *val, op string, line int32) facts {
	if f, ok := e.statusOf(a, b); ok {
		return f
	}
	if f, ok := e.inside(a, b, line); ok {
		return f
	}
	if a == nil || b == nil {
		if op != "in" && op != "notin" && sharedKey(a, []*val{a, b}) { // key == settings.apiKey
			return knowsKey(e.at(line, ""))
		}
		if b != nil && e.confirmed(b) || a != nil && e.confirmed(a) {
			return facts{{k: fSig, at: e.at(line, "VERIFIED")}}
		}
		return nil
	}
	if e.confirmed(b) {
		return facts{{k: fSig, at: e.at(line, "VERIFIED")}}
	}
	here := e.at(line, "")
	c := a.caller()
	if c == nil {
		if m := a.mine(); m != nil && !roleField(m.field) && !adminWord(b) {
			c = m
		}
	}
	if c != nil {
		out := facts{{k: fSignIn, at: here}}
		if c.id == idClaimed {
			out = append(out, fact{k: fClaim, at: here})
		}
		if roleField(c.field) || b.lit && adminWord(b) || adminWord(b) {
			here.name = c.field
			if b.everyday() {
				return out
			}
			return append(out, fact{k: fRole, at: here})
		}
		if rec := b.record(); rec != nil && (rec.op.identity() != idTrusted || rec.op != c.op && !userResource(rec.op.res)) {
			here.name = rec.op.res + "." + rec.field
			out = append(out, fact{k: fOwn, op: rec.op, at: here})
			// The record it was reached through is checked as well.
			for i, x := 0, rec.op; i < 4 && x != nil; i++ {
				var up *dataOp
				for _, q := range x.conds {
					if p := q.v.record(); p != nil && p.op != x {
						up = p.op
						out = append(out, fact{k: fOwn, op: up, at: here})
					}
				}
				x = up
			}
			return out
		}
		if q := b.request(); q != nil {
			here.name = q.key
			return append(out, fact{k: fSelf, key: q.key, at: here})
		}
		if op == "in" || op == "notin" {
			if roleField(c.field) || c.field == "" || c.field == "username" || c.field == "email" || c.field == "id" {
				if b.lit || b.env || len(b.list) > 0 || strings.HasPrefix(b.lib, "name:") {
					return append(out, fact{k: fRole, at: here})
				}
			}
		}
		if (b.env || b.lit) && (c.field == "email" || c.field == "id" || c.field == "username") {
			return append(out, fact{k: fRole, at: here}) // the one administrator
		}
		if c2 := b.mine(); c2 != nil {
			return out
		}
		return nil
	}
	if c := a.claimed(); c != nil {
		e.claim(c, line)
		if adminWord(b) || roleField(c.field) {
			if c.token() && !b.everyday() {
				return facts{{k: fSignIn, at: here}, {k: fClaim, at: here}, {k: fRole, at: place{e.file, line, c.field}}}
			}
			return facts{{k: fAnon, key: "claimed role", at: here}}
		}
		return nil
	}
	q := a.request()
	if q == nil {
		if a.mac && (b.env || b.lit) {
			return facts{{k: fSig, at: here}}
		}
		if (b.lit || len(b.list) > 0 || b.env || b.record() == nil && b.request() == nil) && !b.everyday() {
			return roleHere(a)
		}
		return nil
	}
	k := plain(q.key)
	switch {
	case b.mac || q.src&srcHeader != 0 && hasAny(k, "signature", "hmac", "digest", "hubsig"):
		return facts{{k: fSig, at: here}, {k: fProof, key: "signature"}}
	case hasAny(k, "csrf", "xsrf") || b.lib == "stored" && formToken(k) || k == "authenticitytoken" || k == "nonce":
		return facts{{k: fCSRF, at: here}}
	case q.src&srcHeader != 0 && (k == "origin" || k == "referer" || k == "host" || k == "secfetchsite"):
		return facts{{k: fCSRF, at: here}}
	}
	if q.src&srcFile != 0 {
		return nil
	}
	if q.src&(srcHeader|srcCookie) != 0 && !e.facts.has(fSig) {
		if c := e.saysWho(q, b, line); c != nil {
			e.claim(c, line)
			return facts{{k: fAnon, key: "claimed role", at: here}}
		}
	}
	if q.src&(srcQuery|srcBody) != 0 && !q.whole && q.key != "" && ((roleField(q.key) || rankField(q.key)) && adminWord(b) || strongRole(q.key) && saysYes(b)) {
		return facts{{k: fSaid, key: q.said(), at: here}}
	}
	if rec := b.record(); rec != nil && secretField(rec.field) {
		return facts{{k: fProof, key: map[bool]string{true: "password", false: "secret"}[passwordField(rec.field)], at: here}}
	}
	if (secretField(q.key) || q.src&srcHeader != 0 && hasAny(k, "auth", "key", "secret", "token", "credential")) && !authScheme(b) {
		if b.env || b.request() == nil && b.leaf(func(x *val) bool { return x.env }) != nil || b.lit && b.text != "" && (len(b.parts) == 0 || strings.Contains(b.text, holeMark) && b.request() == nil && b.record() == nil) || b.lib == "stored" || strings.HasPrefix(b.lib, "name:") ||
			op != "in" && op != "notin" && !b.lit && !b.isnull && b.truth == 0 && len(b.list) == 0 && sharedKey(a, []*val{a, b}) {
			if passwordField(q.key) || q.src&(srcHeader|srcQuery|srcBody) != 0 && !hasAny(k, "code", "otp", "pin") {
				return knowsKey(here)
			}
			return facts{{k: fProof, key: "code", at: here}}
		}
	}
	if b.lib == "stored" && hasAny(k, "code", "otp", "pin", "captcha") {
		return facts{{k: fProof, key: "code", at: here}}
	}
	return nil
}

// knowsKey: a key both sides share, so the sender is known.
func knowsKey(here place) facts {
	return facts{{k: fProof, key: "secret", at: here}, {k: fSig, at: here}, {k: fSignIn, at: here}, {k: fRole, at: here}}
}

// listed: the key or token of the caller is one of those the settings or the
// application itself keep, in a list the analysis cannot see.
func (e *ev) listed(key, list *val, x *expr, line int32) facts {
	if !blank(list) || x == nil || !sharedKey(key, []*val{key, nil}) {
		return nil
	}
	n := plain(dotted(x))
	if hasAny(n, "revok", "block", "deny", "denied", "black", "expired", "invalid", "banned", "scheme", "public", "disabled") {
		return nil
	}
	here := e.at(line, dotted(x))
	if hasAny(n, "config", "setting", "env", "secret", "option", "constant", "credential") {
		return knowsKey(here)
	}
	if hasAny(n, "key", "token", "client") {
		return facts{{k: fSignIn, at: here}}
	}
	return nil
}

var regexClass = regexp.MustCompile(`\\[a-zA-Z]`)

// authScheme: the word in front of a token, as in "Bearer abc", or a value as
// short as a count. Everybody knows it, so a header that starts with it proves
// nothing about the caller.
func authScheme(v *val) bool {
	if v == nil {
		return false
	}
	if v.lit && strings.Contains(v.text, holeMark) {
		return false // "Bearer " + key: what comes after the word counts
	}
	if v.lit {
		t := v.text
		if i := strings.LastIndexByte(t, '/'); i > 0 && t[0] == '/' { // /^Bearer\s+/i
			t = regexClass.ReplaceAllString(t[1:i], "")
		}
		t = plain(t)
		if len(t) < 4 && len(v.parts) == 0 { // len(parts) != 2
			return true
		}
		switch t {
		case "bearer", "basic", "digest", "token", "apikey", "hmac", "negotiate", "oauth", "null", "undefined":
			return true
		}
		return false
	}
	for _, x := range v.list {
		if authScheme(x) {
			return true
		}
	}
	return false
}

// sharedKey: a is a key or token from a header, and what it is held against
// comes neither from the request nor from a stored record.
func sharedKey(a *val, args []*val) bool {
	q := a.request()
	if q == nil || q.src&srcHeader == 0 || !hasAny(plain(q.key), "auth", "key", "secret", "token", "credential") || len(args) != 2 {
		return false
	}
	for _, b := range args {
		if b != a && b != nil && (b.request() != nil || b.record() != nil || b.isnull || authScheme(b)) {
			return false
		}
	}
	return true
}

// formToken: a token that a page of the application puts into its own form. One
// that was sent to somebody proves something else.
func formToken(key string) bool {
	return hasAny(plain(key), "token") && !hasAny(plain(key), "reset", "invit", "verif", "confirm", "activat", "access", "refresh", "mail", "login", "magic", "bearer", "idtoken", "apitoken")
}

// sessionSecret says what it proves when a value from the request is the same
// as one kept in the session: that the page was the application's own, that a
// code arrived, or that a password is known.
func sessionSecret(args []*val) string {
	kept := false
	for _, a := range args {
		kept = kept || a != nil && a.leaf(func(x *val) bool { return x.lib == "stored" }) != nil
	}
	if kept {
		for _, a := range args {
			if a == nil || a.leaf(func(x *val) bool { return x.lib == "stored" }) != nil {
				continue
			}
			if q := a.request(); q != nil && formToken(q.key) {
				return "csrf"
			} else if q != nil && hasAny(plain(q.key), "otp", "code", "pin", "captcha") {
				return "code"
			}
		}
	}
	return "password"
}

// rankField: next to the word "admin" these names mean a role too.
func rankField(name string) bool {
	switch plain(lastPart(name)) {
	case "level", "type", "kind", "tier", "access", "class", "status":
		return true
	}
	return false
}

// saysWho: a cookie or a header is compared with the name of a role, or with
// the address of the own computer. Both are written by the caller.
func (e *ev) saysWho(q, b *val, line int32) *val {
	k := plain(q.key)
	kind := "header "
	if q.src&srcCookie != 0 {
		kind = "cookie "
	}
	switch {
	case (roleField(q.key) || rankField(q.key)) && adminWord(b):
		return &val{id: idClaimed, field: "role", from: e.at(line, kind+q.key), src: q.src, key: q.key}
	case q.src&srcHeader != 0 && hasAny(k, "forwardedfor", "realip", "clientip", "forwardedhost", "originatingip", "remoteip") && ownAddress(b):
		return &val{id: idClaimed, field: "address", from: e.at(line, kind+q.key), src: q.src, key: q.key}
	}
	return nil
}

// ownAddress: the value is an address of this computer or of an inner network.
func ownAddress(v *val) bool {
	if v == nil {
		return false
	}
	if v.lit {
		t := strings.ToLower(v.text)
		return t == "::1" || t == "localhost" || strings.HasPrefix(t, "127.") || strings.HasPrefix(t, "10.") || strings.HasPrefix(t, "192.168.") || strings.HasPrefix(t, "172.")
	}
	for _, x := range v.list {
		if ownAddress(x) {
			return true
		}
	}
	return false
}

// saysYes: ?isAdmin=true, ?admin=1.
func saysYes(v *val) bool {
	if v == nil || !v.lit || len(v.parts) > 0 {
		return false
	}
	switch strings.ToLower(v.text) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// claim notes that a decision relies on what the caller says about himself.
func (e *ev) claim(c *val, line int32) {
	if e.quiet || c == nil {
		return
	}
	for _, x := range e.claims {
		if x.from == c.from && x.field == c.field {
			return
		}
	}
	e.claims = append(e.claims, c)
}

// refuse notes an answer that sends the caller away.
func (e *ev) refuse(x *expr, line int32) {
	t := ""
	walk(x, func(y *expr) bool {
		if y.op == xIdent || y.op == xMember || y.op == xNum || y.op == xStr {
			t += " " + y.name
		}
		return len(t) < 200
	})
	if s := refusalWord(t); s != "" {
		e.refuses = append(e.refuses, refusal{status: s, facts: e.facts, at: e.at(line, s)})
	}
}

func refusalWord(t string) string {
	n := strings.ToLower(t)
	switch {
	case hasAny(n, "401", "unauthorized", "unauthenticated", "not authenticated", "login", "signin", "sign-in", "sign in", "log in", "notauthenticated", "authenticationfailed"):
		return "401"
	case hasAny(n, "403", "forbidden", "permissiondenied", "permission denied", "accessdenied", "access denied", "not allowed", "not authorized"):
		return "403"
	}
	return ""
}

// show notes records that are given back to the caller.
func (e *ev) show(v *val, line int32) {
	if e.quiet || v == nil {
		return
	}
	e.relation(v, line)
	n := 120
	mark := func(x *val) {
		if x.op != nil && !x.col && !x.op.truth {
			x.op.shown = true
			x.op.bared = x.op.bared || !e.facts.has(fRole) && !e.facts.has(fAuthz)
			x.op.leaks = x.op.leaks || passwordField(x.field)
			if x.op.root() != x.op {
				x.op.root().shown = true
			}
		}
	}
	v.search(func(x *val) bool {
		mark(x)
		if x.obj != nil && x.obj.cls != nil && x.op == nil { // new OrderResponse(order.getId(), order.getTotal())
			for _, k := range x.obj.order {
				m := 20
				x.obj.fields[k].search(func(y *val) bool { mark(y); return false }, 3, &m)
			}
		}
		return false
	}, 7, &n)
	if v.isAI() {
		e.replies++
	}
}

// relation: the list behind current_user.invoices is read when it is shown.
func (e *ev) relation(v *val, line int32) {
	if v.id != idTrusted || v.op != nil || v.field == "" || e.file.lang != rb && e.file.lang != php {
		return
	}
	n := lastPart(v.field)
	res := resource(n)
	if res == "" || plain(singular(n)) == plain(n) || e.p.models[res] == nil {
		return
	}
	o := e.newOp(opList, res, line, n)
	o.conds = []cond{{field: "user_id", v: &val{id: idTrusted, field: "id", from: v.from}}}
	o.shown = true
}

// sink notes that a value reaches a place that runs or shows it.
func (e *ev) sink(kind string, v *val, line int32, name string) {
	if e.quiet || v == nil {
		return
	}
	ev := e.add(evSink, line, kind, v)
	ev.at.name = name
}

// markup handles a property of a tag in JSX.
func (e *ev) markup(name string, v *val, line int32) {
	if strings.HasSuffix(name, "dangerouslySetInnerHTML") {
		if h := v; h != nil && h.obj != nil {
			v = h.obj.get("__html")
		}
		e.sink("html", v, line, "dangerouslySetInnerHTML")
	}
}

// escaped: the printed value goes through a function that makes it harmless.
func escaped(x *expr) bool {
	found := false
	walk(x, func(y *expr) bool {
		if y.op == xCall && y.x != nil && hasAny(plain(lastName(dotted(y.x))), "htmlspecialchars", "htmlentities", "eschtml", "escattr", "striptags", "jsonencode", "sanitize", "purify", "wpkses") || y.op == xCall && y.x != nil && dotted(y.x) == "e" {
			found = true
		}
		return !found
	})
	return found
}

// stored notes that an uploaded file is written to a path.
func (e *ev) stored(f, p *val, line int32, via string) *event {
	if e.quiet {
		return nil
	}
	var u *upload
	if x := f.find(func(x *val) bool { return x.file != nil || x.src&srcFile != 0 }); x != nil {
		u = x.file
		if u == nil {
			u = &upload{line: line}
		}
	}
	if u == nil {
		return nil
	}
	ev := e.add(evUpload, line, via, p, f)
	ev.at.name = via
	ev.up = u
	return ev
}

// fileCheck reads a test on an uploaded file: its name or type against a
// list. how is the function used for the test.
func (e *ev) fileCheck(l, w *val, how string, out *val) {
	if out == nil {
		return
	}
	a, list := l, w
	f := a.leaf(func(x *val) bool { return x.src&srcFile != 0 })
	if f == nil {
		a, list = w, l
		f = a.leaf(func(x *val) bool { return x.src&srcFile != 0 })
	}
	if f == nil {
		return
	}
	key := "extension"
	weak := ""
	switch f.key {
	case "file type":
		weak = "the type that the browser reports"
	case "file name":
		switch how {
		case "strpos", "stripos", "strcontains", "includes", "contains", "indexof", "strstr", "stristr", "in", "has":
			if list != nil && list.lit && len(list.list) == 0 && strings.HasPrefix(list.text, ".") || list != nil && list.lit && len(list.text) < 8 && len(list.list) == 0 {
				weak = "whether the name contains " + list.text
			}
		case "pregmatch", "match", "test", "matches", "search":
			if list != nil && list.lit && !strings.Contains(list.text, "$") {
				weak = "a pattern that does not look at the end of the name"
			}
		}
	case "file extension":
	case realType:
		if e.file.lang == php { // GIF89a<?php ... is an image and a script
			weak = "the first bytes of the content"
		}
	default:
		return
	}
	if denies(list) {
		weak = "a list of forbidden types"
	}
	fk := fact{k: fType, key: key, at: place{name: weak}}
	out.pos, out.neg = out.pos.and(facts{fk}), out.neg.and(facts{fk})
}

// denies: the list names dangerous types, so it is a list of what is
// forbidden and never complete.
func denies(v *val) bool {
	if v == nil {
		return false
	}
	for _, x := range v.list {
		if x != nil && x.lit && hasAny(strings.ToLower(x.text), "php", "phtml", "exe", "jsp", "aspx", "asp") {
			return true
		}
	}
	return len(v.list) == 0 && v.lit && hasAny(strings.ToLower(v.text), "php", "phtml", ".exe", "jsp", "aspx") && !hasAny(strings.ToLower(v.text), "jpg", "png", "pdf")
}

// yesNo: the constant true or false.
func yesNo(v *val) bool {
	return v != nil && v.lit && v.truth != 0 && len(v.parts) == 0 && (strings.EqualFold(v.text, "true") || strings.EqualFold(v.text, "false"))
}
