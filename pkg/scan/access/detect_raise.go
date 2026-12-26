// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"strings"
)

// Ways to get more rights than the application meant to give: the request
// says that the caller is an administrator, the role goes from the request
// into the session, the sign-in value can be worked out, and administrators
// of one organization reach into another one.
func (d *detector) raised(r *route) {
	if r.start.has(fSig) {
		return
	}
	d.saidRole(r)
	d.sessionRole(r)
	d.guessedSignIn(r)
	d.actsAs(r)
	d.otherOrg(r)
}

// saidRole: if (req.query.admin === "true") { everything }.
func (d *detector) saidRole(r *route) {
	for _, o := range r.work() {
		f := o.facts.get(fSaid)
		if f == nil || o.res == "" || o.facts.has(fRole) || o.facts.has(fAuthz) || o.kind == opCreate && userResource(o.res) {
			continue
		}
		if !o.write() && !o.shown || byRole(o) {
			continue // users?role=admin only filters a list
		}
		refused := false
		for _, x := range r.ev.refuses {
			refused = refused || !x.facts.has(fSaid)
		}
		what, at := plural(noun(o.res)), f.at
		if at.file == nil {
			at = o.place(r)
		}
		sev := "high"
		if !refused {
			sev = "medium"
		}
		d.report(Finding{Rule: RuleRoleField, Likely: refused, Severity: sev, Private: d.private(o.res), Case: "said",
			Title:  "Whoever says that he is an administrator is treated as one",
			Detail: fmt.Sprintf("%s can %s %s that are meant for people with a special role: %s believes %s and does not look at the role stored for the signed-in user.", who(r.signedIn() || o.facts.has(fSignIn)), o.deed(), what, r.title(), f.key),
			Fix:    "Read the role from the stored account of the signed-in user, and ignore what the request says about it.",
			Flow:   []string{"The caller sends " + f.key, o.doing() + suffix(o.place(r))},
		}, r, at)
		return
	}
}

// byRole: the records themselves are chosen by a role.
func byRole(o *dataOp) bool {
	for _, c := range o.root().conds {
		if roleField(c.field) || rankField(c.field) {
			return true
		}
	}
	return false
}

func (o *dataOp) doing() string {
	verb := o.deed()
	return strings.ToUpper(verb[:1]) + verb[1:] + " " + plural(noun(o.res))
}

// sessionRole: session["role"] = request.form["role"].
func (d *detector) sessionRole(r *route) {
	for _, s := range r.ev.starts {
		if s.token || !strongRole(s.at.name) || s.v == nil {
			continue
		}
		q := s.v.request()
		if q == nil || q.whole || q.src&(srcQuery|srcBody|srcPath|srcCookie) == 0 {
			continue
		}
		d.report(Finding{Rule: RuleRoleField, Likely: true, Severity: "high", Case: "session",
			Title:  "The caller can choose his own role when he signs in",
			Detail: fmt.Sprintf("Anyone with an account can become an administrator: %s puts %s into the session as %s, and the rest of the application believes the session.", r.title(), q.said(), quote(s.at.name)),
			Fix:    "Put the role of the stored account into the session, and never a value from the request.",
			Flow:   []string{"The caller sends " + q.said(), "It is stored in the session as " + quote(s.at.name) + suffix(s.at)},
		}, r, s.at)
	}
}

// guessedSignIn: the value that signs people in is worked out from their name
// or number, such as md5(email).
func (d *detector) guessedSignIn(r *route) {
	say := func(from *val, at place) {
		d.report(Finding{Rule: RuleNoProof, Likely: true, Severity: "critical", Case: "guess",
			Title:  "The sign-in value of any user can be worked out",
			Detail: fmt.Sprintf("Anyone can sign in as another user: %s makes the value that keeps people signed in from %s, without anything secret, so whoever knows that can make the same value.", r.title(), madeOf(from)),
			Fix:    "Make the value with the secure random source of the language, at least 128 bits long, or keep a session on the server.",
			Flow:   []string{"The attacker takes " + madeOf(from) + " of another user", "He works out the same value" + suffix(at), "He sends it as his own and is signed in as that user"},
		}, r, at)
	}
	for _, o := range r.work() {
		if !o.write() || !userResource(o.res) && !sessionResource(o.res) {
			continue
		}
		for _, c := range o.sets {
			if signInValue(c.field) {
				if from := guessable(c.v); from != nil {
					say(from, o.place(r))
					return
				}
			}
		}
	}
	for _, x := range r.ev.events {
		if x.kind == evCookie && signInValue(x.name) {
			if from := guessable(x.v); from != nil {
				say(from, x.at)
				return
			}
		}
	}
}

func signInValue(name string) bool {
	n := plain(lastPart(name))
	if hasAny(n, "csrf", "xsrf", "reset", "password", "verif", "confirm", "invite", "etag", "avatar") {
		return false
	}
	return n == "sid" || n == "auth" || n == "remember" || n == "rememberme" || hasAny(n, "session", "authtoken", "logintoken", "accesstoken", "apitoken", "remembertoken", "authkey", "apikey") || n == "token"
}

// guessable returns the known value a plain hash or an encoding is made of.
func guessable(v *val) *val {
	h := v.find(func(x *val) bool { return x.digest })
	if h == nil {
		return nil
	}
	if h.find(func(x *val) bool {
		return x.lib == "random" || x.lib == "token" || x.mac || x.env || x.lib == "clock" || x.src != 0 && secretField(x.key) || x.op != nil && secretField(x.field)
	}) != nil {
		return nil
	}
	return h.find(func(x *val) bool {
		return x.op != nil && !x.col && x.field != "" && userResource(x.op.res) || x.op == nil && x.src&(srcBody|srcQuery) != 0 && x.key != "" && !x.whole && (identityWord(x.key) || plain(x.key) == "email" || plain(x.key) == "name")
	})
}

func madeOf(v *val) string {
	if v.op != nil {
		return "the " + strings.ToLower(readableName(v.field)) + " of the account"
	}
	return "the " + strings.ToLower(readableName(v.key))
}

func readableName(n string) string { return strings.Join(words(lastPart(n)), " ") }

// otherOrg: administrators exist once per organization, the other routes for
// them stay inside it, and this one does not.
func (d *detector) otherOrg(r *route) {
	if n := plain(r.roleText()); hasAny(n, "super", "platform", "global", "system", "root", "operator", "internal") {
		return
	}
	for _, o := range r.work() {
		if o.res == "" || o.kind == opCreate || o.scoped() || anyOwned(o) || !o.write() && !o.shown || !r.hasRole() && !o.facts.has(fRole) {
			continue
		}
		q, _, at := pick(o)
		if q == nil || secretPick(o) || at.scoped() {
			continue
		}
		in, out := 0, 0
		org := ""
		var sib *use
		for i := range d.uses[at.res] {
			u := &d.uses[at.res][i]
			if u.r == r || u.o.kind == opCreate || !u.r.hasRole() && !u.o.facts.has(fRole) {
				continue
			}
			if n := orgOf(u.o); n != "" {
				in++
				if sib == nil || u.r.file == r.file && sib.r.file != r.file {
					org, sib = n, u
				}
			} else if !u.o.scoped() {
				out++
			}
		}
		if in == 0 || out >= in {
			continue
		}
		f := Finding{Rule: RuleOtherUser, Likely: sib.r.file == r.file, Severity: "high", Private: d.private(at.res), Sibling: sib.r.title(), Case: "organization",
			Title:  fmt.Sprintf("An administrator of one %s can %s %s of another", org, o.deed(), plural(noun(o.res))),
			Detail: fmt.Sprintf("Somebody with this role in one %s can %s %s of every other %s: %s checks the role of the caller, but %s and never looks at the %s. %s does it right: it stays inside the %s of the caller.", org, o.deed(), plural(noun(o.res)), org, r.title(), lookup(q, at), org, sib.r.title(), org),
			Fix:    fmt.Sprintf("Look the %s up by its id and by the %s of the caller in one query, and answer 404 when nothing is found.", noun(at.res), org),
			Flow:   steps(q, at),
		}
		if o != at {
			f.Flow = steps(q, at, o)
		}
		if !f.Likely {
			f.Severity = "medium"
		}
		d.report(f, r, o.place(r))
		return
	}
}

// orgOf names the group of people a query stays inside, if it does.
func orgOf(o *dataOp) string {
	for _, c := range o.root().conds {
		if c.v == nil || c.op != "" || c.v.mine() == nil {
			continue
		}
		for _, w := range words(c.field) {
			switch w {
			case "org", "organization", "organisation":
				return "organization"
			case "tenant", "company", "team", "workspace", "school", "clinic", "agency", "branch", "department":
				if w == "tenant" {
					return "organization"
				}
				return w
			}
		}
	}
	return ""
}

// actsAs: a signed-in user goes on as somebody else, and nothing asks whether
// he may. Support staff need such a route; everybody else must not have it.
func (d *detector) actsAs(r *route) {
	if r.hasRole() || r.start.has(fRole) || r.start.has(fAuthz) || r.start.has(fSig) || r.machine() {
		return
	}
	for _, s := range r.ev.starts {
		if s.v == nil || !s.facts.has(fSignIn) && !r.signedIn() || s.facts.has(fRole) || s.facts.has(fHere) || s.facts.has(fAuthz) || s.facts.has(fProof) || s.facts.has(fSig) || s.facts.has(fOwn) || s.facts.has(fSelf) {
			continue
		}
		q, u := (*val)(nil), s.v.record()
		switch x := s.v.request(); {
		case u != nil:
			if u.op.write() || !userResource(u.op.res) || testsPassword(u.op) || secretPick(u.op) || u.op.own() || u.op.identity() != idNone {
				continue
			}
			q, _, _ = pick(u.op)
		case x != nil && !secretField(x.key) && standsForAccount(x.key):
			q = x
		}
		if q == nil || q.whole || q.src&(srcHeader|srcCookie) != 0 || mentionsProof(r) {
			continue
		}
		d.report(Finding{Rule: RuleNoRole, Likely: true, Severity: "critical", Private: true, Case: "impersonate",
			Title:  "Any user can switch to the account of any other user",
			Detail: fmt.Sprintf("Any signed-in user can take over every account, those of administrators included: %s signs him in as the user named by %s, and never asks whether he may do that.", r.title(), q.said()),
			Fix:    "Check the role of the caller before the switch, refuse to switch to an account with more rights, and write down who switched to whom.",
			Flow:   []string{"The caller is signed in to his own account", "He sends " + q.said(), "The session goes on with the named account" + suffix(s.at)},
		}, r, s.at)
		return
	}
}
