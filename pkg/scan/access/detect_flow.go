// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"path"
	"strings"
)

// What the request may decide: fields of records, prices, identities,
// amounts and files.

// overwritten: the code sets the field itself, whatever the caller sent.
func overwritten(o *dataOp, field string) bool {
	want := plain(lastPart(field))
	for _, c := range append(append([]cond{}, o.sets...), o.conds...) {
		if f := plain(lastPart(c.field)); (f == want || f+"id" == want || f == want+"id") && c.v.request() == nil {
			return true
		}
	}
	return false
}

// mayFill: the model lets a whole request fill this field.
func (m *model) mayFill(field string) bool {
	if m == nil || m.open || !m.bound {
		return true
	}
	n := plain(field)
	if len(m.fillable) > 0 {
		for _, f := range m.fillable {
			if plain(f) == n || f == "*" {
				return true
			}
		}
		return false
	}
	for _, f := range m.guarded {
		if plain(f) == n || f == "*" {
			return false
		}
	}
	return true
}

var ownerSelf = set("userid user ownerid owner authorid author createdby createdbyid creatorid creator customerid customer accountid senderid sender fromuser fromuserid postedby submittedby userpk username useruuid uid")

// insideOrg: the record belongs to an organization, so its role counts there.
func insideOrg(o *dataOp) bool {
	for _, cs := range [][]cond{o.sets, o.root().conds} {
		for _, c := range cs {
			if hasAny(plain(lastPart(c.field)), "org", "workspace", "team", "tenant", "company") {
				return true
			}
		}
	}
	return false
}

// writesFromRequest looks for fields the caller must not decide.
func (d *detector) writesFromRequest(r *route) {
	if r.start.has(fRole) || adminRoute(r) && r.signedIn() {
		return
	}
	for _, o := range r.work() {
		if !o.write() || o.kind == opDelete || o.facts.has(fRole) || o.facts.has(fSig) || o.res == "" {
			continue
		}
		user := userResource(o.res)
		m := d.p.models[o.res]
		signed := r.signedIn() || o.facts.has(fSignIn)
		// Single fields: is_admin = request.is_admin.
		single := map[string]bool{}
		for _, c := range o.sets {
			q := c.v.request()
			if q == nil || c.v.record() != nil && !c.v.record().col {
				continue
			}
			single[plain(lastPart(c.field))] = true
			switch {
			case (user || strings.HasPrefix(o.res, "user ") || strongRole(c.field)) && roleField(c.field) && !(o.facts.has(fHere) && (!user || insideOrg(o))):
				soft := hasAny(plain(c.field), "type", "group") && !hasAny(plain(c.field), "admin")
				f := Finding{Rule: RuleRoleField, Likely: !soft, Severity: "high",
					Title:  "The caller can choose the role of an account",
					Detail: fmt.Sprintf("%s can become an administrator: %s stores %s as %s of the %s without checking that the caller may do this.", who(signed), r.title(), q.said(), quote(c.field), noun(o.res)),
					Fix:    "Do not read " + quote(c.field) + " from the request. Give new accounts the lowest role in the code, and let only administrators change it on a route that checks their role.",
					Flow:   steps(q, o),
				}
				if q.whole {
					f.Flow = steps(nil, o)
				}
				if soft {
					f.Severity = "medium"
				}
				d.report(f, r, o.place(r))
			case user && o.kind == opUpdate && !o.atomic && c.op == "" && !q.whole && boughtField(c.field) && !giving(r, "") && free(r):
				sure := !hasAny(plain(c.field), "plan", "tier", "subscription", "premium", "ispro") || d.sells()
				f := Finding{Rule: RuleMassAssign, Likely: sure, Severity: "medium",
					Title:  "The caller can give his own account " + quote(lastPart(c.field)),
					Detail: fmt.Sprintf("%s can change %s of an account to anything: %s stores %s in it, and nothing on the way asks for a payment, a proof or a role.", who(signed), quote(lastPart(c.field)), r.title(), q.said()),
					Fix:    "Do not take " + quote(lastPart(c.field)) + " from the request. Set it in the code after the payment or the check that belongs to it, for example in the signed message of the payment service.",
					Flow:   steps(q, o),
				}
				if purseField(c.field) {
					f.Severity = "high"
				}
				d.report(f, r, o.place(r))
			case !user && o.kind == opUpdate && signed && !q.whole && saleResource(o.res) && saleState(c.field) && buyers(o) && !d.picks(r, o, q):
				d.report(Finding{Rule: RuleMassAssign, Likely: d.paidWords(o.res, c.field), Severity: "medium",
					Title:  "The buyer can set " + quote(lastPart(c.field)) + " of his own " + noun(o.res),
					Detail: fmt.Sprintf("Whoever has %s can say himself that it is paid, sent or finished: %s stores %s as %s of it.", an(noun(o.res)), r.title(), q.said(), quote(lastPart(c.field))),
					Fix:    "Set " + quote(lastPart(c.field)) + " in the code, in the step it belongs to: paid in the signed message of the payment service, sent by staff. Let the buyer only ask for steps that are his, such as cancelling, and check that the " + noun(o.res) + " may take that step now.",
					Flow:   steps(q, o),
				}, r, o.place(r))
			case !user && o.kind == opCreate && signed && ownerSelf[plain(lastPart(c.field))] && !o.facts.has(fHere) && !q.whole && !o.facts.self(q.key) && !hasCaller(o) && userField(c.field):
				sib := d.sibling(o.res, r, func(u use) bool { return u.o.kind == opCreate && hasCaller(u.o) })
				f := Finding{Rule: RuleOtherUser, Likely: sib != nil || d.models[o.res], Private: d.private(o.res), Severity: "medium",
					Title:  "One user can store " + plural(noun(o.res)) + " in another user's name",
					Detail: fmt.Sprintf("%s can store %s for somebody else: %s takes the owner from %s instead of using the signed-in user.", who(signed), an(noun(o.res)), r.title(), q.said()),
					Fix:    "Set " + quote(c.field) + " to the id of the signed-in user in the code, and ignore what the request says.",
					Flow:   steps(q, o),
				}
				if sib != nil {
					f.Sibling = sib.r.title()
					f.Detail += " " + sib.r.title() + " uses the signed-in user."
				}
				d.report(f, r, o.place(r))
			}
		}
		if o.all == nil {
			continue
		}
		// Whole requests: every field of the record the caller can name.
		var bad []string
		power, paid := false, false
		note := func(f string) {
			if !o.all.allows(f) || !m.mayFill(f) || overwritten(o, f) || single[plain(f)] {
				return
			}
			for _, b := range bad {
				if plain(b) == plain(f) {
					return
				}
			}
			bad = append(bad, f)
			power = power || roleField(f) || plain(f) == "balance" || plain(f) == "credits"
			paid = paid || saleState(f) && o.kind == opUpdate && o.all.limit && buyers(o) && (d.paidWords(o.res, f) || d.offers(o.all.typ, f, o.file))
		}
		if m != nil {
			for _, f := range m.fields {
				switch {
				case user && (roleField(f.name) || guardedField(f.name) && !ownerField(f.name)):
					note(f.name)
				case !user && guardedField(f.name) && !roleField(f.name) && !hasAny(plain(f.name), "isactive", "tier"):
					note(f.name)
				case o.kind == opUpdate && saleResource(o.res) && signed && (saleState(f.name) || priceField(f.name) && d.shop() == ""):
					note(f.name)
				case !user && ownerField(f.name) && (plain(f.name) == plain(m.owner()) || userField(f.name)):
					note(f.name)
				}
			}
		}
		if o.all.limit { // the fields are written down in the code
			for _, k := range o.all.keys {
				if user && roleField(k) && !strings.HasPrefix(k, "-") {
					note(k)
				}
			}
		}
		known := m != nil && len(m.fields) > 0
		if len(bad) == 0 {
			if known || o.all.limit || !user || m != nil && m.bound {
				continue
			}
			// Nothing is known about the fields, but it is an account and
			// everything goes in.
			d.report(Finding{Rule: RuleMassAssign, Severity: "medium",
				Title:  "Every field of the request is stored in the account",
				Detail: fmt.Sprintf("%s can set any field of the account: %s stores the whole request, so fields such as a role or a balance can be sent along.", who(signed), r.title()),
				Fix:    "Take only the fields a user may change from the request, by name, and leave everything else out.",
				Flow:   steps(nil, o),
			}, r, o.place(r))
			continue
		}
		if o.kind == opCreate && !power && !user && hasCaller(o) {
			continue
		}
		if len(bad) > 3 {
			bad = bad[:3]
		}
		for i := range bad {
			bad[i] = quote(bad[i])
		}
		list := strings.Join(bad, ", ")
		f := Finding{Rule: RuleMassAssign, Likely: power || user || paid, Severity: "medium", Private: d.private(o.res),
			Title:  "The caller can set fields of the " + noun(o.res) + " that he should not decide: " + strings.ReplaceAll(list, `"`, ""),
			Detail: fmt.Sprintf("%s can send %s along: %s stores the whole request in the %s without picking the fields that may be changed.", who(signed), list, r.title(), noun(o.res)),
			Fix:    "Take only the fields a user may change from the request, by name. Set " + list + " in the code.",
			Flow:   steps(nil, o),
		}
		if o.all.limit {
			f.Detail = fmt.Sprintf("%s can send %s along: %s accepts it from the request and stores it in the %s.", who(signed), list, r.title(), noun(o.res))
			f.Fix = "Take " + list + " out of the fields that the request may fill, and set it in the code."
		}
		if power {
			f.Severity = "high"
		}
		d.report(f, r, o.place(r))
	}
}

// buyers: the caller finds the record because he bought it, not because he
// sells or delivers it.
func buyers(o *dataOp) bool {
	found := false
	for _, cs := range [][]cond{o.conds, o.root().conds} {
		for _, c := range cs {
			if c.v == nil || c.v.mine() == nil {
				continue
			}
			f := plain(c.field)
			if hasAny(f, "seller", "vendor", "merchant", "shop", "store", "restaurant", "driver", "courier", "host", "provider", "org", "team", "company", "tenant", "workspace", "assign", "agent", "staff") {
				return false
			}
			found = found || userField(c.field)
		}
	}
	return found
}

// picks: the value from the request was held against a list before it is used.
func (d *detector) picks(r *route, o *dataOp, q *val) bool {
	for _, fs := range []facts{o.facts, r.ev.facts} {
		for _, f := range fs {
			if (f.k == fRange || f.k == fType) && plain(f.key) == plain(q.key) {
				return true
			}
		}
	}
	return false
}

// paidWord: a state that the buyer must not reach by saying so.
func paidWord(s string) bool {
	return hasAny(plain(s), "paid", "complete", "ship", "sent", "deliver", "refund", "confirm", "approve", "settled", "captured")
}

// paidWords: somewhere the code itself sets the field to "paid" or the like, so
// it means something.
func (d *detector) paidWords(res, field string) bool {
	for _, u := range d.uses[res] {
		for _, c := range append(append([]cond{}, u.o.sets...), u.o.conds...) {
			if plain(lastPart(c.field)) == plain(lastPart(field)) && c.v != nil && c.v.lit && paidWord(c.v.text) {
				return true
			}
		}
	}
	return false
}

// offers: the description of the request names "paid" or the like as a value of
// the field.
func (d *detector) offers(typ, field string, f *file) bool {
	c := d.p.class(typeBase(typ), f)
	if typ == "" || c == nil {
		return false
	}
	found := false
	look := func(x *expr) bool {
		if x.op == xStr || x.op == xMember || x.op == xIdent {
			found = found || paidWord(lastName(x.name))
		}
		return !found
	}
	for _, k := range d.p.lineage(c) {
		for _, fl := range k.fields {
			if plain(fl.name) != plain(field) {
				continue
			}
			for _, dc := range fl.decos {
				for _, a := range dc.args {
					walk(a, look)
				}
			}
			if e := d.p.enum(fl.typ, k.file); e != nil && !found {
				for _, v := range e.fields {
					found = found || paidWord(v.name)
				}
			}
			found = found || paidWord(strings.ReplaceAll(fl.typ, "unpaid", ""))
		}
	}
	return found
}

// saleState: a field of an order that says whether it is paid or sent.
func saleState(name string) bool {
	switch plain(lastPart(name)) {
	case "status", "state", "paymentstatus", "orderstatus", "paidat", "deliveredat", "shippedat", "isdelivered", "refunded":
		return true
	}
	return false
}

// boughtField: what an account gets by paying or by being checked.
func boughtField(name string) bool {
	switch plain(lastPart(name)) {
	case "plan", "planid", "tier", "subscription", "subscriptionplan", "subscriptiontier", "premium", "ispremium", "ispro", "haspaid", "ispaid", "paid", "balance", "credits", "points", "coins", "storecredit", "verified", "isverified", "emailverified", "approved", "isapproved":
		return true
	}
	return false
}

var payLibs = []string{"stripe", "paddle", "paypal", "razorpay", "braintree", "lemonsqueezy", "dodopayments", "mollie", "adyen", "square", "cashier", "chargebee"}

// sells: the project uses the library of a payment service.
func (d *detector) sells() bool {
	for mod := range d.p.used {
		if hasAny(plain(mod), payLibs...) {
			return true
		}
	}
	for _, f := range d.p.files {
		for _, im := range f.imports {
			if hasAny(plain(im.mod), payLibs...) {
				return true
			}
		}
	}
	return false
}

// free: a route that hands out something without a payment or a proof.
func free(r *route) bool {
	if r.ev.facts.has(fSig) || r.ev.facts.has(fProof) {
		return false
	}
	for i := range r.ev.events {
		if r.ev.events[i].kind == evPay {
			return false
		}
	}
	found := false
	if h := r.h.h; h != nil && h.fn != nil && h.fn.fn != nil {
		walkStmts(h.fn.fn.body, true, func(x *expr) bool { // stripe.subscriptions.retrieve(id), charge(user)
			if x.op == xCall {
				found = found || hasAny(plain(dotted(x.x)), append([]string{"payment", "charge", "invoice", "checkout", "receipt", "billing", "purchase", "verifycode", "otp", "token"}, payLibs...)...)
			}
			return !found
		})
	}
	return !found
}

// strongRole: a role whatever kind of record it is stored in.
func strongRole(f string) bool {
	n := plain(lastPart(f))
	return hasAny(n, "admin", "superuser", "isstaff") || n == "role" || n == "roles" || n == "userrole"
}

// hasCaller: the record is stored with the signed-in user as its owner.
func hasCaller(o *dataOp) bool {
	for _, c := range append(append([]cond{}, o.sets...), o.conds...) {
		if c.v.mine() != nil {
			return true
		}
	}
	return false
}

// namesPerson: a cookie with this name says who the caller is.
func namesPerson(name string) bool {
	n := plain(name)
	return n == "" || n == "id" || n == "me" || n == "uid" || n == "name" || strings.HasSuffix(n, "id") ||
		hasAny(n, "user", "auth", "role", "admin", "cred", "login", "logged", "account", "member", "mail", "sess", "token", "identity", "profile", "jwt", "remember", "group", "level", "customer", "employee")
}

// identity looks for routes that believe what the caller says about
// himself, and for sessions that start without a proof.
func (d *detector) identity(r *route) {
	if r.start.has(fSig) {
		return
	}
	claims := append([]*val(nil), r.ev.claims...)
	for _, o := range r.ev.ops {
		for _, c := range o.conds {
			if x := c.v.claimed(); x != nil && x.op == nil && (ownerField(c.field) || idField(c.field)) {
				claims = append(claims, x)
			}
		}
	}
	// A real sign-in beside it: the claim only picks something.
	real := false
	for _, f := range r.start {
		if f.k == fSignIn {
			real = !r.start.has(fClaim)
		}
	}
	for _, c := range claims {
		if c == nil || c.from.file == nil {
			continue
		}
		how := c.from.name
		header := strings.HasPrefix(how, "header ")
		token := !header && !strings.HasPrefix(how, "cookie ")
		if real && (token || !roleField(c.field)) || r.ev.checked[c.key] && token {
			continue
		}
		switch f := plain(lastPart(c.field)); {
		case strings.HasPrefix(plain(c.field), "header"), f == "alg", f == "kid", f == "typ":
			continue // which key to check it with
		}
		if hasAny(plain(how), "csrf", "locale", "lang", "theme", "timezone") {
			continue
		}
		if name, ok := strings.CutPrefix(how, "cookie "); ok && !namesPerson(name) && idFieldOf(lastPart(c.field)) == "" && !ownerField(c.field) {
			continue // a list of bookmarks, a cart, a colour
		}
		f := Finding{Rule: RuleClaimed, Likely: !header, Severity: "high",
			Title: "The application believes whoever says who he is",
			Fix:   "Keep the identity of the caller in a session on the server, or in a token whose signature is checked before anything in it is used.",
			Flow:  []string{"The caller sends " + how, "The application uses it to decide who is calling"},
		}
		switch {
		case c.field == "address":
			_, name, _ := strings.Cut(how, " ")
			f.Case, f.Likely = "header", true
			f.Title = "Anybody can pretend to call from inside"
			f.Detail = fmt.Sprintf("Anyone can open %s: it is meant only for callers from its own network, but it reads their address from the header %s, which every caller can write.", r.title(), quote(name))
			f.Fix = "Do not use an address as a check of who is calling: ask for a signed-in user with the right role. If the address has to count, use the one of the connection, and take a header only from your own proxy."
			f.Flow = []string{"The caller sends the header " + quote(name) + " with an inner address", "The application lets him in"}
		case strings.HasPrefix(how, "cookie ") || header:
			kind, name, _ := strings.Cut(how, " ")
			f.Case = kind
			f.Title = "The " + kind + " " + quote(name) + " decides who the caller is, and anybody can change it"
			f.Detail = fmt.Sprintf("Anyone can act as another user, or as an administrator, by sending a different %s %s. %s uses it as the identity of the caller, though nothing shows that the server set it.", quote(name), kind, r.title())
			if header {
				f.Severity = "medium"
				f.Detail += " This is only safe when something in front of the application always replaces this header."
			}
		default:
			f.Case = "token"
			f.Title = "A token is used without checking its signature"
			f.Detail = fmt.Sprintf("Anyone can write a token that names another user, or an administrator, and %s will accept it: it believes %s.", r.title(), how)
			f.Fix = "Check the signature of the token with the key of the server, and allow only the algorithm you use."
			f.Flow = []string{"The caller sends a token he wrote himself", "The application reads the user from it without checking the signature"}
		}
		d.report(f, r, c.from)
	}
	// Sessions.
	for _, s := range r.ev.starts {
		if s.v != nil && d.otherID(r, s) {
			continue
		}
		if s.v != nil && d.otherCode(r, s) {
			continue
		}
		if s.v == nil || s.facts.has(fProof) || s.facts.has(fSig) || r.start.has(fRole) || s.facts.has(fSignIn) {
			continue
		}
		q, at, u := (*val)(nil), s.at, s.v.record()
		if u != nil && !u.op.write() && userResource(u.op.res) {
			if testsPassword(u.op) || secretPick(u.op) || u.op.identity() != idNone {
				continue
			}
			q, _, _ = pick(u.op)
		} else if x := s.v.request(); x != nil && u == nil && !secretField(x.key) && standsForAccount(x.key) {
			q = x
		}
		if q == nil || q.whole || q.src&(srcHeader|srcCookie) != 0 {
			continue
		}
		if mentionsProof(r) {
			continue
		}
		created := false
		for _, o := range r.ev.ops {
			created = created || o.kind == opCreate && userResource(o.res)
		}
		if created {
			continue
		}
		d.report(Finding{Rule: RuleNoProof, Likely: u != nil, Severity: "critical",
			Title:  "Anyone can sign in as another user without a password",
			Detail: fmt.Sprintf("Anyone who knows a user name can sign in as that user: %s starts a session for the account named by %s and never checks a password or a code.", r.title(), q.said()),
			Fix:    "Check a password, a one-time code or the answer of an identity provider before the session starts.",
			Flow:   []string{"The caller sends " + q.said(), "A session starts for that account" + suffix(at)},
		}, r, at)
	}
}

// standsForAccount: a value of the request with this name can stand for an account. A
// token for a website, a device or a visit says nothing about who signs in.
func standsForAccount(key string) bool {
	n := plain(lastPart(key))
	switch n {
	case "", "id", "uid", "uuid", "sub", "name", "identifier", "identity", "principal", "nick", "nickname", "handle", "as":
		return true
	}
	return userField(key) || hasAny(n, "user", "mail", "login", "account", "member", "customer", "client", "phone", "mobile", "person", "admin", "employee", "staff", "student", "patient", "owner", "player", "author", "driver", "seller", "role")
}

// otherID: a password was checked, but the session starts for an id that
// comes from the request and has nothing to do with that password.
func (d *detector) otherID(r *route, s start) bool {
	q := s.v.request()
	if q == nil || q.key == "" || q.whole || s.v.record() != nil || !idField(q.key) && !ownerField(q.key) || q.src&(srcHeader|srcCookie) != 0 {
		return false
	}
	proved := false
	for _, o := range r.ev.ops {
		if o.write() || !userResource(o.res) {
			continue
		}
		checks, same := testsPassword(o), false
		for _, c := range o.conds {
			checks = checks || passwordField(c.field)
			if k := c.v.request(); k != nil && plain(k.key) == plain(q.key) {
				same = true
			}
		}
		if checks && same {
			return false
		}
		proved = proved || checks
	}
	if !proved {
		return false
	}
	d.report(Finding{Rule: RuleNoProof, Likely: true, Severity: "critical",
		Title:  "Anyone with an account can sign in as another user",
		Detail: fmt.Sprintf("Any user can sign in as somebody else: %s checks a password, but then starts the session for %s, which the caller can set to the id of another account.", r.title(), q.said()),
		Fix:    "Start the session with the id of the account whose password was checked, not with an id from the request.",
		Flow:   []string{"The caller sends his own password and " + q.said() + " of another account", "The session starts for that account" + suffix(s.at)},
	}, r, s.at)
	return true
}

// otherCode: a one-time code from the session was checked, but the account
// comes from the request, so the code of one account opens every other.
func (d *detector) otherCode(r *route, s start) bool {
	f, u := s.facts.get(fProof), s.v.record()
	if f == nil || f.key != "code" || u == nil || u.op.write() || !userResource(u.op.res) || testsPassword(u.op) || secretPick(u.op) || u.op.identity() != idNone || s.facts.has(fSignIn) {
		return false
	}
	q, _, at := pick(u.op)
	if q == nil {
		if q = u.op.byRequest(); q == nil {
			return false
		}
		at = u.op
	}
	if hasAny(plain(q.key), "code", "otp", "token") {
		return false
	}
	d.report(Finding{Rule: RuleNoProof, Likely: true, Severity: "critical", Case: "code",
		Title:  "A code sent to one account signs in to any other",
		Detail: fmt.Sprintf("Anyone with an account can sign in as another user: %s checks the code that was sent, but starts the session for %s, which the caller can set to another account.", r.title(), q.said()),
		Fix:    "Keep the account the code was made for in the session, next to the code, and start the session for that account only.",
		Flow:   append(steps(q, at), "The code of the own account is accepted", "The session starts for the named account"+suffix(s.at)),
	}, r, s.at)
	return true
}

// byRequest is the request field the records are looked up with, whatever the
// column is called.
func (o *dataOp) byRequest() *val {
	for _, c := range o.root().conds {
		if c.op == "" && c.v != nil {
			if q := c.v.request(); q != nil && !q.whole && !secretField(c.field) {
				return q
			}
		}
	}
	return nil
}

func suffix(at place) string {
	if at.file == nil {
		return ""
	}
	return " (" + at.String() + ")"
}

// mentionsProof: the handler talks about passwords, codes or signatures in
// a way the analysis may not have understood.
func mentionsProof(r *route) bool {
	found := false
	look := func(f *fn) {
		if f == nil {
			return
		}
		walkStmts(f.body, true, func(x *expr) bool {
			if x.op == xStr && (strings.HasPrefix(x.name, "/") || strings.HasPrefix(x.name, "http")) {
				return !found // the address of the next page
			}
			if (x.op == xIdent || x.op == xMember || x.op == xStr || x.op == xNamed) && len(x.name) < 80 {
				n := plain(x.name)
				if hasAny(n, "statuscode", "httpcode", "zipcode", "postalcode", "postcode", "countrycode", "errorcode", "encode", "decode", "unicode", "barcode") {
					return !found
				}
				if hasAny(n, "password", "passwd", "verify", "compare", "checkpw", "hash", "oauth", "openid", "saml", "ldap", "code", "otp", "signature", "profile", "accesstoken", "idtoken", "credential", "secret", "challenge") {
					found = true
				}
			}
			return !found
		})
	}
	if r.h.h != nil && r.h.h.fn != nil {
		look(r.h.h.fn.fn)
	}
	if r.view != nil {
		for _, f := range r.view.funcs {
			look(f)
		}
	}
	return found
}

// giving: the caller pays what he likes, or moves his own money.
func giving(r *route, res string) bool {
	return hasAny(plain(r.path+" "+r.name+" "+res), "donat", "tip", "topup", "deposit", "recharge", "pledge", "transfer", "withdraw", "fund", "gift", "expense", "budget", "salary", "bid", "offer", "refund", "payout", "addmoney", "addbalance", "wallet", "invest", "loan")
}

// money looks for prices and amounts the caller decides.
// worth: a coupon or a reward is taken in, and the caller names the amount
// that it is worth.
func (d *detector) worth(r *route, o *dataOp, told map[string]bool) {
	var ben *dataOp
	for _, x := range r.ev.ops {
		if benefit(x.res) && x != o {
			ben = x
			break
		}
	}
	if ben == nil {
		return
	}
	for _, c := range o.sets {
		if !purseField(c.field) || !c.adds() || c.v == nil {
			continue
		}
		q := c.v.leaf(func(x *val) bool { return x.src&(srcBody|srcQuery) != 0 && !x.whole && amountWord(x.key) })
		if q == nil || told["$"+q.key] || ranged(o.facts, q.key) || r.ev.weighed["="+plain(q.key)] || c.v.find(func(x *val) bool { return x.op != nil && benefit(x.op.res) }) != nil {
			continue
		}
		told["$"+q.key], told[q.key] = true, true
		what := noun(ben.res)
		d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
			Title:  "The caller decides what the " + what + " is worth",
			Detail: fmt.Sprintf("Anyone with one valid code can add any amount to his account: %s adds %s to %s, and what the %s is really worth is not used.", r.title(), q.said(), quote(lastPart(c.field)), what),
			Fix:    "Read the amount from the stored " + what + ", and take only its code from the request.",
			Flow:   steps(q, o),
		}, r, o.place(r))
	}
}

// givenBack: money goes back for an order, and the caller himself wrote down
// just before that it was returned, or how much of it there was.
func (d *detector) givenBack(r *route, o *dataOp, told map[string]bool) {
	for _, c := range o.sets {
		if !purseField(c.field) || !c.adds() || c.v == nil {
			continue
		}
		var sale *dataOp
		used := map[string]bool{} // fields of the order that make the amount
		c.v.find(func(x *val) bool {
			if x.op != nil && !x.col && saleResource(x.op.res) && x.op.root() != o.root() {
				sale = x.op.root()
				used[plain(lastPart(x.field))] = true
			}
			return false
		})
		if sale == nil {
			continue
		}
		for _, x := range r.ev.ops {
			if x.kind != opUpdate || x.root() != sale {
				continue
			}
			for _, s := range x.sets {
				q := s.v.request()
				if q == nil || q.whole || q.src&(srcBody|srcQuery) == 0 {
					continue
				}
				switch f := plain(lastPart(s.field)); {
				case stateField(s.field) && !told["state "+f]:
					told["state "+f] = true
					d.report(Finding{Rule: RuleUnpaid, Likely: true, Severity: "high", Private: true,
						Title:  "The buyer says himself that his " + noun(sale.res) + " came back",
						Detail: fmt.Sprintf("Anyone can get his money back and keep what he bought: %s takes %s as %s of the %s and then adds its price to %s of the account.", r.title(), q.said(), quote(lastPart(s.field)), noun(sale.res), quote(lastPart(c.field))),
						Fix:    "Let the buyer only ask for a return. Pay the money back when the shop has confirmed it, with a state that the server sets.",
						Flow:   steps(q, x, o),
					}, r, o.place(r))
				case used[f] && amountWord(f) && !told["$"+q.key] && !ranged(o.facts, q.key):
					told["$"+q.key] = true
					d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
						Title:  "The caller decides how much money he gets back",
						Detail: fmt.Sprintf("Anyone who has bought something once can be paid any amount: %s first stores %s as %s of the %s and then works the money out from it.", r.title(), q.said(), quote(lastPart(s.field)), noun(sale.res)),
						Fix:    "Do not let the buyer change " + quote(lastPart(s.field)) + " after he has paid, and work the amount out from what was paid.",
						Flow:   steps(q, x, o),
					}, r, o.place(r))
				}
			}
		}
	}
}

func (d *detector) money(r *route) {
	price := func(v *val) *val {
		return v.leaf(func(x *val) bool { return x.src&srcAny != 0 && !x.whole && priceField(x.key) })
	}
	if r.start.has(fRole) || r.start.has(fSig) || adminRoute(r) {
		return
	}
	told := map[string]bool{}
	seen := map[string]bool{} // things for sale this route itself looks up
	shop := d.shop()
	if shop == "" {
		for _, o := range r.ev.ops {
			if o.write() || !publicResource(o.res) || saleResource(o.res) || userResource(o.res) {
				continue
			}
			if q, _, _ := pick(o); q != nil {
				shop, seen[o.res] = o.res, true
				break
			}
		}
	}
	for i := range r.ev.events {
		x := &r.ev.events[i]
		if q := price(x.v); x.kind == evRefund && q != nil && !x.facts.has(fRole) && !x.facts.has(fSig) && !told["$"+q.key] && x.v.record() == nil && !heldAgainst(r, q) {
			told["$"+q.key] = true
			d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
				Title:  "The caller decides how much money he gets back",
				Detail: fmt.Sprintf("Anyone who has bought something once can ask for any amount: %s gives back %s through the payment service, and what was paid is not compared.", r.title(), q.said()),
				Fix:    "Work the amount out from the payment that is stored, or refuse more than what was paid and not yet given back.",
				Flow:   []string{"The caller sends " + q.said(), "That amount is given back" + suffix(x.at)},
			}, r, x.at)
			continue
		}
		if x.kind != evPay || giving(r, "") || x.facts.has(fRole) || x.facts.has(fSig) {
			continue
		}
		q := price(x.v)
		if q == nil {
			continue
		}
		f := Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
			Title:  "The caller decides what he pays",
			Detail: fmt.Sprintf("Anyone who buys can set his own price: %s charges %s, and the price that is stored is never looked at.", r.title(), q.said()),
			Fix:    "Look the price up from the product or plan on the server, and use the request only for which product and how many.",
			Flow:   []string{"The caller sends " + q.said(), "The payment is made for that amount" + suffix(x.at)},
		}
		if shop != "" {
			f.Detail += " The price is stored with the " + noun(shop) + "."
		}
		d.report(f, r, x.at)
	}
	for _, o := range r.work() {
		if !o.write() || o.kind == opDelete || o.facts.has(fRole) || o.facts.has(fSig) {
			continue
		}
		if (saleResource(o.res) || userResource(o.res)) && !giving(r, o.res) {
			for _, c := range o.sets {
				if !priceField(c.field) || !saleResource(o.res) && plain(c.field) != "balance" {
					continue
				}
				q := price(c.v)
				if q == nil || shop == "" {
					continue
				}
				d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
					Title:  "The caller decides the price of the " + noun(o.res),
					Detail: fmt.Sprintf("Anyone who buys can set his own price: %s stores %s as %s of the %s. ", r.title(), q.said(), quote(c.field), noun(o.res)) + whose(seen, shop),
					Fix:    "Work the amount out on the server from the stored prices, and use the request only for which product and how many.",
					Flow:   steps(q, o),
				}, r, o.place(r))
			}
			if o.all != nil && saleResource(o.res) && shop != "" {
				if m := d.p.models[o.res]; m != nil {
					for _, f := range m.fields {
						if priceField(f.name) && o.all.allows(f.name) && m.mayFill(f.name) && !overwritten(o, f.name) {
							d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
								Title:  "The caller decides the price of the " + noun(o.res),
								Detail: fmt.Sprintf("Anyone who buys can set his own price: %s stores the whole request in the %s, with %s in it. The price that belongs there is stored with the %s.", r.title(), noun(o.res), quote(f.name), noun(shop)),
								Fix:    "Work " + quote(f.name) + " out on the server from the stored prices, and take only the product and the number from the request.",
								Flow:   steps(nil, o),
							}, r, o.place(r))
							break
						}
					}
				}
			}
		}
		// Paying with points or credit: the number that is taken off comes
		// from the caller, though a record he names was just read.
		if !giving(r, o.res) && purseHolder(o.res) {
			for _, c := range o.sets {
				if !purseField(c.field) || c.v == nil {
					continue
				}
				q := c.v.leaf(func(x *val) bool {
					return x.src&(srcBody|srcQuery) != 0 && !x.whole && (priceField(x.key) || purseField(x.key))
				})
				item := d.boughtHere(r, o)
				if q == nil || item == nil || told["$"+q.key] {
					continue
				}
				told["$"+q.key], told[q.key] = true, true
				d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
					Title:  "The caller decides what he pays",
					Detail: fmt.Sprintf("Anyone who buys can set his own price: %s takes %s off the %s of the account. The %s is read just before, but what it costs is not used.", r.title(), q.said(), quote(lastPart(c.field)), noun(item.res)),
					Fix:    "Take the price from the " + noun(item.res) + " that was read, and use the request only for which one and how many.",
					Flow:   steps(q, item, o),
				}, r, o.place(r))
			}
		}
		// Money in another currency: the caller names the rate as well.
		if purseHolder(o.res) || saleResource(o.res) || strings.Contains(o.res, "card") {
			for _, c := range o.sets {
				if c.v == nil || !purseField(c.field) && !priceField(c.field) && !countField(c.field) || c.op == "" && c.v.record() == nil {
					continue
				}
				q := c.v.leaf(func(x *val) bool { return x.src&(srcBody|srcQuery) != 0 && !x.whole && rateField(x.key) })
				if q == nil || told["$"+q.key] || ranged(o.facts, q.key) || r.ev.weighed["="+plain(q.key)] {
					continue
				}
				told["$"+q.key], told[q.key] = true, true
				d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
					Title:  "The caller decides the rate his money is changed at",
					Detail: fmt.Sprintf("Anyone who changes money can make it worth any amount: %s works out %s of the %s with %s.", r.title(), quote(lastPart(c.field)), noun(o.res), q.said()),
					Fix:    "Take the rate from the server, and use only the amount and the currencies from the request.",
					Flow:   steps(q, o),
				}, r, o.place(r))
			}
		}
		// Money back: the caller names the amount, and the order that was
		// just read says what was paid.
		if purseHolder(o.res) && givesBack(r) {
			for _, c := range o.sets {
				if !purseField(c.field) || c.op == "decrement" || c.v == nil {
					continue
				}
				q := c.v.leaf(func(x *val) bool { return x.src&(srcBody|srcQuery) != 0 && !x.whole && amountWord(x.key) })
				sale := d.paidHere(r)
				if q == nil || sale == nil || told["$"+q.key] || c.v.find(func(x *val) bool { return x.op == sale }) != nil {
					continue
				}
				told["$"+q.key], told[q.key] = true, true
				d.report(Finding{Rule: RulePrice, Likely: true, Severity: "high", Private: true,
					Title:  "The caller decides how much money he gets back",
					Detail: fmt.Sprintf("Anyone who has bought something once can be paid any amount: %s adds %s to %s of the account. The %s is read just before, but what was paid for it is not compared.", r.title(), q.said(), quote(lastPart(c.field)), noun(sale.res)),
					Fix:    "Work the amount out from the " + noun(sale.res) + " that was read, or refuse more than what was paid and not yet given back.",
					Flow:   steps(q, sale, o),
				}, r, o.place(r))
			}
		}
		if purseHolder(o.res) {
			d.worth(r, o, told)
			d.givenBack(r, o, told)
		}
		// Amounts below zero, told once for each number.
		for _, c := range o.sets {
			if !(countField(c.field) || (priceField(c.field) || purseField(c.field) || walletResource(o.res) && amountWord(c.field)) && c.v.record() != nil) || c.v == nil {
				continue
			}
			q := c.v.leaf(func(x *val) bool {
				return x.src&(srcBody|srcQuery|srcPath) != 0 && !x.whole && !x.size && amountWord(x.key)
			})
			if q == nil || ranged(o.facts, q.key) || ranged(r.ev.facts, q.key) {
				continue
			}
			if told[q.key] {
				continue
			}
			rec := c.v.record()
			if rec == nil && !o.atomic && c.v.find(func(x *val) bool { return x.lib == "sqlexpr" }) == nil {
				continue // the number is stored, not reckoned with
			}
			money := hasAny(plain(c.field), "balance", "credit", "fund", "total", "point", "coin", "wallet", "amount") || walletResource(o.res)
			f := Finding{Rule: RuleNegative, Likely: money && !hasAny(plain(c.field), "total"), Severity: "medium", Private: money,
				Title:  "An amount below zero is accepted",
				Detail: fmt.Sprintf("Anyone who can call %s can send a negative number as %s. The %s is worked out with it, so it moves the wrong way: taking away a negative amount adds to it.", r.title(), quote(q.key), quote(lastPart(c.field))),
				Fix:    "Refuse numbers that are zero or less before they are used, and check that the result is not below zero.",
				Flow:   steps(q, o),
			}
			if f.Likely {
				f.Severity = "high"
			}
			told[q.key] = true
			d.report(f, r, o.place(r))
		}
	}
}

// heldAgainst: the number from the request is compared with a stored record.
func heldAgainst(r *route, q *val) bool {
	for _, o := range r.ev.ops {
		for _, t := range o.tests {
			if t.other.leaf(func(x *val) bool { return x.src == q.src && x.key == q.key }) != nil {
				return true
			}
		}
	}
	return false
}

// shop is the kind of record that prices are stored with, or nothing.
func (d *detector) shop() string {
	shop := ""
	for _, res := range d.p.modelNames() {
		if saleResource(res) || userResource(res) {
			continue
		}
		for _, f := range d.p.models[res].fields {
			if hasAny(plain(f.name), "price") || plain(f.name) == "cost" || plain(f.name) == "amount" && publicResource(res) {
				shop = res
			}
		}
	}
	if shop == "" {
		shop = d.priced()
	}
	return shop
}

// whose says where the real price is.
func whose(seen map[string]bool, shop string) string {
	if seen[shop] {
		return "The " + noun(shop) + " is looked up just before, but what it costs is not used."
	}
	return "The price that belongs there is stored with the " + noun(shop) + " and is not used."
}

// priced names the records that a query of the application reads a price from,
// for projects that keep no description of their tables.
func (d *detector) priced() string {
	best := ""
	for res, us := range d.uses {
		if saleResource(res) || userResource(res) || best != "" && res >= best {
			continue
		}
		for _, u := range us {
			for _, c := range u.o.cols {
				if hasAny(plain(c), "price") || plain(c) == "cost" {
					best = res
				}
			}
		}
	}
	return best
}

// purseField: what an account can spend.
func purseField(name string) bool {
	n := plain(lastPart(name))
	return hasAny(n, "balance", "point", "coin", "credit", "wallet", "fund") && !hasAny(n, "card", "score", "creditor", "endpoint", "pointer", "account", "code")
}

func walletResource(res string) bool {
	return hasAny(plain(res), "wallet", "balance", "account", "purse")
}

// givesBack: a route that returns money for something that was bought.
func givesBack(r *route) bool {
	return hasAny(plain(r.path+" "+r.name), "refund", "cashback", "chargeback", "reimburse", "moneyback", "returnorder", "orderreturn")
}

// paidHere is the read of the order a route gives money back for, when
// nothing compares the amount that was paid.
func (d *detector) paidHere(r *route) *dataOp {
	for _, x := range r.ev.ops {
		if x.write() || !saleResource(x.res) {
			continue
		}
		for _, t := range x.tests {
			if priceField(t.field) || purseField(t.field) {
				return nil
			}
		}
		if q, _, _ := pick(x); q != nil {
			return x
		}
	}
	return nil
}

// boughtHere is the read of something the caller named, which the route then
// hands out: a record is stored that points to it, or it is changed.
func (d *detector) boughtHere(r *route, pay *dataOp) *dataOp {
	for _, x := range r.ev.ops {
		if hasAny(x.res, "biller", "payee", "beneficiary", "recipient", "receiver", "contact", "categor", "currency", "charity", "campaign", "bank", "branch", "merchant", "card", "account", "method") && !strings.Contains(x.res, "gift") {
			continue // who is paid says nothing about how much
		}
		if x.write() || userResource(x.res) || walletResource(x.res) || saleResource(x.res) || x.res == "" {
			continue
		}
		q, _, _ := pick(x)
		if q == nil {
			continue
		}
		for _, w := range r.ev.ops {
			if w == pay || !w.write() || w.kind == opDelete {
				continue
			}
			if w.root() == x {
				return x
			}
			for _, c := range w.sets {
				if rec := c.v.record(); rec != nil && rec.op != nil && rec.op.root() == x || c.v.request() == q {
					return x
				}
			}
		}
	}
	return nil
}

func amountWord(k string) bool {
	n := plain(lastPart(k))
	return hasAny(n, "amount", "quantity", "qty", "count", "points", "credits", "price", "units", "coins", "tickets", "seats", "number") && !hasAny(n, "phonenumber", "accountnumber", "cardnumber", "ordernumber") || n == "value" || n == "sum" || n == "total" || n == "cents"
}

func ranged(fs facts, key string) bool {
	for _, f := range fs {
		if f.k == fRange && plain(f.key) == plain(key) {
			return true
		}
	}
	return false
}

// races looks for "check, then change" on something that must not be used
// twice.
func (d *detector) races(r *route) {
	if r.start.has(fRole) || adminRoute(r) {
		return
	}
	for _, o := range r.work() {
		if o.kind != opUpdate || o.lock || o.facts.has(fRole) || d.p.models[o.res].versioned() {
			continue
		}
		for _, c := range o.sets {
			if !countField(c.field) || c.op == "increment" && !hasAny(plain(c.field), "used", "uses", "usecount", "redemption") {
				continue
			}
			base := o.base
			if base == nil || base == o {
				base = d.readBefore(r, o)
			}
			if base == nil || base.lock || base.root().lock || lockedBefore(r, o) {
				continue
			}
			tx := o.tx || base.tx || base.root().tx
			tested, field := false, plain(lastPart(c.field))
			for _, t := range base.root().tests {
				tested = tested || countField(t.field) && (plain(lastPart(t.field)) == field || c.v == nil || c.v.lit)
			}
			for _, t := range base.tests {
				tested = tested || countField(t.field) && (plain(lastPart(t.field)) == field || c.v == nil || c.v.lit)
			}
			guarded := false
			for _, k := range o.conds {
				guarded = guarded || countField(k.field)
			}
			if !tested || guarded {
				continue
			}
			reads := c.v.record() != nil || base.owned && c.v.find(func(x *val) bool { return x.id == idTrusted && countField(x.field) }) != nil
			if tx && (!reads || o.atomic) {
				continue
			}
			if !reads && !o.atomic && !(c.v == nil || c.v.lit || c.v.request() != nil || hasAny(field, "at", "used", "claimed", "redeemed")) {
				continue
			}
			if o.atomic && !hasAny(field, "balance", "credit", "stock", "fund", "inventory", "coin", "point", "seat", "remaining") {
				continue
			}
			f := Finding{Rule: RuleRace, Likely: !o.atomic, Severity: "medium", Private: hasAny(field, "balance", "credit", "fund", "point", "coin"),
				Title:  "The same " + thing(field) + " can be used twice by calling at the same moment",
				Detail: fmt.Sprintf("Anyone who can call %s can send the same request many times at once. Each one reads %s of the %s and passes the check before the others have stored their change, so it is used more often than allowed.", r.title(), quote(lastPart(c.field)), noun(o.res)),
				Fix:    fmt.Sprintf("Check and change %s in one step: an update that has the check in its condition and looks at how many rows it changed, or a transaction that locks the row first.", quote(lastPart(c.field))),
				Flow:   steps(nil, base.root(), o),
			}
			if tx {
				f.Likely = false
				f.Detail += " The transaction around it does not stop that on its own: until the change is stored, others still read the old number."
			}
			if f.Private || hasAny(plain(o.res), "coupon", "voucher", "gift", "promo") {
				f.Severity = "high"
			}
			if !f.Likely {
				f.Severity = "medium"
			}
			d.report(f, r, o.place(r))
			break
		}
	}
}

// lockedBefore: the handler looked at the record earlier without a lock, and
// again with one right before it changes it.
func lockedBefore(r *route, o *dataOp) bool {
	for _, x := range r.ev.ops {
		if x == o {
			break
		}
		if x.lock && !x.write() && x.res == o.res && len(x.tests) > 0 {
			return true
		}
	}
	return false
}

// readBefore finds the read of the same records before a change that does
// not start from the record itself.
func (d *detector) readBefore(r *route, o *dataOp) *dataOp {
	for _, x := range r.ev.ops {
		if x == o {
			break
		}
		if !x.write() && x.res == o.res && len(x.tests) > 0 {
			return x
		}
	}
	return nil
}

func thing(field string) string {
	switch {
	case hasAny(field, "stock", "inventory", "quantity", "qty", "available", "remaining"):
		return "stock"
	case hasAny(field, "seat", "ticket"):
		return "seat"
	case hasAny(field, "balance", "fund", "credit", "coin", "point", "spent"):
		return "balance"
	case hasAny(field, "vote"):
		return "vote"
	}
	return "code or offer"
}

// uploads looks for files that are stored under a name or type the caller
// chooses.
func (d *detector) uploads(r *route) {
	for i := range r.ev.events {
		x := &r.ev.events[i]
		if x.kind != evUpload || x.up == nil {
			continue
		}
		fromCaller := func(key string) bool {
			return x.v.find(func(y *val) bool { return y.src&srcFile != 0 && y.key == key }) != nil
		}
		name, ext := fromCaller("file name"), fromCaller("file extension")
		text := x.up.nameKept && x.v.request() != nil && r.method != "GET"
		if !name && !ext && !text {
			continue
		}
		var check *fact
		for j := range x.facts {
			if x.facts[j].k == fType && (check == nil || x.facts[j].at.name == "") {
				check = &x.facts[j]
			}
		}
		if check != nil && check.at.name == "" || check == nil && r.ev.typedUpload {
			continue
		}
		admin := r.hasRole() || x.facts.has(fRole)
		dir := literalPath(x.v)
		public := d.servedTo(dir, x.at.file)
		runs := d.runsUploads(x.at.file)
		f := Finding{Rule: RuleUpload, Severity: "medium", Likely: public || runs,
			Title: "Any type of file can be uploaded",
			Fix:   "Allow only the extensions you need, compared with the end of the name, give the stored file a new random name with that extension, and keep it in a folder the web server does not serve or run.",
		}
		by := who(r.signedIn() || x.facts.has(fSignIn))
		what := "its own name"
		if !name && ext {
			what = "its own extension"
		} else if text && !name {
			what = "a name from the request"
		}
		f.Detail = fmt.Sprintf("%s can upload any file: %s stores it under %s", by, r.title(), what)
		if check != nil {
			f.Detail += ", and only looks at " + check.at.name + ", which the caller can get around"
		} else {
			f.Detail += " and never looks at its type"
		}
		f.Detail += "."
		switch {
		case runs && (public || dir == ""):
			f.Severity = "critical"
			f.Title = "An uploaded file can run as code on the server"
			f.Detail += " When the folder is reachable from the web, a file such as shell" + runExt(x.at.file) + " runs on the server."
		case public:
			f.Severity = "high"
			f.Detail += " The folder " + quote(dir) + " is served to everybody, so a page with a script in it runs in the browser of whoever opens it."
		default:
			f.Severity = "medium"
		}
		if admin {
			f.Likely = false
			if f.Severity == "critical" {
				f.Severity = "high"
			} else {
				f.Severity = "medium"
			}
		}
		if r.loose && !runs {
			f.Likely = false
		}
		f.Flow = []string{"The caller uploads a file with a name he chooses", "It is stored under " + what + suffix(x.at)}
		d.report(f, r, x.at)
	}
}

// literalPath is the constant part of the folder a file goes to.
func literalPath(v *val) string {
	t := ""
	v.find(func(x *val) bool {
		if x.lit && x.src == 0 && len(x.text) > 1 && (strings.Contains(x.text, "/") || strings.Contains(x.text, `\`) || !strings.ContainsAny(x.text, " .")) {
			t = x.text
			return true
		}
		return false
	})
	t = strings.ReplaceAll(strings.ReplaceAll(t, holeMark, "*"), `\`, "/")
	t = strings.TrimLeft(t, "*/")
	if i := strings.Index(t, "*"); i >= 0 {
		if j := strings.LastIndexByte(t[:i], '/'); j > 0 {
			t = t[:j]
		} else {
			t = t[:i]
		}
	}
	return strings.Trim(t, "/. ")
}

// servedTo reports whether anybody can fetch files from the folder.
func (d *detector) servedTo(dir string, f *file) bool {
	if dir == "" {
		return false
	}
	dir = path.Clean(strings.ToLower(dir))
	for _, s := range d.p.served {
		s = strings.ToLower(s)
		if dir == s || strings.HasPrefix(dir, s+"/") || strings.HasSuffix(dir, "/"+s) || strings.Contains(dir, "/"+s+"/") {
			return true
		}
	}
	for _, seg := range strings.Split(dir, "/") {
		switch seg {
		case "public", "static", "www", "wwwroot", "htdocs", "public_html", "html", "webroot", "webapp":
			return true
		}
	}
	return f != nil && f.lang == php
}

// runsUploads: the web server of this language runs files it is asked for.
func (d *detector) runsUploads(f *file) bool { return f != nil && f.lang == php }

func runExt(f *file) string {
	if f != nil && f.lang == php {
		return ".php"
	}
	return ".jsp"
}
