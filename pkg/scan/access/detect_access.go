// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Who may do what: missing sign-in, records of other users, missing role
// checks, and checks that check nothing.

// otherUsers looks for records that are chosen by the request, on a route
// that never asks whose they are.
// provedByTest: a secret of the record is compared with one the caller sent, as
// the code on the back of a card.
func provedByTest(o *dataOp) bool {
	for _, t := range o.tests {
		n := plain(lastPart(t.field))
		if (secretField(t.field) && n != "state" && n != "ticket" || hasAny(n, "cvv", "cvc", "securitycode")) && t.other.request() != nil {
			return true
		}
	}
	return false
}

func (d *detector) otherUsers(r *route) {
	auth := authRoute(r)
	done := map[string]bool{}
	ops := r.work()
	staff := r.staffOnly() // their work is the records of others
	// Changes first: when a route loads and changes a record, the change is
	// what matters.
	for pass := 0; pass < 2; pass++ {
		for _, o := range ops {
			if (pass == 0) != o.write() || o.res == "" || o.kind == opCreate || done[o.root().res] {
				continue
			}
			if !o.write() && (!o.shown || !o.bared && o.root() == o) || published(o) {
				continue
			}
			if o.scoped() || o.facts.has(fRole) || o.facts.has(fAuthz) || o.facts.has(fSig) || r.beside(o) && o.res != "event" || staff {
				continue
			}
			if r.start.has(fRole) || r.start.has(fAuthz) || o.facts.has(fProof) {
				continue
			}
			q, field, at := pick(o)
			if q == nil || secretPick(o) || at.scoped() {
				continue
			}
			if titleField(field) && q.src&srcPath == 0 && r.method == "POST" && o.kind != opDelete {
				continue // a look for a record of the same name before a new one is stored
			}
			if anyOwned(o) || aboutCaller(o) || provedByTest(at) {
				continue
			}
			res := at.res
			if res == "" {
				res = o.res
			}
			if userResource(res) && (auth || len(r.ev.starts) > 0 && !o.write() || testsPassword(at)) || auth && testsPassword(at) || sessionResource(res) {
				continue
			}
			score, sib, why := d.owned(r, o, at, field, q)
			if auth && score < 5 || score < 2 {
				continue
			}
			signed := r.signedIn() || o.facts.has(fSignIn)
			if !signed && !d.signIn && score < 4 {
				continue
			}
			if !signed && !o.write() && !d.private(res) && !d.private(o.res) && cachedForAll(r) {
				continue
			}
			if r.loose && !signed {
				score -= 2
				if score < 2 {
					continue
				}
			}
			done[o.root().res] = true
			f := Finding{Rule: RuleOtherUser, Likely: score >= 4, Private: d.private(res), Severity: "high"}
			if !o.write() && !d.private(res) || !f.Likely {
				f.Severity = "medium"
			}
			if o.write() {
				f.Case = "change"
			}
			what, belong := an(noun(res)), "belongs"
			if o.kind == opList && ownerField(field) || o.res != res && !pointed(o, at) {
				what, belong = plural(noun(o.res)), "belong"
			}
			verb := o.deed()
			if d.person(res) && o.res == res {
				f.Title = "One user can " + verb + " another user's account"
			} else if pointed(o, at) {
				f.Title = "One user can " + verb + " another user's " + noun(res)
			} else {
				f.Title = "One user can " + verb + " " + others(o, res, field)
			}
			subject := who(signed)
			f.Detail = fmt.Sprintf("%s can %s %s that %s to somebody else. %s %s and never checks that it belongs to the caller.", subject, verb, what, belong, r.title(), lookup(q, at))
			if why != "" {
				f.Detail += " " + why
			}
			owner := d.ownerOf(res)
			f.Fix = d.ownFix(r, res, owner, d.person(res))
			if sib != nil {
				f.Sibling = sib.r.title()
			}
			if o.root() != at && o != at {
				f.Flow = steps(q, at, o)
			} else if o != at {
				f.Flow = steps(q, at, o)
			} else {
				f.Flow = steps(q, at)
			}
			d.report(f, r, o.place(r))
		}
	}
}

// person: the records are the accounts people sign in with. Bank accounts, or
// the customers of a shop owner, only sound like that: they belong to someone.
func (d *detector) person(res string) bool {
	if !userResource(res) {
		return false
	}
	ws := strings.Fields(res)
	switch ws[len(ws)-1] {
	case "account", "customer", "client", "member", "patient", "contact", "student", "employee":
	default:
		return true
	}
	for _, u := range d.uses[res] {
		if u.o.kind != opList {
			continue
		}
		for _, c := range u.o.conds {
			if c.v == nil || c.op != "" || c.v.mine() == nil {
				continue
			}
			switch n := plain(lastPart(c.field)); n {
			case "id", "pk", "uuid", "email", "username", "sub", "login", "accountid", "customerid", "memberid":
			default:
				if ownerField(c.field) || otherPerson(c.field) || hasAny(n, "holder", "user") {
					return false
				}
			}
		}
	}
	if m := d.p.models[res]; m != nil {
		for _, f := range m.fields {
			if n := plain(f.name); n == "iban" || n == "accountnumber" {
				return false
			}
		}
	}
	return true
}

// pointed: the record o is only what the picked record names, like the
// product of a basket item. It is the basket item that belongs to somebody.
func pointed(o, at *dataOp) bool {
	if o == at || o.res == at.res || o.write() {
		return false
	}
	for _, c := range o.conds {
		if rec := c.v.record(); rec != nil && rec.op == at {
			n := plain(lastPart(rec.field))
			return n != "" && n != "id" && strings.HasSuffix(n, "id")
		}
	}
	return false
}

func others(o *dataOp, res, field string) string {
	if o.kind == opList || o.res != res {
		return "another user's " + plural(noun(o.res))
	}
	return "another user's " + noun(res)
}

func (d *detector) ownFix(r *route, res, owner string, user bool) string {
	if user {
		return "Use the id of the signed-in user from the session or the checked token, not one from the request. Where people with a special role may do this for others, check that role first."
	}
	if owner == "" {
		owner = "owner"
	}
	if hasAny(plain(owner), "org", "tenant", "team", "company", "workspace") {
		return fmt.Sprintf("Look the %s up by its id and by the caller's own %s in one query, and answer 404 when nothing is found.", noun(res), quote(owner))
	}
	return fmt.Sprintf("Look the %s up by its id and by its %s, compared with the signed-in user, in one query, and answer 404 when nothing is found.", noun(res), quote(owner))
}

// anyOwned: some record on the way was compared with the caller.
func anyOwned(o *dataOp) bool {
	for _, f := range o.facts {
		if f.k == fOwn && f.op != nil {
			if f.op != o.root() && userResource(f.op.res) && f.op.identity() == idTrusted {
				continue // the caller's own account, looked up to know who he is
			}
			if f.op.res == o.res || f.op == o.root() {
				return true
			}
			// The parent of the record is the caller's.
			for _, c := range o.root().conds {
				if rec := c.v.record(); rec != nil && rec.op == f.op {
					return true
				}
				if ownerField(c.field) || resource(strings.TrimSuffix(strings.TrimSuffix(c.field, "_id"), "Id")) == f.op.res {
					return true
				}
			}
		}
	}
	return false
}

// editRoute shows the form to change a record. Only its owner gets it, which
// says nothing about who may read the record.
func editRoute(r *route) bool {
	ws := words(r.path + " " + r.name)
	for _, w := range ws {
		if w == "edit" || w == "update" {
			return true
		}
	}
	return false
}

// changes reports whether the route writes this kind of record.
func (r *route) changes(res string) bool {
	for _, o := range r.work() {
		if o.write() && o.res == res {
			return true
		}
	}
	return false
}

// aboutCaller: the change only adds or removes the caller himself, as in
// following, liking and joining, or counts something.
func aboutCaller(o *dataOp) bool {
	if !o.write() || o.kind == opDelete || o.all != nil || len(o.sets) == 0 {
		return false
	}
	if countOnly(o) {
		return true
	}
	adds := true // money that goes to somebody else
	for _, c := range o.sets {
		adds = adds && (c.op == "increment" || c.op == "$inc" || c.v != nil && c.v.plus) && countField(c.field)
	}
	if adds {
		return true
	}
	for _, c := range o.sets {
		if c.v.mine() == nil || c.v.request() != nil {
			return false
		}
	}
	return true
}

func titleField(name string) bool {
	switch plain(lastPart(name)) {
	case "title", "name", "slug", "label", "subject":
		return true
	}
	return false
}

func testsPassword(o *dataOp) bool {
	for _, t := range o.tests {
		if passwordField(t.field) {
			return true
		}
	}
	return false
}

// namesOwner: WHERE id = ? AND author_id = ?, with the author of the record
// that was just loaded.
func namesOwner(o *dataOp) string {
	for _, c := range o.conds {
		if rec := c.v.record(); c.op == "" && ownerField(c.field) && rec != nil && rec.op != o && rec.op.identity() != idTrusted {
			return c.field
		}
	}
	return ""
}

// owned collects the evidence that the records have owners and that this
// route forgets about them.
func (d *detector) owned(r *route, o, at *dataOp, field string, q *val) (int, *use, string) {
	res := at.res
	if res == "" {
		res = o.res
	}
	score := 0
	why := ""
	user := d.person(res)
	hides := r.signedIn() && d.p.models[res].secret() && !o.write()
	shared := publicResource(res) && !o.write() && !hides
	if shared && !r.signedIn() || !o.write() && d.openly(res, r) && !hides {
		return 0, nil, ""
	}
	good := func(u use) bool {
		if !u.o.scoped() || u.o.kind == opCreate {
			return false
		}
		if (shared || !o.write() && !d.private(res)) && (u.o.kind == opList || u.r.changes(u.o.res) || editRoute(u.r)) {
			return false // everybody may read, the owner may change
		}
		if user {
			// "My account" says nothing about looking up others by id.
			p, _, _ := pick(u.o)
			return p != nil && (u.o.facts.self(p.key) || u.o.facts.has(fOwn))
		}
		return true
	}
	sib := d.sibling(res, r, good)
	if sib == nil && o.res != res {
		sib = d.sibling(o.res, r, good)
	}
	if sib != nil {
		score += 3
		if sib.r.file == r.file || sib.o.write() == o.write() {
			score++
		}
		why = sib.r.title() + " does it right: it only uses " + plural(noun(sib.o.res)) + " of the caller."
	}
	// The caller names the owner himself: /users/:userId/orders.
	if (ownerField(field) || accountField(field) && privateResource(res)) && !user {
		switch {
		case o.kind == opList || privateResource(res):
			score += 3
		case o.kind == opRead:
			score += 2
		}
	}
	if !user {
		if m := d.p.models[res]; m != nil && m.owner() != "" {
			score += 2
			if why == "" {
				why = "The " + noun(res) + " has an owner, " + quote(m.owner()) + ", that is not looked at."
			}
		} else if m := d.p.models[o.res]; m != nil && o.res != res && m.owner() != "" {
			score += 2
		} else if f := namesOwner(o); f != "" {
			score += 2
			if why == "" {
				why = "The owner in " + quote(f) + " is taken from the " + noun(o.res) + " itself, not from the caller."
			}
		}
		if d.models[res] {
			score++
			if score == 1 {
				score++
			}
			if why == "" {
				why = "New " + plural(noun(res)) + " are stored with their owner, but the owner is not looked at here."
			}
		}
		if privateResource(res) || o.res != res && privateResource(o.res) {
			score++
			if m := d.p.models[res]; m != nil && m.owner() != "" && userField(m.owner()) && r.signedIn() {
				score++
			} else if !o.write() && o.kind == opRead && idField(field) && r.signedIn() && scoreNoRole(r, o) {
				score++
			}
		}
		if o.write() {
			score++
		} else if m := d.p.models[res]; o.shown && m.owner() != "" && m.secret() {
			score++
		}
		if shared {
			score -= 3
		}
		if score > 0 && m(d.p, res) && publicField(d.p.models[res]) && !o.write() && sib == nil {
			score-- // it may be shared on purpose
		}
	} else {
		if o.write() {
			score += 3
			if r.signedIn() {
				score++
			}
			if setsAny(o, passwordField) || setsAny(o, roleField) || o.kind == opDelete || setsEmail(o) {
				score += 2
			}
		} else if o.kind == opRead && wholeRecord(o) && !profileRoute(r) {
			score += 2
		} else {
			score -= 2
		}
		if !o.write() && byPublicName(o) {
			score -= 3
		}
		if adminRoute(r) {
			score -= 3 // the missing role is the flaw, not the missing owner
		}
		if why == "" && o.write() {
			why = "The account to change is taken from the request."
		}
	}
	// All routes treat the records as shared.
	n, scoped := 0, 0
	for _, u := range d.uses[res] {
		if u.o.kind == opCreate {
			continue
		}
		n++
		if u.o.scoped() {
			scoped++
		}
	}
	if !user && scoped == 0 && n >= 6 && !privateResource(res) {
		score--
	}
	return score, sib, why
}

// scoreNoRole: nothing says that this is a page for staff.
func scoreNoRole(r *route, o *dataOp) bool {
	return !adminRoute(r) && !r.hasRole() && !o.facts.has(fRole)
}

func m(p *project, res string) bool { return p.models[res] != nil }

func publicField(m *model) bool {
	for _, f := range m.fields {
		if openField(f.name) {
			return true
		}
	}
	return false
}

// openField says whether everybody may see the record.
func openField(name string) bool {
	switch plain(lastPart(name)) {
	case "public", "ispublic", "published", "ispublished", "visibility", "publishedat", "shared", "isshared", "private", "isprivate":
		return true
	}
	return false
}

func stateField(name string) bool {
	n := plain(lastPart(name))
	return n == "status" || n == "state" || n == "access"
}

// published: only records that everybody may see are looked up.
func published(o *dataOp) bool {
	if o.write() {
		return false
	}
	for _, c := range o.root().conds {
		if c.open() {
			return true
		}
	}
	return false
}

// cachedForAll: the handler lets every cache on the way keep the answer
// ("Cache-Control: public, max-age=60"), so it is meant for everybody.
func cachedForAll(r *route) bool {
	if r.h.h == nil || r.h.h.fn == nil || r.h.h.fn.fn == nil {
		return false
	}
	found := false
	walkStmts(r.h.h.fn.fn.body, true, func(x *expr) bool {
		if x.op == xStr && len(x.name) < 200 {
			v := strings.ToLower(strings.ReplaceAll(x.name, " ", ""))
			found = found || strings.HasPrefix(v, "public,max-age=") || strings.HasPrefix(v, "public,s-maxage=")
		}
		return !found
	})
	return found
}

// open: published = true, visibility = 'public', private = false.
func (c cond) open() bool {
	if c.v == nil || !c.v.lit || c.op == "not" {
		return false
	}
	v := plain(c.v.text)
	switch f := plain(lastPart(c.field)); {
	case f == "private" || f == "isprivate":
		return c.v.truth == -1 || v == "false" || v == "0"
	case f == "visibility" || stateField(f):
		return v == "public" || v == "published" || v == "everyone"
	case openField(f):
		return c.v.truth == 1 || v == "true" || v == "1" || v == "t" || v == "y" || v == "yes"
	}
	return false
}

func wholeRecord(o *dataOp) bool { return o.shown }

func profileRoute(r *route) bool {
	return hasAny(plain(r.path+r.name), "profile", "public", "author", "avatar", "follow", "member", "seller", "username")
}

// byPublicName: the account is looked up by the name everybody sees.
func byPublicName(o *dataOp) bool {
	_, f, _ := pick(o)
	switch plain(lastPart(f)) {
	case "username", "login", "handle", "slug", "nick", "nickname", "screenname", "name":
		return true
	}
	return false
}

func setsAny(o *dataOp, ok func(string) bool) bool {
	for _, c := range o.sets {
		if ok(c.field) {
			return true
		}
	}
	return false
}

func setsEmail(o *dataOp) bool {
	return setsAny(o, func(f string) bool { return plain(lastPart(f)) == "email" || plain(lastPart(f)) == "phone" })
}

// access looks for routes that forget the sign-in their neighbours ask
// for. It reports whether it found that.
func (d *detector) access(r *route) bool {
	if r.loose || !d.signIn || authRoute(r) || hookRoute(r) || r.signedIn() || r.start.has(fSig) || r.start.has(fProof) {
		return false
	}
	if r.kind == "graphql-field" {
		return false
	}
	var best *dataOp
	score, secret := 0, false
	var sib *use
	for _, o := range r.work() {
		secret = secret || !o.write() && len(o.conds) > 0 && len(o.conds) < 3 && secretConds(o, 3) && !sessionResource(o.res)
		if o.res == "" || o.facts.has(fSignIn) || o.facts.has(fRole) || o.facts.has(fAuthz) || o.facts.has(fSig) || o.facts.has(fProof) || o.scoped() || secretPick(o) || sessionResource(o.res) {
			continue
		}
		if len(r.ev.starts) > 0 && userResource(o.res) || r.scopes(o.res) { // it knows the caller and asks for another record
			continue
		}
		if secret { // a one-time code or an invitation was looked up first
			continue
		}
		s := 0
		if o.write() {
			if o.kind == opCreate {
				if isOpenCreate(o.res) || userResource(o.res) {
					continue
				}
				s--
			} else if len(o.conds) == 0 && o.base == nil {
				continue // nothing the caller chooses
			}
			if q, _, _ := pick(o); q == nil && o.kind != opCreate {
				s--
			}
			if countOnly(o) {
				continue // a view counter
			}
			if d.mailList(o) {
				continue // "stop these mails": whoever got the link may use it
			}
		} else {
			if !o.shown || !d.private(o.res) || published(o) {
				continue
			}
			if userResource(o.res) && (profileRoute(r) || byPublicName(o)) {
				s -= 4
			}
			if _, _, at := pick(o); at == nil && o.kind == opRead {
				s--
			}
			if o.leaks {
				s += 4
			}
			if _, _, at := pick(o); at != nil && o.kind == opRead && d.private(o.res) && !userResource(o.res) {
				s += 2 // any invoice by its number, in an application that knows sign-in
			}
		}
		x := d.sibling(o.res, r, func(u use) bool {
			if userResource(o.res) && !o.write() && (u.o.write() || u.o.identity() == idTrusted || u.r.isWrite() || u.r.changes(u.o.res)) {
				return false // changing an account needs a sign-in, a name is public
			}
			return u.r.signedIn() && (u.o.write() || !o.write() || u.o.scoped() || u.r.hasRole()) && !(userResource(o.res) && u.o.identity() == idTrusted && !u.o.write())
		})
		if x != nil {
			s += 3
			if x.r.file == r.file {
				s++
			}
		}
		if o.kind == opUpdate || o.kind == opDelete {
			s++
			if q, _, _ := pick(o); q != nil && userResource(o.res) && !countOnly(o) { // anybody's account, by its id
				s++
				if r.method == "PUT" || r.method == "PATCH" || r.method == "DELETE" {
					s++
				}
			}
		}
		if d.private(o.res) {
			s++
		}
		if d.writes >= 3 && d.wSigned*10 >= d.writes*7 && o.write() {
			s += 2
		} else if !o.write() && d.signed >= 3 && d.signed*10 >= (d.signed+d.open)*7 {
			s++
		}
		if best == nil || s > score {
			best, score, sib = o, s, x
		}
	}
	if best == nil {
		return d.openPlace(r)
	}
	if adminRoute(r) {
		score += 2
	}
	if r.anon {
		score -= 2 // the code says it is open on purpose
	}
	if strings.Contains(r.kind, "action") {
		score++ // server actions look private and are not
	}
	if score < 3 {
		return false
	}
	f := Finding{Rule: RuleNoSignIn, Likely: score >= 4, Private: d.private(best.res), Severity: "high"}
	if !best.write() && !d.private(best.res) || !f.Likely {
		f.Severity = "medium"
	}
	verb := best.deed()
	f.Title = fmt.Sprintf("Anyone can %s %s without signing in", verb, plural(noun(best.res)))
	f.Detail = fmt.Sprintf("Anyone on the network can %s %s: %s answers without asking who is calling.", verb, plural(noun(best.res)), r.title())
	if sib != nil {
		f.Sibling = sib.r.title()
		how := ""
		if c := sib.r.checksText(); c != "" {
			how = " (" + c + ")"
		}
		f.Detail += " " + sib.r.title() + ", which uses the same records, does ask for a signed-in user" + how + "."
	} else if d.wSigned > 1 {
		f.Detail += fmt.Sprintf(" %d of the %d routes that change data in this project ask for a signed-in user.", d.wSigned, d.writes)
	}
	if best.leaks {
		f.Detail += " The answer contains the stored passwords."
	}
	f.Fix = "Ask for a signed-in user before the handler starts, the same way the other routes do, and answer 401 when there is none. If the route is open on purpose, say so next to it."
	if q, _, at := pick(best); q != nil {
		f.Flow = steps(q, at)
		if at != best {
			f.Flow = steps(q, at, best)
		}
	} else {
		f.Flow = steps(nil, best)
	}
	d.report(f, r, place{r.file, r.line, r.name})
	return true
}

// scopes: the handler reads some records of this kind by the caller.
func (r *route) scopes(res string) bool {
	for _, o := range r.work() {
		if o.res == res && o.scoped() {
			return true
		}
	}
	return false
}

// openPlace: an admin page without any check, though it touches no data
// the analysis can see.
func (d *detector) openPlace(r *route) bool {
	if !adminRoute(r) || r.start.has(fSignIn) || r.anon || d.roles == 0 && d.signed == 0 {
		return false
	}
	if r.ev.facts.has(fSignIn) || len(r.ev.refuses) > 0 {
		return false
	}
	for _, u := range d.p.routes {
		if u != r && adminRoute(u) && u.start.has(fSignIn) && (u.kind == r.kind) {
			f := Finding{Rule: RuleNoSignIn, Severity: "medium", Sibling: u.title(),
				Title:  "A page for administrators opens without signing in",
				Detail: fmt.Sprintf("%s answers without asking who is calling, though its address says it is for administrators. %s asks for a signed-in user.", r.title(), u.title()),
				Fix:    "Put the same sign-in and role check on this route as on the other routes for administrators.",
			}
			d.report(f, r, place{r.file, r.line, r.name})
			return true
		}
	}
	return false
}

func countOnly(o *dataOp) bool {
	if len(o.sets) == 0 {
		return false
	}
	for _, c := range o.sets {
		if ws := words(c.field); len(ws) > 0 && (ws[len(ws)-1] == "count" || ws[len(ws)-1] == "counter" || ws[len(ws)-1] == "read" || ws[0] == "read") {
			continue
		}
		if !hasAny(plain(c.field), "view", "visit", "click", "hit", "download", "lastseen", "lastaccess", "impression", "like", "share", "playcount", "lastreply", "lastpost", "lastmessage", "lastactiv", "updatedat", "modifiedat", "lastused", "score", "hotness") {
			return false
		}
	}
	return true
}

func (r *route) checksText() string {
	if len(r.checks) == 0 {
		return ""
	}
	return r.checks[0]
}

// roleText names the check that asks for a role.
func (r *route) roleText() string {
	look := func(fs facts) string {
		for _, f := range fs {
			if f.k == fRole && f.at.name != "" {
				return f.at.name
			}
		}
		return ""
	}
	if n := look(r.start); n != "" {
		return n
	}
	for _, o := range r.ev.ops {
		if n := look(o.facts); n != "" {
			return n
		}
	}
	return ""
}

// machine: the caller of the route is a device or a program with its own key.
// Roles are for people, so what a person needs a role for says nothing about it.
func (r *route) machine() bool {
	for _, c := range r.checks {
		ws := words(c)
		for _, w := range ws {
			switch w {
			case "job": // jobAuth, not requireJobOwner
				if len(ws) == 2 {
					return true
				}
			case "component", "device", "worker", "host", "machine", "node", "runner", "collector", "daemon", "bot", "sensor", "printer", "terminal", "kiosk", "gateway":
				return true
			}
		}
	}
	return false
}

// staffOnly: only staff can sign in here at all, so a signed-in caller is
// one of them.
func (r *route) staffOnly() bool {
	for _, o := range r.ev.ops {
		if !o.pre || o.write() || !sessionResource(o.res) {
			continue
		}
		for _, w := range strings.Fields(o.res) {
			if w == "staff" || w == "admin" || w == "operator" || w == "backoffice" {
				return true
			}
		}
	}
	return false
}

// ownPlace: whoever starts an organization or a workspace is its first member.
// A role inside it can only be asked for afterwards.
func ownPlace(res string) bool {
	switch res {
	case "organization", "organisation", "org", "workspace", "team":
		return true
	}
	return false
}

// sideRecord: rows that are written next to the real work, such as a log.
func sideRecord(res string) bool {
	for _, w := range strings.Fields(res) {
		switch w {
		case "audit", "outbox", "log", "queue", "event", "history", "throttle", "journal", "metric":
			return true
		}
	}
	return false
}

// beside: the operation keeps a log next to the real work. A journal or a food
// log that is the only thing the route touches is somebody's record.
func (r *route) beside(o *dataOp) bool {
	if !sideRecord(o.res) {
		return false
	}
	for _, w := range strings.Fields(o.res) {
		if w == "audit" || w == "outbox" || w == "throttle" {
			return true
		}
	}
	for _, x := range r.work() {
		if x.write() && x.res != "" && !sideRecord(x.res) {
			return true
		}
	}
	return false
}

// role looks for work of administrators that every signed-in user can do.
func (d *detector) role(r *route) {
	if r.loose || authRoute(r) && !adminRoute(r) && !d.givesRole(r) || !r.signedIn() || r.hasRole() || r.start.has(fRole) || r.start.has(fAuthz) {
		return
	}
	var best *dataOp
	score := 0
	staff := false // everything else that changes these records is for staff only
	var sib *use
	admin := adminRoute(r) && !r.staffOnly()
	machine := r.machine()
	for _, o := range r.work() {
		if o.kind == opCreate && ownPlace(o.res) {
			return // the rest of the route fills the new organization
		}
		if o.res == "" || o.facts.has(fRole) || o.facts.has(fHere) || o.facts.has(fAuthz) || o.scoped() || o.facts.has(fSig) || o.kind == opCreate && hasCaller(o) || !admin && (r.beside(o) || secretPick(o)) {
			continue
		}
		if !o.write() && !(o.shown && admin && (d.private(o.res) || o.kind == opList)) {
			continue
		}
		s := 0
		if admin {
			s += 3
			if d.roles > 0 || len(d.powers()) > 0 {
				s++
			}
		}
		with, without, own := 0, 0, 0
		var x *use
		if o.write() {
			for i := range d.uses[o.res] {
				u := &d.uses[o.res][i]
				if u.r == r || !u.o.write() || u.o.kind == opCreate && o.kind != opCreate || !admin && u.r.machine() != machine {
					continue
				}
				switch {
				case u.r.hasRole() || u.o.facts.has(fHere):
					with++
					if x == nil || u.r.path == r.path || u.r.file == r.file && x.r.path != r.path {
						x = u
					}
				case u.o.scoped() || u.o.facts.has(fAuthz):
					own++
				default:
					without++
				}
			}
			if with > 0 && with > without {
				s += 3
				if x.r.file == r.file {
					s++
				}
				if with > 1 {
					s++
				}
			}
		}
		if raisesOther(o) {
			s += 5
		} else if userResource(o.res) && o.write() && setsAny(o, roleField) {
			s += 2
		}
		if best == nil || s > score {
			best, score, sib = o, s, x
			staff = with > 0 && without+own == 0
		}
	}
	if best == nil || score < 3 {
		return
	}
	raises := raisesOther(best)
	if _, ok := d.seen[fmt.Sprintf("%s|%s|%d", RuleNoRole, r.file.path, max(1, r.line))]; ok && !admin && !raises {
		return // told already, with the reason
	}
	if d.owner(best) && !admin && !staff && !raises {
		return // reported as the record of another user
	}
	f := Finding{Rule: RuleNoRole, Likely: score >= 4, Private: d.private(best.res), Severity: "high"}
	if !f.Likely {
		f.Severity = "medium"
	}
	verb := best.deed()
	what := plural(noun(best.res))
	nonce := r.kind == "wordpress" && best.facts.has(fCSRF)
	if nonce {
		if hasAny(plain(r.path), "dismiss", "notice", "remind", "review", "rating", "tour", "onboarding", "hide") {
			return // closes a message on the screen
		}
		f.Likely, f.Severity = false, "medium"
	}
	anySetting := false // update_option($_POST['name'], $_POST['value'])
	if best.res == "site setting" && best.kind != opRead {
		if q, _, _ := pick(best); q != nil {
			anySetting, f.Likely, f.Severity = true, true, "high"
		}
	}
	if admin {
		f.Title = fmt.Sprintf("Any signed-in user can %s %s in the admin area", verb, what)
		f.Detail = fmt.Sprintf("Any signed-in user can %s %s. %s is part of the admin area and checks that the caller is signed in, but not that he is an administrator.", verb, what, r.title())
	} else {
		f.Title = fmt.Sprintf("Any signed-in user can %s %s, which others need a role for", verb, what)
		f.Detail = fmt.Sprintf("Any signed-in user can %s %s: %s only checks that somebody is signed in.", verb, what, r.title())
	}
	if raises {
		f.Title = "Any signed-in user can change the role of any account"
		f.Detail = fmt.Sprintf("Any signed-in user can make himself or anybody else an administrator: %s changes the role of the account the request names, and only checks that somebody is signed in.", r.title())
	}
	if anySetting {
		f.Detail += " The caller also chooses which setting is changed, so he can switch on registration and make every new account an administrator."
	}
	if nonce {
		f.Detail += " It checks a nonce, which only shows that the request came from a page of this site."
	}
	if sib == nil || admin && !sib.r.hasRole() {
		for i := range d.p.routes {
			if u := d.p.routes[i]; u != r && u.hasRole() && (adminRoute(u) || !admin) {
				sib = &use{u, best}
				break
			}
		}
	}
	if sib != nil {
		f.Sibling = sib.r.title()
		how := sib.r.roleText()
		if how != "" {
			how = " (" + how + ")"
		}
		f.Detail += " " + sib.r.title() + " does check the role of the caller" + how + "."
	}
	f.Fix = "Check the role of the caller before the handler starts, the same way the other routes for administrators do, and answer 403 when it is missing."
	q, _, at := pick(best)
	if at == best {
		at = nil
	}
	f.Flow = steps(q, at, best)
	d.report(f, r, place{r.file, r.line, r.name})
}

// raisesOther: the operation changes the role of an account that the request
// chooses.
func raisesOther(o *dataOp) bool {
	if !userResource(o.res) || o.kind != opUpdate || o.scoped() || !setsAny(o, strongRole) || secretPick(o) || anyOwned(o) {
		return false
	}
	q, _, at := pick(o)
	return q != nil && !at.scoped()
}

func (d *detector) givesRole(r *route) bool {
	for _, o := range r.work() {
		if raisesOther(o) {
			return true
		}
	}
	return false
}

// owner reports whether the other rule has something to say about o.
func (d *detector) owner(o *dataOp) bool {
	at := o.place(nil2)
	_, ok := d.seen[fmt.Sprintf("%s|%s|%d", RuleOtherUser, at.file.path, at.line)]
	return ok
}

var nil2 = &route{file: &file{}}

// powers are the fields of the accounts that give rights.
func (d *detector) powers() []string {
	for res, m := range d.p.models {
		if userResource(res) {
			if p := m.powers(); len(p) > 0 {
				return p
			}
		}
	}
	return nil
}

// hollow reports checks that never turn anybody away, and checks written
// where the framework does not run them.
func (d *detector) hollow(r *route) {
	for _, st := range r.late {
		if len(guardFacts(st.name, st.at)) == 0 && (st.h == nil || st.h.guard == nil) {
			continue
		}
		if r.file.lang == js {
			first, same := r, 0
			for _, x := range d.p.routes {
				if x.file == r.file && slices.ContainsFunc(x.late, func(y step) bool { return y.name == st.name }) {
					if same++; x.line < first.line {
						first = x
					}
				}
			}
			if first != r {
				continue
			}
			more := ""
			if same > 1 {
				more = fmt.Sprintf(" The same holds for %d more routes in this file.", same-1)
			}
			d.report(Finding{Rule: RuleHollowCheck, Likely: true, Severity: "medium",
				Title:  "The check " + quote(st.name) + " comes after the handler and never runs",
				Detail: fmt.Sprintf("%s can call %s without passing %s: it is listed after the function that answers the request, and that function does not hand the request on.", who(r.signedIn()), r.title(), quote(st.name)) + more,
				Fix:    "List the check before the function that answers the request.",
				Flow:   []string{"The request reaches the function that answers it", "The check behind it is never called" + suffix(st.at)},
			}, r, st.at)
			continue
		}
		d.report(Finding{Rule: RuleHollowCheck, Likely: true, Severity: "high",
			Title:  "The check " + quote(st.name) + " has no effect here",
			Detail: fmt.Sprintf("Anyone can call %s. The check %s is written above the line that registers the route, so the route is registered without it and it never runs.", r.title(), quote(st.name)),
			Fix:    "Write the check below the line that registers the route, right above the function.",
			Flow:   []string{"The route is registered first", "The check wraps the function afterwards, too late"},
		}, r, st.at)
	}
	for _, g := range r.ev.ongoing {
		var o *dataOp
		for _, x := range r.ev.ops {
			// Express has sent its answer by then, so only changes still happen.
			if x.seq > g.seq && !x.fresh && !x.facts.has(g.lost[0].k) && x.res != "" && (x.write() || x.shown && x.file.lang != js) {
				o = x
				break
			}
		}
		if o == nil {
			continue
		}
		d.signIn = true
		who := "Anyone, without signing in,"
		if g.lost[0].k != fSignIn || r.signedIn() {
			who = "Whoever is turned away"
		}
		d.report(Finding{Rule: RuleHollowCheck, Likely: true, Severity: "high", Private: d.private(o.res),
			Title:  "The check turns the caller away and then goes on",
			Detail: fmt.Sprintf("%s can still %s: %s answers the caller who may not come in, but does not stop there. The rest runs too, and a program that ignores the redirect or the error gets the result.", who, o.deed()+" "+plural(noun(o.res)), r.title()),
			Fix:    "End the request right after the answer: exit in PHP, return in the other languages.",
			Flow:   append([]string{"The check fails and answers" + suffix(g.at), "Nothing stops the request"}, steps(nil, o)...),
		}, r, g.at)
		break
	}
	if h := r.hollow; h != nil && !r.signedIn() && d.sureCheck(h) {
		at := h.at
		if h.h != nil && h.h.fn != nil && h.h.fn.fn != nil && h.h.fn.fn.file != nil {
			at = place{h.h.fn.fn.file, h.h.fn.fn.line, h.name}
		}
		d.signIn = true
		d.report(Finding{Rule: RuleHollowCheck, Likely: false, Severity: "medium",
			Title:  "The check " + quote(h.name) + " lets everybody through",
			Detail: fmt.Sprintf("%s passes through %s, whose name says that it checks the caller, but no path through it turns a caller away.", r.title(), quote(h.name)),
			Fix:    "Make the check answer 401 or 403 when the caller is not known or not allowed, or remove it so that nobody relies on it.",
			Flow:   []string{"The request reaches " + h.name, "It goes on to the handler in every case"},
		}, r, at)
	}
}

// mailList: the record is somebody who gets a newsletter. It has no account
// behind it, and the link in each mail has to work without a sign-in.
func (d *detector) mailList(o *dataOp) bool {
	return hasAny(o.res, "subscriber", "newsletter", "mailing", "waitlist", "follower") && o.kind != opCreate && d.p.models[o.res].owner() == "" && !d.models[o.res]
}

// sureCheck: the name promises that callers are turned away.
func (d *detector) sureCheck(st *step) bool {
	ws := words(st.name)
	if len(ws) == 0 {
		return false
	}
	n := plain(st.name)
	switch ws[0] {
	case "require", "requires", "ensure", "must", "assert", "protect", "protected", "only":
		return true
	case "is", "check", "verify", "authorize", "validate":
		return hasAny(n, "auth", "admin", "login", "loggedin", "owner", "permission", "role", "user")
	}
	if len(ws) == 2 && (ws[0] == "signed" || ws[0] == "logged") && ws[1] == "in" || n == "authenticated" || n == "adminonly" {
		return true
	}
	return strings.HasSuffix(n, "required") || n == "authenticate" || n == "authorize" || n == "authguard"
}

// nobody reports applications that keep private data and never ask who is
// calling, once.
func (d *detector) nobody() {
	if d.signIn || len(d.p.routes) == 0 {
		return
	}
	var first *use
	n := 0
	for _, r := range d.p.routes {
		if r.ev == nil || r.loose || r.start.has(fSig) || r.start.has(fProof) {
			continue
		}
		for _, o := range r.work() {
			if o.res == "" || secretPick(o) || o.facts.has(fProof) || o.facts.has(fSig) {
				continue
			}
			if o.write() && !(o.kind == opCreate && isOpenCreate(o.res)) || o.shown && d.private(o.res) {
				n++
				if first == nil || o.write() && !first.o.write() {
					first = &use{r, o}
				}
				break
			}
		}
	}
	if first == nil || n < 2 {
		return
	}
	res := plural(noun(first.o.res))
	d.report(Finding{Rule: RuleNoSignInAny, Severity: "medium", Private: d.private(first.o.res),
		Title:  "Nothing in this application asks who is calling",
		Detail: fmt.Sprintf("%d routes read private data or change data, and no route checks a sign-in. Anyone who can reach the application can use them, for example %s to %s %s.", n, first.r.title(), first.o.deed(), res),
		Fix:    "Add a sign-in and check it on every route that is not meant for everybody. If something in front of the application does this, such as a gateway, note it down here.",
		Flow:   steps(nil, first.o),
	}, first.r, place{first.r.file, first.r.line, first.r.name})
}

var limitBlock = regexp.MustCompile(`(?is)<limit\s+([a-z ]+)>(.*?)</limit>`)

// methods looks for Apache settings that ask for a password only for some
// request methods.
func (d *detector) methods() {
	for _, x := range d.p.texts {
		if path.Base(x.Path) != ".htaccess" {
			continue
		}
		for _, m := range limitBlock.FindAllStringSubmatchIndex(x.Text, -1) {
			in := strings.ToLower(x.Text[m[4]:m[5]])
			if !hasAny(in, "require valid-user", "require user", "require group", "deny from all", "require all denied") {
				continue
			}
			d.add(Finding{Rule: RuleHollowCheck, File: x.Path, Line: lineAt(x.Text, m[0]), Likely: true, Severity: "high", Open: true,
				Title:  "The password is asked only for some request methods",
				Detail: fmt.Sprintf("Anyone can get past the sign-in of this folder by sending a request with another method: the rule covers only %s, and the web server answers all other methods without asking.", strings.ToUpper(strings.Join(strings.Fields(x.Text[m[2]:m[3]]), ", "))),
				Fix:    "Remove the <Limit> lines and keep the rule itself, so that it holds for every method.",
				Flow:   []string{"The caller sends a request with a method that is not listed", "The web server skips the sign-in"},
			})
		}
	}
}
