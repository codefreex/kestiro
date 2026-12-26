// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Business rules that a request can walk around: something meant to happen
// once is given out again and again, an order counts as paid because the
// buyer opened a page, and an account is emptied below zero.

// ask notes that the code asked for a record, or for a field of it.
type quest struct {
	op    *dataOp
	res   string
	field string
	seq   int
}

const maxQuests = 200

// wonder notes what a condition looks at.
func (e *ev) wonder(v *val) {
	if v == nil || e.quiet || len(e.quests) >= maxQuests {
		return
	}
	n := 0
	v.find(func(x *val) bool {
		switch {
		case x.asks != nil:
			e.quests = append(e.quests, quest{x.asks, x.asks.res, "", e.seq})
			n++
		case x.op != nil && !x.col:
			e.quests = append(e.quests, quest{x.op, x.op.res, x.field, e.seq})
			n++
		case x.id == idTrusted && x.field != "":
			e.quests = append(e.quests, quest{nil, "user", x.field, e.seq})
			n++
		}
		return n > 5
	})
}

// weigh notes which fields of the request are compared with something other
// than nothing, to find out whether they are there at all.
func (e *ev) weigh(v, with *val) {
	if v == nil || e.quiet || with != nil && (with.isnull || with.lit && (with.text == "" || with.truth != 0)) {
		return
	}
	if v.src != 0 && !v.whole && v.key != "" || v.minus { // the field itself, or a difference to it
		if q := v.request(); q != nil {
			if e.weighed == nil {
				e.weighed = map[string]bool{}
			}
			e.weighed["="+plain(q.key)] = true
		}
	}
	v.find(func(x *val) bool {
		if x.src != 0 && !x.whole && x.key != "" {
			if e.weighed == nil {
				e.weighed = map[string]bool{}
			}
			e.weighed[plain(x.key)] = true
		}
		return false
	})
}

// billing notes that the code talks to a payment service or to the part of the
// project that does.
func (e *ev) billing(c *callSite) {
	if e.billed || e.quiet || c.recv != nil && (c.recv.model != "" || c.recv.op != nil) {
		return
	}
	e.billed = hasAny(plain(dotted(c.x.x)), billWords...)
}

var billWords = append([]string{"payment", "charge", "checkout", "billing", "receipt", "verifypurchase", "invoiceservice", "captureorder", "transactions.verify", "gateway"}, payLibs...)

// onceWords are fields that remember that something happened already.
func onceField(name string) bool {
	n := plain(lastPart(name))
	return hasAny(n, "trial", "bonus", "claim", "redeem", "reward", "used", "already", "referr", "last", "daily", "streak", "granted", "received", "checkin", "welcome", "onboard", "coupon", "voucher", "promo", "refund", "voted", "liked", "times", "count", "date", "until", "expires", "ends", "started") ||
		strings.HasSuffix(n, "at")
}

func stateWord(name string) bool {
	n := plain(lastPart(name))
	return n == "status" || n == "state" || n == "stage" || n == "phase" || n == "refunded" || n == "paid" || hasAny(n, "status", "refund", "state", "cancel", "isactive")
}

// askedAbout: a condition looks at the outcome of x, such as the number of rows
// that INSERT IGNORE added.
func (e *ev) askedAbout(x *dataOp) bool {
	for _, q := range e.quests {
		if q.op == x {
			return true
		}
	}
	return false
}

// remembered: before o runs, the code looks whether this happened before. For
// the records of ress any question about their existence counts, for others only
// one about a field that says so.
func (d *detector) remembered(r *route, o *dataOp, ress []string, field func(string) bool) bool {
	same := func(res string) bool {
		for _, x := range ress {
			if x == res {
				return true
			}
		}
		return false
	}
	for _, q := range r.ev.quests {
		if q.seq >= o.seq && q.op != o {
			continue
		}
		if q.field != "" && field(q.field) {
			return true
		}
		if q.field == "" && q.op != nil && q.op != o && !q.op.write() && same(q.res) && q.op.root() != o.root() && !(q.op.pre && userResource(q.res)) {
			return true
		}
	}
	// where trial_ends_at is null, where status = 'paid'
	for _, x := range r.ev.ops {
		if x.seq > o.seq || x.pre && userResource(x.res) {
			continue
		}
		if x.write() && x != o && x.root() != o.root() && !r.ev.askedAbout(x) { // a claim that was refused counts
			continue
		}
		for _, c := range x.conds {
			if n := plain(lastPart(c.field)); field(c.field) && c.v.mine() == nil && !(c.v.request() != nil && hasAny(n, "code", "token", "slug")) {
				return true // but looking the referral code up says nothing about him
			}
		}
	}
	return false
}

// once tells whether the store itself keeps one record for each user.
func (p *project) once(res string) bool { return p.single[res] }

var (
	uniqueWord = regexp.MustCompile(`(?i)unique|OneToOne|on\s+conflict|on\s+duplicate|ignore_duplicates|insertOrIgnore`)
	ownerWord  = regexp.MustCompile(`(?i)\b(?:[a-z]*_)?(?:user|customer|member|account|owner|voter|author|guest|buyer|profile|person|employee)(?:_?id)?\b|[a-z](?:User|Customer|Member|Account|Owner)(?:Id|ID)?\b|\b(?:user|customer|member|account|owner|voter|author)Id\b`)
	declared   = regexp.MustCompile(`(?i)^\s*(?:export\s+|public\s+|abstract\s+|final\s+|data\s+|open\s+|sealed\s+|partial\s+)*(?:class|model|struct|interface|type)\s+(\w+)|create\s+(?:unique\s+)?table\s+(?:if\s+not\s+exists\s+)?["` + "`" + `\[]?([\w.]+)|create_table\s*\(?\s*[:"'](\w+)|Schema::(?:create|table)\(\s*['"](\w+)|\bEntity<(\w+)>|(\w+)Schema\s*=|\b(?:define|model|pgTable|sqliteTable|mysqlTable)\(\s*['"](\w+)|add_index\s*\(?\s*[:"'](\w+)|create\s+unique\s+index\s+.*?\bon\s+["` + "`" + `\[]?([\w.]+)|insert\s+(?:ignore\s+)?into\s+["` + "`" + `\[]?([\w.]+)`)
)

// uniques finds the records that the store keeps only once for each user.
func (p *project) uniques(in []Input) {
	p.single = map[string]bool{}
	for _, x := range in {
		if len(x.Text) > 1<<20 || !uniqueWord.MatchString(x.Text) {
			continue
		}
		lines := strings.Split(x.Text, "\n")
		res := ""
		for i, l := range lines {
			if len(l) > 2000 {
				continue
			}
			if m := declared.FindStringSubmatch(l); m != nil {
				for _, n := range m[1:] {
					if n != "" && plain(n) != "meta" {
						res = resource(cleanName(n))
					}
				}
			}
			if !uniqueWord.MatchString(l) {
				continue
			}
			near := l
			for j := i + 1; j < len(lines) && j < i+4 && strings.Count(near, "(")+strings.Count(near, "[")+strings.Count(near, "{") > strings.Count(near, ")")+strings.Count(near, "]")+strings.Count(near, "}"); j++ {
				near += " " + lines[j]
			}
			if strings.HasPrefix(strings.TrimSpace(l), "@") && i+1 < len(lines) { // an annotation above the field
				near += " " + lines[i+1]
			}
			if !ownerWord.MatchString(near) {
				continue
			}
			if res != "" {
				p.single[res] = true
			}
			if strings.HasPrefix(strings.TrimSpace(l), "@") { // or above the class
				for j := i + 1; j < len(lines) && j < i+8; j++ {
					if m := declared.FindStringSubmatch(lines[j]); m != nil && m[1] != "" {
						p.single[resource(m[1])] = true
						break
					}
				}
			}
		}
	}
}

// own: the record o changes is the caller's.
func (o *dataOp) own() bool {
	return o.scoped() || o.byCaller() || o.root().identity() == idTrusted || o.root().scoped()
}

// says looks for a word in the address and in the name of the handler.
func (r *route) says(subs ...string) bool {
	return hasAny(plain(r.path+" "+r.name), subs...)
}

// adds: the change puts something on top of the stored number.
func (c cond) adds() bool {
	return c.op == "increment" || c.op == "$inc" || c.op == "incrby" || c.v != nil && c.v.plus
}

// again looks for benefits that a user can take more than once.
func (d *detector) again(r *route) {
	if r.signedIn() && r.isWrite() && len(r.ev.starts) == 0 && !r.start.has(fSig) && !r.machine() && !hookRoute(r) {
		for _, o := range r.work() {
			if d.payoutAgain(r, o) {
				return
			}
		}
	}
	if !r.signedIn() || r.hasRole() || r.start.has(fSig) || r.machine() || adminRoute(r) || hookRoute(r) || r.method == "GET" && r.kind != "wordpress" {
		return
	}
	if len(r.ev.starts) > 0 {
		return // signing up: the account is new
	}
	for _, o := range r.work() {
		if o.kind != opCreate && o.kind != opUpdate || o.facts.has(fRole) || o.facts.has(fHere) || o.facts.has(fSig) || o.res == "" {
			continue
		}
		if f := o.facts.get(fProof); f != nil && f.key != "coupon" {
			continue
		}
		if d.trialAgain(r, o) || d.bonusAgain(r, o) || d.refundAgain(r, o) || d.couponAgain(r, o) || d.voteAgain(r, o) {
			return
		}
	}
}

// trialAgain: a free trial starts, and nothing asks whether there was one.
func (d *detector) trialAgain(r *route, o *dataOp) bool {
	mark := ""
	for _, c := range o.sets {
		switch n := plain(lastPart(c.field)); {
		case c.v.request() != nil:
		case hasAny(n, "trial") && !hasAny(n, "used", "had", "end_reminder") && !(c.v != nil && (c.v.isnull || c.v.truth < 0)):
			mark = lastPart(c.field)
		case c.v != nil && c.v.lit && hasAny(plain(c.v.text), "trial"):
			mark = lastPart(c.field)
		}
	}
	if mark == "" || o.kind == opCreate && !hasCaller(o) || o.kind == opUpdate && !o.own() && !hasCaller(o) {
		return false
	}
	if userResource(o.res) && o.kind == opCreate || ownPlace(o.res) && o.kind == opCreate && !r.says("trial") {
		return false // a new account starts with its trial
	}
	if o.kind == opCreate && d.p.once(o.res) || o.via != "" && hasAny(plain(o.via), "upsert", "orcreate", "orignore") {
		return false
	}
	ress := []string{o.res, "trial"}
	if o.kind == opUpdate {
		ress = []string{"trial", "subscription"}
	}
	if d.remembered(r, o, ress, func(f string) bool { return onceField(f) || stateWord(f) || plain(f) == "plan" || plain(f) == "tier" }) {
		return false
	}
	d.report(Finding{Rule: RuleAgain, Likely: true, Severity: "medium", Case: "trial",
		Title:  "The same user can start a free trial again and again",
		Detail: fmt.Sprintf("Any signed-in user can use the paid part without ever paying: %s starts a trial (%s) and never looks whether this user already had one.", r.title(), quote(mark)),
		Fix:    "Look for an earlier trial or subscription of this user first and refuse when there is one. Let the database keep only one trial for each user, so that two requests at the same moment do not get around it.",
		Flow:   steps(nil, o),
	}, r, o.place(r))
	return true
}

var bonusWords = []string{"bonus", "reward", "claim", "welcome", "daily", "referral", "gift", "promo", "freecredit", "loyalty", "checkin", "airdrop", "faucet", "cashback", "invite", "birthday", "starter", "voucher", "coupon", "redeem"}

// bonusAgain: credit is given for something that should count once.
// payoutAgain: a request is approved and its amount is paid out, and nothing
// looks whether that was done before. Two clicks pay twice.
func (d *detector) payoutAgain(r *route, o *dataOp) bool {
	if o.kind != opUpdate || !purseHolder(o.res) {
		return false
	}
	for _, c := range o.sets {
		if !purseField(c.field) || !c.adds() || c.v == nil {
			continue
		}
		from := c.v.find(func(x *val) bool {
			return x.op != nil && !x.col && !x.op.write() && !userResource(x.op.res) && !walletResource(x.op.res) && x.op.root() != o.root()
		})
		if from == nil {
			continue
		}
		if q, _, _ := pick(from.op); q == nil {
			continue
		}
		decided := ""
		for _, x := range r.ev.ops {
			if x.kind != opUpdate || x.res != from.op.res {
				continue
			}
			for _, s := range x.sets {
				if stateField(s.field) && s.v != nil && s.v.lit && !s.v.isnull && hasAny(plain(s.v.text), "approv", "accept", "grant", "paid", "complete", "settled", "released", "confirm", "processed", "done") {
					decided = s.v.text
				}
			}
		}
		if decided == "" || d.remembered(r, o, nil, stateWord) {
			continue
		}
		staff := r.hasRole() || adminRoute(r)
		f := Finding{Rule: RuleAgain, Likely: true, Severity: "high", Private: true, Case: "payout",
			Title:  "The same " + noun(from.op.res) + " can be paid out more than once",
			Detail: fmt.Sprintf("%s marks the %s as %s and adds its amount to %s, and does not look whether that was done before. Every further call pays the same amount again.", r.title(), noun(from.op.res), decided, quote(lastPart(c.field))),
			Fix:    "Refuse when the " + noun(from.op.res) + " was already decided. Change its state in one update with the old state in the condition, and pay only when that changed a row.",
			Flow:   steps(nil, from.op, o),
		}
		if staff {
			f.Severity = "medium"
			f.Detail += " It takes a caller with a special role, but a second click or a repeated request is enough."
		}
		d.report(f, r, o.place(r))
		return true
	}
	return false
}

func (d *detector) bonusAgain(r *route, o *dataOp) bool {
	stamp := "" // lastSpin = now: it is written down, but is it ever read?
	for _, c := range o.sets {
		if c.v != nil && c.v.find(func(x *val) bool { return x.lib == "clock" }) != nil && onceField(c.field) && !hasAny(plain(c.field), "updated", "modified", "seen", "login", "active") {
			stamp = lastPart(c.field)
		}
	}
	if o.kind != opUpdate || !o.own() || stamp == "" && (!purseHolder(o.res) || !r.says(bonusWords...)) {
		return false
	}
	for _, c := range o.sets {
		if !purseField(c.field) || !c.adds() || c.v.request() != nil {
			continue
		}
		// What is given out may be a stored voucher, reward or referral.
		var ress []string
		for _, x := range r.ev.ops {
			if x.seq > o.seq && x.root() != o.root() || x.res == o.res || x.res == "" || sideRecord(x.res) {
				continue
			}
			if x.write() && (x.kind == opDelete || x.kind == opCreate && d.p.once(x.res)) {
				return false // it is gone after this
			}
			if x.kind == opUpdate && !userResource(x.res) && !walletResource(x.res) {
				return false // the voucher counts how often it was used
			}
			if x.byCaller() || x.scoped() || hasCaller(x) {
				ress = append(ress, x.res)
			}
		}
		if d.remembered(r, o, ress, onceField) {
			return false
		}
		d.report(Finding{Rule: RuleAgain, Likely: true, Severity: "high", Private: true, Case: "bonus",
			Title:  "The same user can take a bonus again and again",
			Detail: fmt.Sprintf("Any signed-in user can fill his own %s without paying: %s adds to it each time it is called, and %s.", quote(lastPart(c.field)), r.title(), map[bool]string{true: "nothing remembers that this user already got it", false: "nothing ever looks at " + quote(stamp) + ", where it notes the time"}[stamp == ""]),
			Fix:    "Store that the user got it, for example the time, and give it only while that is empty. Do both in one update with the condition in it, so that two requests at the same moment do not get around it.",
			Flow:   steps(nil, o),
		}, r, o.place(r))
		return true
	}
	return false
}

// refundAgain: money goes back into the account for an order that was given
// back before.
func (d *detector) refundAgain(r *route, o *dataOp) bool {
	if o.kind != opUpdate || !purseHolder(o.res) || !r.says("refund", "cancel", "return", "reimburse", "moneyback", "chargeback") {
		return false
	}
	for _, c := range o.sets {
		if !purseField(c.field) || !c.adds() || c.v == nil {
			continue
		}
		sale := c.v.find(func(x *val) bool { return x.op != nil && !x.col && saleResource(x.op.res) && x.op.root() != o.root() })
		if sale == nil {
			continue
		}
		gone := false
		for _, x := range r.ev.ops {
			gone = gone || x.kind == opDelete && x.res == sale.op.res
		}
		if gone || d.remembered(r, o, nil, stateWord) {
			return false
		}
		d.report(Finding{Rule: RuleAgain, Likely: true, Severity: "high", Private: true, Case: "refund",
			Title:  "The same " + noun(sale.op.res) + " can be paid back again and again",
			Detail: fmt.Sprintf("Whoever bought something once can have his money back as often as he likes: %s adds %s of the %s to the account and does not look whether that was done before.", r.title(), quote(lastPart(sale.field)), noun(sale.op.res)),
			Fix:    "Refuse when the " + noun(sale.op.res) + " is not paid or was already given back. Change its state in one update with the old state in the condition, and pay only when that changed a row.",
			Flow:   steps(nil, sale.op, o),
		}, r, o.place(r))
		return true
	}
	return false
}

// couponAgain: a coupon takes something off each time it is entered.
func (d *detector) couponAgain(r *route, o *dataOp) bool {
	if o.kind != opUpdate || !saleResource(o.res) {
		return false
	}
	for _, c := range o.sets {
		n := plain(lastPart(c.field))
		off := hasAny(n, "discount", "reduction", "rebate", "saved")
		if c.v == nil || !(off && c.adds() || !off && hasAny(n, "total", "price", "amount") && r.says("coupon", "voucher", "promo", "discount") && !c.adds()) {
			continue
		}
		cp := c.v.find(func(x *val) bool {
			return x.op != nil && !x.col && hasAny(x.op.res, "coupon", "voucher", "promo", "discount", "gift")
		})
		if cp == nil || !off && c.v.find(func(x *val) bool {
			return x.op != nil && !x.col && x.op.root() == o.root() && lastPart(x.field) == lastPart(c.field)
		}) == nil {
			continue
		}
		for _, x := range r.ev.ops {
			if x.write() && x != o && (x.kind == opDelete || x.kind == opCreate && hasAny(x.res, "coupon", "voucher", "promo", "discount", "redemption", "usage")) {
				return false
			}
		}
		if d.remembered(r, o, []string{"coupon usage", "redemption", "order coupon", "cart coupon"}, func(f string) bool {
			n := plain(lastPart(f))
			return hasAny(n, "discount", "coupon", "voucher", "promo", "used", "redeem", "applied") && !hasAny(n, "code")
		}) {
			return false
		}
		d.report(Finding{Rule: RuleAgain, Likely: true, Severity: "medium", Case: "coupon",
			Title:  "The same coupon can be used again and again on one " + noun(o.res),
			Detail: fmt.Sprintf("Anyone who buys can bring the price down as far as he likes: each call of %s takes the value of the %s off once more, and nothing looks whether it was used here before.", r.title(), noun(cp.op.res)),
			Fix:    "Store which coupon was used on the " + noun(o.res) + " and refuse a second one, in the condition of the same update. Work the discount out from the price of the goods instead of adding to the old one.",
			Flow:   steps(nil, cp.op, o),
		}, r, o.place(r))
		return true
	}
	return false
}

// voteAgain: one user counts as many.
func (d *detector) voteAgain(r *route, o *dataOp) bool {
	if o.kind != opUpdate || userResource(o.res) {
		return false
	}
	for _, c := range o.sets {
		n := plain(lastPart(c.field))
		if !c.adds() || !hasAny(n, "vote", "upvote", "ballot") || c.v.request() != nil && !hasAny(n, "vote") {
			continue
		}
		ress := []string{"vote", "ballot"}
		kept := false // somebody writes down who voted
		for n, m := range d.p.models {
			kept = kept || hasAny(n, "vote", "ballot") && m.owner() != ""
		}
		for _, x := range r.ev.ops {
			if x.kind == opCreate && hasCaller(x) {
				if d.p.once(x.res) || x.seq < o.seq && r.ev.askedAbout(x) {
					return false
				}
				ress, kept = append(ress, x.res), true
			}
		}
		if d.remembered(r, o, ress, func(f string) bool { return hasAny(plain(f), "vote", "voter", "ballot") }) {
			return false
		}
		d.report(Finding{Rule: RuleAgain, Likely: kept, Severity: "medium", Case: "vote",
			Title:  "One user can vote as often as he likes",
			Detail: fmt.Sprintf("Any signed-in user can decide the result alone: %s counts one more vote each time it is called, and never looks whether this user already voted.", r.title()),
			Fix:    "Store who voted, let the database keep only one vote for each user and question, and count only when that vote was new.",
			Flow:   steps(nil, o),
		}, r, o.place(r))
		return true
	}
	return false
}

// paidState: the field says that money arrived.
func paidState(c cond) bool {
	n := plain(lastPart(c.field))
	if c.v != nil && (c.v.isnull || c.v.request() != nil) {
		return false
	}
	if n == "paidat" || n == "ispaid" || n == "paid" || n == "haspaid" {
		return c.v == nil || c.v.truth >= 0
	}
	if !stateWord(c.field) || c.v == nil || !c.v.lit {
		return false
	}
	switch strings.TrimPrefix(plain(c.v.text), "payment") {
	case "paid", "payed", "settled", "captured", "succeeded", "ordered.paid", "orderpaid", "statuspaid":
		return true
	}
	return strings.HasSuffix(plain(c.v.text), "paid") && !hasAny(plain(c.v.text), "unpaid", "notpaid")
}

// unpaid: an order becomes paid because its buyer opens an address.
func (d *detector) unpaid(r *route) {
	if r.hasRole() || adminRoute(r) || hookRoute(r) || r.start.has(fSig) || r.machine() || r.ev.billed || r.says("cash", "cod", "invoice", "manual", "offline", "demo", "test", "sandbox", "mock", "fake", "simulat") {
		return
	}
	for i := range r.ev.events {
		if k := r.ev.events[i].kind; k == evPay || k == evRefund {
			return
		}
	}
	for _, o := range r.work() {
		if !o.write() || o.kind == opDelete || !saleResource(o.res) || o.facts.has(fRole) || o.facts.has(fSig) || o.facts.has(fHere) || o.facts.has(fProof) {
			continue
		}
		var hit *cond
		for i := range o.sets {
			if paidState(o.sets[i]) {
				hit = &o.sets[i]
				break
			}
		}
		if hit == nil || o.scoped() && !buyers(o) {
			continue // the seller or the driver took the money
		}
		// Paid with what the account holds, or nothing to pay.
		if slicesAny(r.ev.ops, func(x *dataOp) bool {
			if x.write() && x != o {
				for _, c := range x.sets {
					if purseField(c.field) || countField(c.field) && !hasAny(plain(c.field), "stock", "quantity", "inventory") {
						return true
					}
				}
			}
			return false
		}) || d.remembered(r, o, nil, func(f string) bool {
			return priceField(f) || purseField(f) || hasAny(plain(f), "payment", "transaction", "provider")
		}) {
			continue
		}
		for _, c := range o.sets {
			if hasAny(plain(c.field), "method", "provider", "gateway") && c.v != nil && c.v.lit && hasAny(plain(c.v.text), "cash", "free", "manual", "credit") {
				hit = nil
				break
			}
		}
		if hit == nil {
			continue
		}
		sure := o.kind == opUpdate && (buyers(o) || !r.signedIn())
		f := Finding{Rule: RuleUnpaid, Likely: sure, Severity: "high", Private: true,
			Title:  upperFirst(an(noun(o.res))) + " counts as paid without a payment",
			Detail: fmt.Sprintf("%s can have things without paying: %s sets %s of the %s to say that it is paid, and nobody asks the payment service whether money arrived. The address can be called by hand.", who(r.signedIn()), r.title(), quote(lastPart(hit.field)), noun(o.res)),
			Fix:    "Mark the " + noun(o.res) + " as paid only in the signed message of the payment service, or after asking the service for the state and the amount of this payment.",
			Flow:   steps(nil, o),
		}
		f.Title = strings.Replace(f.Title, "An "+noun(o.res), upperFirst(an(noun(o.res))), 1)
		if !sure {
			f.Severity = "medium"
		}
		d.report(f, r, o.place(r))
		return
	}
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func slicesAny(ops []*dataOp, ok func(*dataOp) bool) bool {
	for _, o := range ops {
		if ok(o) {
			return true
		}
	}
	return false
}

// belowZero: money leaves an account, and nobody looks how much is in it.
func (d *detector) belowZero(r *route) {
	if r.hasRole() || adminRoute(r) || r.start.has(fSig) || r.machine() || hookRoute(r) {
		return
	}
	for _, o := range r.work() {
		if o.kind != opUpdate || !purseHolder(o.res) || o.facts.has(fRole) || o.facts.has(fSig) || !o.own() {
			continue
		}
		for _, c := range o.sets {
			if !purseField(c.field) || !c.takes(o) {
				continue
			}
			if d.p.neverNegative(o.res, c.field) || d.remembered(r, o, nil, func(f string) bool { return purseField(f) || countField(f) }) || d.looksAfter(r, o, c.field) {
				continue
			}
			q := c.v.leaf(func(x *val) bool { return x.src&(srcBody|srcQuery|srcPath) != 0 && !x.whole })
			f := Finding{Rule: RuleBelowZero, Likely: q != nil, Severity: "high", Private: true,
				Title:  "More can be taken out than there is",
				Detail: fmt.Sprintf("Any signed-in user can spend money he does not have: %s takes the amount off %s of his %s and never looks how much is left.", r.title(), quote(lastPart(c.field)), noun(o.res)),
				Fix:    "Take the amount off in one update with the condition that enough is there, and stop when it changed no row. Let the database refuse a balance below zero as well.",
				Flow:   steps(q, o),
			}
			if q == nil {
				f.Severity = "medium"
			}
			d.report(f, r, o.place(r))
			return
		}
	}
}

// takes: the change makes the stored number smaller.
func (c cond) takes(o *dataOp) bool {
	if c.op == "decrement" || c.op == "decrby" {
		return true
	}
	return c.v != nil && c.v.minus
}

// looksAfter: the new number is checked, or the change has a condition that
// the analysis knows as a sentence of SQL.
func (d *detector) looksAfter(r *route, o *dataOp, field string) bool {
	for _, k := range o.conds {
		if purseField(k.field) || k.field == "where" {
			return true
		}
	}
	for _, t := range append(append([]test{}, o.tests...), o.root().tests...) {
		if purseField(t.field) {
			return true
		}
	}
	for _, t := range r.ev.mine {
		if purseField(t.field) {
			return true
		}
	}
	return false
}

// neverNegative: the type of the column refuses numbers below zero.
func (p *project) neverNegative(res, field string) bool {
	f := p.models[res].field(lastPart(field))
	return f != nil && hasAny(plain(f.typ), "unsigned", "positive")
}

// verdict is the decision a change writes down: approve or reject.
func verdict(o *dataOp) string {
	for _, c := range o.sets {
		n := plain(lastPart(c.field))
		if c.v == nil || !c.v.lit || c.v.isnull {
			continue
		}
		if (n == "approved" || n == "isapproved") && c.v.truth > 0 {
			return "approve"
		}
		if !stateWord(n) && n != "decision" && n != "result" && n != "outcome" {
			continue
		}
		switch strings.TrimPrefix(plain(c.v.text), "status") {
		case "approved", "approve", "granted", "authorised", "authorized":
			return "approve"
		case "verified":
			return "verify"
		case "rejected", "reject", "declined", "refused":
			return "reject"
		}
	}
	return ""
}

var askerWords = []string{"user", "employee", "requester", "requestedby", "applicant", "submitter", "submittedby", "author", "createdby", "creator", "customer", "member", "student", "account", "person"}

func askerField(name string) bool {
	n := plain(lastPart(name))
	return hasAny(n, askerWords...) && !hasAny(n, "approv", "review", "manager", "supervisor", "assign", "recipient", "receiver", "target", "teacher", "doctor", "decid", "to_")
}

// approves looks for requests that whoever made them can say yes to.
func (d *detector) approves(r *route) {
	if r.loose || !r.signedIn() || r.hasRole() || r.start.has(fRole) || r.start.has(fAuthz) || r.staffOnly() || r.machine() || hookRoute(r) || adminRoute(r) {
		return
	}
	for _, o := range r.work() {
		say := ""
		if o.kind == opUpdate {
			say = verdict(o)
		}
		if say == "" || o.res == "" || o.facts.has(fRole) || o.facts.has(fHere) || o.facts.has(fAuthz) || o.facts.has(fProof) || o.facts.has(fSig) {
			continue
		}
		// Somebody asked for it: the record is stored with its author.
		if !d.models[o.res] && !askerField(d.p.models[o.res].owner()) {
			continue
		}
		own, other := false, false
		for _, c := range o.root().conds {
			if c.v.mine() != nil {
				own, other = own || askerField(c.field), other || !askerField(c.field)
			}
		}
		for _, t := range o.root().tests {
			if t.other.mine() != nil {
				own, other = own || askerField(t.field), other || !askerField(t.field)
			}
		}
		if other || own != o.scoped() || say == "reject" && own {
			continue // the manager of the record, or anybody but the author
		}
		sib := d.sibling(o.res, r, func(u use) bool { return u.r.hasRole() || u.o.facts.has(fRole) || u.o.facts.has(fHere) })
		what := noun(o.res)
		f := Finding{Rule: RuleNoRole, Likely: sib != nil || d.roles > 0 || len(d.powers()) > 0, Severity: "high", Private: d.private(o.res), Case: "approve",
			Title:  "Whoever asks can " + say + " his own " + what,
			Detail: fmt.Sprintf("Any signed-in user can %s %s, his own included: %s only checks that somebody is signed in, not that he may decide.", say, plural(what), r.title()),
			Fix:    "Check that the caller has the role that decides about " + plural(what) + " before anything is changed, and refuse when the " + what + " is his own.",
		}
		if own {
			f.Detail = fmt.Sprintf("Whoever made %s can %s it himself: %s even looks for his own ones, and nobody else has to agree.", an(what), say, r.title())
		}
		if say == "reject" {
			f.Title = "Any signed-in user can reject " + plural(what)
			f.Detail = fmt.Sprintf("Any signed-in user can reject the %s of others: %s only checks that somebody is signed in, not that he may decide.", plural(what), r.title())
		}
		if !f.Likely {
			f.Severity = "medium"
		}
		if sib != nil {
			f.Sibling = sib.r.title()
			f.Detail += " " + sib.r.title() + " does check the role of the caller."
		}
		q, _, at := pick(o)
		if at == o {
			at = nil
		}
		f.Flow = steps(q, at, o)
		d.report(f, r, place{r.file, r.line, r.name})
		return
	}
}

// benefit: what a shop hands out to many people at once.
func benefit(res string) bool {
	return hasAny(res, "coupon", "voucher", "promo", "discount", "gift")
}

// closedGroups are groups whose data belongs to their members. Anybody may
// join a channel, a club or an event; a company is another matter.
var closedGroups = []string{"team", "org", "organization", "organisation", "workspace", "company", "tenant", "household", "family", "clinic", "department", "account group", "firm", "practice"}

func closedGroup(name string) string {
	n := plain(strings.TrimSuffix(strings.TrimSuffix(lastPart(name), "_id"), "Id"))
	for _, g := range closedGroups {
		if n == plain(g) || n == plain(g)+"id" {
			return g
		}
	}
	return ""
}

func membership(res string) bool {
	return hasAny(res, "member", "team user", "user team", "org user", "user org", "workspace user", "user workspace", "company user", "user company", "tenant user", "user tenant", "household user") && !userResource(res)
}

// joinsList: the caller is put on the list of members of the record itself.
func joinsList(c cond) bool {
	return (c.op == "$addToSet" || c.op == "$push") && hasAny(plain(c.field), "member", "user", "participant", "collaborator", "editor", "staff", "employee")
}

// joins looks for routes where a user makes himself a member of a group he
// only knows the number of.
func (d *detector) joins(r *route) {
	if r.loose || !r.signedIn() || r.hasRole() || r.start.has(fRole) || r.start.has(fAuthz) || r.machine() || hookRoute(r) || adminRoute(r) || r.method == "GET" {
		return
	}
	for _, o := range r.work() {
		makes := o.kind == opCreate || hasAny(plain(o.via), "getorcreate", "firstorcreate", "findorcreate", "upsert", "updateorcreate", "createorupdate", "orignore")
		into := closedGroup(o.res) // Workspace.updateOne({_id}, {$addToSet: {members: me}})
		if into != "" && (o.kind != opUpdate || o.own() || !slices.ContainsFunc(o.sets, func(c cond) bool { return joinsList(c) && c.v.mine() != nil })) {
			into = ""
		}
		if (!makes || !membership(o.res)) && into == "" || into != "" && secretPick(o) || o.facts.has(fRole) || o.facts.has(fHere) || o.facts.has(fAuthz) || o.facts.has(fProof) || o.facts.has(fSig) || o.facts.has(fOwn) {
			continue
		}
		self, group := false, ""
		var from *val
		for _, c := range append(append([]cond{}, o.sets...), o.conds...) {
			if c.v == nil {
				continue
			}
			if c.v.mine() != nil {
				self = self || askerField(c.field) || into != "" && joinsList(c)
				continue
			}
			g := closedGroup(c.field)
			if n := plain(lastPart(c.field)); into != "" && (n == "id" || n == "pk" || n == "uuid" || n == "slug") {
				g = into
			}
			if g == "" {
				continue
			}
			q := c.v.request()
			if rec := c.v.record(); q == nil && rec != nil && !rec.op.scoped() && !secretPick(rec.op) {
				q, _, _ = pick(rec.op)
			}
			if q != nil && !q.whole {
				group, from = g, q
			}
		}
		if !self || group == "" {
			continue
		}
		if d.remembered(r, o, []string{"invitation", "invite", "join request", "team invitation", "organization invitation"}, func(f string) bool {
			return hasAny(plain(lastPart(f)), "invit", "joincode", "joinable", "public", "private", "visib", "open", "domain", "token", "secret", "approved")
		}) {
			continue
		}
		// Somebody has to be invited: the project says so, or membership opens
		// data that others do not see.
		invited := false
		for n := range d.p.models {
			invited = invited || hasAny(n, "invitation", "invite")
		}
		guards := 0
		for _, x := range d.p.routes {
			if x == r || x.ev == nil {
				continue
			}
			for _, y := range x.ev.ops {
				if y.res == o.res && y.kind != opCreate && y.member() {
					guards++
					break
				}
			}
		}
		if !invited && guards == 0 {
			continue
		}
		f := Finding{Rule: RuleNoRole, Likely: invited || guards > 1 || into != "" && guards > 0, Severity: "high", Private: true, Case: "join",
			Title:  "Any user can make himself a member of any " + group,
			Detail: fmt.Sprintf("Any signed-in user can read and use what belongs to a %s he has nothing to do with: %s makes him a member of the %s he names in %s, and nobody has to invite or accept him.", group, r.title(), group, from.said()),
			Fix:    "Let people join only with an invitation that was made for them: look it up by its secret token and by the address of the caller, take the " + group + " from it, and delete it once it was used.",
			Flow:   steps(from, o),
		}
		if !f.Likely {
			f.Severity = "medium"
		}
		d.report(f, r, o.place(r))
		return
	}
}

// keyRights: whoever makes a key for the interface also chooses what the key
// may do, and other routes trust the key without looking at its owner.
func (d *detector) keyRights(r *route) {
	if !r.signedIn() || r.hasRole() || adminRoute(r) || r.machine() {
		return
	}
	for _, o := range r.work() {
		if !o.write() || !(o.res == "key" || sessionResource(o.res)) || o.facts.has(fRole) || o.facts.has(fHere) || o.facts.has(fAuthz) {
			continue
		}
		for _, c := range o.sets {
			n := plain(lastPart(c.field))
			q := c.v.request()
			if q == nil || q.whole || !hasAny(n, "scope", "permission", "abilit", "role", "right", "privilege", "grant") || q.src&(srcHeader|srcCookie) != 0 {
				continue
			}
			if r.ev.weighed[plain(q.key)] || slices.ContainsFunc(o.facts, func(f fact) bool { return f.k == fRange && plain(f.key) == plain(q.key) }) {
				continue // compared with a list, or with what the user may do
			}
			trusts := d.trustedKey(o.res, lastPart(c.field))
			if trusts == nil {
				continue
			}
			d.report(Finding{Rule: RuleRoleField, Likely: true, Severity: "high", Case: "key",
				Title:  "A user can give his own key any right",
				Detail: fmt.Sprintf("Any signed-in user can do what only administrators may: %s stores %s as the rights of a new key, and %s believes the key without looking at its owner.", r.title(), q.said(), trusts.title()),
				Fix:    "Allow only rights that the owner of the key has himself: compare the list from the request with his own, and look at the role of the owner again each time the key is used.",
				Flow:   []string{"The caller sends " + q.said(), "It is stored as " + quote(lastPart(c.field)) + " of the key" + suffix(o.place(r)), trusts.title() + " lets the key in because of it"},
			}, r, o.place(r))
			return
		}
	}
}

// trustedKey finds a route that is open to a key because of one of its rights
// and that never asks who owns the key.
func (d *detector) trustedKey(res, field string) *route {
	for _, x := range d.p.routes {
		if x.ev == nil {
			continue
		}
		for _, o := range x.ev.ops {
			if o.res != res || o.write() {
				continue
			}
			for _, t := range o.tests {
				if plain(lastPart(t.field)) == plain(field) && adminWord(t.other) {
					return x
				}
			}
		}
	}
	return nil
}
