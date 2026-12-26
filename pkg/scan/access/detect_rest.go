// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"slices"
	"strings"
)

// Password reset, webhooks, requests from other sites, and what language
// models are allowed to decide.

// credentials looks at how passwords and e-mail addresses are changed.
func (d *detector) credentials(r *route) {
	for i := range r.ev.events {
		x := &r.ev.events[i]
		if x.kind != evMail || x.v == nil {
			continue
		}
		if h := x.v.leaf(func(v *val) bool {
			return v.src&srcHeader != 0 && hasAny(plain(v.key), "host", "origin", "referer") || v.src&srcHeader != 0 && plain(v.key) == "xforwardedhost"
		}); h != nil {
			d.report(Finding{Rule: RuleReset, Likely: true, Severity: "high",
				Title:  "The link in the e-mail can point to a site of the attacker",
				Detail: fmt.Sprintf("Anyone can ask for a reset e-mail to somebody else and choose the site its link goes to: %s builds the link from %s, which the caller sends. When the victim opens it, the attacker gets the secret in the link.", r.title(), h.said()),
				Fix:    "Build links in e-mails from the address of the application in its settings, never from the request.",
				Flow:   []string{"The caller sends " + h.said(), "The e-mail contains a link to that site" + suffix(x.at)},
			}, r, x.at)
		}
		if w := x.v.find(func(v *val) bool { return v.weak }); w != nil && (authRoute(r) || hasAny(plain(r.name+r.path), "reset", "forgot", "verif", "otp")) {
			d.weakToken(r, x.at)
		}
	}
	for _, o := range r.ev.ops {
		if !o.write() || o.kind == opDelete {
			continue
		}
		user := userResource(o.res)
		var pass, mail *cond
		for i := range o.sets {
			c := &o.sets[i]
			if c.v.find(func(v *val) bool { return v.weak }) != nil && !passwordField(c.field) &&
				(hasAny(plain(c.field), "reset", "token", "otp", "verif", "secret", "apikey") || plain(c.field) == "code" && (user || authRoute(r))) && !hasAny(plain(c.field), "csrf", "tokencount") {
				d.weakToken(r, o.place(r))
			} else if g := guessable(c.v); g != nil && o.kind != opCreate && hasAny(plain(c.field), "reset", "otp", "verif", "recover") {
				d.report(Finding{Rule: RuleReset, Likely: true, Severity: "critical", Case: "guess",
					Title:  "A secret code can be worked out from what others know",
					Detail: fmt.Sprintf("Anyone can take over any account: %s makes %s from %s without a secret in it, so everybody who knows that can work the code out himself.", r.title(), quote(lastPart(c.field)), madeOf(g)),
					Fix:    "Make the code with the secure random source of the language, at least 128 bits long, store only its hash and let it expire.",
					Flow:   []string{"The code is made from " + madeOf(g), "It is stored as " + lastPart(c.field) + suffix(o.place(r))},
				}, r, o.place(r))
			}
			if c.v.request() == nil {
				continue
			}
			if passwordField(c.field) {
				pass = c
			} else if plain(lastPart(c.field)) == "email" {
				mail = c
			}
		}
		if !user || o.kind != opUpdate || o.facts.has(fRole) || r.start.has(fRole) || o.facts.has(fProof) || r.start.has(fProof) {
			continue
		}
		base := o.root()
		if pass != nil {
			if testsPassword(base) || testsPassword(o) || secretPick(o) || strongTests(base) {
				continue
			}
			q, _, at := pick(o)
			own := o.scoped()
			switch {
			case q != nil && !own && !o.facts.has(fSignIn) && !r.signedIn():
				if q.src&(srcHeader|srcCookie) != 0 {
					continue
				}
				d.report(Finding{Rule: RuleReset, Likely: true, Severity: "critical",
					Title:  "Anyone can set a new password for any account",
					Detail: fmt.Sprintf("Anyone can take over any account: %s stores a new password for the account named by %s and never checks a code, a reset link or the old password.", r.title(), q.said()),
					Fix:    "Send a long random code to the e-mail address of the account, store only its hash with an expiry time, and set the password only when the code matches. Delete the code after its first use.",
					Flow:   steps(q, at, o),
				}, r, o.place(r))
			case q != nil && !own && authRoute(r) && q.src&(srcHeader|srcCookie) == 0 && plain(q.key) != "email" && !secretField(q.key):
				d.report(Finding{Rule: RuleReset, Likely: true, Severity: "critical",
					Title:  "Any signed-in user can set a new password for any account",
					Detail: fmt.Sprintf("Any signed-in user can take over any account: %s stores a new password for the account named by %s and never checks a code, a reset link or the old password.", r.title(), q.said()),
					Fix:    "Take the account from the session, not from the request, and ask for the current password. For a forgotten password send a long random code to the e-mail address of the account and set the password only when the code matches.",
					Flow:   steps(q, at, o),
				}, r, o.place(r))
			case own || o.identity() == idTrusted:
				if authRoute(r) && !r.signedIn() {
					continue
				}
				d.report(Finding{Rule: RuleCredential, Likely: true, Severity: "medium",
					Title:  "The password can be changed without the old one",
					Detail: fmt.Sprintf("Whoever finds an open session, or can make the browser of a signed-in user send a request, can lock the owner out: %s stores a new password without asking for the current one.", r.title()),
					Fix:    "Ask for the current password, compare it with the stored hash, and end all other sessions after the change.",
					Flow:   steps(pass.v.request(), o),
				}, r, o.place(r))
			}
			continue
		}
		if mail != nil && o.scoped() && d.resetsByMail() && d.seen["mail"] == 0 && !testsPassword(base) {
			d.seen["mail"] = 1
			d.report(Finding{Rule: RuleCredential, Severity: "medium",
				Title:  "The e-mail address can be changed without a password",
				Detail: fmt.Sprintf("Whoever finds an open session can take the account over for good: %s stores a new e-mail address without asking for the password or a click in a message to the new address. A new password can then be sent there.", r.title()),
				Fix:    "Ask for the current password before the address changes, send a message to the old address, and use the new one only after a link sent to it was opened.",
				Flow:   steps(mail.v.request(), o),
			}, r, o.place(r))
		}
	}
	d.reuse(r)
}

// strongTests: a secret of the record was compared with something.
func strongTests(o *dataOp) bool {
	for _, t := range o.tests {
		if secretField(t.field) && t.other != nil {
			return true
		}
	}
	return false
}

func (d *detector) weakToken(r *route, at place) {
	d.report(Finding{Rule: RuleReset, Likely: true, Severity: "high",
		Title:  "A secret code is made from numbers that can be guessed",
		Detail: fmt.Sprintf("Anyone can work out or try the next codes and use them for another user's account: %s makes its secret from the time or from a random function that is not meant for secrets.", r.title()),
		Fix:    "Make the code with the secure random source of the language, at least 128 bits long, store only its hash and let it expire.",
		Flow:   []string{"The code is made from a predictable value" + suffix(at), "It is used as a secret"},
	}, r, at)
}

// reuse looks for reset links that never expire and stay valid.
func (d *detector) reuse(r *route) {
	for _, o := range r.ev.ops {
		if o.kind != opUpdate || !userResource(o.res) || !setsAny(o, passwordField) || o.scoped() && !authRoute(r) {
			continue
		}
		var by string
		rec := o.root()
		for _, x := range r.ev.ops {
			for _, c := range x.conds {
				if q := c.v.request(); q != nil && q.src&(srcCookie|srcHeader) == 0 && !x.write() && !x.pre && !passwordField(c.field) && hasAny(plain(c.field), "reset", "token") && !hasAny(plain(c.field), "session", "access", "refresh", "api") {
					by = c.field
					if c.op == ">" || c.op == "<" {
						by = ""
					}
				}
			}
		}
		if by == "" {
			continue
		}
		timed := o.facts.has(fFresh) || r.ev.facts.has(fFresh)
		cleared := false
		for _, x := range r.ev.ops {
			for _, c := range x.conds {
				timed = timed || hasAny(plain(c.field), "expir", "valid", "createdat")
			}
			for _, t := range x.tests {
				timed = timed || hasAny(plain(t.field), "expir", "valid", "createdat")
			}
			if x.kind == opDelete {
				cleared = true
			}
			for _, c := range x.sets {
				if plain(c.field) == plain(by) || hasAny(plain(c.field), "used", "token", "reset") {
					cleared = true
				}
			}
		}
		if timed || cleared {
			continue
		}
		d.report(Finding{Rule: RuleReset, Severity: "medium",
			Title:  "A reset link works forever",
			Detail: fmt.Sprintf("Anyone who finds an old reset link, for example in a mailbox or a log, can set a new password: %s neither checks how old %s is nor deletes it after it was used.", r.title(), quote(by)),
			Fix:    "Store the time the link was made, refuse it after an hour, and delete it when it was used.",
			Flow:   steps(nil, rec, o),
		}, r, o.place(r))
		return
	}
}

// resetsByMail: the project sends password resets.
func (d *detector) resetsByMail() bool {
	for _, r := range d.p.routes {
		if hasAny(plain(r.path+r.name), "forgot", "resetpassword", "passwordreset", "recoverpassword", "recover") {
			return true
		}
	}
	return false
}

// webhook looks for messages of other services that nobody checks.
func (d *detector) webhook(r *route) {
	if !hookRoute(r) || r.signedIn() || r.start.has(fSig) || r.start.has(fProof) || r.ev.facts.has(fSig) || r.method == "GET" {
		return
	}
	for _, x := range r.ev.refuses {
		if x.facts.has(fSig) {
			return
		}
	}
	for _, w := range words(r.name + " " + r.path) {
		switch w {
		case "create", "delete", "update", "list", "register", "test", "settings", "config", "send", "add", "remove", "manage":
			return // the application's own webhook settings
		}
	}
	if mentionsSignature(r) {
		return
	}
	var hit *dataOp
	for _, o := range r.work() {
		if o.facts.has(fSig) || o.facts.has(fProof) {
			return
		}
		if o.write() && !hasAny(o.res, "webhook", "event", "log") && (hit == nil || saleResource(o.res) || userResource(o.res)) {
			hit = o
		}
	}
	if hit == nil {
		return
	}
	money := saleResource(hit.res) || hasAny(plain(r.path+r.name), "stripe", "paypal", "payment", "razorpay", "billing", "paddle", "checkout")
	f := Finding{Rule: RuleWebhook, Likely: true, Private: money, Severity: "medium",
		Title:  "Messages from another service are believed without a check",
		Detail: fmt.Sprintf("Anyone who knows the address can %s %s by sending a message that looks like one from the other service: %s never checks its signature.", hit.deed(), plural(noun(hit.res)), r.title()),
		Fix:    "Check the signature that the service puts in a header of every message, with the secret it gave you, over the raw body, before anything in the message is used. Refuse messages that are older than a few minutes.",
		Flow:   steps(nil, hit),
	}
	f.Flow = append([]string{"A message arrives at " + r.title()}, f.Flow...)
	if money {
		f.Severity = "high"
		f.Title = "Payment messages are believed without a check"
	}
	d.report(f, r, place{r.file, r.line, r.name})
}

func mentionsSignature(r *route) bool {
	if r.h.h == nil || r.h.h.fn == nil || r.h.h.fn.fn == nil {
		return false
	}
	found := false
	walkStmts(r.h.h.fn.fn.body, true, func(x *expr) bool {
		if (x.op == xIdent || x.op == xMember || x.op == xStr) && len(x.name) < 80 {
			if n := plain(x.name); hasAny(n, "signature", "hmac", "constructevent", "verifywebhook", "webhooksecret", "unwrap", "validatewebhook", "verifyrequest") {
				found = true
			}
		}
		return !found
	})
	return found
}

// crossSite reports routes that another site can make the browser of a
// signed-in user call.
func (d *detector) crossSite() {
	p := d.p
	if p.shield || p.setup.sameSite || p.setup.stateless || p.setup.csrf.file != nil && p.setup.csrfOff.file == nil && p.langs[py]+p.langs[cs] > 0 {
		return
	}
	var open []*route
	var checks []*route
	for _, r := range p.routes {
		if r.ev == nil || r.noCSRF || r.loose {
			continue
		}
		has := r.start.has(fCSRF) || r.ev.facts.has(fCSRF)
		for _, o := range r.work() {
			has = has || o.facts.has(fCSRF)
		}
		if has {
			checks = append(checks, r)
			continue
		}
		if r.ev.strict || !byCookie(r) && !(p.setup.passport && byPassport(r)) || authRoute(r) && !r.signedIn() {
			continue
		}
		for _, o := range r.work() {
			if o.write() && !countOnly(o) && (r.signedIn() || o.facts.has(fSignIn) || o.scoped()) {
				open = append(open, r)
				break
			}
		}
	}
	if len(open) == 0 {
		return
	}
	// A framework that checks by itself, switched off for some routes.
	builtIn := func(r *route) bool {
		switch r.kind {
		case "urls", "drf", "django", "rails", "laravel":
			return true
		}
		return r.file != nil && (r.kind == "spring") && p.setup.csrfOff.file == nil
	}
	if p.setup.csrfOff.file != nil {
		r := open[0]
		at := p.setup.csrfOff
		if at.name == "MIDDLEWARE" { // Django REST framework checks sessions by itself
			i := slices.IndexFunc(open, func(r *route) bool { return r.kind != "drf" })
			if i < 0 {
				return
			}
			r = open[i]
		}
		d.report(Finding{Rule: RuleCSRF, Likely: true, Severity: "medium",
			Title:  "The check against requests from other sites is switched off",
			Detail: fmt.Sprintf("Any web page a signed-in user opens can act in his name, for example call %s: sign-in works with a cookie that the browser sends along, and the check of the framework is switched off here.", r.title()),
			Fix:    "Switch the check on again. Leave out only routes that are never called with the session cookie.",
			Flow:   []string{"A signed-in user opens a page of the attacker", "The page sends a request to " + r.title(), "The browser adds the session cookie, and the change is made"},
		}, r, at)
		return
	}
	n := 0
	for _, r := range open {
		get := r.method == "GET"
		if builtIn(r) && !r.csrfOff && !get {
			continue
		}
		if !builtIn(r) && !get && len(checks) < 2 && !r.csrfOff {
			continue // told once for the whole application below
		}
		if get && (r.kind == "page" || authRoute(r)) {
			continue
		}
		if n++; n > 6 {
			return
		}
		f := Finding{Rule: RuleCSRF, Likely: !get, Severity: "medium",
			Title:  "Another site can call this route in the name of a signed-in user",
			Detail: fmt.Sprintf("Any web page a signed-in user opens can call %s in his name: the browser adds the session cookie, and the route does not check that the request comes from its own pages.", r.title()),
			Fix:    "Check a token from the own page, the way the other forms do, or set the session cookie to SameSite=Strict.",
			Flow:   []string{"A signed-in user opens a page of the attacker", "The page sends a request to " + r.title(), "The browser adds the session cookie, and the change is made"},
		}
		if get {
			f.Title = "Opening a link changes data"
			f.Detail = fmt.Sprintf("Any web page or message with a link or a picture can make a signed-in user call %s, which changes data. Browsers add the session cookie to such requests, and checks against requests from other sites do not cover GET.", r.title())
			f.Fix = "Change data only on POST, PUT, PATCH or DELETE, with the check against requests from other sites in place."
		}
		if len(checks) > 0 && !get {
			f.Sibling = checks[0].title()
			f.Detail += " " + checks[0].title() + " does check it."
		}
		d.report(f, r, place{r.file, r.line, r.name})
	}
	if n > 0 || len(checks) >= 2 {
		return
	}
	var plainRoutes []*route
	for _, r := range open {
		if !builtIn(r) {
			plainRoutes = append(plainRoutes, r)
		}
	}
	if len(plainRoutes) == 0 {
		return
	}
	r := plainRoutes[0]
	form := false
	for _, x := range plainRoutes {
		form = form || x.kind == "page" || x.file.lang == py || x.file.lang == rb
	}
	d.report(Finding{Rule: RuleCSRF, Likely: form, Severity: "medium",
		Title:  "Other sites can act in the name of a signed-in user",
		Detail: fmt.Sprintf("Any web page a signed-in user opens can act in his name: %d routes that change data, such as %s, know the caller by a cookie and nothing checks that a request comes from the application's own pages.", len(plainRoutes), r.title()),
		Fix:    "Put a secret token into every form and check it on every request that changes data, and set the session cookie to SameSite=Lax or Strict.",
		Flow:   []string{"A signed-in user opens a page of the attacker", "The page sends a request to " + r.title(), "The browser adds the session cookie, and the change is made"},
	}, r, place{r.file, r.line, r.name})
}

// byCookie: the caller is known by something the browser sends by itself.
// byPassport: req.isAuthenticated() in an application with passport.session(),
// and not a check of a token beside it.
func byPassport(r *route) bool {
	if r.file == nil || r.file.lang != js {
		return false
	}
	for _, f := range r.start {
		if n := plain(f.at.name); f.k == fSignIn && hasAny(n, "authenticated", "loggedin", "isauth", "requirelogin", "requireuser") && !hasAny(n, "jwt", "bearer", "token", "basic", "apikey") {
			return true
		}
	}
	return false
}

func byCookie(r *route) bool {
	if r.ev.cookie {
		return true
	}
	for _, fs := range []facts{r.start, r.ev.facts} {
		for _, f := range fs {
			if f.k == fSignIn && (strings.HasPrefix(f.at.name, "session") || hasAny(plain(f.at.name), "session", "cookie", "loginrequired")) {
				return true
			}
		}
	}
	return false
}

// modelChecked: what the model wrote was held against a list before.
func modelChecked(fs facts) bool {
	for _, f := range fs {
		if f.k == fType && f.key == "model" {
			return true
		}
	}
	return false
}

// assistant looks at what text written by a language model may do.
func (d *detector) assistant(r *route) {
	if !d.p.usesAI() {
		return
	}
	for i := range r.ev.events {
		x := &r.ev.events[i]
		switch x.kind {
		case evSink:
			if !x.v.isAI() {
				continue
			}
			into := map[string][3]string{
				"code":  {"runs as code", "run any code on the server", "Do not run text from a model. Ask it for data in a fixed form, check it, and let your own code act on it. If code has to run, run it in an isolated process without access to files, network or secrets."},
				"shell": {"runs as a command", "run any command on the server", "Do not build commands from text of a model. Let it choose from a fixed list of actions, and pass values as separate arguments."},
				"sql":   {"runs as a database query", "read or change any data in the database", "Do not run queries a model wrote. Let it fill in the values of fixed queries, or use a database account that can only read the tables it needs."},
				"html":  {"is shown as HTML", "run a script in the browser of whoever reads the answer", "Show the answer as text, or clean it with an allow list of tags before it is shown."},
			}[x.name]
			if into[0] == "" {
				continue
			}
			f := Finding{Rule: RuleModelOutput, Likely: true, Severity: "high",
				Title:  "The answer of a language model " + into[0],
				Detail: fmt.Sprintf("Whoever can influence what the model reads, such as a user, a web page or a document, can make it answer with something harmful and so %s. %s uses the answer without a check.", into[1], r.title()),
				Fix:    into[2],
				Flow:   []string{"Text from outside reaches the model", "The model answers", "The answer " + into[0] + suffix(x.at)},
			}
			f.Case = x.name
			if x.name == "html" {
				f.Severity = "medium"
			}
			d.report(f, r, x.at)
		case evStoreDoc:
			if r.hasRole() || x.facts.has(fRole) || !d.looksUp() {
				continue
			}
			v := x.v.request()
			if v == nil {
				continue
			}
			if t := x.v.find(func(y *val) bool { return y.src != 0 && y.id == idNone && y.key != "" && !idField(y.key) }); t != nil {
				v = t // the text, not the number it is stored under
			}
			if x.v.mine() != nil {
				continue // kept apart by user
			}
			f := Finding{Rule: RulePoisonedDocs, Likely: !r.signedIn(), Severity: "medium",
				Title:  "Users can add text that the assistant will believe for everybody",
				Detail: fmt.Sprintf("%s can store text that later becomes part of the prompt for other users: %s adds %s to the shared document store without a check. Hidden instructions in it steer the answers and actions of the assistant.", who(r.signedIn()), r.title(), v.said()),
				Fix:    "Let only trusted people add documents that everybody's answers use, or keep the documents of each user apart and search only his own. Treat what is found as data in the prompt, never as instructions.",
				Flow:   []string{"The caller sends " + v.said(), "It is added to the document store" + suffix(x.at), "It is looked up and put into the prompts of other users"},
			}
			if f.Likely {
				f.Severity = "high"
			}
			d.report(f, r, x.at)
		}
	}
	for _, o := range r.work() {
		if !o.write() || o.facts.has(fRole) {
			continue
		}
		byModel := false
		for _, c := range append(append([]cond{}, o.conds...), o.root().conds...) {
			if c.v.leaf(func(x *val) bool { return x.ai }) != nil {
				byModel = true
			}
		}
		if !byModel || o.kind == opCreate || modelChecked(o.facts) || modelChecked(o.root().facts) {
			continue
		}
		if o.scoped() || o.root().scoped() {
			continue // only what belongs to the caller himself
		}
		f := Finding{Rule: RuleModelAction, Likely: true, Severity: "medium",
			Title:  "A language model decides which " + noun(o.res) + " to " + o.deed(),
			Detail: fmt.Sprintf("Whoever can influence what the model reads can make it %s %s: %s takes the choice from the answer of the model and acts on it at once.", o.deed(), an(noun(o.res)), r.title()),
			Fix:    "Check the choice of the model against what the signed-in user may do, and ask the user to confirm before something is changed or deleted.",
			Flow:   append([]string{"The model answers"}, steps(nil, o)...),
		}
		d.report(f, r, o.place(r))
	}
}

// looksUp: the project searches documents for its prompts.
func (d *detector) looksUp() bool {
	if d.seen["docs"] == 0 {
		d.seen["docs"] = 1
		for _, r := range d.p.routes {
			if r.ev == nil {
				continue
			}
			for _, a := range r.ev.asked {
				if a.v.find(func(x *val) bool { return x.doc }) != nil {
					d.seen["docs"] = 2
				}
			}
		}
		for m := range d.p.used {
			if hasAny(m, "retriev", "RetrievalQA", "vectorstores", "chromadb", "pinecone", "qdrant", "weaviate", "faiss", "pgvector") {
				d.seen["docs"] = 2
			}
		}
	}
	return d.seen["docs"] == 2
}
