// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// The names of what Analyze reports.
const (
	RuleOtherUser    = "other-users-record"
	RuleNoSignIn     = "missing-sign-in"
	RuleNoSignInAny  = "no-sign-in-anywhere"
	RuleNoRole       = "missing-role-check"
	RuleHollowCheck  = "check-without-effect"
	RuleMassAssign   = "mass-assignment"
	RuleRoleField    = "role-from-request"
	RuleClaimed      = "claimed-identity"
	RuleNoProof      = "session-without-proof"
	RulePrice        = "price-from-request"
	RuleNegative     = "negative-amount"
	RuleRace         = "race-on-balance"
	RuleAgain        = "repeatable-benefit"
	RuleUnpaid       = "unproven-payment"
	RuleBelowZero    = "missing-balance-check"
	RuleUpload       = "unsafe-upload"
	RuleCSRF         = "missing-csrf-check"
	RuleReset        = "weak-password-reset"
	RuleCredential   = "credential-change-without-proof"
	RuleWebhook      = "unsigned-webhook"
	RuleOpenRows     = "open-row-rules"
	RuleModelOutput  = "model-output-used"
	RuleModelAction  = "model-chooses-action"
	RulePoisonedDocs = "open-document-store"
)

// use is one data operation of one route.
type use struct {
	r *route
	o *dataOp
}

// detector compares the routes of a project with each other.
type detector struct {
	p       *project
	uses    map[string][]use
	signed  int // routes that need a signed-in caller and touch data
	open    int
	roles   int
	writes  int // routes that change data
	wSigned int
	signIn  bool // the project knows signed-in callers at all
	seen    map[string]int
	models  map[string]bool // resources with an owner
}

func (p *project) detect() {
	d := &detector{p: p, uses: map[string][]use{}, seen: map[string]int{}, models: map[string]bool{}}
	d.picture()
	for _, r := range p.routes {
		if p.ctx != nil && p.ctx.Err() != nil {
			return
		}
		if r.ev == nil {
			continue
		}
		p.try(func() {
			d.hollow(r)
			d.anyKey(r)
			if !d.access(r) {
				d.otherUsers(r)
			}
		})
		for _, look := range []func(*route){d.approves, d.joins, d.keyRights, d.role, d.writesFromRequest, d.identity, d.raised, d.money, d.races, d.again, d.unpaid, d.belowZero, d.uploads, d.credentials, d.webhook, d.assistant} {
			p.try(func() { look(r) })
		}
	}
	for _, look := range []func(){d.crossSite, d.nobody, d.methods, d.rows} {
		p.try(look)
	}
	d.oncePerRoute()
	sort.SliceStable(p.finds, func(i, j int) bool {
		a, b := p.finds[i], p.finds[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
}

// oncePerRoute drops the weaker of two findings about the same mistake.
func (d *detector) oncePerRoute() {
	told := map[string]bool{}
	for _, f := range d.p.finds {
		if f.Likely {
			told[f.Rule+"|"+f.Route] = true
		}
	}
	d.p.finds = slices.DeleteFunc(d.p.finds, func(f Finding) bool {
		if f.Route == "" {
			return false
		}
		switch f.Rule {
		case RuleOtherUser:
			return told[RuleNoRole+"|"+f.Route] || told[RuleWebhook+"|"+f.Route]
		case RuleNoSignIn:
			return told[RuleHollowCheck+"|"+f.Route]
		case RuleNoRole:
			return told[RuleHollowCheck+"|"+f.Route]
		}
		return false
	})
}

// work are the operations of the handler itself, without what checks and
// helpers did before it started.
func (r *route) work() []*dataOp {
	if r.ev == nil {
		return nil
	}
	var out []*dataOp
	for _, o := range r.ev.ops {
		if !o.pre && !o.fresh && !o.dirty {
			out = append(out, o)
		}
	}
	return out
}

// usePlace tells the accesses of one route apart. Each access is compared with
// all others of its kind of record, so a line that runs often counts once.
type usePlace struct {
	res    string
	file   *file
	line   int32
	kind   opKind
	scoped bool
}

const maxUses = 4000 // of one kind of record

// picture works out what is normal in this project.
func (d *detector) picture() {
	for _, r := range d.p.routes {
		if r.ev == nil {
			continue
		}
		if r.start.has(fSignIn) || r.start.has(fRole) || r.ev.cookie {
			d.signIn = true
		}
		changes, any := false, false
		listed := map[usePlace]bool{}
		for _, o := range r.work() {
			if o.res == "" {
				continue
			}
			any = true
			if at := (usePlace{o.res, o.file, o.line, o.kind, o.scoped()}); !listed[at] && len(d.uses[o.res]) < maxUses {
				listed[at] = true
				d.uses[o.res] = append(d.uses[o.res], use{r, o})
			}
			changes = changes || o.write()
			if o.facts.has(fSignIn) {
				d.signIn = true
			}
			if o.facts.has(fRole) {
				d.roles++
			}
			if o.kind == opCreate {
				for _, c := range append(append([]cond{}, o.sets...), o.conds...) {
					if c.v.mine() != nil && ownerField(c.field) {
						d.models[o.res] = true
					}
				}
			}
		}
		if len(r.ev.starts) > 0 {
			d.signIn = true
		}
		if r.start.has(fRole) {
			d.roles++
		}
		if !any || r.loose || authRoute(r) {
			continue
		}
		in := r.signedIn()
		if in {
			d.signed++
		} else {
			d.open++
		}
		if changes {
			d.writes++
			if in {
				d.wSigned++
			}
		}
	}
}

// openly reports whether callers who did not sign in may read these records
// anyway.
func (d *detector) openly(res string, r *route) bool {
	if d.private(res) {
		return false
	}
	for _, u := range d.uses[res] {
		if u.r != r && !u.o.write() && u.o.shown && !u.r.loose && !u.r.signedIn() && !u.o.scoped() && !authRoute(u.r) {
			return true
		}
	}
	return false
}

// report adds a finding once per place.
func (d *detector) report(f Finding, r *route, at place) {
	if at.file == nil {
		at = place{r.file, r.line, r.name}
	}
	f.File, f.Line = at.file.path, int(at.line)
	if f.Line == 0 {
		f.Line = 1
	}
	if r != nil {
		f.Route = r.title()
		f.Open = !r.signedIn()
		if r.method == "QUERY" || r.method == "MUTATION" || r.method == "ACTION" {
			f.Title, f.Detail = asArgument(f.Title), asArgument(f.Detail)
			for i := range f.Flow {
				f.Flow[i] = asArgument(f.Flow[i])
			}
		}
	}
	f.Flow = withPlaces(f.Flow, r, f.File, f.Line)
	k := fmt.Sprintf("%s|%s|%d", f.Rule, f.File, f.Line)
	if i, ok := d.seen[k]; ok {
		if f.Likely && !d.p.finds[i].Likely {
			d.p.finds[i] = f
		}
		return
	}
	d.seen[k] = len(d.p.finds)
	d.p.finds = append(d.p.finds, f)
}

// withPlaces gives the first and the last step a place in the code when they do
// not name one: the route the request arrives at, and the line reported.
func withPlaces(flow []string, r *route, file string, line int) []string {
	n := len(flow) - 1
	if n < 0 {
		return flow
	}
	if n > 0 && r != nil && r.file != nil && r.line > 0 && !hasPlace(flow[0]) {
		flow[0] += suffix(place{r.file, r.line, r.name})
	}
	if !hasPlace(flow[n]) {
		flow[n] += fmt.Sprintf(" (%s:%d)", file, line)
	}
	return flow
}

func hasPlace(step string) bool {
	i := strings.LastIndex(step, ":")
	return i > 0 && i+1 < len(step) && step[i+1] >= '0' && step[i+1] <= '9' && strings.HasSuffix(step, ")")
}

// asArgument: an operation gets its values as arguments, not in a body.
func asArgument(s string) string {
	return strings.ReplaceAll(s, "from the request body", "from the arguments")
}

func (o *dataOp) place(r *route) place {
	at := place{o.file, o.line, o.via}
	if b := o.base; b != nil && b.file != nil && b.file != o.file && o.file != nil && o.file.models {
		at = place{b.file, b.line, b.via} // written by a setter of the record: comment.setText(...)
	}
	if at.file == nil || at.line == 0 {
		return place{r.file, r.line, r.name}
	}
	return at
}

// authRoute: signing in and out, registration, password reset. They have
// to work for callers nobody knows yet.
func authRoute(r *route) bool {
	for _, w := range append(words(lastSegments(r.path, 3)), words(r.name)...) {
		switch w {
		case "login", "signin", "signup", "register", "registration", "logout", "signout", "forgot", "reset", "recover", "recovery", "oauth", "callback", "token", "refresh", "verify", "activate", "activation", "confirm", "authenticate", "session", "sessions", "sso", "saml", "otp", "captcha", "join", "logon", "auth", "enroll", "enrol", "resend", "passwordless", "magic", "2fa", "mfa", "passkey", "webauthn", "jwt":
			return true
		}
	}
	n := plain(r.path + " " + r.name)
	if hasAny(n, "acceptinvit", "inviteaccept", "invitationaccept", "invitetoken", "invitationtoken", "redeeminvit") {
		return true
	}
	return hasAny(n, "signin", "signup", "login", "logout", "forgotpassword", "resetpassword", "createuser", "newuser", "adduser") && r.method != "GET" && !adminRoute(r) || hasAny(n, "signin", "signup", "login", "forgotpassword", "resetpassword")
}

func lastSegments(p string, n int) string {
	ss := strings.Split(strings.Trim(p, "/"), "/")
	if len(ss) > n {
		ss = ss[len(ss)-n:]
	}
	return strings.Join(ss, " ")
}

var adminWords = set("admin administrator administration superadmin backoffice staff moderation moderator internal sysadmin adminpanel admins")

// adminRoute: a part of the application for people with a special role.
func adminRoute(r *route) bool {
	for _, w := range words(r.path) {
		if adminWords[w] {
			return true
		}
	}
	ws := words(r.name)
	for i, w := range ws {
		if adminWords[w] && !(i > 0 && (ws[i-1] == "is" || ws[i-1] == "not")) {
			return true
		}
	}
	return false
}

var hookWords = set("webhook webhooks hook hooks ipn notify")

func hookRoute(r *route) bool {
	for _, w := range append(words(r.path), words(r.name)...) {
		if hookWords[w] {
			return true
		}
	}
	return hasAny(plain(r.path+r.name), "webhook")
}

var openCreate = set("contact feedback newsletter subscriber subscription lead inquiry enquiry event analytic analytics log report visit visitor view click hit signup registration waitlist vote rating search metric pageview track telemetry survey quote impression page_view referral message error issue comment like beacon stat pixel link outbox queue mailbox audit")

func isOpenCreate(res string) bool {
	for _, w := range strings.Fields(res) {
		if openCreate[w] {
			return true
		}
	}
	return false
}

// who names the callers that reach a route.
func who(signed bool) string {
	if signed {
		return "Any signed-in user"
	}
	return "Anyone, without signing in,"
}

func (o *dataOp) deed() string {
	switch o.kind {
	case opCreate:
		return "create"
	case opUpdate:
		return "change"
	case opDelete:
		return "delete"
	}
	return "open"
}

// pick finds the request field that chooses the record o works on, and the
// operation that looks the record up.
func pick(o *dataOp) (q *val, field string, at *dataOp) {
	return pickAt(o, 0)
}

func pickAt(o *dataOp, depth int) (*val, string, *dataOp) {
	if o == nil || depth > 4 {
		return nil, "", nil
	}
	for _, c := range o.conds {
		if c.op == "not" || c.op == "<" || c.op == ">" || c.op == "<=" || c.op == ">=" || c.op == "like" || c.op == "ilike" || c.v == nil {
			continue
		}
		if q := c.v.request(); q != nil {
			if q.whole {
				continue
			}
			f := c.field
			if f == "" || f == "*" || idField(f) || ownerField(f) || accountField(f) && privateResource(o.res) {
				return q, f, o
			}
		}
	}
	if o.base != nil {
		if q, f, x := pickAt(o.base, depth+1); q != nil {
			return q, f, x
		}
	}
	if o.kind != opList {
		for _, c := range o.conds { // what stands in the address names the record
			if q := c.v.request(); q != nil && !q.whole && q.src&srcPath != 0 && c.op == "" && c.field != "where" {
				return q, c.field, o
			}
		}
	}
	for _, c := range o.conds {
		if rec := c.v.record(); rec != nil && rec.op != o && c.op == "" && (idField(c.field) || ownerField(c.field) || strings.HasSuffix(plain(c.field), "id")) {
			if q, f, x := pickAt(rec.op, depth+1); q != nil {
				return q, f, x
			}
		}
	}
	return nil, "", nil
}

// secretPick: the record is found by something only the right person knows.
func secretPick(o *dataOp) bool {
	for i := 0; o != nil && i < 6; i++ {
		if secretConds(o, 0) {
			return true
		}
		o = o.base
	}
	return false
}

// secretConds: a condition compares with a secret of the caller, or with a
// record that was found by one.
func secretConds(o *dataOp, depth int) bool {
	for _, c := range o.conds {
		if secretField(c.field) && c.v.leaf(func(x *val) bool { return x.src != 0 || x.op != nil }) != nil {
			return true
		}
		if strings.HasSuffix(plain(c.field), "hash") && (c.v == nil || !c.v.lit) { // key_hash = hash(code)
			return true
		}
		if q := c.v.request(); depth == 0 && q != nil && secretField(q.key) && plain(q.key) != "code" && plain(q.key) != "key" && plain(q.key) != "state" {
			return true
		}
		if rec := c.v.record(); depth < 3 && rec != nil && rec.op != o && rec.op.base == nil && secretConds(rec.op, depth+1) {
			return true
		}
	}
	return false
}

// sibling finds another route that uses the same records the right way.
func (d *detector) sibling(res string, r *route, ok func(use) bool) *use {
	var best *use
	score := -1
	for i := range d.uses[res] {
		u := &d.uses[res][i]
		if u.r == r || !ok(*u) {
			continue
		}
		s := 0
		if u.r.path == r.path {
			s += 4
		}
		if u.r.file == r.file {
			s += 2
		}
		if u.o.write() {
			s++
		}
		if s > score {
			best, score = u, s
		}
	}
	return best
}

// ownerOf is the field that says whose record it is, as far as known.
func (d *detector) ownerOf(res string) string {
	if m := d.p.models[res]; m != nil {
		if f := m.owner(); f != "" {
			return f
		}
	}
	for _, u := range d.uses[res] {
		for _, c := range append(append([]cond{}, u.o.conds...), u.o.sets...) {
			if c.v.mine() != nil && ownerField(c.field) {
				return c.field
			}
		}
	}
	return ""
}

func quote(s string) string { return `"` + s + `"` }

// lookup says how the code finds the record.
func lookup(q *val, o *dataOp) string {
	return "looks the " + noun(o.res) + " up by " + q.said()
}

func noun(res string) string {
	if res == "" {
		return "record"
	}
	return res
}

// steps describes the way from the request to the place of the flaw.
func steps(q *val, os ...*dataOp) []string {
	var out []string
	if q != nil {
		out = append(out, "The caller sends "+q.said())
	}
	for _, o := range os {
		if o == nil {
			continue
		}
		t := map[opKind]string{opRead: "It chooses the " + noun(o.res), opList: "It chooses the " + plural(noun(o.res)), opCreate: an(noun(o.res)) + " is stored", opUpdate: "The " + noun(o.res) + " is changed", opDelete: "The " + noun(o.res) + " is deleted"}[o.kind]
		t = strings.ToUpper(t[:1]) + t[1:]
		if o.file != nil && o.line > 0 {
			t += fmt.Sprintf(" (%s:%d)", o.file.path, o.line)
		}
		out = append(out, t)
	}
	return out
}

func (d *detector) private(res string) bool { return privateResource(res) || userResource(res) }
