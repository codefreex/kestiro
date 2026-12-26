// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"slices"
	"strings"
)

// Words the analysis knows. They describe what a field, a resource or a
// function is about; none of them decides a finding alone.

// plain lowers a name and drops everything but letters and digits, so
// user_id, userId and UserID are the same word.
func plain(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b = append(b, c)
		}
	}
	return string(b)
}

// words splits a name at its humps, dashes and underscores.
func words(s string) []string {
	var out []string
	start := 0
	flush := func(i int) {
		if i > start {
			out = append(out, strings.ToLower(s[start:i]))
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		up := c >= 'A' && c <= 'Z'
		switch {
		case !up && !(c >= 'a' && c <= 'z') && !isDigit(c):
			flush(i)
			start = i + 1
		case up && i > start && !(s[i-1] >= 'A' && s[i-1] <= 'Z'), up && i > start && i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z':
			flush(i)
			start = i
		}
	}
	flush(len(s))
	return out
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func hasAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func lastPart(s string) string {
	if i := strings.LastIndexAny(s, ".:/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// roleField: a field that says what a user may do.
func roleField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "admin", "staff", "superuser", "moderator", "group", "groups", "scopes", "scope", "roles", "role", "permissions", "permission", "rank", "authority", "authorities", "clearance", "privileges":
		return true
	}
	return hasAny(n, "isadmin", "isstaff", "issuperuser", "ismoderator", "isroot", "ismanager", "adminflag") ||
		hasAny(n, "role", "permission", "privilege", "accesslevel", "userlevel", "usertype", "accounttype", "authlevel", "usergroup") && !hasAny(n, "scroll", "controller")
}

var ownerWords = set("user owner author creator createdby customer account member org organization organisation company tenant team workspace client employee student patient seller buyer vendor uid recipient sender holder belongsto addedby submittedby postedby uploadedby requester assignee merchant shop store household family clinic department branch group")

// ownerField: a field that says whom a record belongs to.
func ownerField(name string) bool {
	n := plain(name)
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		// user.id: the owner relation is what counts.
		switch plain(name[i+1:]) {
		case "id", "pk", "uuid", "username", "email", "name", "login":
			return ownerField(name[:i])
		}
		n = plain(name[i+1:])
	}
	for _, suf := range []string{"", "id", "uuid", "pk", "fk", "ref", "username", "email", "name", "uid", "key"} {
		if suf != "" && !strings.HasSuffix(n, suf) {
			continue
		}
		w := strings.TrimSuffix(n, suf)
		if ownerWords[w] {
			return suf != "name" && suf != "email" || w != "company" && w != "shop" && w != "store" && w != "group" && w != "team" && w != "department"
		}
	}
	return hasAny(n, "userid", "ownerid", "authorid", "customerid", "accountid", "memberid", "createdby")
}

// accountField: the number of somebody's account, as in from_account.
func accountField(name string) bool {
	n := plain(lastPart(name))
	for _, s := range []string{"account", "accountnumber", "accountno", "iban", "walletaddress"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// purseHolder: a record that holds the money or the points of one person: his
// account, his wallet, or the details kept beside the account.
func purseHolder(res string) bool {
	if userResource(res) || walletResource(res) {
		return true
	}
	ws := strings.Fields(res)
	if len(ws) != 2 || !userWords[ws[0]] {
		return false
	}
	switch ws[1] {
	case "detail", "profile", "info", "stat", "data", "datum":
		return true
	}
	return false
}

// userField: an owner field that names one person rather than a group.
func userField(name string) bool {
	return ownerField(name) && !hasAny(plain(name), "org", "company", "tenant", "team", "workspace", "group", "department", "shop", "store", "branch", "clinic", "household")
}

// idField: a field that picks one record.
func idField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "id", "pk", "uuid", "guid", "number", "num", "no", "ref", "reference", "slug", "username", "email", "login", "handle", "name", "filename", "sku", "code", "title", "file", "path":
		return true
	}
	return strings.HasSuffix(n, "id") && !hasAny(n, "valid", "paid", "void", "grid", "avoid", "android") || strings.HasSuffix(n, "uuid") || strings.HasSuffix(n, "number") || strings.HasSuffix(n, "ref") || strings.HasSuffix(n, "slug") || strings.HasSuffix(n, "ids")
}

// secretField: knowing the value is itself the permission.
func secretField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "code", "key", "pin", "otp", "hash", "nonce", "sid", "ticket", "jti", "state":
		return true
	}
	return hasAny(n, "token", "secret", "password", "passwd", "passphrase", "pwd", "apikey", "accesskey", "otp", "passcode", "signature", "sessionid", "sessionkey", "hashed", "resetcode", "verificationcode", "invitecode", "confirmationcode", "activationcode", "authcode", "magiclink", "credential", "digest", "hmac", "authorization", "bearer", "jwt", "cvv", "cvc", "securitycode") || strings.HasSuffix(n, "pin") && slices.Contains(words(lastPart(name)), "pin")
}

func passwordField(name string) bool {
	n := plain(lastPart(name))
	return hasAny(n, "password", "passwd", "passphrase") || n == "pwd" || n == "pass" || n == "senha"
}

func priceField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "price", "total", "cost", "subtotal", "discount", "unitamount", "grandtotal", "amount", "fee", "rate", "tax":
		return true
	}
	return hasAny(n, "price", "totalamount", "totalcents", "feecents", "ordertotal", "carttotal", "totalcost", "finalamount", "discountpercent", "discountamount", "amounttotal", "amountcents")
}

// rateField: what an amount is multiplied with.
func rateField(name string) bool {
	n := plain(lastPart(name))
	return n == "rate" || n == "multiplier" || hasAny(n, "exchangerate", "conversionrate", "fxrate", "currencyrate")
}

// countField: a number or mark that must not be used twice.
func countField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "balance", "stock", "credits", "credit", "inventory", "seats", "points", "used", "uses", "redeemed", "claimed", "remaining", "available", "quantity", "qty", "votes", "funds", "tickets", "spent", "coins", "tokensleft", "isused", "usedat", "redeemedat":
		return true
	}
	if strings.HasSuffix(n, "left") && len(n) > 4 { // uses_left, seatsLeft
		return true
	}
	return hasAny(n, "balance", "stock", "inventory", "usagecount", "usedcount", "timesused", "redemption", "remaining", "seatsleft", "availableseats", "usecount", "creditsleft", "maxuses")
}

// guardedField: a field the caller must not be able to set.
func guardedField(name string) bool {
	n := plain(lastPart(name))
	switch n {
	case "verified", "isverified", "approved", "isapproved", "emailverified", "balance", "credits", "credit", "wallet", "plan", "ispremium", "premium", "banned", "locked", "isactive", "confirmed", "ispaid", "paid", "points", "tier", "subscription", "owner", "ownerid":
		return true
	}
	return roleField(name) || hasAny(n, "balance", "isverified", "creditlimit", "ispremium")
}

var uncountable = set("news status address series data metadata media access process business progress analysis bus gas lens canvas")

// singular is good enough for table and class names.
func singular(s string) string {
	switch {
	case uncountable[s] || len(s) < 4 || strings.HasSuffix(s, "ss"):
		return s
	case strings.HasSuffix(s, "ies"):
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses"), strings.HasSuffix(s, "xes"), strings.HasSuffix(s, "ches"), strings.HasSuffix(s, "shes"):
		return s[:len(s)-2]
	case strings.HasSuffix(s, "people"):
		return s[:len(s)-6] + "person"
	case strings.HasSuffix(s, "s"):
		return s[:len(s)-1]
	}
	return s
}

var layerWords = set("repository repositories repo repos dao service services model models mapper entity entities store manager controller table collection schema handler provider client api gateway crud db impl interface facade query queries command finder dataaccess resource view viewset serializer resolver record records base my the abstract")

// resource turns OrdersController, order_items or IOrderRepository into the
// name of the thing it is about: "order", "order item".
func resource(name string) string {
	ws := words(lastPart(name))
	if len(ws) > 1 && (ws[0] == "i" || ws[0] == "t" || ws[0] == "tbl") {
		ws = ws[1:]
	}
	for len(ws) > 1 && layerWords[ws[len(ws)-1]] {
		ws = ws[:len(ws)-1]
	}
	for len(ws) > 1 && layerWords[ws[0]] {
		ws = ws[1:]
	}
	if len(ws) == 0 || len(ws) == 1 && layerWords[ws[0]] {
		return ""
	}
	ws[len(ws)-1] = singular(ws[len(ws)-1])
	return strings.Join(ws, " ")
}

var userWords = set("user account member customer profile person employee admin client student patient subscriber principal identity login")

func userResource(r string) bool {
	ws := strings.Fields(r)
	return len(ws) > 0 && (userWords[ws[len(ws)-1]] || ws[0] == "user" && len(ws) == 1 || r == "auth user" || r == "app user")
}

// otherPerson: the field of an account that names somebody else, such as the
// doctor of a patient. A patient found by it is a record of the doctor.
func otherPerson(field string) bool {
	return hasAny(plain(lastPart(field)), "doctor", "manager", "teacher", "coach", "trainer", "therapist", "agent", "advisor", "creator", "createdby", "addedby", "invitedby", "owner", "parent", "supervisor", "landlord", "seller", "vendor", "merchant", "instructor", "physician", "assigned", "team", "company", "organi", "workspace", "tenant")
}

// sessionResource: a table whose rows stand for a signed-in caller.
func sessionResource(r string) bool {
	return hasAny(r, "session", "token", "api key", "apikey", "access key", "refresh", "credential")
}

var privateWords = set("order invoice payment transaction account address card message conversation ticket document file note draft receipt prescription appointment booking reservation subscription notification cart wallet transfer statement salary payslip payroll patient record contract key secret token task todo lead customer employee upload backup report deal quote claim policy loan bill expense budget medical health diagnosis letter mail inbox chat memo contribution allocation benefit export attachment project workspace consent beneficiary withdrawal deposit basket purchase setting preference journal diary vault credential passphrase password")
var publicWords = set("product article post category tag page blog news comment review book movie film event faq country city language currency image video song album recipe course lesson menu plan template topic forum thread question answer location feature badge genre artist playlist quote slide banner brand collection store shop author profile feed announcement release version changelog public theme icon emoji asset media season episode game team player match venue region state")

func privateResource(r string) bool {
	for _, w := range strings.Fields(r) {
		if privateWords[w] {
			return true
		}
	}
	return false
}

func publicResource(r string) bool {
	ws := strings.Fields(r)
	return len(ws) > 0 && publicWords[ws[len(ws)-1]] && !privateResource(r)
}

// saleResource: a record of something being bought.
func saleResource(r string) bool {
	return hasAny(r, "order", "purchase", "payment", "booking", "reservation", "checkout", "sale", "transaction", "cart", "basket", "invoice", "subscription", "charge")
}

// an adds the article to a resource name.
func an(r string) string {
	if r == "" {
		return "a record"
	}
	if strings.IndexByte("aeio", r[0]) >= 0 {
		return "an " + r
	}
	return "a " + r
}

func plural(r string) string {
	switch {
	case r == "":
		return "records"
	case strings.HasSuffix(r, "y") && len(r) > 1 && strings.IndexByte("aeiou", r[len(r)-2]) < 0:
		return r[:len(r)-1] + "ies"
	case strings.HasSuffix(r, "s"), strings.HasSuffix(r, "x"), strings.HasSuffix(r, "ch"):
		return r + "es"
	}
	return r + "s"
}

// everydayRole is a role that every ordinary user has. Asking for it says that
// somebody signed in, not that he may do more than others.
func everydayRole(name string) bool {
	switch strings.TrimPrefix(plain(name), "role") {
	case "user", "users", "customer", "customers", "member", "members", "client", "clients", "buyer", "shopper", "patient", "student", "guest", "subscriber", "registered", "authenticated", "basic", "visitor", "reader", "player", "isauthenticatedfully", "isauthenticated":
		return true
	}
	return false
}

// everyday: one of the roles that open the door is one that everybody has.
func (v *val) everyday() bool {
	if v == nil {
		return false
	}
	if v.lit && v.text != "" {
		return everydayRole(v.text)
	}
	for _, x := range v.list {
		if x.everyday() {
			return true
		}
	}
	return false
}
