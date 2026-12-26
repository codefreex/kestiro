// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

// A service often does not check a token itself: it sends it to the service
// that issued it, and the answer says whether it is genuine and whose it is.

var askVerbs = set("get post request fetch send head exchange fetchasync getasync postasync")

// throwing clients fail when the answer is not 2xx.
var throwingClients = []string{"axios", "got", "ky", "superagent", "ofetch", "request-promise", "needle"}

// askElsewhere reads a request to another service that carries the token of
// the caller.
func (e *ev) askElsewhere(c *callSite, n, rn, lib string, here place) (*val, bool) {
	if r := c.recv; r != nil && r.lib == "answer" {
		return e.answered(r, n)
	}
	client := strings.TrimPrefix(lib, "mod:")
	if i := strings.IndexAny(client, "#/"); i > 0 {
		client = client[:i]
	}
	throws := false
	switch e.file.lang {
	case js:
		direct := c.recvx == nil && (n == "fetch" || c.name == "$fetch" || n == "ofetch" || strings.HasPrefix(lib, "mod:") && hasAny(client, "axios", "got", "ky", "fetch", "request", "needle"))
		if !direct && !(askVerbs[n] && (hasAny(rn, "axios", "undici", "superagent") || rn == "got" || rn == "ky" || strings.HasPrefix(lib, "mod:") && hasAny(client, "axios", "got", "undici", "superagent", "needle"))) {
			return nil, false
		}
		for _, w := range throwingClients {
			throws = throws || client == w || rn == w
		}
		throws = throws || c.name == "$fetch"
	case py:
		if !askVerbs[n] || !(rn == "requests" || rn == "httpx" || hasAny(client, "requests", "httpx", "aiohttp", "urllib3") || c.recv != nil && hasAny(plain(c.recv.typ), "asyncclient", "clientsession") || c.recv != nil && c.recv.typ == "Client") {
			return nil, false
		}
	case php:
		x := ""
		if c.recvx != nil {
			x = dotted(c.recvx)
		}
		if !askVerbs[n] || !(rn == "http" || strings.HasPrefix(x, "Http") || rn == "guzzle" || c.recv != nil && c.recv.typ == "Client") {
			return nil, false
		}
	case rb:
		if !askVerbs[n] || !hasAny(rn, "httparty", "faraday", "restclient", "nethttp") && !(rn == "http" && c.recv != nil) {
			return nil, false
		}
		throws = strings.Contains(rn, "restclient")
	default:
		return nil, false
	}
	token := func(x *val) bool {
		return x.src&(srcHeader|srcCookie) != 0 && !x.whole && hasAny(plain(x.key), "authorization", "token", "jwt", "session", "cookie", "bearer", "auth", "sid")
	}
	var tok *val
	all := append([]*val{c.recv}, c.args...)
	for _, k := range c.order {
		all = append(all, c.named[k])
	}
	for _, a := range all {
		if tok = a.leaf(token); tok != nil {
			break
		}
	}
	if tok == nil || !e.asksWho(c) {
		return nil, false
	}
	here.name = "the answer of the sign-in service"
	v := &val{lib: "answer", key: tok.said(), from: here, line: c.line()}
	if throws {
		e.vouched(v)
		e.facts = e.facts.and(facts{{k: fSignIn, at: here}})
	}
	return v, true
}

// asksWho: the address or the function around it says that the request is
// about who the caller is, and not about his orders.
func (e *ev) asksWho(c *callSite) bool {
	about := func(s string) bool {
		n := plain(s)
		return hasAny(n, "auth", "identity", "verify", "introspect", "session", "tokeninfo", "checktoken", "validate", "whoami", "userinfo", "currentuser", "login", "signin", "sso", "account", "profile") || strings.HasSuffix(n, "me") && (strings.HasSuffix(s, "/me") || strings.HasSuffix(s, "/Me"))
	}
	hit := false
	for i, a := range c.argx {
		if i > 1 || a == nil || a.op == xNamed || a.op == xObj {
			break
		}
		walk(a, func(x *expr) bool {
			hit = hit || x.name != "" && about(x.name) || x.op == xStr && about(x.name)
			return !hit
		})
	}
	for i, a := range c.args {
		hit = hit || i < 2 && a != nil && a.lit && about(a.text)
	}
	return hit
}

// vouched: from now on the token counts as checked.
func (e *ev) vouched(v *val) {
	if e.checked == nil {
		e.checked = map[string]bool{}
	}
	e.checked[v.key] = true
}

// answered reads the methods of the answer.
func (e *ev) answered(r *val, n string) (*val, bool) {
	good := facts{{k: fSignIn, at: r.from}}
	switch n {
	case "json", "text", "body", "getbody", "getcontents", "parsedresponse", "object", "collect":
		return &val{id: idTrusted, from: r.from}, true
	case "raiseforstatus", "throw", "ensuresuccessstatuscode":
		e.vouched(r)
		e.facts = e.facts.and(good)
		return r, true
	case "ok", "successful", "issuccess", "success":
		e.vouched(r)
		return &val{pos: good}, true
	case "failed", "clienterror", "unauthorized":
		e.vouched(r)
		return &val{neg: good}, true
	case "status", "getstatuscode", "code":
		return &val{lib: "answerstatus", key: r.key, from: r.from}, true
	}
	return nil, false
}

// answerPart reads a field of the answer.
func (e *ev) answerPart(v *val, name string) *val {
	switch n := plain(name); n {
	case "ok", "issuccess", "success", "issuccessful", "successful":
		e.vouched(v)
		return &val{pos: facts{{k: fSignIn, at: v.from}}}
	case "status", "statuscode", "code":
		return &val{lib: "answerstatus", key: v.key, from: v.from}
	case "data", "body", "content", "text", "json", "parsedresponse":
		return &val{id: idTrusted, from: v.from}
	}
	return nil
}

// inside: the address of the connection is compared with one of this computer
// or of an inner network. Unlike a header, nobody outside can write it.
func (e *ev) inside(a, b *val, line int32) (facts, bool) {
	if a == nil || a.lib != "about" {
		a, b = b, a
	}
	if a == nil || a.lib != "about" || a.field != "ip" && a.field != "remoteaddr" || !ownAddress(b) {
		return nil, false
	}
	return facts{{k: fAuthz, at: e.at(line, "the address of the connection")}}, true
}

// statusOf: the status of such an answer is compared with one that means yes.
func (e *ev) statusOf(a, b *val) (facts, bool) {
	if a == nil || a.lib != "answerstatus" {
		a, b = b, a
	}
	if a == nil || a.lib != "answerstatus" {
		return nil, false
	}
	if b != nil && (b.lit && strings.HasPrefix(b.text, "2") && len(b.text) == 3 || !b.lit && (strings.HasSuffix(b.lib, "OK") || strings.HasSuffix(b.field, "OK") || strings.HasSuffix(strings.ToLower(b.lib), ".ok"))) {
		e.vouched(a)
		return facts{{k: fSignIn, at: a.from}}, true
	}
	return nil, true
}
