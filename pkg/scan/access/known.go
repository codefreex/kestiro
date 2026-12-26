// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"slices"
	"strings"
)

// Functions of libraries and well-known helper names that sign in, check,
// refuse, compare secrets or answer.

var verifiesToken = set("jwtverify verifytoken verifyjwt verifyaccesstoken verifyidtoken validatetoken decodetoken checktoken decodeaccesstoken decodejwt parseclaimsjws parsesignedclaims parseclaims parsewithclaims verifyauthtoken verifyfirebasetoken verifysessioncookie validateaccesstoken jwtdecrypt unsealdata unseal verifyidtokenasync introspecttoken getclaimsfromtoken validatejwt decodeauthtoken parsejwt verifyrequesttoken")

var comparesSecret = set("compare comparesync checkpassword passwordverify checkpasswordhash verifypassword validpassword validatepassword checkpw hashequals timingsafeequal comparedigest constanttimecompare isvalidpassword comparepassword comparepasswords comparehashandpassword checkpasswordasync verifyhashedpassword passwordmatches authenticate? validpassword? comparehash verifyhash checkhash passwordsignin passwordsigninasync checkpasswordsigninasync matchpassword bcryptcompare argon2verify safeequal securecompare secureequal fixedtimeequals macequal verifypasswordhash passwordverified correctpassword")

var checksSignature = set("constructevent constructeventasync validaterequest verifysignature validatesignature verifywebhook verifywebhooksignature verifyheader verifyhmac validatewebhook verifyshopifywebhook validatepayload checksignature isvalidsignature verifyrequestsignature validhmac validsignature validwebhook unwrapwebhook verifyrequest webhooksverify verifypaddle verifywebhookevent validatewebhooksignature validsignature? verifyandreceive verifykey")

var checksCSRF = set("wpverifynonce checkajaxreferer checkadminreferer verifycsrftoken validatecsrftoken checkcsrf checkcsrftoken validatecsrf verifycsrf csrfverify iscsrftokenvalid validaterequestasync verifyauthenticitytoken generatecsrf csrfcheck requirecsrf csrfvalidate validtoken? validauthenticitytoken?")

var sendsMail = set("sendmail sendemail mail wpmail sendtemplate sendmailasync sendemailasync sendmessage deliver delivernow deliverlater emailuser sendresetemail sendpasswordresetemail sendverificationemail sendasync")

var exits = set("exit die abort wpdie wpsendjson wpsendjsonerror wpsendjsonsuccess notfound redirect permanentredirect halt panic fatal logfatal forbidden unauthorized respondwitherrorandexit")

// known handles a call by the name of the function and the library it comes
// from. It returns false for names that say nothing.
func (e *ev) known(c *callSite) (*val, bool) {
	n := plain(c.name)
	line := c.line()
	here := e.at(line, c.name)
	r := c.recv
	lib := ""
	if r != nil {
		lib = r.lib
	} else if c.fnv != nil {
		lib = c.fnv.lib
	}
	rn := ""
	if c.recvx != nil {
		rn = plain(lastName(dotted(c.recvx)))
	}
	// A method on a query or on a record is about data, unless it is a check.
	data := r != nil && (r.op != nil || r.model != "" || r.col)
	a0, a1 := argAt(c.args, 0), argAt(c.args, 1)

	if v := e.askedPrefix(c, n); v != nil {
		return v, true
	}
	if v, ok := e.tokens(c, n, rn, lib, here); ok {
		return v, true
	}
	if v, ok := e.askElsewhere(c, n, rn, lib, here); ok {
		return v, true
	}
	if r != nil && r.lib == "auth" || lib == "auth" {
		return e.laravelAuth(c, n, here), true
	}
	switch n { // quantity.clamp(1, 100), Math.max(1, quantity)
	case "clamp", "clip", "coercein", "coerceatleast", "max", "abs", "absint", "fabs":
		if n == "abs" || n == "absint" || n == "fabs" { // balance >= abs(amount): the amount itself may still be below zero
			a := a0
			if a == nil {
				a = r
			}
			if q := a.request(); q != nil && q.key != "" && !q.whole {
				out := *q
				out.size, out.parts = true, nil
				return &out, true
			}
			break
		}
		if n != "max" || len(c.args) > 1 && slices.ContainsFunc(c.args, func(a *val) bool { return a != nil && a.lit }) {
			for _, a := range append([]*val{r}, c.args...) {
				if q := a.request(); q != nil && q.key != "" {
					e.facts = e.facts.and(facts{{k: fRange, key: q.key}})
				}
			}
		}
	}
	switch {
	case comparesSecret[n] && !data || comparesSecret[n] && len(c.args) > 0 && n != "compare",
		n == "matches" && hasAny(rn, "encoder", "password"), n == "verify" && hasAny(rn, "argon", "bcrypt", "password", "pwd", "hasher", "scrypt", "ctx"), n == "check" && hasAny(rn, "hash", "bcrypt"), n == "equal" && (rn == "hmac" || rn == "subtle"), n == "authenticate" && r != nil && r.op != nil:
		k := "password"
		fs := facts{}
		for _, a := range append([]*val{r}, c.args...) {
			if a.find(func(x *val) bool { return x.mac }) != nil {
				k = "signature"
			}
			if q := a.request(); q != nil && (hasAny(plain(q.key), "signature", "hmac", "digest") || q.src&srcHeader != 0 && hasAny(plain(q.key), "sig")) {
				k = "signature"
			}
			if q := a.request(); q != nil && hasAny(plain(q.key), "csrf", "xsrf") {
				k = "csrf"
			}
		}
		if n != "compare" && k == "password" {
			k = sessionSecret(append([]*val{r}, c.args...))
		}
		switch k {
		case "signature":
			fs = facts{{k: fSig, at: here}, {k: fProof, key: k}}
		case "csrf":
			fs = facts{{k: fCSRF, at: here}}
		case "code":
			fs = facts{{k: fProof, key: k, at: here}}
		default:
			fs = facts{{k: fProof, key: k, at: here}}
			for _, a := range c.args {
				if a != nil && a.env || k == "password" && sharedKey(a, c.args) { // a shared key from the settings
					fs = append(fs, fact{k: fSignIn, at: here}, fact{k: fRole, at: here}, fact{k: fSig, at: here})
					break
				}
			}
		}
		if e.file.lang == golang && n == "comparehashandpassword" {
			return &val{err: true, neg: fs}, true
		}
		for _, k := range c.callbacks() { // (err, same) => ...
			base := e.facts
			args := make([]*val, len(k.fn.params))
			if len(args) > 0 {
				args[len(args)-1] = &val{pos: fs}
				args[0] = either1([]*val{args[0], {err: true}})
			}
			e.run(k, nil, args, nil)
			e.dead, e.facts = false, base
		}
		return &val{pos: fs}, true
	case checksSignature[n], n == "verify" && hasAny(rn, "webhook", "signature", "hook"), n == "webhooks":
		e.facts = e.facts.and(facts{{k: fSig, at: here}})
		for _, a := range c.args {
			if w := wholeIn(a); w != nil {
				return &val{src: w.src, whole: true, pos: facts{{k: fSig, at: here}}}, true
			}
		}
		return &val{pos: facts{{k: fSig, at: here}}}, true
	case n == "verify" && (hasAny(rn, "crypto", "ed25519", "rsa", "signer", "nacl", "verifier", "sign", "openssl") || lib == "mod:crypto") || n == "opensslverify" || n == "verifydetached":
		return &val{pos: facts{{k: fSig, at: here}, {k: fProof, key: "signature"}}}, true
	case checksCSRF[n]:
		f := facts{{k: fCSRF, at: here}}
		if n == "checkajaxreferer" || n == "checkadminreferer" || strings.HasPrefix(n, "require") || n == "verifyauthenticitytoken" {
			e.facts = e.facts.and(f)
		}
		return &val{pos: f}, true
	case n == "createhmac" || n == "hashhmac" || n == "hmacsha256" || n == "computehash" && hasAny(rn, "hmac") || rn == "hmac" && n == "new" || n == "hexdigest" && rn == "hmac" || n == "computehmacsha256":
		return &val{mac: true, parts: append([]*val{}, c.args...)}, true
	case r != nil && r.mac:
		if n == "comparedigest" || n == "equal" {
			return &val{pos: facts{{k: fSig, at: here}}}, true
		}
		return r, true
	}
	if v, ok := e.framed(c, n, rn, here); ok {
		return v, true
	}
	if v, ok := e.random(c, n, rn, lib); ok {
		return v, true
	}
	if v, ok := e.accessCheck(c, n, rn, here); ok {
		return v, true
	}
	if v, ok := e.signsIn(c, n, rn, here); ok {
		return v, true
	}
	if v, ok := e.library(c); ok {
		return v, true
	}
	if data {
		return nil, false
	}
	switch {
	case n == "abortif" || n == "throwif" || n == "abortunless" || n == "throwunless":
		e.wonder(a0)
		pos, neg := a0.truthy()
		if strings.HasSuffix(n, "unless") {
			neg = pos
		}
		t := ""
		if a1 != nil && a1.lit {
			t = a1.text
		}
		e.refuses = append(e.refuses, refusal{status: refusalWord(t), facts: e.facts.and(neg), at: here})
		e.facts = e.facts.and(neg)
		e.settle(neg)
		return nil, true
	case n == "compact" && r == nil && e.file.lang == php:
		o := &object{}
		for _, a := range c.args {
			if a == nil || !a.lit {
				continue
			}
			if v, ok := c.s.lookup("$" + a.text); ok {
				o.set(a.text, v)
			} else if v, ok := c.s.lookup(a.text); ok {
				o.set(a.text, v)
			}
		}
		return &val{obj: o, line: line}, true
	case n == "throw" && r != nil && r.lib == "request" && e.file.lang == js: // ctx.throw(403) of Koa
		e.refuses = append(e.refuses, refusal{status: refusalWord(e.said(c)), facts: e.facts, at: here})
		e.dead = true
		return nil, true
	case n == "$assert":
		pos, _ := a0.truthy()
		e.facts = e.facts.and(pos)
		e.settle(pos)
		return nil, true
	case exits[n]:
		return e.exits(c, n, a0, a1, here)
	case n == "header" && e.file.lang == php:
		if a0 != nil && a0.lit {
			l := strings.ToLower(a0.text)
			if strings.HasPrefix(l, "location") {
				e.away++
				if s := refusalWord(l); s != "" {
					e.refuses = append(e.refuses, refusal{status: s, facts: e.facts, at: here})
				}
			}
			if q := a0.request(); q != nil && q.key == "host" {
				e.add(evHostLink, line, c.text(), q)
			}
		}
		return nil, true
	case n == "httpresponsecode" || n == "status" || n == "sendstatus" || n == "abortwithstatus" || n == "abortwithstatusjson" || n == "setstatus" || n == "writeheader" || n == "statuscode" || n == "senderror" || n == "error" && len(c.args) >= 2 || n == "newhttperror" || n == "httperror" || n == "render" || n == "json" && len(c.args) > 1 || n == "setstatuscode" || n == "challenge" || n == "response" || n == "makeresponse":
		t := ""
		for i, a := range c.args {
			if a != nil && a.lit {
				t += " " + a.text
			} else if i < len(c.argx) && c.argx[i] != nil {
				t += " " + dotted(c.argx[i])
			}
		}
		for _, k := range c.order {
			if k == "status" || k == "status_code" {
				if v := c.named[k]; v != nil && v.lit {
					t += " " + v.text
				}
			}
		}
		if s := refusalWord(t); s != "" && (n != "render" || s == "401" || hasAny(t, "403")) {
			e.refuses = append(e.refuses, refusal{status: s, facts: e.facts, at: here})
		}
		for _, a := range c.args {
			e.show(a, line)
		}
		for _, k := range c.order {
			e.show(c.named[k], line)
		}
		e.htmlOut(c, n, line)
		if (n == "status" || n == "setstatus") && r != nil {
			return r, true
		}
		return derive(c.args...), true
	case n == "next" && r == nil || n == "next" && (rn == "c" || rn == "ctx" || rn == "context") || n == "servehttp" || n == "dofilter" || n == "callnext" || n == "handle" && rn == "next" || n == "invoke" && hasAny(rn, "next") || n == "proceed" || n == "nextwith":
		if n == "next" && a0 != nil && a0.err || n == "next" && a0 != nil && (a0.lit && !a0.isnull && a0.text != "route" || a0.typ != "" && a0.src == 0 && hasAny(a0.typ, "Err", "Exception")) {
			e.dead = true // next(err) goes to the error page
			return nil, true
		}
		e.handOver()
		return nil, true
	case n == "send" || n == "sendfile" || n == "end" || n == "write" || n == "view" || n == "ok" || n == "jsonify" || n == "rendertemplate" || n == "rendertostring" || n == "jsonresponse" || n == "htmlresponse" || n == "printf" || n == "fprintf" || n == "encode" || n == "printr" || n == "vardump" || n == "rendertemplatestring" || n == "streamfile" || n == "download" || n == "respond" || n == "respondwith" || n == "reply" || n == "created" || n == "accepted" || n == "addattribute" && e.file.lang != js || n == "addobject" || n == "success" || n == "renderinline" || n == "indentedjson" || n == "html" || n == "purejson" || n == "xml" || n == "streamingresponse" || n == "fileresponse" || n == "text" && len(c.args) > 0 || n == "httpresponse" || n == "templateresponse" || n == "setheader" || n == "redirectto" || n == "inertia" || n == "responsejson" || n == "ajaxresponse" || n == "wpsendjsonsuccess" || n == "body" && len(c.args) > 0 || n == "headerjson" || n == "renderjson" || n == "writejson" || n == "json":
		if n == "json" && len(c.args) == 0 {
			break
		}
		if n == "encode" && len(c.args) == 0 {
			break
		}
		if n == "send" && e.route != nil && e.route.kind == "fastify" && !e.hot {
			e.dead = true // a hook that answers ends the request
			return nil, true
		}
		for _, a := range c.args {
			e.show(a, line)
			if a.request() != nil && a.request().key == "host" {
				e.add(evHostLink, line, c.text(), a.request())
			}
		}
		for _, k := range c.order {
			e.show(c.named[k], line)
		}
		e.htmlOut(c, n, line)
		return derive(c.args...), true
	case sendsMail[n] || n == "send" && hasAny(rn, "mail", "resend", "sendgrid", "postmark"):
		var vs []*val
		vs = append(vs, c.args...)
		for _, k := range c.order {
			vs = append(vs, c.named[k])
		}
		e.add(evMail, line, c.text(), derive(vs...))
		return nil, true
	}
	return nil, false
}

// framed handles calls that mean something only in a check of a framework.
func (e *ev) framed(c *callSite, n, rn string, here place) (*val, bool) {
	switch {
	case n == "asview" && c.recv != nil && c.recv.cls != nil:
		return &val{cls: c.recv.cls, line: c.recv.line}, true
	case rn == "reflector" && (n == "get" || strings.HasPrefix(n, "getall")):
		// A NestJS guard asks for the annotations of the route.
		e.meta = true
		key := ""
		if a := argAt(c.args, 0); a != nil && a.lit {
			key = a.text
		} else if len(c.argx) > 0 {
			key = lastName(dotted(c.argx[0]))
		}
		if e.route == nil {
			return nil, true
		}
		d := e.route.metaOf(key)
		if d == nil {
			return &val{lit: true, isnull: true, truth: -1, text: "null"}, true
		}
		if len(d.args) == 0 {
			return &val{lit: true, truth: 1, text: "true"}, true
		}
		v := &val{}
		for _, a := range d.args {
			if a.op == xArr {
				v.list = append(v.list, e.evals(a.args, c.s)...)
				continue
			}
			t := e.eval(a, c.s)
			if t == nil || !t.lit {
				t = text(lastName(dotted(a)))
			}
			v.list = append(v.list, t)
		}
		if len(v.list) == 1 && isTrue(v.list[0]) {
			return v.list[0], true
		}
		return v, true
	case (n == "canactivate" || n == "handle") && c.recvx != nil && (c.recvx.name == "super" || c.recvx.name == "parent"):
		if c.s != nil && c.s.fn != nil && c.s.fn.cls != nil && hasAny(strings.Join(e.p.bases(c.s.fn.cls), " "), "AuthGuard", "Authenticate") {
			f := facts{{k: fSignIn, at: here}}
			e.facts = e.facts.and(f)
			if n == "handle" {
				e.handOver()
			}
			return &val{pos: f}, true
		}
	case e.file.lang == rb && e.route != nil && !e.hot && c.recv == nil && (n == "redirectto" || n == "render" || n == "head" || n == "redirectback" || n == "requesthttpbasicauthentication"):
		// An answer in a before_action ends the request.
		e.refuses = append(e.refuses, refusal{status: "401", facts: e.facts, at: here})
		e.dead = true
		return nil, true
	case e.file.lang == rb && (n == "authenticateorrequestwithhttpbasic" || n == "authenticatewithhttpbasic" || n == "authenticateorrequestwithhttptoken" || n == "authenticatewithhttptoken"):
		f := facts{{k: fSignIn, at: here}}
		for _, k := range c.callbacks() {
			base := e.facts
			e.run(k, nil, []*val{{src: srcHeader, key: "authorization", line: c.line()}, {src: srcHeader, key: "authorization", line: c.line()}}, nil)
			e.dead, e.facts = false, base
		}
		e.facts = e.facts.and(f)
		return &val{id: idTrusted, pos: f, from: here}, true
	case e.file.lang == rb && strings.HasPrefix(c.name, "authenticate_") && strings.HasSuffix(c.name, "!"):
		f := facts{{k: fSignIn, at: here}}
		if strings.Contains(c.name, "admin") {
			f = append(f, fact{k: fRole, at: here})
		}
		e.facts = e.facts.and(f)
		return nil, true
	case e.file.lang == golang && strings.HasPrefix(n, "abort") && c.recv != nil && c.recv.lib == "request":
		t := ""
		for i, a := range c.args {
			if a != nil && a.lit {
				t += " " + a.text
			} else if i < len(c.argx) {
				t += " " + dotted(c.argx[i])
			}
		}
		if s := refusalWord(t); s != "" || len(c.args) == 0 {
			if s == "" {
				s = "403"
			}
			e.refuses = append(e.refuses, refusal{status: s, facts: e.facts, at: here})
		}
		e.dead = true
		return nil, true
	}
	return nil, false
}

// htmlOut notes text that is sent as a page without a template.
func (e *ev) htmlOut(c *callSite, n string, line int32) {
	for _, a := range c.args {
		if a.isAI() && (n == "nextresponse" || n == "response" || n == "send" || n == "html" || n == "htmlresponse" || n == "rendertemplatestring" || n == "write" || n == "end") && a.lit && strings.Contains(a.text, "<") {
			e.sink("html", a, line, c.name)
		}
	}
}

func (e *ev) handOver() {
	e.hand = append(e.hand, e.facts)
	e.handed++
}

// said is what the arguments of a call say, as far as they are constant.
func (e *ev) said(c *callSite) string {
	t := ""
	for i, a := range c.args {
		if a != nil && a.lit {
			t += " " + a.text
		} else if i < len(c.argx) && c.argx[i] != nil {
			t += " " + dotted(c.argx[i])
			if x := c.argx[i]; x.op == xCall { // redirect(url_for("login"))
				for _, y := range x.args {
					if y != nil && y.op == xStr && len(y.name) < 80 {
						t += " " + y.name
					}
				}
			}
		}
		e.show(a, c.line())
	}
	return t
}

func (e *ev) exits(c *callSite, n string, a0, a1 *val, here place) (*val, bool) {
	r := c.recv
	t := e.said(c)
	if n == "forbidden" || n == "unauthorized" || n == "forbid" {
		t += " " + n
	}
	if s := refusalWord(t); s != "" {
		e.refuses = append(e.refuses, refusal{status: s, facts: e.facts, at: here})
	}
	switch n {
	case "redirect", "permanentredirect", "notfound", "forbidden", "unauthorized":
		// They end the request only as Next.js functions; elsewhere they
		// make an answer that is returned.
		if c.fnv != nil && strings.HasPrefix(c.fnv.lib, "mod:next/navigation") {
			e.dead = true
		}
		return nil, true
	case "exit":
		if r != nil && r.lib != "env" && !strings.HasPrefix(r.lib, "name:") && !strings.HasPrefix(r.lib, "mod:") {
			return nil, true
		}
	case "abort":
		if r != nil && !strings.HasPrefix(r.lib, "mod:") { // c.Abort() goes on to the end of the function
			return nil, true
		}
	case "halt", "panic", "fatal":
	}
	e.dead = true
	return nil, true
}

// tokens handles signed tokens: checked, or only decoded.
func (e *ev) tokens(c *callSite, n, rn, lib string, here place) (*val, bool) {
	jwt := hasAny(rn, "jwt", "jose", "jsonwebtoken", "jws") || strings.HasPrefix(lib, "mod:jsonwebtoken") || strings.HasPrefix(lib, "mod:jose") || strings.HasPrefix(lib, "mod:jwt") || strings.HasPrefix(lib, "mod:github.com/golang-jwt") || strings.HasPrefix(lib, "mod:github.com/dgrijalva")
	arg := argAt(c.args, 0)
	src := ""
	if q := arg.request(); q != nil {
		src = q.said()
	}
	claimed := func(how string) *val {
		if src != "" && e.checked[src] { // jws.verify(token, key) && jws.decode(token)
			return &val{id: idTrusted, from: here}
		}
		h := here
		h.name = how
		return &val{id: idClaimed, from: h, parts: nil, key: src}
	}
	trusted := func() *val {
		return &val{id: idTrusted, from: here}
	}
	good := false
	switch {
	case n == "jwtdecode" || n == "decodeunverified" || n == "parseunverified" || n == "readjwttoken" || n == "readtoken" || n == "unverifiedclaims" || n == "getunverifiedclaims" || n == "decodejwtpayload" || jwt && (n == "peek" || n == "unverifiedheader"):
		if n == "parseunverified" && len(c.argx) > 1 {
			e.assign(c.argx[1], claimed("a token read without checking its signature"), c.s, false)
			if c.argx[1].op == xIdent {
				e.assign(c.argx[1], claimed("a token read without checking its signature"), c.s, false)
			}
		}
		return claimed("a token read without checking its signature"), true
	case jwt && (n == "decode" || n == "jwtdecode") || n == "decode" && c.recv == nil && strings.Contains(lib, "jwt"):
		switch e.file.lang {
		case js:
			if strings.Contains(lib, "next-auth") {
				return trusted(), true
			}
			return claimed("a token read without checking its signature"), true
		case rb:
			if a := argAt(c.args, 2); a != nil && a.lit && a.truth < 0 {
				return claimed("a token read without checking its signature"), true
			}
		}
		if unchecked(c) {
			return claimed("a token read without checking its signature"), true
		}
		good = true
	case jwt && (n == "verify" || n == "parse" || n == "parsewithclaims" || n == "decryptjwt" || n == "jwtverify" || n == "verifyasync"):
		if unchecked(c) {
			return claimed("a token accepted without a signature"), true
		}
		good = true
	case verifiesToken[n] && (c.recv == nil || c.recv.op == nil && c.recv.model == ""):
		good = true
	case n == "unsign" || n == "loads" && hasAny(rn, "serializer", "signer") || n == "getsignedcookie":
		good = true
	}
	if !good {
		return nil, false
	}
	if src != "" {
		if e.checked == nil {
			e.checked = map[string]bool{}
		}
		e.checked[src] = true
	}
	v := trusted()
	if cbs := c.callbacks(); len(cbs) > 0 && len(cbs[len(cbs)-1].fn.params) > 0 && e.file.lang == js {
		k := cbs[len(cbs)-1]
		if len(k.fn.params) >= 2 {
			// (err, user) => ...
			base := e.facts
			e.run(k, nil, []*val{{err: true, neg: facts{{k: fSignIn, at: here}}}, v}, nil)
			e.dead, e.facts = false, base
			return v, true
		}
	}
	switch n {
	case "parsewithclaims", "parse":
		if e.file.lang == golang {
			if len(c.argx) > 1 && c.argx[1] != nil {
				t := c.argx[1]
				if t.op == xUn {
					t = t.x
				}
				if t != nil && t.op == xIdent && n == "parsewithclaims" {
					e.assign(t, v, c.s, false)
				}
			}
			v.pos = facts{{k: fSignIn, at: here}}
			return v, true
		}
	}
	// It throws, or gives nothing back, when the token is not genuine.
	if e.file.lang != golang && n != "checktoken" {
		e.facts = e.facts.and(facts{{k: fSignIn, at: here}})
	}
	return v, true
}

// unchecked finds options that switch the signature check off.
func unchecked(c *callSite) bool {
	off := func(v *val) bool { return v != nil && v.lit && v.truth < 0 && !v.isnull }
	if off(c.named["verify"]) || off(c.named["verify_signature"]) {
		return true
	}
	// Libraries refuse a token without a signature when a key is passed, even
	// with "none" in the list.
	key := argAt(c.args, 1)
	if key == nil {
		key = c.named["key"]
	}
	keyless := key != nil && key.lit && (key.isnull || key.text == "") || len(c.args) < 2 && !slices.Contains(c.order, "key")
	vs := append([]*val{}, c.args...)
	for _, k := range c.order {
		vs = append(vs, c.named[k])
		if k == "algorithms" || k == "algorithm" {
			if keyless && noneAlg(c.named[k]) {
				return true
			}
		}
	}
	for _, v := range vs {
		if v == nil || v.obj == nil {
			continue
		}
		if off(v.obj.get("verify_signature")) || off(v.obj.get("verify")) || keyless && noneAlg(v.obj.get("algorithms")) {
			return true
		}
	}
	return false
}

func noneAlg(v *val) bool {
	if v == nil {
		return false
	}
	if v.lit && strings.EqualFold(v.text, "none") {
		return true
	}
	for _, x := range v.list {
		if x != nil && x.lit && strings.EqualFold(x.text, "none") {
			return true
		}
	}
	return false
}

// laravelAuth handles Auth::user(), auth()->id(), Auth::attempt(...).
func (e *ev) laravelAuth(c *callSite, n string, here place) *val {
	switch n {
	case "user", "authenticate", "getuser":
		return &val{id: idTrusted, from: here}
	case "id":
		return &val{id: idTrusted, field: "id", from: here}
	case "check", "hasuser", "viaremember":
		return &val{pos: facts{{k: fSignIn, at: here}}}
	case "guest":
		return &val{neg: facts{{k: fSignIn, at: here}}, pos: facts{{k: fAnon}}}
	case "attempt", "once", "validate", "attemptwhen":
		e.begin(&val{id: idTrusted}, here, false)
		return &val{pos: facts{{k: fProof, key: "password", at: here}, {k: fSignIn, at: here}}}
	case "login", "loginusingid", "setuser":
		if a := argAt(c.args, 0); a != nil {
			e.begin(a, here, false)
		}
		return nil
	case "logout":
		return nil
	}
	return &val{lib: "auth"}
}

// signsIn handles functions that start a session or find the caller.
func (e *ev) signsIn(c *callSite, n, rn string, here place) (*val, bool) {
	r := c.recv
	a0 := argAt(c.args, 0)
	if r != nil && (r.op != nil || r.model != "") && n != "authenticate" {
		return nil, false
	}
	switch {
	case n == "auth" && e.file.lang == php:
		return &val{lib: "auth"}, true
	case n == "isuserloggedin" || n == "isauthenticated" || n == "isloggedin" || n == "loggedin" || n == "issignedin" || n == "checklogin" || n == "isauth" || n == "loggedin?" || n == "usersignedin":
		return &val{pos: facts{{k: fSignIn, at: here}}}, true
	case n == "isanonymous" || n == "isguest":
		return &val{neg: facts{{k: fSignIn, at: here}}}, true
	case n == "authenticate" && e.file.lang == py && (len(c.order) > 0 || len(c.args) > 1), n == "authenticate" && (len(c.args) == 2 || hasAny(rn, "authenticationmanager", "warden")), n == "wpauthenticate", n == "wpsignon", n == "signinwithpassword", n == "signinwithemailandpassword":
		return &val{id: idTrusted, from: here, pos: facts{{k: fProof, key: "password", at: here}}}, true
	case n == "loginuser" || n == "login" && len(c.args) > 0 && (r == nil || strings.HasPrefix(r.lib, "mod:") || strings.HasPrefix(r.lib, "name:") || r.lib == "request") || n == "signin" && len(c.args) > 0 || n == "signinasync" || n == "wpsetauthcookie" || n == "rememberme" || n == "setauthcookie" || n == "createsession" || n == "createusersession" || n == "startsession" || n == "autologin":
		v := a0
		if len(c.args) > 1 && n == "login" {
			v = c.args[1]
			if v == nil || v.id == 0 && v.op == nil && a0 != nil && a0.lib != "request" {
				v = a0
			}
		}
		e.begin(v, here, false)
		return nil, true
	case (n == "sign" || n == "encode" || n == "signjwt" || n == "generatetoken" || n == "createtoken" || n == "createaccesstoken" || n == "signtoken" || n == "generatejwt" || n == "newwithclaims" || n == "issuetoken" || n == "generateaccesstoken" || n == "signasync" || n == "buildtoken" || n == "generateauthtoken" || n == "createjwt" || n == "createrefreshtoken") && (hasAny(rn, "jwt", "jose", "token", "auth", "jsonwebtoken") || n != "sign" && n != "encode" && n != "signasync"):
		v := a0
		if v == nil {
			for _, k := range c.order {
				v = derive(v, c.named[k])
			}
		}
		if n == "newwithclaims" {
			v = argAt(c.args, 1)
		}
		e.begin(v, here, true)
		return &val{lib: "token"}, true
	case identityGetter(n):
		if n == "auth" && c.fnv != nil && c.fnv.lib != "" && !strings.HasPrefix(c.fnv.lib, "mod:") && !strings.HasPrefix(c.fnv.lib, "name:") {
			return nil, false
		}
		if r != nil && (r.src != 0 || r.lib == "db" && !hasAny(rn, "auth")) {
			return nil, false
		}
		v := &val{id: idTrusted, from: here}
		if strings.HasSuffix(n, "id") {
			v.field = "id"
		}
		if strings.HasPrefix(n, "require") || strings.HasPrefix(n, "ensure") || strings.HasPrefix(n, "must") || strings.HasPrefix(n, "assert") {
			e.facts = e.facts.and(facts{{k: fSignIn, at: here}})
		}
		return v, true
	}
	return nil, false
}

var roleCalls = set("isadmin hasrole hasanyrole hasauthority hasanyauthority hasperm haspermission haspermissions haspermissionto isinrole currentusercan usercan hasroles isstaff issuperuser checkrole isadmin? admin? isadministrator userisadmin hasscope hasallroles isallowed isgranted ismoderator checkpermission checkpermissions hasaccess isowneroradmin canaccess staff? superuser? moderator? hasrole? haspermission? is_admin")

// accessCheck handles functions that ask whether the caller may do
// something: can(), authorize(), isAdmin(), hasRole().
func (e *ev) accessCheck(c *callSite, n, rn string, here place) (*val, bool) {
	r := c.recv
	var recs []*val
	who, byRole := false, false
	for _, a := range append(append([]*val{}, c.args...), r) {
		if a == nil {
			continue
		}
		if a.caller() != nil {
			who = true
		}
		if q := a.record(); q != nil && (q.op.identity() == idNone || q.op.identity() == idTrusted && a.caller() == nil) {
			recs = append(recs, q)
			byRole = byRole || roleField(q.field) // can(membership.role, "orders.write")
		}
	}
	for _, k := range c.order {
		if a := c.named[k]; a != nil {
			if a.caller() != nil {
				who = true
			}
			if q := a.record(); q != nil {
				recs = append(recs, q)
			}
		}
	}
	own := func() facts {
		f := facts{{k: fSignIn, at: here}}
		for _, q := range recs {
			f = append(f, fact{k: fOwn, op: q.op, at: here})
			for _, x := range q.op.conds {
				if p := x.v.record(); p != nil {
					f = append(f, fact{k: fOwn, op: p.op, at: here})
				}
			}
		}
		if byRole {
			f = append(f, fact{k: fHere, op: recs[0].op, at: here})
		}
		if len(recs) == 0 {
			f = append(f, fact{k: fRole, at: here})
			for _, a := range c.args { // checkAccess(user, req.params.id)
				if q := a.request(); q != nil && q.key != "" && a.op == nil {
					f = append(f, fact{k: fSelf, key: q.key, at: here})
				}
			}
		}
		return append(f, fact{k: fAuthz, at: here})
	}
	throws := strings.HasPrefix(n, "authorize") || strings.HasPrefix(n, "denyaccess") || strings.HasPrefix(n, "enforce") || strings.HasPrefix(n, "checkobjectpermission") || strings.HasPrefix(n, "assertcan") || strings.HasPrefix(n, "throwunless") || strings.HasPrefix(n, "gate") && n != "gate" ||
		hasPrefixes(n, "require", "ensure", "assert", "verify", "check", "validate", "must", "guard") && hasAny(n, "role", "permission", "admin", "access", "owner", "ownership", "authoriz", "privilege", "ability", "scope", "member", "belongs")
	switch {
	case n == "authorizerequests" || n == "authorizeresource" || n == "authorizeauto":
		return nil, false
	case n == "gate" && len(c.args) == 0:
		return nil, false
	case throws && !(r != nil && r.src != 0) && len(c.name) > 0:
		if len(c.args) == 0 && len(c.order) == 0 && r == nil && e.file.lang != rb && e.file.lang != py && e.file.lang != php && e.file.lang != js {
			break
		}
		if c.callbacks() != nil && len(c.args) == 1 {
			return nil, false // a wrapper around a handler
		}
		f := own()
		if a := argAt(c.args, 0); len(recs) == 0 && a.everyday() { // denyAccessUnlessGranted('ROLE_USER')
			f = facts{{k: fSignIn, at: here}}
		} else if hasAny(n, "role", "admin", "permission", "privilege", "staff") && len(recs) == 0 {
			f = facts{{k: fSignIn, at: here}, {k: fRole, at: here}}
		}
		e.facts = e.facts.and(f)
		e.settle(f)
		return &val{pos: f, neg: nil}, true
	case roleCalls[n]:
		if len(recs) > 0 && n != "isadmin" && n != "hasrole" && n != "isstaff" {
			return &val{pos: own()}, true
		}
		if r.claimed() != nil || argAt(c.args, 0).claimed() != nil {
			e.claim(derive(append([]*val{r}, c.args...)...).claimed(), c.line())
			return nil, true
		}
		for _, a := range c.args {
			if a.everyday() { // hasRole("customer")
				return &val{pos: facts{{k: fSignIn, at: here}}}, true
			}
		}
		return &val{pos: facts{{k: fSignIn, at: here}, {k: fRole, at: here}}}, true
	case n == "can" || n == "can?" || n == "cannot" || n == "cannot?" || n == "allows" || n == "denies" || n == "inspect" || n == "cant" || n == "allowed" || n == "allowedto" || n == "allowedto?" || n == "caneditpost" || n == "any" && rn == "gate":
		if r != nil && r.op != nil && r.op.identity() == idNone {
			break
		}
		f := own()
		if strings.HasPrefix(n, "cannot") || n == "denies" || n == "cant" {
			return &val{neg: f}, true
		}
		return &val{pos: f}, true
	case who && len(recs) > 0 && hasPrefixes(n, "can", "is", "may", "has", "owns", "belongs", "check", "allowed", "policy", "permits"):
		if hasPrefixes(n, "cannot", "isnot", "cant") {
			return &val{neg: own()}, true
		}
		return &val{pos: own()}, true
	case r != nil && r.op != nil && r.field == "" && len(c.args) > 0 && (strings.HasSuffix(n, "ablebyuser") || strings.HasSuffix(n, "ableby") || strings.HasSuffix(n, "ablefor") || strings.HasSuffix(n, "ableto") || strings.HasSuffix(n, "ablebyuser?") || strings.HasSuffix(n, "ownedby")) && (who || hasAny(lastWord(c.argx[0]), "user", "account", "member", "actor", "viewer")):
		return &val{pos: own()}, true
	case hasPrefixes(n, "canedit", "canwrite", "canread", "canview", "candelete", "canupdate", "canmanage", "canmodify", "isowner", "isauthor", "ownedby", "owns", "belongsto") && (who || len(recs) > 0) && len(c.args) > 0:
		return &val{pos: own()}, true
	}
	return nil, false
}

func hasPrefixes(s string, ps ...string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// random tells values that can be guessed from those that cannot.
func (e *ev) random(c *callSite, n, rn, lib string) (*val, bool) {
	weak := false
	switch n {
	case "random", "rand", "mtrand", "uniqid", "microtime", "lcgvalue", "randint", "randrange", "choice", "choices", "sample", "intn", "int31n", "getrandbits", "nextint", "srand", "int63", "int31", "randn", "strshuffle", "nextlong":
		weak = true
		if hasAny(rn, "secret", "crypto", "securerandom", "secure", "systemrandom", "rng") || lib == "mod:crypto/rand" || lib == "mod:secrets" {
			weak = false
			return &val{}, true
		}
		if n == "nextint" && !hasAny(rn, "random", "rnd", "rand") {
			return nil, false
		}
		if (n == "sample" || n == "choice" || n == "choices" || n == "random") && rn != "random" && rn != "math" && c.recv != nil {
			return nil, false
		}
	case "time", "now", "gettime", "currenttimemillis", "timestamp", "strtotime", "unix", "unixnano":
		return &val{lib: "clock"}, true
	case "md5", "sha1", "sha256", "crc32", "hash", "base64encode", "hexdigest", "digest", "b64encode", "createhash", "bin2hex", "btoa", "hashpassword", "generatepasswordhash", "passwordhash", "hashsync", "makepassword", "update":
		if n == "update" && !(c.recv != nil && c.recv.lib == "hash") {
			return nil, false
		}
		if (n == "hash" || n == "digest") && c.recv != nil && (c.recv.op != nil || c.recv.model != "") {
			return nil, false
		}
		if n == "createhash" {
			return &val{lib: "hash"}, true
		}
		if a := argAt(c.args, 0); a != nil && !(n == "digest" || n == "hexdigest") {
			if a.lib == "clock" {
				return &val{weak: true}, true
			}
			w := *derive1(a)
			if c.recv != nil && c.recv.lib == "hash" {
				w.lib = "hash"
			}
			w.whole = false
			w.digest = !hasAny(n, "password", "hashsync") && !hasAny(rn, "bcrypt", "argon", "scrypt", "pwd", "password")
			return &w, true
		}
		if c.recv != nil && c.recv.lib == "hash" {
			return c.recv, true
		}
		return nil, false
	case "base64decode", "b64decode", "atob", "urlsafeb64decode", "unserialize", "frombase64string", "unpickle", "strictdecode64", "decode64", "urlsafedecode64", "decodestring", "standardb64decode":
		return e.decoded(argAt(c.args, 0), c.line())
	case "token", "tokenhex", "tokenurlsafe", "randombytes", "randomuuid", "uuid4", "uuidv4", "v4", "newguid", "uuid", "opensslrandompseudobytes", "securerandom", "randomint", "nanoid", "hex", "urlsafebase64", "generaterandomstring", "getrandomstring", "wpgeneratepassword", "getrandomvalues", "randombytesasync", "cuid", "newrandom", "newstring", "ulid":
		if (n == "hex" || n == "token" || n == "uuid" || n == "v4") && len(c.args) > 0 && c.args[0].request() != nil {
			return nil, false
		}
		if n == "token" && c.recv != nil && c.recv.src != 0 {
			return nil, false
		}
		return &val{lib: "random"}, true
	}
	if weak {
		return &val{weak: true, line: c.line()}, true
	}
	return nil, false
}

func derive1(a *val) *val {
	if v := derive(a); v != nil {
		return v
	}
	return &val{lit: a.lit, text: a.text}
}

// setting reads answer headers written in code.
func (e *ev) setting(h string, at place) {}

// decoded is a cookie or header that was only encoded: whatever is in it,
// the caller wrote it.
func (e *ev) decoded(a *val, line int32) (*val, bool) {
	if a == nil {
		return nil, false
	}
	if a.id == idClaimed {
		return a, true
	}
	if e.facts.has(fSig) { // its signature was compared just before
		return &val{id: idTrusted, from: e.at(line, "")}, true
	}
	q := a.request()
	if q == nil || q.key == "" || q.src&(srcCookie|srcHeader) == 0 || hasAny(plain(q.key), "authorization", "signature", "csrf", "payload") && q.src&srcCookie == 0 {
		return nil, false
	}
	kind := "header "
	if q.src&srcCookie != 0 {
		kind = "cookie "
	}
	return &val{src: q.src, key: q.key, id: idClaimed, from: e.at(line, kind+q.key), line: line}, true
}
