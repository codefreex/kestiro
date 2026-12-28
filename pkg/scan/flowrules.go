// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package scan

import (
	"path"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/flow"
)

// Code in the languages the data-flow engine reads (package flow; see
// flow.Languages) is also followed: request data through variables,
// branches, collections and calls into other files. Where it followed a whole function, its answer
// replaces the line patterns for the same kind of weakness; everywhere else
// the patterns still apply.

var (
	catLDAP = cat{slug: "ldap-injection", cwe: "CWE-90", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "LDAP query built from untrusted input",
		desc:  "Untrusted input becomes part of an LDAP filter or name. An attacker can change the query to sign in as someone else or read other entries.",
		fix:   "Escape the value for LDAP before adding it to the filter, or use a filter with parameters."}
	catXPath = cat{slug: "xpath-injection", cwe: "CWE-643", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "XPath query built from untrusted input",
		desc:  "Untrusted input becomes part of an XPath expression. An attacker can change the query and read parts of the document they should not see.",
		fix:   "Pass the value as an XPath variable instead of joining it into the expression."}
	catTrust = cat{slug: "trust-boundary", cwe: "CWE-501", sev: core.SevLow, kind: KindCode, cvss: cvssNetMedium,
		title: "Unchecked input stored in the session",
		desc:  "Request data is stored in the session without a check. Code that reads the session later may treat it as trusted.",
		fix:   "Check the value before storing it, or keep request data apart from session data the server set itself."}
	catCodeInj = cat{slug: "code-injection", cwe: "CWE-94", sev: core.SevCritical, kind: KindCode, cvss: cvssNetCritical,
		title: "Untrusted input is run as code",
		desc:  "Untrusted input reaches a function that runs it as code, a script, a template or an expression. An attacker can run their own code on the server.",
		fix:   "Do not run input as code. Map the allowed choices to fixed code, or use a parser that only reads data."}
	catWeakHash = cat{slug: "weak-hash", cwe: "CWE-328", sev: core.SevMedium, kind: KindCode, cvss: cvssInfoLeak,
		title: "Weak hash algorithm",
		desc:  "MD5 and SHA-1 are broken: two inputs with the same hash can be made on purpose, and hashed passwords are guessed quickly.",
		fix:   "Use SHA-256 or better for integrity, and Argon2id, scrypt or bcrypt for passwords."}
	catPredictable = cat{slug: "predictable-random", cwe: "CWE-330", sev: core.SevLow, kind: KindCode, cvss: cvssInfoLeak,
		title: "Predictable random numbers",
		desc:  "This random generator can be predicted from a few of its values. That matters when the value is a token, password, key or session ID.",
		fix:   "For anything secret, use SecureRandom in Java or the secrets module in Python."}
)

const (
	javaServlet = "public class ItemController {\n  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
	pyHandler   = "import flask\nfrom flask import request\n\n@app.route('/item', methods=['POST'])\ndef item():\n"
)

func init() {
	register(catLDAP.on(LangJava,
		javaServlet+"    String u = request.getParameter(\"u\");\n    DirContext ctx = open();\n    ctx.search(\"ou=users\", \"(uid=\" + u + \")\", null);\n  }\n}\n",
		javaServlet+"    String u = ESAPI.encoder().encodeForLDAP(request.getParameter(\"u\"));\n    DirContext ctx = open();\n    ctx.search(\"ou=users\", \"(uid=\" + u + \")\", null);\n  }\n}\n").rule)
	register(catLDAP.on(LangPython,
		pyHandler+"    import ldap3\n    conn = ldap3.Connection(server)\n    conn.search('ou=users', f\"(uid={request.form.get('u')})\")\n    return 'ok'\n",
		pyHandler+"    import ldap3\n    from ldap3.utils.conv import escape_filter_chars\n    conn = ldap3.Connection(server)\n    conn.search('ou=users', f\"(uid={escape_filter_chars(request.form.get('u'))})\")\n    return 'ok'\n").rule)
	register(catXPath.on(LangJava,
		javaServlet+"    XPath xp = XPathFactory.newInstance().newXPath();\n    xp.evaluate(\"/users/user[@id='\" + request.getParameter(\"id\") + \"']\", doc);\n  }\n}\n",
		javaServlet+"    XPath xp = XPathFactory.newInstance().newXPath();\n    int id = Integer.parseInt(request.getParameter(\"id\"));\n    xp.evaluate(\"/users/user[@id='\" + id + \"']\", doc);\n  }\n}\n").rule)
	register(catXPath.on(LangPython,
		pyHandler+"    root.xpath(\"/users/user[@id='\" + request.form.get('id') + \"']\")\n    return 'ok'\n",
		pyHandler+"    root.xpath('/users/user[@id=$id]', id=request.form.get('id'))\n    return 'ok'\n").rule)
	register(catTrust.on(LangJava,
		javaServlet+"    request.getSession().setAttribute(\"role\", request.getParameter(\"role\"));\n  }\n}\n",
		javaServlet+"    String role = \"guest\";\n    if (\"admin\".equals(request.getParameter(\"role\"))) role = \"admin\";\n    request.getSession().setAttribute(\"role\", role);\n  }\n}\n").rule)
	register(catTrust.on(LangPython,
		pyHandler+"    flask.session['role'] = request.form.get('role')\n    return 'ok'\n",
		pyHandler+"    role = request.form.get('role')\n    if role not in ('guest', 'admin'):\n        return 'no'\n    flask.session['role'] = role\n    return 'ok'\n").rule)
	register(catCodeInj.on(LangJava,
		javaServlet+"    ExpressionParser parser = new SpelExpressionParser();\n    parser.parseExpression(request.getParameter(\"rule\")).getValue();\n  }\n}\n",
		javaServlet+"    ExpressionParser parser = new SpelExpressionParser();\n    parser.parseExpression(\"price * 2\").getValue(request.getParameter(\"rule\"));\n  }\n}\n").rule)
	register(catCodeInj.on(LangPython,
		pyHandler+"    step = request.form.get('step')\n    exec(step)\n    return 'ok'\n",
		pyHandler+"    steps = {'a': 'x = 1', 'b': request.form.get('step')}\n    exec(steps['a'])\n    return 'ok'\n").rule)
	register(catWeakHash.on(LangJava,
		"public class Hash {\n  byte[] sum(byte[] in) throws Exception {\n    String alg = \"SHA1\";\n    return MessageDigest.getInstance(alg).digest(in);\n  }\n}\n",
		"public class Hash {\n  byte[] sum(byte[] in) throws Exception {\n    String alg = \"SHA-256\";\n    return MessageDigest.getInstance(alg).digest(in);\n  }\n}\n").rule)
	register(catWeakHash.on(LangPython,
		"import hashlib\n\ndef sum(data):\n    alg = 'md5'\n    return hashlib.new(alg, data).hexdigest()\n",
		"import hashlib\n\ndef sum(data):\n    alg = 'sha256'\n    return hashlib.new(alg, data).hexdigest()\n").rule)
	register(catPredictable.on(LangJava,
		"import java.util.Random;\npublic class Codes {\n  int next() {\n    return new Random().nextInt();\n  }\n}\n",
		"import java.security.SecureRandom;\npublic class Codes {\n  int next() {\n    return new SecureRandom().nextInt();\n  }\n}\n").rule)
	register(catCookie.on(LangJava,
		"public class Login {\n  void ok(HttpServletResponse response, String id) {\n    Cookie c = new Cookie(\"sid\", id);\n    c.setSecure(false);\n    response.addCookie(c);\n  }\n}\n",
		"public class Login {\n  void ok(HttpServletResponse response, String id) {\n    Cookie c = new Cookie(\"sid\", id);\n    c.setSecure(true);\n    response.addCookie(c);\n  }\n}\n").rule)
	register(catPredictable.on(LangPython,
		"import random\n\ndef pick():\n    return random.randint(1, 6)\n",
		"import secrets\n\ndef pick():\n    return secrets.randbelow(6)\n").rule)
}

// flowCats are the weakness classes a data-flow result can be reported as.
var flowCats = map[string]cat{"sql-injection": catSQLi, "command-injection": catCmd, "path-traversal": catPath, "reflected-xss": catXSS,
	"open-redirect": catRedirect, "ssrf": catSSRF, "unsafe-deserialization": catDeser, "xml-external-entities": catXXE, "ldap-injection": catLDAP,
	"xpath-injection": catXPath, "code-injection": catCodeInj, "weak-hash": catWeakHash, "weak-crypto": catCrypto, "predictable-random": catPredictable,
	"insecure-cookie": catCookie}

// Languages read only by the data-flow engine (C#, Kotlin, Rust) get their
// rules here, each with the engine's own fixture: a file where the flaw
// must be found and a near twin where it must not.
func init() {
	for _, f := range flow.RuleFixtures() {
		c, ok := flowCats[f.Slug]
		if !ok || flowRule(f.Sink, Lang(f.Lang)) != nil {
			continue
		}
		register(c.on(Lang(f.Lang), f.Pos, f.Neg).rule)
	}
}

// flowSlug names the rule for each kind of sink.
var flowSlug = map[flow.Sink]string{
	flow.SQL: "sql-injection", flow.Command: "command-injection", flow.Path: "path-traversal", flow.XSS: "reflected-xss", flow.LDAP: "ldap-injection",
	flow.XPath: "xpath-injection", flow.Trust: "trust-boundary", flow.Redirect: "open-redirect", flow.Code: "code-injection", flow.SSRF: "ssrf",
	flow.Deserialize: "unsafe-deserialization", flow.XXE: "xml-external-entities", flow.WeakHash: "weak-hash", flow.WeakCipher: "weak-crypto",
	flow.WeakRandom: "predictable-random", flow.InsecureCookie: "insecure-cookie",
}

// patternSink is the kind of sink a line pattern looks for.
var patternSink = map[string]flow.Sink{"sql-injection": flow.SQL, "command-injection": flow.Command, "path-traversal": flow.Path, "reflected-xss": flow.XSS,
	"open-redirect": flow.Redirect, "code-eval": flow.Code, "template-injection": flow.Code, "ssrf": flow.SSRF, "unsafe-deserialization": flow.Deserialize}

// flowRule is the rule a data-flow result is reported under. Some
// languages name a kind of weakness differently ("code-eval" for code run
// from text).
func flowRule(s flow.Sink, lang Lang) *Rule {
	if r := RuleByID("code." + flowSlug[s] + "." + string(lang)); r != nil {
		return r
	}
	if alt, ok := flowSlugAlt[s]; ok {
		return RuleByID("code." + alt + "." + string(lang))
	}
	return nil
}

var flowSlugAlt = map[flow.Sink]string{flow.Code: "code-eval", flow.WeakHash: "weak-crypto", flow.WeakRandom: "insecure-random"}

func ruleSlug(id string) string {
	parts := strings.Split(id, ".")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// maxFlowBytes is how much source one data-flow run holds in memory. The
// syntax trees take about ten times that. Larger projects are read in parts
// that follow their folders; data is then not followed from part to part.
var maxFlowBytes int64 = 24 << 20

// flowParts splits the files of a project that the data-flow engine reads
// into parts.
func flowParts(files []File) [][]File {
	var out [][]File
	var part []File
	var size int64
	module := func(rel string) string {
		p := strings.SplitN(rel, "/", 3)
		return strings.Join(p[:len(p)-1], "/")
	}
	last := ""
	for _, f := range files { // sorted by path
		props := path.Ext(f.Rel) == ".properties"
		if !props && flow.LangOf(f.Rel) == "" || f.Test || f.Built {
			continue
		}
		m := module(f.Rel)
		if size+f.Size > maxFlowBytes && (m != last || size > 2*maxFlowBytes) {
			out, part, size = append(out, part), nil, 0
		}
		part, size, last = append(part, f), size+f.Size, m
	}
	if len(part) > 0 {
		out = append(out, part)
	}
	return out
}

// around gives the files of the scan first, and after them the rest of the
// project, as far as it is code the engine reads together with them. Without
// the rest an input that enters in a file nobody changed would not be followed
// to a changed line, or the other way round.
func around(rc *runCtx) []File {
	if len(rc.opts.Rest) == 0 {
		return rc.followed()
	}
	langs, have := map[string]bool{}, map[string]bool{}
	for _, f := range rc.files {
		have[f.Rel] = true
		if l := flow.LangOf(f.Rel); l != "" && !f.Test && !f.Built {
			langs[l] = true
		}
	}
	out := slices.Clone(rc.files)
	for _, f := range rc.opts.Rest {
		if !have[f.Rel] && !f.Test && !f.Built && langs[flow.LangOf(f.Rel)] {
			out = append(out, f)
		}
	}
	return out
}

// withRest is around with a limit on how much is read, sorted by path.
func withRest(rc *runCtx) []File {
	if len(rc.opts.Rest) == 0 {
		return rc.followed()
	}
	all, n := around(rc), len(rc.files)
	var size int64
	for _, f := range all[:n] {
		if flow.LangOf(f.Rel) != "" && !f.Test && !f.Built {
			size += f.Size
		}
	}
	out := all[:n:n]
	left := 0
	for _, f := range all[n:] {
		if size+f.Size > maxFlowBytes {
			left++
			continue
		}
		out, size = append(out, f), size+f.Size
	}
	if left > 0 {
		rc.note("This project is large, so input was not followed through %s that did not change.", plural(left, "file"))
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Rel, b.Rel) })
	return out
}

// touches reports whether a data-flow result belongs to this scan: it ends in
// one of its files, or starts in or passes a changed one.
func touches(rc *runCtx, f flow.Finding) bool {
	if len(rc.opts.Rest) == 0 || slices.ContainsFunc(rc.files, func(x File) bool { return x.Rel == f.File }) {
		return true
	}
	at := append([]string{f.SourceFile + ":"}, f.Steps...)
	return slices.ContainsFunc(rc.opts.Changed, func(c string) bool {
		return slices.ContainsFunc(at, func(s string) bool { return strings.HasPrefix(s, c+":") })
	})
}

// flowHits runs the data-flow engine over the project's code.
func flowHits(rc *runCtx) ([]Hit, *flow.Result) {
	all := &flow.Result{Parsed: map[string]bool{}, Funcs: map[string][]flow.Func{}}
	var hits []Hit
	parts := flowParts(withRest(rc))
	for _, p := range parts {
		if !slices.ContainsFunc(p, func(f File) bool { return rc.reports(f.Rel) }) {
			continue
		}
		if rc.ctx.Err() != nil {
			break
		}
		hs, res := flowPart(rc, p)
		hits = append(hits, hs...)
		all.Cut += res.Cut
		all.Unread = append(all.Unread, res.Unread...)
		for k, v := range res.Parsed {
			if v {
				all.Parsed[k] = true
			}
		}
		for k, v := range res.Funcs {
			all.Funcs[k] = v
		}
	}
	if n := len(all.Unread); n > 0 {
		slices.Sort(all.Unread)
		list := strings.Join(all.Unread[:min(n, 5)], ", ")
		if n > 5 {
			list += " and " + itoa(n-5) + " more"
		}
		rc.note("Untrusted input was not followed through %s, because it is too large or could not be read as code: %s. The other checks ran on it.", plural(n, "file"), list)
	}
	if all.Cut > 0 {
		rc.note("Untrusted input was followed only in part through %s, because the code there is very long.", plural(all.Cut, "function"))
	}
	if len(parts) > 1 {
		rc.note("This project is large, so its code was read in %d parts for data flow. Data was not followed from one part to another.", len(parts))
	}
	return hits, all
}

func flowPart(rc *runCtx, files []File) ([]Hit, *flow.Result) {
	var in []flow.Input
	var unread []string
	code := false
	for _, f := range files {
		b, err := rc.src.text(f.Rel)
		if err != nil {
			if flow.LangOf(f.Rel) != "" {
				unread = append(unread, f.Rel)
			}
			continue
		}
		code = code || path.Ext(f.Rel) != ".properties"
		in = append(in, flow.Input{Path: f.Rel, Text: string(b)})
	}
	if !code {
		return nil, &flow.Result{Unread: unread}
	}
	res := flow.Analyze(rc.ctx, in, flow.Options{Library: rc.opts.Library})
	res.Unread = append(res.Unread, unread...)
	text := map[string][]string{}
	var hits []Hit
	for _, f := range res.Findings {
		if !touches(rc, f) {
			continue
		}
		r := flowRule(f.Sink, Lang(f.Lang))
		if r == nil {
			rc.note("A data-flow result in %s has no rule and was left out.", f.File)
			continue
		}
		if text[f.File] == nil {
			b, _ := rc.src.text(f.File)
			text[f.File] = strings.Split(string(b), "\n")
		}
		h := Hit{Rule: r, File: f.File, Line: f.Line, Source: "flow"}
		if n := f.Line - 1; n >= 0 && n < len(text[f.File]) {
			h.Snippet = text[f.File][n]
		}
		if f.Source != "" {
			// Data from a request reaches the sink, so the line is reachable;
			// a function parameter only is when some caller passes such data.
			h.Context.Reachable = !f.Param
			h.Traced = !f.Param
			at := f.SourceFile + ":" + itoa(f.SourceLine)
			h.DataFlow = append(h.DataFlow, at+" "+f.Source)
			if len(f.Steps) > 1 {
				h.DataFlow = append(h.DataFlow, f.Steps[1:]...)
			}
			h.DataFlow = append(h.DataFlow, f.File+":"+itoa(f.Line))
			where := "line " + itoa(f.SourceLine)
			if f.SourceFile != f.File {
				where = at
			}
			h.Description = r.Description + " Untrusted data reaches this line from " + where + " (" + f.Source + ")."
			if f.Param {
				h.Description += " This is a flaw when a caller passes text it got from someone else."
				if h.Severity = core.SevMedium; r.Severity.Rank() < h.Severity.Rank() {
					h.Severity = r.Severity
				}
			}
			if len(f.Steps) > 1 {
				h.Description += " On the way it goes through " + steps(f.Steps[1:]) + "."
			}
		} else if f.Detail != "" {
			h.Description = r.Description + " Found: " + f.Detail + "."
		}
		hits = append(hits, h)
	}
	return hits, res
}

// steps names the functions between the entry point and the sink, at most
// four ("find (dao/Users.java:12)").
func steps(ss []string) string {
	var out []string
	for i, s := range ss {
		if i == 4 {
			out = append(out, itoa(len(ss)-4)+" more")
			break
		}
		at, name, _ := strings.Cut(s, " ")
		out = append(out, name+" ("+at+")")
	}
	return strings.Join(out, ", then ")
}

// mergeFlow combines the two engines. A pattern hit is dropped when the
// data-flow engine followed the function around it, saw that kind of call
// there and found it safe. When both report the same weakness in a
// function, the data-flow hit is kept because it names the source; the
// label does not rise, because both only read the same code.
func mergeFlow(pat, fl []Hit, res *flow.Result) []Hit {
	if res == nil {
		return append(pat, fl...)
	}
	around := func(file string, line int) *flow.Func {
		var best *flow.Func
		fs := res.Funcs[file]
		for i := range fs {
			if f := &fs[i]; line >= f.Start && line <= f.End && (best == nil || f.End-f.Start <= best.End-best.Start) {
				best = f
			}
		}
		return best
	}
	type place struct {
		file string
		line int
	}
	sameFn := func(a, b Hit) bool {
		fa := around(a.File, a.Line)
		return a.File == b.File && fa != nil && fa == around(b.File, b.Line)
	}
	onLine := map[place]int{}
	for i, h := range fl {
		onLine[place{h.File, h.Line}] = i + 1
	}
	drop := map[int]bool{}
	var out []Hit
	for _, h := range pat {
		slug := ruleSlug(h.Rule.ID)
		if i := onLine[place{h.File, h.Line}]; i > 0 {
			switch fs := ruleSlug(fl[i-1].Rule.ID); {
			case slug == "weak-crypto" && fs == "weak-hash":
				h.CWE, drop[i-1] = catWeakHash.cwe, true // the same call, classed more exactly
			case slug == "insecure-random" && fs == "predictable-random":
				drop[i-1] = true // the pattern saw a security use
			}
		}
		sink, covered := patternSink[slug]
		if i := onLine[place{h.File, h.Line}]; covered && i > 0 && fl[i-1].Rule.ID == h.Rule.ID {
			// Both found the same line: keep the data-flow hit, which names
			// the source, with what the pattern knew about the code around it.
			c := &fl[i-1].Context
			c.Reachable = c.Reachable || h.Context.Reachable
			c.InternetExposed = c.InternetExposed || h.Context.InternetExposed
			c.HandlesMoneyOrPII = c.HandlesMoneyOrPII || h.Context.HandlesMoneyOrPII
			continue
		}
		if !covered || !res.Parsed[h.File] {
			out = append(out, h)
			continue
		}
		agreed := false
		for i := range fl {
			if fl[i].File == h.File && flowSlug[sink] == ruleSlug(fl[i].Rule.ID) && sameFn(fl[i], h) {
				agreed = true
				// Keep what the pattern hit knew about the code around it.
				c := &fl[i].Context
				c.Reachable = c.Reachable || h.Context.Reachable
				c.InternetExposed = c.InternetExposed || h.Context.InternetExposed
				c.HandlesMoneyOrPII = c.HandlesMoneyOrPII || h.Context.HandlesMoneyOrPII
			}
		}
		if agreed {
			continue
		}
		if f := around(h.File, h.Line); f != nil && f.Followed && f.Checked&sink != 0 {
			continue
		}
		out = append(out, h)
	}
	for i, h := range fl {
		if !drop[i] {
			out = append(out, h)
		}
	}
	return out
}
