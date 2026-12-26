// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// Next.js files, server actions, GraphQL resolvers, tRPC procedures.

func (p *project) nextRoutes() {
	if p.langs[js] == 0 {
		return
	}
	mw := p.nextMiddleware()
	add := func(r *route) {
		if mw != nil {
			if f := mw(r.path); len(f) > 0 {
				r.steps = append([]step{{h: &val{guard: &guard{name: "middleware", facts: f}}, name: "middleware"}}, r.steps...)
			}
		}
		p.addRoute(r)
	}
	for _, f := range p.files {
		if f.lang != js {
			continue
		}
		base := path.Base(f.path)
		stem := strings.TrimSuffix(base, path.Ext(base))
		if !strings.HasPrefix(f.path, "app/") && !strings.Contains(f.path, "/app/") {
			// Not the app folder; only pages/api and actions count below.
		} else if stem == "route" {
			pa := nextPath(f.path, "app/")
			for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
				v := p.export(f, m)
				if v == nil || v.fn == nil && v.guard == nil {
					continue
				}
				r := &route{kind: "next", shape: "approute", method: m, path: pa, name: m, file: f, line: v.line, h: step{h: v, name: m}}
				if v.fn != nil {
					r.line = v.fn.fn.line
					if v.fn.fn.file != nil {
						r.file = v.fn.fn.file
					}
				}
				add(r)
			}
		} else if stem == "page" {
			v := p.export(f, "default")
			if v != nil && v.fn != nil && !hasDirective(f.directives, "use client") {
				add(&route{kind: "next", shape: "page", method: "GET", path: nextPath(f.path, "app/"), name: "page", file: f, line: v.fn.fn.line, h: step{h: v, name: "page"}, noCSRF: true})
			}
		}
		if strings.Contains("/"+f.path, "/pages/api/") {
			if v := p.export(f, "default"); v != nil && v.fn != nil {
				m := "GET"
				walkStmts(v.fn.fn.body, true, func(x *expr) bool {
					if x.op == xStr && (x.name == "POST" || x.name == "PUT" || x.name == "DELETE" || x.name == "PATCH") && m == "GET" {
						m = x.name
					}
					return true
				})
				add(&route{kind: "next", shape: "web", method: m, path: nextPath(f.path, "pages/"), name: "handler", file: f, line: v.fn.fn.line, h: step{h: v, name: "handler"}})
			}
		} else if strings.Contains("/"+f.path, "/pages/") {
			if v := p.export(f, "getServerSideProps"); v != nil && v.fn != nil {
				add(&route{kind: "next", shape: "page", method: "GET", path: nextPath(f.path, "pages/"), name: "getServerSideProps", file: f, line: v.fn.fn.line, h: step{h: v, name: "getServerSideProps"}, noCSRF: true})
			}
		}
		// Server actions: every exported function can be called by anybody.
		server := hasDirective(f.directives, "use server")
		m := p.module(f)
		for _, x := range f.funcs {
			if x.name == "" || x.cls != nil || x.body == nil {
				continue
			}
			if hasDirective(x.directives, "use server") || server && x.outer == nil && (x.exported || f.exports[x.name] != nil) {
				v := p.export(f, x.name)
				if v == nil || v.fn == nil {
					v = &val{fn: &closure{fn: x, env: m.scope}}
				}
				p.addRoute(&route{kind: "next", shape: "action", method: "ACTION", path: x.name, name: x.name, file: f, line: x.line, h: step{h: v, name: x.name}, noCSRF: true})
			}
		}
	}
}

func hasDirective(ds []string, d string) bool {
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

var nextGroup = regexp.MustCompile(`/(\([^)]*\)|@\w+)`)

func nextPath(f, root string) string {
	i := strings.LastIndex("/"+f, "/"+root)
	s := ("/" + f)[i+len(root):]
	s = strings.TrimSuffix(s, path.Ext(s))
	for _, x := range []string{"/route", "/page", "/index"} {
		s = strings.TrimSuffix(s, x)
	}
	s = nextGroup.ReplaceAllString(s, "")
	if s == "" {
		return "/"
	}
	return s
}

// nextMiddleware reads middleware.ts: which addresses it covers, and what
// it asks for.
func (p *project) nextMiddleware() func(string) facts {
	for _, name := range []string{"middleware", "proxy"} {
		for _, f := range p.stems[name] {
			if f.lang != js || strings.Count(f.path, "/") > 3 {
				continue
			}
			v := p.export(f, name)
			if v == nil {
				v = p.export(f, "default")
			}
			if v == nil {
				continue
			}
			var pats []*regexp.Regexp
			if c := p.export(f, "config"); c != nil && c.obj != nil {
				m := c.obj.get("matcher")
				for _, x := range append(m.listOrNil(), m) {
					if x == nil {
						continue
					}
					if x.obj != nil {
						x = x.obj.get("source")
					}
					if x != nil && x.lit && x.text != "" {
						if re, err := regexp.Compile("^" + nextPattern(x.text) + "$"); err == nil {
							pats = append(pats, re)
						}
					}
				}
			}
			r := &route{kind: "next", shape: "approute", method: "ANY", path: "/", name: name, file: f, line: 1}
			e := p.newEv(f, 20_000)
			e.route = r
			st := step{h: v, name: name, at: place{f, v.line, name}}
			e.pass(r, &st)
			got := e.facts
			if v.fn != nil && len(got) == 0 {
				// It redirects some callers; which addresses it leaves out
				// is only visible while it runs.
				for _, x := range e.refuses {
					if x.status == "401" && !x.facts.has(fSignIn) {
						got = facts{{k: fSignIn, at: place{f, v.line, name}, key: "partial"}}
					}
				}
			}
			if len(got) == 0 {
				return nil
			}
			return func(pa string) facts {
				if len(pats) == 0 {
					return got
				}
				for _, re := range pats {
					if re.MatchString(pa) {
						return got
					}
				}
				return nil
			}
		}
	}
	return nil
}

func nextPattern(s string) string {
	if strings.Contains(s, "(?!") {
		// Go has no look-ahead. These patterns cover everything but static
		// files, and often the API; the excluded words are dropped.
		if strings.Contains(s, "api") {
			return "/(?:$|[^a]|a[^p]|ap[^i]).*"
		}
		return ".*"
	}
	s = regexp.MustCompile(`:\w+\*`).ReplaceAllString(s, ".*")
	s = regexp.MustCompile(`:\w+\+`).ReplaceAllString(s, ".+")
	return regexp.MustCompile(`:\w+`).ReplaceAllString(s, "[^/]+")
}

var gqlRoot = regexp.MustCompile(`^(Query|Mutation|Subscription)$`)

// graphqlContext runs the function that makes the context of a request, so
// that ctx.viewer is what it puts there.
func (e *ev) graphqlContext(c *closure) {
	base, dead := e.facts, e.dead
	req := e.request()
	in := &val{obj: &object{fields: map[string]*val{"req": req, "request": req, "res": nil}, order: []string{"req", "request", "res"}}}
	if e.p.gqlOptions {
		in = req
	}
	v := e.run(c, c.self, []*val{in}, nil)
	if e.p.gqlOptions {
		v = v.objGet("context")
	}
	if v != nil && v.obj != nil && v.obj.cls == nil {
		for _, k := range v.obj.order {
			if w := v.obj.fields[k]; w != nil {
				e.attrs[k] = w
			}
		}
	} else if who := v.caller(); who != nil && v.obj == nil { // the context is the checked token itself
		for _, k := range []string{"user", "id", "sub", "userId", "username", "email", "role", "roles", "permissions", "admin", "isAdmin"} {
			e.attrs[k] = &val{id: who.id, from: who.from, field: k, pos: facts{{k: fSignIn, at: who.from}}}
		}
	}
	e.facts, e.dead = base, dead // it turns nobody away
}

// graphql finds resolver maps and Python resolver classes.
func (p *project) graphql() {
	p.laravelGraphQL()
	uses := false
	for m := range p.used {
		if hasAny(m, "graphql", "apollo", "graphene", "strawberry", "ariadne", "type-graphql", "yoga", "nexus", "pothos", "mercurius") {
			uses = true
		}
	}
	if !uses {
		return
	}
	seen := map[*fn]bool{}
	add := func(root, name string, v *val, f *file) {
		if v == nil {
			return
		}
		if v.obj != nil && v.obj.cls == nil {
			for _, k := range []string{"resolve", "subscribe"} {
				if x := v.obj.get(k); x != nil {
					v = x
					break
				}
			}
		}
		if v.fn == nil || v.fn.fn == nil || seen[v.fn.fn] {
			return
		}
		seen[v.fn.fn] = true
		m := "QUERY"
		if root == "Mutation" {
			m = "MUTATION"
		}
		rf := v.fn.fn.file
		if rf == nil {
			rf = f
		}
		r := &route{kind: "graphql", shape: "graphql", method: m, path: name, name: root + "." + name, file: rf, line: v.fn.fn.line, h: step{h: v, name: name}, noCSRF: true}
		if rf.lang == py {
			p.decoSteps(r, v.fn.fn)
		}
		if c := p.gqlContext; c != nil && rf.lang == js {
			r.setup = func(e *ev) { e.graphqlContext(c) }
		}
		p.addRoute(r)
	}
	var scan func(v *val, f *file, depth int)
	scan = func(v *val, f *file, depth int) {
		if v == nil || depth > 4 {
			return
		}
		if v.obj != nil && v.obj.cls == nil {
			for _, k := range v.obj.order {
				w := v.obj.fields[k]
				if gqlRoot.MatchString(k) && w != nil && w.obj != nil {
					for _, n := range w.obj.order {
						add(k, n, w.obj.fields[n], f)
					}
				}
			}
			for _, k := range v.obj.order {
				if k == "resolvers" {
					scan(v.obj.fields[k], f, depth+1)
				}
			}
		}
		for _, x := range v.list {
			scan(x, f, depth+1)
		}
	}
	for _, o := range p.gqlRoots {
		for _, k := range o.order {
			n := len(p.routes)
			if v := o.fields[k]; v != nil && v.fn != nil && v.fn.fn != nil {
				add("Query", k, v, v.fn.fn.file)
			}
			if len(p.routes) > n {
				p.routes[n].shape = "graphqlroot"
			}
		}
	}
	for _, f := range p.files {
		switch f.lang {
		case js:
			m := p.module(f)
			names := make([]string, 0, len(m.scope.vars))
			for n := range m.scope.vars {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				v := m.scope.vars[n]
				scan(v, f, 0)
				if gqlRoot.MatchString(strings.TrimSuffix(strings.TrimSuffix(n, "Resolvers"), "s")) || gqlRoot.MatchString(n) {
					if v != nil && v.obj != nil && v.obj.cls == nil {
						for _, k := range v.obj.order {
							add(strings.TrimSuffix(n, "Resolvers"), k, v.obj.fields[k], f)
						}
					}
				}
			}
			scan(m.def, f, 0)
			if m.exports != nil {
				scan(&val{obj: m.exports}, f, 0)
			}
		case py:
			for _, c := range f.classes {
				for _, x := range c.funcs {
					e := &val{fn: &closure{fn: x, env: p.module(f).scope}}
					root := "Query"
					switch {
					case strings.HasPrefix(x.name, "resolve_") && len(c.funcs) > 0:
						if !hasAny(c.name, "Query") && !p.isA(c, "Query") {
							continue
						}
						add(root, x.name[8:], e, f)
					case x.name == "mutate" || x.name == "mutate_and_get_payload" || x.name == "perform_mutation":
						add("Mutation", c.name, e, f)
					case hasDeco(x.decos, "strawberry.field", "strawberry.mutation", "field", "mutation") != nil && hasAny(c.name, "Query", "Mutation"):
						if strings.Contains(c.name, "Mutation") {
							root = "Mutation"
						}
						r := len(p.routes)
						add(root, x.name, e, f)
						if len(p.routes) > r {
							if d := hasDeco(x.decos, "strawberry.field", "strawberry.mutation", "field", "mutation"); d != nil {
								if v := namedArg(d.args, "permission_classes"); v != nil {
									ev := p.newEv(f, 2000)
									ev.quiet = true
									p.routes[r].steps = append(p.routes[r].steps, step{h: &val{lib: "permissions", list: ev.eval(v, p.module(f).scope).listOrNil()}, name: "permission_classes", at: place{f, d.line, d.name}})
								}
							}
						}
					}
				}
			}
			for _, x := range f.funcs { // ariadne: @query.field("order")
				for _, d := range x.decos {
					if strings.HasSuffix(d.name, ".field") && (strings.HasPrefix(d.name, "query") || strings.HasPrefix(d.name, "mutation")) && len(d.args) > 0 {
						n, _ := d.args[0].str()
						root := "Query"
						if strings.HasPrefix(d.name, "mutation") {
							root = "Mutation"
						}
						add(root, n, &val{fn: &closure{fn: x, env: p.module(f).scope}}, f)
					}
				}
			}
		}
	}
}

// proc is a tRPC procedure that is being put together.
type proc struct {
	steps []step
	input *val
	kind  string
	h     *val
	at    place
}

func (e *ev) trpcCall(c *callSite, n string) (*val, bool) {
	r := c.recv
	if r == nil && c.fnv != nil && c.fnv.lib == "trpc" { // the parts of t, exported one by one
		r, n = c.fnv, plain(c.fnv.field)
	}
	if r == nil || r.lib != "trpc" && r.proc == nil {
		return nil, false
	}
	at := e.at(c.line(), c.name)
	if r.proc == nil {
		switch n {
		case "router", "mergerouters":
			return &val{lib: "trpc-router", obj: objOf(argAt(c.args, 0)), list: c.args}, true
		case "middleware":
			return argAt(c.args, 0), true
		case "create", "context", "meta":
			return r, true
		}
		return r, true
	}
	q := *r.proc
	q.steps = q.steps[:len(q.steps):len(q.steps)]
	switch n {
	case "use":
		a := argAt(c.args, 0)
		if a != nil && a.proc != nil {
			q.steps = append(q.steps, a.proc.steps...)
		} else {
			q.steps = append(q.steps, step{h: a, name: strings.Trim(dotted(argx(c, 0)), "_."), at: at})
		}
	case "input":
		q.input = argAt(c.args, 0)
	case "query", "mutation", "subscription":
		q.kind, q.h, q.at = strings.ToUpper(n), argAt(c.args, 0), at
	}
	return &val{proc: &q, line: c.line()}, true
}

// trpcRoutes walks the routers and adds one route per procedure.
func (p *project) trpcRoutes() {
	seen := map[*val]bool{}
	var walk func(v *val, pre string, f *file, depth int)
	walk = func(v *val, pre string, f *file, depth int) {
		if v == nil || depth > 6 {
			return
		}
		if q := v.proc; q != nil {
			if q.h == nil || q.h.fn == nil || seen[q.h] {
				return
			}
			seen[q.h] = true
			r := &route{kind: "trpc", shape: "trpc", method: q.kind, path: pre, name: pre, file: q.at.file, line: q.at.line, steps: q.steps, h: step{h: q.h, name: pre}, noCSRF: true}
			if s := q.input; s != nil {
				in := &val{src: srcBody, whole: true, line: q.at.line}
				if s.obj != nil {
					in.limit, in.keys = s.limit, s.obj.order
					var fs facts
					for _, k := range s.obj.order {
						if w := s.obj.fields[k]; w != nil && hasAny(w.text, "min", "positive", "nonnegative", "gte", "gt", "enum", "literal") {
							fs = append(fs, fact{k: fRange, key: k})
						}
					}
					r.setup = func(e *ev) { e.facts = e.facts.and(fs) }
				} else if s.lib == "schema" {
					in = &val{src: srcBody, key: "input", line: q.at.line}
				}
				r.input = in
			}
			p.addRoute(r)
			return
		}
		if v.obj != nil && v.obj.cls == nil {
			for _, k := range v.obj.order {
				n := k
				if pre != "" {
					n = pre + "." + k
				}
				walk(v.obj.fields[k], n, f, depth+1)
			}
		}
		if v.lib == "trpc-router" && v.obj == nil {
			for _, x := range v.list {
				walk(x, pre, f, depth+1)
			}
		}
	}
	type root struct {
		n string
		v *val
		f *file
	}
	var all []root
	for _, f := range p.files {
		if f.lang != js {
			continue
		}
		m := p.module(f)
		for n, v := range m.scope.vars {
			if v != nil && v.lib == "trpc-router" {
				all = append(all, root{n, v, f})
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if ra, rb := hasAny(plain(a.n), "approuter", "root"), hasAny(plain(b.n), "approuter", "root"); ra != rb {
			return ra
		}
		if a.f.path != b.f.path {
			return a.f.path < b.f.path
		}
		return a.n < b.n
	})
	for _, r := range all {
		pre := ""
		if !hasAny(plain(r.n), "approuter", "root") {
			pre = strings.TrimSuffix(r.n, "Router")
		}
		walk(r.v, pre, r.f, 0)
	}
}
