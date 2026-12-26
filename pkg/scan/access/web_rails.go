// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"strings"
)

// Rails: config/routes.rb and the filters of the controllers.

type railsAt struct {
	path   string // address so far
	module string // admin/
	ctrl   string // the controller of the resource around
	member bool
	param  string
}

func (p *project) railsRoutes() {
	if p.langs[rb] == 0 {
		return
	}
	routed := map[string]bool{}
	for _, f := range p.files {
		if f.lang != rb || !strings.Contains(f.path, "routes") {
			continue
		}
		for _, s := range f.top {
			walk(s.x, func(x *expr) bool {
				if _, n := callee(x); n == "draw" {
					if b := lastLambda(x); b != nil {
						p.railsBlock(f, b.body, railsAt{}, routed)
					}
					return false
				}
				return true
			})
		}
		if strings.Contains(f.path, "config/routes/") {
			p.railsBlock(f, f.top, railsAt{}, routed)
		}
	}
	if len(routed) > 0 {
		return
	}
	// No routes file was read: every public method of a controller answers.
	for _, f := range p.files {
		if f.lang != rb {
			continue
		}
		for _, c := range f.classes {
			if !strings.HasSuffix(c.name, "Controller") {
				continue
			}
			for _, m := range c.funcs {
				if !m.hidden {
					p.railsRoute(f, "ANY", "/"+strings.ReplaceAll(resource(c.name), " ", "_")+"/"+m.name, c, m.name, m.line, routed)
				}
			}
		}
	}
}

func lastLambda(x *expr) *fn {
	for i := len(x.args) - 1; i >= 0; i-- {
		if a := x.args[i]; a != nil && a.op == xLambda {
			return a.fn
		}
	}
	return nil
}

func symList(x *expr) []string {
	if x == nil {
		return nil
	}
	if s, ok := x.str(); ok {
		return []string{s}
	}
	var out []string
	for _, a := range x.args {
		if s, ok := a.str(); ok {
			out = append(out, s)
		}
	}
	return out
}

func (p *project) railsController(f *file, at railsAt, name string) *class {
	n := camelPath(at.module + name)
	want := n[strings.LastIndex(n, ":")+1:] + "Controller"
	mod := strings.ToLower(at.module)
	var best *class
	for _, c := range p.classes[want] {
		if c.file.lang != rb {
			continue
		}
		dir := c.file.path
		if i := strings.Index(dir, "controllers/"); i >= 0 {
			dir = dir[i+12:]
		}
		if best == nil || strings.HasPrefix(dir, mod) && len(mod) > 0 {
			best = c
		}
		if mod == "" && !strings.Contains(dir, "/") {
			best = c
		}
	}
	return best
}

func camelPath(s string) string {
	var b strings.Builder
	up := true
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '/':
			b.WriteString("::")
			up = true
		case c == '_' || c == '-':
			up = true
		default:
			if up && c >= 'a' && c <= 'z' {
				c -= 32
			}
			b.WriteByte(c)
			up = false
		}
	}
	return b.String()
}

func (p *project) railsBlock(f *file, body []*stmt, at railsAt, routed map[string]bool) {
	for _, s := range body {
		x := s.x
		if s.kind == sIf {
			p.railsBlock(f, s.body, at, routed)
			p.railsBlock(f, s.alt, at, routed)
			continue
		}
		if x == nil || x.op != xCall {
			continue
		}
		_, n := callee(x)
		blk := lastLambda(x)
		names := []string{}
		for _, a := range x.args {
			if a == nil || a.op == xNamed || a.op == xLambda || a.op == xPair {
				continue
			}
			names = append(names, symList(a)...)
		}
		first := ""
		if len(names) > 0 {
			first = names[0]
		}
		opt := func(k string) string {
			s, _ := namedArg(x.args, k).str()
			return s
		}
		switch n {
		case "resources", "resource":
			for _, r := range names {
				only, except := symList(namedArg(x.args, "only")), symList(namedArg(x.args, "except"))
				ctrl := r
				if n == "resource" {
					ctrl = r + "s"
					if strings.HasSuffix(r, "s") {
						ctrl = r
					}
				}
				if c := opt("controller"); c != "" {
					ctrl = strings.TrimPrefix(c, "/")
				}
				in := at
				if m := opt("module"); m != "" {
					in.module += m + "/"
				}
				pa := r
				if v := opt("path"); v != "" {
					pa = v
				}
				param := "id"
				if v := opt("param"); v != "" {
					param = v
				}
				base := joinPath(at.path, pa)
				item := base + "/{" + param + "}"
				if n == "resource" {
					item = base
				}
				k := p.railsController(f, in, ctrl)
				if k == nil && n == "resource" {
					k = p.railsController(f, in, r)
				}
				if k != nil {
					for _, a := range []struct{ a, m, p string }{{"index", "GET", base}, {"create", "POST", base}, {"new", "GET", base + "/new"}, {"show", "GET", item}, {"edit", "GET", item + "/edit"}, {"update", "PATCH", item}, {"destroy", "DELETE", item}} {
						if len(only) > 0 && !contains(only, a.a) || contains(except, a.a) || n == "resource" && a.a == "index" || p.method(k, a.a) == nil {
							continue
						}
						p.railsRoute(f, a.m, a.p, k, a.a, s.line, routed)
					}
				}
				if blk != nil {
					in.path, in.ctrl = item, ctrl
					if n == "resources" {
						in.path = base + "/{" + singular(r) + "_id}"
						in.param = item
					} else {
						in.param = base
					}
					in.member = false
					p.railsBlock(f, blk.body, in, routed)
				}
			}
		case "member", "collection":
			if blk != nil {
				in := at
				if n == "member" {
					in.path = at.param
				} else {
					in.path = strings.TrimSuffix(at.path, "/"+lastSeg(at.path))
				}
				in.member = true
				p.railsBlock(f, blk.body, in, routed)
			}
		case "namespace":
			if blk != nil {
				in := at
				in.path, in.module, in.ctrl = joinPath(at.path, first), at.module+first+"/", ""
				p.railsBlock(f, blk.body, in, routed)
			}
		case "scope":
			if blk != nil {
				in := at
				if first != "" {
					in.path = joinPath(at.path, strings.Trim(first, "/"))
				}
				if v := opt("path"); v != "" {
					in.path = joinPath(at.path, v)
				}
				if v := opt("module"); v != "" {
					in.module += v + "/"
				}
				p.railsBlock(f, blk.body, in, routed)
			}
		case "authenticate", "authenticated", "constraints", "concern", "defaults", "controller", "unauthenticated", "devise_scope", "with_options", "direct", "shallow":
			if blk != nil {
				in := at
				if n == "controller" {
					in.ctrl = first
				}
				from := len(p.routes)
				p.railsBlock(f, blk.body, in, routed)
				if n == "authenticate" {
					for _, r := range p.routes[from:] {
						pl := place{f, s.line, "authenticate"}
						r.steps = append([]step{{h: &val{guard: &guard{name: "authenticate", facts: facts{{k: fSignIn, at: pl}}}}, name: "authenticate", at: pl}}, r.steps...)
					}
				}
			}
		case "get", "post", "put", "patch", "delete", "match":
			m := strings.ToUpper(n)
			if n == "match" {
				m = "ANY"
				for _, v := range symList(namedArg(x.args, "via")) {
					m = strings.ToUpper(v)
				}
			}
			pa, to := first, opt("to")
			// get "/x" => "ctrl#action"
			for _, a := range x.args {
				if a != nil && a.op == xPair && len(a.args) > 0 {
					if v, ok := a.args[0].str(); ok && strings.Contains(v, "#") {
						to = v
						pa = a.name
						if pa == "" {
							pa, _ = a.x.str()
						}
					}
				}
				if a != nil && a.op == xNamed && len(a.args) > 0 && strings.Contains(a.name, "/") {
					if v, ok := a.args[0].str(); ok && strings.Contains(v, "#") {
						pa, to = a.name, v
					}
				}
			}
			if to == "" && opt("action") != "" {
				to = opt("controller") + "#" + opt("action")
			}
			if to == "" && strings.Contains(first, "/") {
				to = strings.Replace(strings.Trim(first, "/"), "/", "#", 1)
			}
			list := []string{pa}
			if to == "" {
				list = names
			}
			for _, one := range list {
				ctrl, action := at.ctrl, one
				if i := strings.IndexByte(to, '#'); i >= 0 {
					action = to[i+1:]
					if i > 0 {
						ctrl = to[:i]
					}
				} else if to != "" {
					action = to
				}
				in := at
				full := joinPath(at.path, strings.ReplaceAll(one, "(.:format)", ""))
				if v := opt("on"); v == "member" {
					full = joinPath(at.param, one)
				} else if v == "collection" {
					full = joinPath(strings.TrimSuffix(at.path, "/"+lastSeg(at.path)), one)
				}
				if k := p.railsController(f, in, ctrl); k != nil {
					p.railsRoute(f, m, full, k, action, s.line, routed)
				}
			}
		}
	}
}

func lastSeg(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

// Methods that make a record without brackets.
var rubyMakes = set("build new first_or_initialize first_or_create first_or_create! find_or_create_by find_or_initialize_by")

// Methods that leave a value what it is.
var rubySame = set("to_s to_i to_sym to_str to_f to_d to_a to_h strip downcase upcase chomp squish presence freeze dup clone itself html_safe squeeze capitalize")

// included spreads the block of a concern: included do ... end.
func included(calls []*expr) []*expr {
	var out []*expr
	for _, q := range calls {
		if _, n := callee(q); n == "included" {
			if l := lastLambda(q); l != nil {
				for _, s := range l.body {
					if s.x != nil {
						out = append(out, s.x)
					}
				}
				continue
			}
		}
		out = append(out, q)
	}
	return out
}

func (p *project) railsRoute(f *file, method, pa string, c *class, action string, line int32, routed map[string]bool) {
	m := p.method(c, action)
	if m == nil {
		return
	}
	key := method + " " + pa + " " + c.file.path + "#" + action
	if routed[key] {
		return
	}
	routed[key] = true
	r := &route{kind: "rails", method: method, path: pa, name: c.name + "#" + action, file: m.file, line: m.line}
	self := &val{typ: c.name, obj: &object{cls: c, fields: map[string]*val{}}}
	env := p.module(c.file).scope
	r.h = step{h: &val{fn: &closure{fn: m, env: env, self: self}}, name: action, at: place{m.file, m.line, action}}
	chain := p.lineage(c)
	for i := len(chain) - 1; i >= 0; i-- { // base classes first
		x := chain[i]
		for _, q := range included(x.calls) {
			_, n := callee(q)
			skip := strings.HasPrefix(n, "skip_")
			switch strings.TrimPrefix(strings.TrimPrefix(n, "skip_"), "prepend_") {
			case "before_action", "before_filter":
			case "authenticate", "http_basic_authenticate_with":
				at := place{x.file, q.line, n}
				r.steps = append(r.steps, step{h: &val{guard: &guard{name: n, facts: facts{{k: fSignIn, at: at}, {k: fRole, at: at}}}}, name: n, at: at})
				continue
			case "protect_from_forgery":
				at := place{x.file, q.line, n}
				if w := namedArg(q.args, "with"); w == nil || w.name != "null_session" {
					p.setup.csrf = at
				}
				continue
			case "verify_authenticity_token":
				continue
			case "load_and_authorize_resource", "authorize_resource", "load_resource":
				at := place{x.file, q.line, n}
				if n != "load_resource" {
					r.steps = append(r.steps, step{h: &val{guard: &guard{name: n, facts: facts{{k: fSignIn, at: at}, {k: fAuthz, at: at}}}}, name: n, at: at})
				}
				continue
			default:
				continue
			}
			if only := symList(namedArg(q.args, "only")); len(only) > 0 && !contains(only, action) {
				continue
			}
			if contains(symList(namedArg(q.args, "except")), action) {
				continue
			}
			for _, a := range q.args {
				if a == nil || a.op == xNamed {
					continue
				}
				if a.op == xLambda {
					r.steps = append(r.steps, step{h: &val{fn: &closure{fn: a.fn, env: env, self: self}}, name: "before_action", at: place{x.file, q.line, n}})
					continue
				}
				for _, name := range symList(a) {
					if skip {
						if name == "verify_authenticity_token" {
							r.csrfOff = true
						}
						for k := len(r.steps) - 1; k >= 0; k-- {
							if r.steps[k].name == name {
								r.steps = append(r.steps[:k:k], r.steps[k+1:]...)
							}
						}
						continue
					}
					st := step{name: name, at: place{x.file, q.line, name}}
					if g := p.method(c, name); g != nil {
						st.h = &val{fn: &closure{fn: g, env: p.module(g.file).scope, self: self}}
					} else if gs := p.methods[name]; len(gs) > 0 && gs[0].file.lang == rb { // from a concern
						st.h = &val{fn: &closure{fn: gs[0], env: p.module(gs[0].file).scope, self: self}}
					}
					r.steps = append(r.steps, st)
				}
			}
		}
	}
	p.addRoute(r)
}
