// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

// laravelGraphQL finds the queries and mutations of the GraphQL package for
// Laravel: every class with a resolve() that answers the caller, the check in
// its authorize(), and the middleware its schema asks for.
func (p *project) laravelGraphQL() {
	type part struct {
		c    *class
		root string
	}
	var parts []part
	parents := map[*class]bool{}
	for _, f := range p.files {
		if f.lang != php {
			continue
		}
		for _, c := range f.classes {
			root, line := "", p.lineage(c)
			for _, x := range line {
				for _, b := range x.bases {
					if n := lastName(strings.ReplaceAll(b, `\`, ".")); n == "Mutation" || n == "Query" {
						root = n
					}
				}
			}
			m := p.method(c, "resolve")
			if root == "" || m == nil || len(m.params) < 2 || m.params[0].name != "root" && !strings.Contains(strings.ToLower(c.file.path), "graphql") {
				continue
			}
			for _, x := range line[1:] {
				parents[x] = true
			}
			parts = append(parts, part{c, root})
		}
	}
	if len(parts) == 0 {
		return
	}
	common, own := p.graphqlConfig()
	for _, x := range parts {
		if parents[x.c] {
			continue // only there for others to build on
		}
		m := p.method(x.c, "resolve")
		self := p.instance(x.c)
		name := x.c.name
		if f, _ := p.fieldOf(x.c, "attributes"); f != nil {
			if n := f.init.key("name"); n != nil {
				if s, ok := n.str(); ok && s != "" {
					name = s
				}
			}
		}
		method := "QUERY"
		if x.root == "Mutation" {
			method = "MUTATION"
		}
		r := &route{kind: "graphql", shape: "graphql", method: method, path: name, name: x.root + "." + name, file: m.file, line: m.line, noCSRF: true,
			h: step{h: &val{fn: &closure{fn: m, env: p.module(m.file).scope, self: self}}, name: name, at: place{m.file, m.line, m.name}}}
		if st, ok := own[x.c]; ok {
			r.steps = append(r.steps, st...)
		} else {
			r.steps = append(r.steps, common...)
		}
		if a := p.method(x.c, "authorize"); a != nil {
			r.setup = func(e *ev) {
				args := []*val{nil, e.part(srcBody, "args"), e.request()}
				res := e.run(&closure{fn: a, env: p.module(a.file).scope}, self, args, nil)
				e.dead = false
				pos, _ := res.truthy()
				e.settle(pos)
			}
		}
		p.addRoute(r)
	}
}

// graphqlConfig reads config/graphql.php: the middleware for all schemas and
// for the classes of each one.
func (p *project) graphqlConfig() ([]step, map[*class][]step) {
	own := map[*class][]step{}
	for _, f := range p.files {
		if f.lang != php || !strings.HasSuffix(f.path, "config/graphql.php") {
			continue
		}
		e := p.newEv(f, 5000)
		e.quiet = true
		steps := func(v *val) []step {
			if v == nil {
				return nil
			}
			return e.laravelSteps(&callSite{x: &expr{op: xCall, line: v.line}, args: []*val{v}, name: "middleware"}, 0)
		}
		for _, st := range f.top {
			if st.kind != sReturn || st.x == nil {
				continue
			}
			v := e.eval(st.x, p.module(f).scope)
			all := append(steps(v.objGet("middleware")), steps(v.objGet("route").objGet("middleware"))...)
			schemas := v.objGet("schemas")
			if schemas == nil || schemas.obj == nil {
				return all, own
			}
			for _, k := range schemas.obj.order {
				s := schemas.obj.fields[k]
				mine := append(all[:len(all):len(all)], steps(s.objGet("middleware"))...)
				for _, list := range []string{"query", "mutation"} {
					l := s.objGet(list)
					if l == nil {
						continue
					}
					vs := l.list
					if l.obj != nil {
						for _, n := range l.obj.order {
							vs = append(vs, l.obj.fields[n])
						}
					}
					for _, x := range vs {
						if x != nil && x.cls != nil {
							own[x.cls] = mine
						}
					}
				}
			}
			return all, own
		}
	}
	return nil, own
}
