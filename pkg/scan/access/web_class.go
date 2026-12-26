// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"regexp"
	"strings"
)

// Controllers that are classes with annotations: NestJS, Spring, JAX-RS,
// ASP.NET, Symfony, and resolvers written the same way.

var annotVerbs = map[string]string{
	"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "ANY", "Head": "HEAD", "Options": "OPTIONS",
	"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE", "RequestMapping": "ANY",
	"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpPatch": "PATCH", "HttpDelete": "DELETE", "AcceptVerbs": "ANY",
	"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE",
}

var gqlVerbs = map[string]string{"Query": "QUERY", "Mutation": "MUTATION", "QueryMapping": "QUERY", "MutationMapping": "MUTATION", "SchemaMapping": "QUERY", "DgsQuery": "QUERY", "DgsMutation": "MUTATION"}

// annotPath reads the address of an annotation.
func annotPath(d *deco) string {
	if d == nil {
		return ""
	}
	x := namedArg(d.args, "value", "path", "Name", "Template")
	if x == nil {
		x = arg(&expr{args: d.args}, 0)
	}
	if x != nil && x.op == xObj {
		x = x.key("path")
	}
	if x != nil && x.op == xArr && len(x.args) > 0 {
		x = x.args[0]
	}
	s, _ := x.str()
	return strings.ReplaceAll(s, holeMark, "*")
}

func annotMethod(d *deco) string {
	x := namedArg(d.args, "method", "methods")
	if x == nil {
		return ""
	}
	m := ""
	walk(x, func(y *expr) bool {
		n := strings.ToUpper(y.name)
		switch n {
		case "GET", "POST", "PUT", "PATCH", "DELETE":
			if m == "" || m == "GET" {
				m = n
			}
		}
		return true
	})
	return m
}

func (p *project) classRoutes() {
	p.readSecurity()
	for _, f := range p.files {
		if f.lang == golang || f.lang == rb || f.lang == py {
			continue
		}
		for _, c := range f.classes {
			kind := p.controllerKind(c)
			if kind == "" {
				continue
			}
			p.controller(c, kind)
		}
	}
}

func (p *project) controllerKind(c *class) string {
	switch c.file.lang {
	case js:
		if hasDeco(c.decos, "Controller", "Resolver") != nil {
			return "nest"
		}
	case java, kt:
		if hasDeco(c.decos, "RestController", "Controller", "RepositoryRestController") != nil && !c.iface {
			return "spring"
		}
		if hasDeco(c.decos, "Path") != nil {
			return "jaxrs"
		}
		if hasDeco(c.decos, "DgsComponent") != nil {
			return "spring"
		}
	case cs:
		if hasDeco(c.decos, "ApiController") != nil || p.isA(c, "Controller", "ControllerBase", "PageModel", "ApiController", "BaseController", "BaseApiController") || strings.HasSuffix(c.name, "Controller") && len(c.bases) > 0 {
			return "asp"
		}
	case php:
		for _, m := range c.funcs {
			if hasDeco(m.decos, "Route", "Get", "Post") != nil {
				return "symfony"
			}
		}
	}
	return ""
}

func (p *project) controller(c *class, kind string) {
	base := ""
	switch kind {
	case "nest":
		base = annotPath(hasDeco(c.decos, "Controller"))
	case "spring":
		base = annotPath(hasDeco(c.decos, "RequestMapping"))
		if base == "" {
			for _, x := range p.lineage(c)[1:] {
				if d := hasDeco(x.decos, "RequestMapping"); d != nil {
					base = annotPath(d)
				}
			}
		}
	case "jaxrs":
		base = annotPath(hasDeco(c.decos, "Path"))
	case "symfony":
		base = annotPath(hasDeco(c.decos, "Route"))
	case "asp":
		for _, x := range p.lineage(c) {
			if d := hasDeco(x.decos, "Route", "RoutePrefix"); d != nil {
				base = annotPath(d)
				break
			}
		}
		base = strings.ReplaceAll(base, "[controller]", strings.ToLower(strings.TrimSuffix(c.name, "Controller")))
	}
	var cds []*deco
	for _, x := range p.lineage(c) {
		cds = append(cds, x.decos...)
	}
	for _, f := range c.funcs {
		if f.body == nil || f.name == c.name || f.name == "constructor" || f.name == "__construct" {
			continue
		}
		decos := f.decos
		if kind == "spring" || kind == "jaxrs" { // annotations on the interface
			decos = append([]*deco{}, f.decos...)
			for _, x := range p.lineage(c)[1:] {
				for _, g := range x.funcs {
					if g.name == f.name && g.body == nil {
						decos = append(decos, g.decos...)
					}
				}
			}
		}
		m, pa, found, gql := "", "", false, false
		for _, d := range decos {
			n := strings.TrimSuffix(lastName(d.name), "Attribute")
			if v, ok := gqlVerbs[n]; ok && (kind == "spring" || hasDeco(c.decos, "Resolver") != nil) {
				m, pa, found, gql = v, f.name, true, true
				continue
			}
			if kind == "symfony" && n == "Route" {
				found, pa = true, annotPath(d)
				if m = annotMethod(d); m == "" {
					m = "ANY"
				}
				continue
			}
			if kind == "asp" && n == "Route" {
				found = true
				if t := annotPath(d); t != "" && pa == "" {
					pa = t
				}
				continue
			}
			if kind == "jaxrs" && n == "Path" {
				pa = annotPath(d)
				continue
			}
			if v, ok := annotVerbs[n]; ok && !(hasDeco(c.decos, "Resolver") != nil) {
				if m != "" && m != "GET" && v == "GET" {
					continue
				}
				m, found = v, true
				if t := annotPath(d); t != "" {
					pa = t
				}
				if n == "RequestMapping" {
					if x := annotMethod(d); x != "" {
						m = x
					}
				}
			}
		}
		if kind == "asp" && !found && !f.hidden && !f.static && p.isA(c, "Controller", "PageModel") && hasDeco(c.decos, "ApiController") == nil && hasDeco(f.decos, "NonAction") == nil {
			// Views controllers answer by the name of the method.
			found, m, pa = true, "GET", f.name
			if strings.HasPrefix(f.name, "OnPost") {
				m = "POST"
			} else if p.isA(c, "PageModel") && !strings.HasPrefix(f.name, "OnGet") {
				continue
			}
			base = strings.ToLower(strings.TrimSuffix(c.name, "Controller"))
		}
		if !found {
			continue
		}
		if kind == "asp" && pa == "" && base == "" && !gql && p.isA(c, "Controller") && hasDeco(c.decos, "ApiController") == nil {
			// [HttpPost] on a controller for pages: the address is /Account/Register.
			base, pa = strings.ToLower(strings.TrimSuffix(c.name, "Controller")), f.name
		}
		if m == "" {
			m = "ANY"
		}
		pa = strings.ReplaceAll(pa, "[action]", f.name)
		full := joinPath(base, pa)
		if strings.HasPrefix(pa, "~/") {
			full = pa[1:]
		}
		if gql {
			full = pa
		}
		r := &route{kind: kind, method: m, path: full, name: c.name + "." + f.name, file: c.file, line: f.line, metas: append(append([]*deco{}, decos...), cds...)}
		r.h = step{h: &val{fn: &closure{fn: f, env: p.module(c.file).scope, self: p.instance(c)}}, name: f.name, at: place{c.file, f.line, f.name}}
		if gql {
			r.shape = "nest"
		}
		r.params = pathParams(r.path)
		p.annotSteps(r, c, decos, kind)
		p.addRoute(r)
	}
}

var spelAuth = regexp.MustCompile(`(?i)hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasPermission`)

// everydayRoles: the annotation lets in a role that every user has.
func everydayRoles(args []*expr) bool {
	found := false
	for _, a := range args {
		if a != nil && a.op == xNamed && plain(a.name) == "policy" {
			continue
		}
		walk(a, func(x *expr) bool {
			if s, ok := x.str(); ok {
				for _, w := range strings.Split(s, ",") {
					found = found || everydayRole(strings.TrimSpace(w))
				}
			}
			return true
		})
	}
	return found
}

// annotSteps reads the checks named by annotations.
func (p *project) annotSteps(r *route, c *class, method []*deco, kind string) {
	if kind == "nest" {
		for _, g := range p.nestGlobals() {
			r.steps = append(r.steps, g)
		}
	}
	own := false
	apply := func(ds []*deco, onMethod bool) {
		for _, d := range ds {
			n := strings.TrimSuffix(lastName(d.name), "Attribute")
			at := place{c.file, d.line, n}
			add := func(f facts) {
				r.steps = append(r.steps, step{h: &val{guard: &guard{name: n, facts: f}}, name: n, at: at})
				own = own || onMethod
			}
			sign, role := fact{k: fSignIn, at: at}, fact{k: fRole, at: at}
			switch n {
			case "UseGuards":
				e := p.newEv(c.file, 2000)
				e.quiet = true
				for _, a := range d.args {
					v := e.eval(a, p.module(c.file).scope)
					r.steps = append(r.steps, step{h: v, name: strings.TrimPrefix(dotted(a), "new "), at: place{c.file, d.line, dotted(a)}})
				}
			case "Public", "AllowAnonymous", "PermitAll", "IsPublic", "SkipAuth", "NoAuth", "AllowAnon", "AnonymousAllowed", "Unauthenticated":
				if onMethod || !own {
					r.anon = true
				}
			case "Authorize", "Authenticated":
				if everydayRoles(d.args) {
					add(facts{sign})
				} else if namedArg(d.args, "Roles", "Policy") != nil || arg(&expr{args: d.args}, 0) != nil {
					add(facts{sign, role})
				} else {
					add(facts{sign})
				}
				if onMethod {
					r.anon = false
				}
			case "RolesAllowed", "Secured", "RequiresRoles", "RequiresPermissions", "HasRole", "RequireRole", "HasPermission", "RequirePermission", "SaCheckRole", "SaCheckPermission", "PreAuthorizeRole", "AdminOnly", "RequiresPermission":
				t := ""
				for _, a := range d.args {
					walk(a, func(x *expr) bool { t += " " + x.name; return true })
				}
				if n == "Secured" && !hasAny(t, "ADMIN", "MANAGER", "STAFF", "SUPER", "EDITOR", "MODERATOR", "Admin", "admin") && hasAny(t, "ROLE_USER", "AUTHENTICATED") || everydayRoles(d.args) {
					add(facts{sign})
				} else {
					add(facts{sign, role})
				}
			case "RequiresAuthentication", "LoginRequired", "RequiresUser", "SaCheckLogin", "PreAuthenticated", "RequireAuth", "Auth", "AuthRequired", "RequireLogin":
				add(facts{sign})
			case "IsGranted", "Security":
				t := ""
				for _, a := range d.args {
					walk(a, func(x *expr) bool { t += " " + x.name; return true })
				}
				switch {
				case hasAny(t, "IS_AUTHENTICATED", "ROLE_USER") || everydayRoles(d.args):
					add(facts{sign})
				case hasAny(t, "ROLE_"):
					add(facts{sign, role})
				default:
					add(facts{sign, {k: fAuthz, at: at}})
				}
			case "PreAuthorize", "PostAuthorize":
				t := ""
				for _, a := range d.args {
					walk(a, func(x *expr) bool { t += " " + x.name; return true })
				}
				f := facts{}
				if hasAny(t, "permitAll") {
					if onMethod {
						r.anon = true
					}
					continue
				}
				f = append(f, sign)
				if spelAuth.MatchString(t) && !regexp.MustCompile(`has(Any)?(Role|Authority)\(\W*(ROLE_)?USER\W*\)`).MatchString(t) {
					f = append(f, role)
				}
				if strings.Contains(t, "#") || hasAny(t, "returnObject", "@") {
					f = append(f, fact{k: fAuthz, at: at})
					for _, m := range regexp.MustCompile(`#(\w+)`).FindAllStringSubmatch(t, -1) {
						f = append(f, fact{k: fSelf, key: m[1], at: at})
					}
				}
				add(f)
			case "ValidateAntiForgeryToken", "AutoValidateAntiforgeryToken":
				add(facts{{k: fCSRF, at: at}})
			case "IgnoreAntiforgeryToken":
				r.csrfOff = true
			case "Roles", "Permissions", "RequirePermissions":
				// Data for a guard; it means nothing without one.
			case "ServiceFilter", "TypeFilter":
				for _, a := range d.args {
					if x := p.class(strings.Trim(dotted(a), "_.()"), c.file); x != nil {
						r.steps = append(r.steps, step{h: &val{cls: x}, name: x.name, at: at})
					}
				}
			default:
				// A project's own filter attribute or composed decorator.
				if kind == "asp" {
					if x := p.class(n+"Attribute", c.file); x != nil {
						r.steps = append(r.steps, step{h: &val{cls: x}, name: n, at: at})
					} else if x := p.class(n, c.file); x != nil && p.isA(x, "Attribute", "ActionFilterAttribute", "TypeFilterAttribute", "AuthorizeAttribute") {
						r.steps = append(r.steps, step{h: &val{cls: x}, name: n, at: at})
					}
				}
				if kind == "nest" && annotVerbs[n] == "" {
					if fs := p.funcs[n]; len(fs) > 0 { // const Auth = (...r) => applyDecorators(UseGuards(...))
						p.composed(r, fs[0], at)
					}
				}
				if (kind == "spring" || kind == "jaxrs") && annotVerbs[n] == "" {
					if f := guardFacts(n, at); len(f) > 0 && !hasAny(n, "Mapping", "Transactional", "Schema", "Api", "Operation", "Security", "SessionAttributes") {
						add(f)
					}
				}
			}
		}
	}
	var cds []*deco
	for _, x := range p.lineage(c) {
		cds = append(cds, x.decos...)
	}
	apply(cds, false)
	classAnon := r.anon
	r.anon = false
	apply(method, true)
	if classAnon && !own {
		r.anon = true
	}
	if m := p.match(r); m != nil {
		r.matched = m.name
		if m.anon {
			r.open = true
			return
		}
		r.steps = append([]step{{h: &val{guard: &guard{name: m.name, facts: m.facts}}, name: m.name, at: m.at}}, r.steps...)
	}
}

// composed reads applyDecorators(UseGuards(A), Roles(...)).
func (p *project) composed(r *route, f *fn, at place) {
	e := p.newEv(f.file, 2000)
	e.quiet = true
	walkStmts(f.body, true, func(x *expr) bool {
		if _, n := callee(x); n == "UseGuards" {
			for _, a := range x.args {
				v := e.eval(a, p.module(f.file).scope)
				r.steps = append(r.steps, step{h: v, name: strings.TrimPrefix(dotted(a), "new "), at: at})
			}
			return false
		}
		if _, n := callee(x); n == "Roles" || n == "SetMetadata" {
			var as []*expr
			as = append(as, x.args...)
			name := n
			if n == "SetMetadata" && len(x.args) > 0 {
				name, _ = x.args[0].str()
				if name == "" {
					name = lastName(dotted(x.args[0]))
				}
			}
			r.metas = append(r.metas, &deco{name: name, args: as, line: at.line})
		}
		return true
	})
}

// nestGlobals are the guards of the whole application.
func (p *project) nestGlobals() []step {
	if p.nestSet {
		return p.nestAll
	}
	p.nestSet = true
	for _, f := range p.files {
		if f.lang != js {
			continue
		}
		visit := func(x *expr) bool {
			if x.op == xObj {
				if k := x.key("provide"); k != nil && dotted(k) == "APP_GUARD" {
					if u := x.key("useClass", "useExisting"); u != nil {
						e := p.newEv(f, 2000)
						e.quiet = true
						p.nestAll = append(p.nestAll, step{h: e.eval(u, p.module(f).scope), name: dotted(u), at: place{f, x.line, dotted(u)}})
					}
				}
			}
			if _, n := callee(x); n == "useGlobalGuards" {
				e := p.newEv(f, 2000)
				e.quiet = true
				for _, a := range x.args {
					p.nestAll = append(p.nestAll, step{h: e.eval(a, p.module(f).scope), name: strings.TrimSuffix(strings.TrimPrefix(dotted(a), "new "), "()"), at: place{f, x.line, dotted(a)}})
				}
			}
			return true
		}
		for _, c := range f.classes {
			for _, d := range c.decos {
				if d.name == "Module" {
					for _, a := range d.args {
						walk(a, visit)
					}
				}
			}
		}
		for _, x := range f.funcs {
			walkStmts(x.body, false, visit)
		}
	}
	return p.nestAll
}

// matcher is a rule for addresses in the settings of the application:
// Spring's requestMatchers, Symfony's access_control.
type matcher struct {
	path   string
	method string
	facts  facts
	anon   bool
	name   string
	at     place
	kinds  string
}

func (p *project) match(r *route) *matcher {
	for i := range p.matchers {
		m := &p.matchers[i]
		if !strings.Contains(m.kinds, r.kind) || m.method != "" && m.method != r.method {
			continue
		}
		if m.path == "" || matches(m.path, r.path) {
			return m
		}
	}
	return nil
}

// matches compares an address with an ant pattern or a prefix.
func matches(pat, p string) bool {
	pat = "/" + strings.TrimPrefix(pat, "/")
	ps, xs := strings.Split(strings.Trim(pat, "/"), "/"), strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range ps {
		if s == "**" || s == "*" && i == len(ps)-1 && strings.HasSuffix(pat, "/**") {
			return true
		}
		if i >= len(xs) {
			return false
		}
		if ok, _ := path.Match(s, xs[i]); !ok && !strings.HasPrefix(s, "{") {
			return false
		}
	}
	return len(ps) == len(xs)
}

// readSecurity collects the rules that hold for the whole application.
func (p *project) readSecurity() {
	for _, f := range p.files {
		if f.lang == java || f.lang == kt {
			for _, x := range f.funcs {
				walkStmts(x.body, false, func(q *expr) bool {
					_, n := callee(q)
					switch n {
					case "authorizeHttpRequests", "authorizeRequests", "authorizeExchange", "requestMatchers", "antMatchers", "pathMatchers", "mvcMatchers", "anyRequest", "authenticated", "hasRole", "permitAll":
						if p.springDone[x] {
							return true
						}
						if p.springDone == nil {
							p.springDone = map[*fn]bool{}
						}
						p.springDone[x] = true
						p.springRules(f, x)
						return true
					}
					return true
				})
				walkStmts(x.body, true, func(q *expr) bool {
					recv, n := callee(q)
					switch n {
					case "disable":
						if hasAny(strings.ToLower(dotted(recv)), "csrf") || recv != nil && recv.op == xIdent && recv.name == "csrf" {
							p.setup.csrfOff = place{f, q.line, "csrf"}
						}
					case "csrf":
						for _, a := range q.args {
							if t := dotted(a); strings.Contains(t, "disable") {
								p.setup.csrfOff = place{f, q.line, "csrf"}
							}
						}
					case "sessionCreationPolicy":
						if len(q.args) > 0 && strings.Contains(dotted(q.args[0]), "STATELESS") {
							p.setup.stateless = true
						}
					case "httpBasic", "formLogin", "oauth2Login":
						if n == "formLogin" {
							p.setup.cookies = true
						}
					}
					if q.op == xMember && q.name == "disable" && strings.Contains(strings.ToLower(dotted(q.x)), "csrf") {
						p.setup.csrfOff = place{f, q.line, "csrf"}
					}
					return true
				})
			}
		}
		if f.lang == cs {
			look := func(ss []*stmt) {
				walkStmts(ss, true, func(q *expr) bool {
					if q.op == xAssign && q.x != nil && q.x.name == "FallbackPolicy" {
						at := place{f, q.line, "FallbackPolicy"}
						p.matchers = append(p.matchers, matcher{facts: facts{{k: fSignIn, at: at}}, name: "FallbackPolicy", at: at, kinds: "asp aspnet"})
					}
					if q.op == xNew && lastName(dotted(q.x)) == "AuthorizeFilter" {
						at := place{f, q.line, "AuthorizeFilter"}
						p.matchers = append(p.matchers, matcher{facts: facts{{k: fSignIn, at: at}}, name: "AuthorizeFilter", at: at, kinds: "asp"})
					}
					if q.op == xNew && strings.Contains(dotted(q.x), "AutoValidateAntiforgeryToken") {
						p.setup.csrf = place{f, q.line, "AutoValidateAntiforgeryToken"}
					}
					if recv, n := callee(q); n == "RequireAuthorization" && recv != nil && strings.Contains(dotted(recv), "MapController") {
						at := place{f, q.line, n}
						p.matchers = append(p.matchers, matcher{facts: facts{{k: fSignIn, at: at}}, name: n, at: at, kinds: "asp"})
					}
					return true
				})
			}
			look(f.top)
			for _, x := range f.funcs {
				if !x.lambda {
					look(x.body)
				}
			}
		}
	}
	p.symfonyRules()
}

// springRules reads .requestMatchers("/admin/**").hasRole("ADMIN") in the
// order it is written.
func (p *project) springRules(f *file, x *fn) {
	var paths []string
	method := ""
	pend := false
	var chain func(q *expr)
	apply := func(n string, q *expr) {
		at := place{f, q.line, n}
		sign, role := fact{k: fSignIn, at: at}, fact{k: fRole, at: at}
		var fs facts
		anon := false
		switch n {
		case "permitAll", "anonymous":
			anon = true
		case "authenticated", "fullyAuthenticated", "rememberMe":
			fs = facts{sign}
		case "denyAll":
			fs = facts{sign, role}
		case "hasRole", "hasAuthority", "hasAnyRole", "hasAnyAuthority":
			fs = facts{sign, role}
			if len(q.args) == 1 {
				if s, _ := q.args[0].str(); everydayRole(s) {
					fs = facts{sign}
				}
			}
			if n == "hasAnyRole" || n == "hasAnyAuthority" {
				for _, a := range q.args {
					if s, _ := a.str(); everydayRole(s) {
						fs = facts{sign}
					}
				}
			}
		case "access":
			fs = facts{sign, {k: fAuthz, at: at}}
		default:
			return
		}
		if !pend {
			return
		}
		pend = false
		name := "the rules in " + f.path
		for _, q := range paths {
			p.matchers = append(p.matchers, matcher{path: q, method: method, facts: fs, anon: anon, name: name, at: at, kinds: "spring jaxrs"})
		}
	}
	chain = func(q *expr) {
		if q == nil {
			return
		}
		if q.op == xLambda && q.fn != nil {
			for _, s := range q.fn.body {
				chain(s.x)
			}
			return
		}
		if q.op != xCall {
			return
		}
		recv, n := callee(q)
		chain(recv)
		switch n {
		case "requestMatchers", "antMatchers", "pathMatchers", "mvcMatchers", "regexMatchers":
			paths, method, pend = nil, "", true
			for _, a := range q.args {
				walk(a, func(y *expr) bool {
					if y.op == xStr {
						paths = append(paths, y.name)
					}
					if y.op == xMember && dotted(y.x) == "HttpMethod" {
						method = y.name
					}
					return true
				})
			}
			if len(paths) == 0 {
				paths = []string{"/$none"}
				if method != "" {
					paths = []string{""}
				}
			}
			return
		case "anyRequest", "anyExchange":
			paths, method, pend = []string{""}, "", true
			return
		}
		apply(n, q)
		for _, a := range q.args {
			chain(a)
		}
	}
	for _, s := range x.body {
		chain(s.x)
	}
}

var accessLine = regexp.MustCompile(`(?m)^\s*-\s*\{\s*path:\s*['"]?\^?([^,'"}]+)['"]?\s*,.*?roles?:\s*\[?['"]?([A-Z_]+)`)

func (p *project) symfonyRules() {
	for _, t := range p.texts {
		if !strings.HasSuffix(t.Path, "security.yaml") && !strings.HasSuffix(t.Path, "security.yml") {
			continue
		}
		for _, m := range accessLine.FindAllStringSubmatch(t.Text, -1) {
			at := place{name: t.Path}
			fs := facts{{k: fSignIn, at: at}}
			anon := false
			switch {
			case m[2] == "PUBLIC_ACCESS" || m[2] == "IS_AUTHENTICATED_ANONYMOUSLY":
				anon = true
			case strings.HasPrefix(m[2], "IS_AUTHENTICATED"), everydayRole(m[2]):
			default:
				fs = append(fs, fact{k: fRole, at: at})
			}
			pa := strings.TrimSuffix(strings.TrimSpace(m[1]), "$")
			p.matchers = append(p.matchers, matcher{path: strings.TrimSuffix(pa, "/") + "/**", facts: fs, anon: anon, name: t.Path, at: at, kinds: "symfony"})
			p.matchers = append(p.matchers, matcher{path: pa, facts: fs, anon: anon, name: t.Path, at: at, kinds: "symfony"})
		}
	}
}

// metaOf finds data a guard asks for: @Roles("admin"), @Public().
func (r *route) metaOf(key string) *deco {
	k := plain(key)
	for _, x := range []string{"key", "metadata", "decorator", "is"} {
		k = strings.TrimSuffix(k, x)
	}
	k = strings.TrimPrefix(k, "is")
	if k == "" {
		return nil
	}
	for _, d := range r.metas {
		n := strings.TrimPrefix(plain(d.name), "is")
		if n == k || n+"s" == k || n == k+"s" || strings.HasSuffix(k, n) && len(n) > 3 || strings.HasSuffix(n, k) && len(k) > 3 {
			return d
		}
	}
	return nil
}

// identityCall handles the UserManager of ASP.NET Identity.
func (e *ev) identityCall(c *callSite) (*val, bool) {
	if e.file.lang != cs || c.recv == nil || !strings.Contains(c.recv.typ, "UserManager") && !hasAny(plain(dotted(c.recvx)), "usermanager") {
		return nil, false
	}
	line := c.line()
	a0, a1, a2 := argAt(c.args, 0), argAt(c.args, 1), argAt(c.args, 2)
	find := func(field string, v *val) (*val, bool) {
		o := e.newOp(opRead, "user", line, c.text())
		o.conds = []cond{{field: field, v: v}}
		return recordOf(o, line), true
	}
	switch strings.TrimSuffix(plain(c.name), "async") {
	case "getuser":
		return find("id", &val{id: idTrusted, from: e.at(line, "User")})
	case "getuserid", "getusername":
		return &val{id: idTrusted, from: e.at(line, "User"), field: "id"}, true
	case "findbyid":
		return find("id", a0)
	case "findbyname":
		return find("username", a0)
	case "findbyemail":
		return find("email", a0)
	case "generatepasswordresettoken", "generateemailconfirmationtoken", "generatechangeemailtoken":
		return &val{lib: "resettoken", line: line}, true
	case "checkpassword":
		if a0 != nil && a0.op != nil {
			a0.op.tests = append(a0.op.tests, test{"password", a1, line, "=="})
		}
		f := facts{{k: fProof, at: e.at(line, c.name)}}
		return &val{pos: f}, true
	case "resetpassword", "changepassword", "addpassword", "changeemail":
		if a0 == nil || a0.op == nil {
			return &val{}, true
		}
		field := "password"
		if plain(c.name) == "changeemailasync" || plain(c.name) == "changeemail" {
			field = "email"
			a1, a2 = a2, a1
		}
		w := a2
		if strings.HasPrefix(plain(c.name), "add") {
			w = a1
		} else if a1 == nil || a1.lib != "resettoken" { // the old password, or a code from an e-mail
			base := e.facts
			e.facts = e.facts.and(facts{{k: fProof, at: e.at(line, c.name)}})
			e.write(a0, field, w, line)
			e.facts = base
			return &val{}, true
		}
		e.write(a0, field, w, line)
		return &val{}, true
	case "addtorole", "addtoroles":
		if a0 != nil && a0.op != nil {
			e.write(a0, "role", a1, line)
		}
		return &val{}, true
	}
	return nil, false
}
