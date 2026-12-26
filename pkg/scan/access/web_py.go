// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"sort"
	"strings"
)

// Django, Django REST framework and Flask class-based views.

// djangoPath is path("orders/<int:pk>/", views.detail).
func (e *ev) djangoPath(c *callSite, at place) *val {
	p := textOf(argAt(c.args, 0))
	h := argAt(c.args, 1)
	if h == nil {
		h = c.named["view"]
	}
	r := &router{kind: "urls", at: at}
	e.p.routers = append(e.p.routers, r)
	out := &val{router: r, line: c.line()}
	if h == nil {
		return out
	}
	if subs := routersIn(h, 0); len(subs) > 0 && h.fn == nil {
		for _, s := range subs {
			e.mount(r, p, s, at)
		}
		return out
	}
	if h.cls != nil {
		e.p.methodView(r, p, h.cls, h, at)
		return out
	}
	r.add(&entry{kind: enRoute, method: "ANY", path: p, at: at, h: step{h: h, name: lastName(dotted(argx(c, 1))), at: at}})
	return out
}

func routersIn(v *val, depth int) []*router {
	if v == nil || depth > 5 {
		return nil
	}
	var out []*router
	if v.router != nil {
		return []*router{v.router}
	}
	for _, x := range v.list {
		out = append(out, routersIn(x, depth+1)...)
	}
	for _, x := range v.parts {
		out = append(out, routersIn(x, depth+1)...)
	}
	return out
}

var viewVerbs = []string{"get", "post", "put", "patch", "delete"}

// What the ready-made views of Django and DRF answer to.
var readyViews = map[string][][2]string{
	"ListAPIView":                  {{"GET", "list"}},
	"RetrieveAPIView":              {{"GET", "retrieve"}},
	"CreateAPIView":                {{"POST", "create"}},
	"DestroyAPIView":               {{"DELETE", "destroy"}},
	"UpdateAPIView":                {{"PUT", "update"}},
	"ListCreateAPIView":            {{"GET", "list"}, {"POST", "create"}},
	"RetrieveUpdateAPIView":        {{"GET", "retrieve"}, {"PUT", "update"}},
	"RetrieveDestroyAPIView":       {{"GET", "retrieve"}, {"DELETE", "destroy"}},
	"RetrieveUpdateDestroyAPIView": {{"GET", "retrieve"}, {"PUT", "update"}, {"DELETE", "destroy"}},
	"DetailView":                   {{"GET", "retrieve"}},
	"ListView":                     {{"GET", "list"}},
	"UpdateView":                   {{"POST", "update"}},
	"DeleteView":                   {{"POST", "destroy"}},
	"CreateView":                   {{"POST", "create"}},
	"ModelViewSet":                 {{"GET", "list"}, {"POST", "create"}, {"GET", "retrieve"}, {"PUT", "update"}, {"DELETE", "destroy"}},
	"ReadOnlyModelViewSet":         {{"GET", "list"}, {"GET", "retrieve"}},
	"ListModelMixin":               {{"GET", "list"}},
	"RetrieveModelMixin":           {{"GET", "retrieve"}},
	"CreateModelMixin":             {{"POST", "create"}},
	"UpdateModelMixin":             {{"PUT", "update"}},
	"DestroyModelMixin":            {{"DELETE", "destroy"}},
}

// methodView adds a route for each method of a class-based view.
func (p *project) methodView(r *router, path string, c *class, h *val, at place) {
	seen := map[string]bool{}
	add := func(m, action string) {
		if seen[m] {
			return
		}
		seen[m] = true
		st := p.viewSteps(c, action)
		if h != nil && h.guard != nil { // login_required(View.as_view())
			st = append(st, step{h: &val{guard: h.guard}, name: h.guard.name, at: at})
		}
		r.add(&entry{kind: enRoute, method: m, path: path, at: at, view: c, action: action, steps: st})
	}
	for _, m := range viewVerbs {
		if f := p.method(c, m); f != nil {
			add(strings.ToUpper(m), m)
		}
	}
	for _, b := range p.bases(c) {
		for _, x := range readyViews[lastName(b)] {
			add(x[0], x[1])
		}
	}
}

// viewSteps are the checks named on the class or on its method.
func (p *project) viewSteps(c *class, action string) []step {
	var out []step
	e := p.newEv(c.file, 20_000)
	e.quiet = true
	use := func(ds []*deco, f *file) {
		s := p.module(f).scope
		for _, d := range ds {
			n := lastName(d.name)
			switch n {
			case "action", "route", "swagger_auto_schema", "extend_schema", "expose", "doc", "response", "marshal_with", "expect", "property", "transaction", "atomic", "extend_schema_view", "never_cache":
				continue
			case "method_decorator":
				if len(d.args) > 0 {
					if m := namedArg(d.args, "name"); m != nil {
						if t, ok := m.str(); ok && t != "dispatch" && t != action {
							continue
						}
					}
					a := d.args[0]
					for _, x := range append([]*expr{a}, listArgs(a)...) {
						if x.op == xArr {
							continue
						}
						out = append(out, step{h: e.eval(x, s), name: dotted(x), at: place{f, d.line, n}})
					}
				}
				continue
			}
			out = append(out, step{h: e.decoValue(d, s), name: d.name, at: place{f, d.line, d.name}})
		}
	}
	for _, x := range p.lineage(c) {
		use(x.decos, x.file)
		for _, fl := range x.fields {
			if (fl.name == "decorators" || fl.name == "method_decorators") && fl.init != nil {
				for _, a := range listArgs(fl.init) {
					out = append(out, step{h: e.eval(a, p.module(x.file).scope), name: dotted(a), at: place{x.file, fl.line, dotted(a)}})
				}
			}
		}
	}
	if f := p.method(c, action); f != nil {
		use(f.decos, f.file)
	}
	if f := p.method(c, "dispatch"); f != nil {
		use(f.decos, f.file)
	}
	return out
}

func listArgs(x *expr) []*expr {
	if x != nil && x.op == xArr {
		return x.args
	}
	return nil
}

// viewset adds the routes of router.register("orders", OrderViewSet).
func (e *ev) viewset(r *router, prefix string, c *class, at place) {
	p := e.p
	base := strings.TrimSuffix(prefix, "/")
	pk := "/{" + p.lookupName(c) + "}"
	add := func(m, action, path string) {
		for _, en := range r.list {
			if en.view == c && en.action == action {
				return
			}
		}
		if !r.bare {
			path += "/"
		}
		r.add(&entry{kind: enRoute, method: m, path: path, at: at, view: c, action: action, steps: p.viewSteps(c, action)})
	}
	for _, x := range []struct{ m, a, p string }{{"GET", "list", ""}, {"POST", "create", ""}, {"GET", "retrieve", pk}, {"PUT", "update", pk}, {"PATCH", "partial_update", pk}, {"DELETE", "destroy", pk}} {
		if p.method(c, x.a) != nil {
			add(x.m, x.a, base+x.p)
		}
	}
	for _, b := range p.bases(c) {
		for _, x := range readyViews[lastName(b)] {
			pa := ""
			if x[1] != "list" && x[1] != "create" {
				pa = pk
			}
			if x[1] == "update" && p.method(c, "partial_update") != nil && p.method(c, "update") == nil {
				continue
			}
			add(x[0], x[1], base+pa)
		}
	}
	for _, x := range p.lineage(c) {
		for _, f := range x.funcs {
			d := hasDeco(f.decos, "action", "detail_route", "list_route")
			if d == nil {
				continue
			}
			pa, m := base+"/"+f.name, "GET"
			if v := namedArg(d.args, "detail"); v != nil && v.name == "true" || d.name == "detail_route" {
				pa = base + pk + "/" + f.name
			}
			if v := namedArg(d.args, "methods"); v != nil {
				e2 := p.newEv(f.file, 2000)
				e2.quiet = true
				m = methodsOf(e2.eval(v, &scope{}), "GET")
			}
			add(m, f.name, pa)
		}
	}
}

// lookupField is the field a view finds its record by, and lookupName the
// name it has in the address.
func (p *project) lookupField(c *class) string {
	for _, n := range []string{"lookup_field", "slug_field"} {
		if f, _ := p.fieldOf(c, n); f != nil {
			if t, ok := f.init.str(); ok && t != "pk" {
				return t
			}
		}
	}
	return "id"
}

func (p *project) lookupName(c *class) string {
	for _, n := range []string{"lookup_url_kwarg", "pk_url_kwarg", "slug_url_kwarg"} {
		if f, _ := p.fieldOf(c, n); f != nil {
			if t, ok := f.init.str(); ok {
				return t
			}
		}
	}
	if n := p.lookupField(c); n != "id" {
		return n
	}
	return "pk"
}

// drfDefault is what the settings ask of every API view.
func (p *project) drfDefault(r *route) func(*ev) {
	list, ok := p.drfDefaults()
	if !ok {
		return nil
	}
	return func(e *ev) {
		e.drfPermissions(r, list, &step{name: "DEFAULT_PERMISSION_CLASSES"})
	}
}

func (p *project) drfDefaults() ([]*val, bool) {
	if p.drfSet {
		return p.drfList, p.drfList != nil
	}
	p.drfSet = true
	for _, f := range p.files {
		if f.lang != py || !strings.Contains(f.path, "settings") {
			continue
		}
		for _, s := range f.top {
			if s.kind != sExpr || s.x == nil || s.x.op != xAssign || s.x.x == nil || s.x.x.name != "REST_FRAMEWORK" {
				continue
			}
			if v := s.x.args[0].key("DEFAULT_PERMISSION_CLASSES"); v != nil {
				for _, a := range v.args {
					if t, ok := a.str(); ok {
						w := &val{lib: "name:" + lastName(t)}
						if c := p.class(lastName(t), f); c != nil {
							w = &val{cls: c}
						}
						p.drfList = append(p.drfList, w)
					}
				}
			}
		}
	}
	return p.drfList, p.drfList != nil
}

// drfPermissions applies a list of permission classes.
func (e *ev) drfPermissions(r *route, list []*val, st *step) {
	at := st.at
	if at.file == nil {
		at = place{r.file, r.line, st.name}
	}
	r.anon = false
	for _, v := range list {
		if v == nil {
			continue
		}
		name := lastPart(strings.ReplaceAll(v.lib, "#", "."))
		c := v.cls
		if c == nil && v.obj != nil {
			c = v.obj.cls
		}
		if c != nil {
			name = c.name
		}
		at.name = name
		switch name {
		case "AllowAny":
			continue
		case "IsAuthenticatedOrReadOnly", "DjangoModelPermissionsOrAnonReadOnly":
			if r.isWrite() {
				e.grant(facts{{k: fSignIn, at: at}}, name)
			}
			continue
		case "IsAuthenticated", "TokenHasScope", "TokenHasReadWriteScope":
			e.grant(facts{{k: fSignIn, at: at}}, name)
			continue
		case "IsAdminUser", "DjangoModelPermissions", "DjangoObjectPermissions", "IsSuperUser":
			e.grant(facts{{k: fSignIn, at: at}, {k: fRole, at: at}}, name)
			continue
		}
		if c == nil {
			e.grant(guardFacts(name, at), name)
			continue
		}
		e.perms = append(e.perms, c)
		if f := e.p.method(c, "has_permission"); f != nil {
			save := e.file
			e.file = f.file
			args := []*val{e.request(), e.view}
			if r.shape == "graphql" { // has_permission(self, source, info)
				args = []*val{nil, {obj: &object{fields: map[string]*val{"context": e.request()}, order: []string{"context"}}}}
			}
			res := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, e.p.instance(c), args, nil)
			e.file = save
			e.dead = false
			pos, _ := res.truthy()
			if len(pos) > 0 {
				e.grant(pos, name)
			} else if res != nil && !res.lit {
				e.grant(guardFacts(name, at), name)
			}
		} else if e.p.isA(c, "IsAuthenticated") {
			e.grant(facts{{k: fSignIn, at: at}}, name)
		} else if e.p.isA(c, "IsAdminUser") {
			e.grant(facts{{k: fSignIn, at: at}, {k: fRole, at: at}}, name)
		}
	}
}

// runView runs a class-based view.
func (e *ev) runView(r *route) *val {
	p, c := e.p, r.view
	e.file = c.file
	self := &val{typ: c.name, obj: &object{cls: c, fields: map[string]*val{}}}
	self.obj.set("request", e.request())
	self.obj.set("kwargs", e.part(srcPath, ""))
	self.obj.set("action", text(r.action))
	self.obj.set("args", nil)
	e.view = self
	line := r.line
	drf := p.isA(c, "APIView", "GenericAPIView", "ViewSet", "GenericViewSet", "ModelViewSet", "ReadOnlyModelViewSet", "ViewSetMixin") || len(readyKind(p, c)) > 0 && strings.Contains(readyKind(p, c), "API")
	// Checks named by base classes.
	for _, x := range p.lineage(c) {
		for _, b := range append([]string{x.name}, x.bases...) {
			at := place{x.file, x.line, lastName(b)}
			switch lastName(b) {
			case "LoginRequiredMixin", "AccessMixin", "MethodViewWithLogin":
				e.grant(facts{{k: fSignIn, at: at}}, lastName(b))
			case "PermissionRequiredMixin", "StaffuserRequiredMixin", "SuperuserRequiredMixin", "StaffRequiredMixin":
				e.grant(facts{{k: fSignIn, at: at}, {k: fRole, at: at}}, lastName(b))
			case "UserPassesTestMixin":
				if f := p.method(c, "test_func"); f != nil {
					v := e.run(&closure{fn: f, env: p.module(f.file).scope}, self, nil, nil)
					e.dead = false
					pos, _ := v.truthy()
					e.settle(pos)
					if len(pos) == 0 {
						pos = facts{{k: fSignIn, at: at}, {k: fAuthz, at: at}}
					}
					e.grant(pos, "test_func")
				}
			}
		}
	}
	if drf {
		var list []*val
		found := false
		if f := p.method(c, "get_permissions"); f != nil {
			v := e.run(&closure{fn: f, env: p.module(f.file).scope}, self, nil, nil)
			e.dead = false
			e.permList(r, v, r.action)
			found = true
		}
		if fl, own := p.fieldOf(c, "permission_classes"); fl != nil && !found {
			e2 := e.eval(fl.init, p.module(own.file).scope)
			list, found = flatten(e2.listOrNil()), true
			if e2 != nil && len(e2.list) == 0 {
				list = nil
			}
			e.drfPermissions(r, list, &step{name: "permission_classes", at: place{own.file, fl.line, "permission_classes"}})
		}
		if f := p.method(c, r.action); f != nil {
			if d := hasDeco(f.decos, "action"); d != nil {
				if x := namedArg(d.args, "permission_classes"); x != nil {
					e.facts = nil
					e.drfPermissions(r, e.eval(x, p.module(f.file).scope).listOrNil(), &step{name: "permission_classes", at: place{f.file, d.line, "permission_classes"}})
					found = true
				}
			}
		}
		if !found {
			if list, ok := p.drfDefaults(); ok {
				e.drfPermissions(r, list, &step{name: "DEFAULT_PERMISSION_CLASSES"})
			}
		}
	}
	r.start = e.facts
	if f := p.method(c, r.action); f != nil {
		args, named := e.args(r, f, true)
		for i, q := range f.params {
			if i > 0 && plain(q.name) == "request" && i-1 < len(args) {
				args[i-1] = e.request()
			}
		}
		v := e.run(&closure{fn: f, env: p.module(f.file).scope}, self, args, named)
		e.dead = false
		return v
	}
	// The library's own code.
	save := func(update *val) {
		data := e.formBody(c, line)
		hook := "perform_create"
		if update != nil {
			hook = "perform_update"
		}
		ser := &val{lib: "serializer", src: srcBody, whole: true, limit: data.limit, keys: data.keys, line: line}
		ser.parts = nil
		if update != nil && update.op == nil && update.id != idNone { // get_object() gives the caller himself
			ser.base = e.callerRecord(update, e.viewModel(c), line)
		} else if update != nil {
			ser.base = update.op
		} else {
			ser.model = e.viewModel(c)
		}
		for _, h := range []string{hook, "form_valid"} {
			if f := p.method(c, h); f != nil {
				e.run(&closure{fn: f, env: p.module(f.file).scope}, self, []*val{ser}, nil)
				e.dead = false
				return
			}
		}
		e.saveSerializer(ser, nil, nil, line)
	}
	switch r.action {
	case "list":
		return e.queryset(self, line)
	case "retrieve":
		return e.getObject(self, line)
	case "create":
		save(nil)
	case "update", "partial_update":
		save(e.getObject(self, line))
	case "destroy":
		v := e.getObject(self, line)
		if f := p.method(c, "perform_destroy"); f != nil {
			e.run(&closure{fn: f, env: p.module(f.file).scope}, self, []*val{v}, nil)
			e.dead = false
			return nil
		}
		if v != nil && v.op != nil {
			o := e.newOp(opDelete, v.op.res, line, r.name)
			o.base = v.op
		}
	}
	return nil
}

// permList reads what get_permissions gives back: instances, or a choice.
func (e *ev) permList(r *route, v *val, action string) {
	var list []*val
	var walk func(*val, int)
	walk = func(x *val, d int) {
		if x == nil || d > 5 {
			return
		}
		if x.cls != nil || x.obj != nil && x.obj.cls != nil || strings.HasPrefix(x.lib, "mod:") || strings.HasPrefix(x.lib, "name:") {
			list = append(list, x)
			return
		}
		for _, y := range x.list {
			walk(y, d+1)
		}
		for _, y := range x.parts {
			walk(y, d+1)
		}
	}
	walk(v, 0)
	if len(list) > 0 {
		e.drfPermissions(r, list, &step{name: "get_permissions"})
	}
}

func readyKind(p *project, c *class) string {
	for _, b := range p.bases(c) {
		if _, ok := readyViews[lastName(b)]; ok {
			return lastName(b)
		}
	}
	return ""
}

func (p *project) fieldOf(c *class, name string) (*field, *class) {
	for _, x := range p.lineage(c) {
		for _, f := range x.fields {
			if f.name == name && f.init != nil {
				return f, x
			}
		}
	}
	return nil, nil
}

func (e *ev) viewModel(c *class) string {
	if fl, own := e.p.fieldOf(c, "model"); fl != nil {
		if m := e.modelOf(e.eval(fl.init, e.p.module(own.file).scope)); m != "" {
			return m
		}
	}
	if fl, own := e.p.fieldOf(c, "queryset"); fl != nil {
		save := e.quiet
		e.quiet = true
		v := e.eval(fl.init, e.p.module(own.file).scope)
		e.quiet = save
		if v != nil && v.op != nil {
			return v.op.res
		}
		if v != nil && v.model != "" {
			return v.model
		}
	}
	if sc := e.serializerOf(c); sc != nil {
		if m := e.metaModel(sc); m != "" {
			return m
		}
	}
	return resource(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(c.name, "ViewSet"), "APIView"), "View"), "List"), "Detail"))
}

// queryset is what the view may work on.
func (e *ev) queryset(self *val, line int32) *val {
	c := self.obj.cls
	if f := e.p.method(c, "get_queryset"); f != nil && !e.running(f) {
		v := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, self, nil, nil)
		e.dead = false
		if v != nil && v.model != "" && v.op == nil {
			return recordOf(e.newOp(opList, v.model, line, "get_queryset()"), line)
		}
		if v != nil {
			if r := v.record(); r != nil {
				return r
			}
			return v
		}
	}
	if fl, own := e.p.fieldOf(c, "queryset"); fl != nil {
		v := e.eval(fl.init, e.p.module(own.file).scope)
		if v != nil && v.op != nil {
			v.op.line, v.op.file = line, e.file
			return v
		}
		if v != nil && v.model != "" {
			return recordOf(e.newOp(opList, v.model, line, "queryset"), line)
		}
	}
	return recordOf(e.newOp(opList, e.viewModel(c), line, "queryset"), line)
}

func (e *ev) running(f *fn) bool {
	for _, x := range e.stack {
		if x == f {
			return true
		}
	}
	return false
}

// getObject is self.get_object(): the queryset narrowed by the address.
func (e *ev) getObject(self *val, line int32) *val {
	c := self.obj.cls
	if f := e.p.method(c, "get_object"); f != nil && !e.running(f) {
		v := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, self, nil, nil)
		e.dead = false
		return v
	}
	q := e.queryset(self, line)
	if q == nil || q.op == nil {
		return q
	}
	o := e.newOp(opRead, q.op.res, line, "get_object()")
	o.conds = append(append([]cond{}, q.op.conds...), cond{field: e.p.lookupField(c), v: &val{src: srcPath, key: e.p.lookupName(c), line: line}})
	v := recordOf(o, line)
	for _, pc := range e.perms {
		f := e.p.method(pc, "has_object_permission")
		if f == nil {
			continue
		}
		res := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, e.p.instance(pc), []*val{e.request(), self, v}, nil)
		e.dead = false
		pos, _ := res.truthy()
		e.settle(pos)
		if len(pos) == 0 && res != nil && !(res.lit && res.truth > 0) {
			pos = facts{{k: fOwn, op: o}, {k: fAuthz}}
			o.owned = true
		}
		e.facts = e.facts.and(pos)
	}
	return v
}

func (e *ev) serializerOf(c *class) *class {
	for _, n := range []string{"serializer_class", "form_class"} {
		if fl, own := e.p.fieldOf(c, n); fl != nil {
			return e.p.class(lastName(dotted(fl.init)), own.file)
		}
	}
	return nil
}

func meta(c *class) *class {
	for _, i := range c.inner {
		if i.name == "Meta" {
			return i
		}
	}
	return nil
}

func (e *ev) metaModel(c *class) string {
	for _, x := range e.p.lineage(c) {
		if m := meta(x); m != nil {
			for _, f := range m.fields {
				if f.name == "model" && f.init != nil {
					return resource(lastName(dotted(f.init)))
				}
			}
		}
	}
	return ""
}

// formFields are the fields a serializer or form accepts. all is true for
// "__all__" and for a list of exceptions.
func (e *ev) formFields(c *class) (keys []string, all bool) {
	skip := map[string]bool{}
	for _, x := range e.p.lineage(c) {
		if m := meta(x); m != nil {
			for _, f := range m.fields {
				if f.init == nil {
					continue
				}
				switch f.name {
				case "fields":
					if t, ok := f.init.str(); ok && t == "__all__" {
						all = true
					}
					for _, a := range f.init.args {
						if t, ok := a.str(); ok {
							keys = append(keys, t)
						}
					}
				case "exclude":
					all = true
					fallthrough
				case "read_only_fields":
					for _, a := range f.init.args {
						if t, ok := a.str(); ok {
							skip[t] = true
						}
					}
				case "extra_kwargs":
					for _, a := range f.init.args {
						if len(a.args) > 0 {
							if v := a.args[0].key("read_only"); v != nil && v.name == "true" {
								k := a.name
								if k == "" {
									k, _ = a.x.str()
								}
								skip[k] = true
							}
						}
					}
				}
			}
		}
		for _, f := range x.fields {
			if f.init != nil && f.init.op == xCall {
				if v := namedArg(f.init.args, "read_only"); v != nil && v.name == "true" || hasAny(dotted(f.init.x), "SerializerMethodField", "ReadOnlyField", "HiddenField") {
					skip[f.name] = true
				} else if len(keys) == 0 && !all {
					keys = append(keys, f.name)
				}
			}
		}
	}
	// Fields that create() and update() fill in themselves:
	// Comment.objects.create(author=author, **validated_data).
	for _, x := range e.p.lineage(c) {
		for _, f := range x.funcs {
			if f.name != "create" && f.name != "update" && f.name != "save" {
				continue
			}
			walkStmts(f.body, true, func(q *expr) bool {
				if q.op != xCall {
					return true
				}
				spread := false
				for _, a := range q.args {
					spread = spread || a != nil && a.op == xSpread
				}
				for _, a := range q.args {
					if a != nil && a.op == xNamed && spread {
						skip[a.name] = true
					}
				}
				if q.x != nil && q.x.op == xMember && q.x.name == "pop" && len(q.args) > 0 {
					if t, ok := q.args[0].str(); ok {
						skip[t] = true
					}
				}
				return true
			})
		}
	}
	if all {
		var out []string
		for s := range skip {
			out = append(out, "-"+s)
		}
		sort.Strings(out)
		return append(keys, out...), true
	}
	var out []string
	for _, k := range keys {
		if !skip[k] {
			out = append(out, k)
		}
	}
	return out, false
}

func (e *ev) formBody(view *class, line int32) *val {
	v := &val{src: srcBody, whole: true, limit: true, line: line}
	if c := e.serializerOf(view); c != nil {
		keys, all := e.formFields(c)
		v.keys, v.limit = keys, !all
		return v
	}
	if fl, _ := e.p.fieldOf(view, "fields"); fl != nil {
		if t, ok := fl.init.str(); ok && t == "__all__" {
			v.limit = false
		}
		for _, a := range fl.init.args {
			if t, ok := a.str(); ok {
				v.keys = append(v.keys, t)
			}
		}
	}
	return v
}

// saveSerializer is serializer.save(owner=...) and form.save().
func (e *ev) saveSerializer(s *val, named map[string]*val, order []string, line int32) *val {
	var o *dataOp
	if s.base != nil {
		o = e.changeOf(s.base, line, "save()")
	} else {
		o = e.newOp(opCreate, s.model, line, "save()")
	}
	c := *s
	c.lib, c.base, c.model = "", nil, ""
	o.all = &c
	for _, k := range order {
		if k == "commit" {
			continue
		}
		o.sets = append(o.sets, cond{field: k, v: named[k]})
	}
	o.sets = append(o.sets, s.conds...) // form.instance.owner = request.user
	return recordOf(o, line)
}

// viewCall handles what class-based views call on themselves, and what is
// done with serializers and forms.
func (e *ev) viewCall(c *callSite, n string) (*val, bool) {
	r := c.recv
	line := c.line()
	if e.file.lang != py {
		return nil, false
	}
	if r != nil && r.src != 0 && r.whole && n == "populateobj" {
		if a := argAt(c.args, 0); a != nil && a.op != nil {
			e.write(a, "", r, line)
		}
		return nil, true
	}
	if r != nil && r.src != 0 && r.whole && n == "validateonsubmit" {
		return nil, true
	}
	if r != nil && r.lib == "serializer" {
		switch n {
		case "save":
			return e.saveSerializer(r, c.named, c.order, line), true
		case "isvalid", "fullclean":
			return nil, true
		case "get", "cleaneddata", "validateddata":
			if a := argAt(c.args, 0); a != nil && a.lit {
				return &val{src: srcBody, key: a.text, line: line}, true
			}
		}
		return r, true
	}
	if r != nil && r.obj != nil && r.obj.cls != nil {
		switch n {
		case "getobject", "getobjector404":
			return e.getObject(r, line), true
		case "getqueryset":
			return e.queryset(r, line), true
		case "filterqueryset", "paginatequeryset":
			return argAt(c.args, 0), true
		case "getserializer", "getform":
			sc := e.serializerOf(r.obj.cls)
			return e.serializer(sc, c, e.viewModel(r.obj.cls), line), true
		case "formvalid", "performcreate", "performupdate":
			if a := argAt(c.args, 0); a != nil && a.lib == "serializer" {
				return e.saveSerializer(a, nil, nil, line), true
			}
			return nil, true
		case "getserializercontext", "getcontextdata", "getsuccessurl", "getsuccessheaders", "getpaginatedresponse":
			return argAt(c.args, 0), true
		case "checkobjectpermissions":
			a := argAt(c.args, 1)
			f := facts{{k: fAuthz, at: e.at(line, "check_object_permissions")}}
			if q := a.record(); q != nil {
				f = append(f, fact{k: fOwn, op: q.op}, fact{k: fSignIn})
			}
			e.settle(f)
			e.facts = e.facts.and(f)
			return nil, true
		}
	}
	return nil, false
}

// serializer is OrderSerializer(order, data=request.data) or
// OrderForm(request.POST, instance=order).
func (e *ev) serializer(c *class, cs *callSite, model string, line int32) *val {
	data, inst := cs.named["data"], cs.named["instance"]
	for i, a := range cs.args {
		if a == nil {
			continue
		}
		if a.src != 0 && a.op == nil && a.id == 0 && data == nil {
			data = a
		} else if (a.op != nil || a.id != 0) && inst == nil && i < 2 {
			inst = a
		}
	}
	if data == nil {
		if inst != nil {
			return inst // only shown
		}
		return derive(cs.args...)
	}
	if data.src == 0 {
		if q := data.request(); q == nil || !q.whole {
			return derive(append(append([]*val{}, cs.args...), data)...)
		}
	}
	out := &val{lib: "serializer", src: srcBody, whole: true, limit: true, line: line, model: model}
	if c != nil {
		keys, all := e.formFields(c)
		out.keys, out.limit = keys, !all
		if m := e.metaModel(c); m != "" {
			out.model = m
		}
	} else {
		out.limit = false
	}
	if inst != nil && inst.op != nil {
		out.base = inst.op
	} else if inst != nil && inst.id != 0 {
		out.base = e.callerRecord(inst, out.model, line)
	}
	return out
}

// callerRecord is the account of the caller as a stored record.
func (e *ev) callerRecord(who *val, model string, line int32) *dataOp {
	if !userResource(model) {
		model = "user"
	}
	o := e.newOp(opRead, model, line, "instance")
	o.conds = []cond{{field: "id", v: who}}
	o.owned = true
	return o
}

// wtForm is a WTForms form, which reads the request body by itself.
func (e *ev) wtForm(cl *class, c *callSite, line int32) *val {
	v := &val{src: srcBody, whole: true, limit: true, line: line}
	for _, x := range e.p.lineage(cl) {
		for _, f := range x.fields {
			if f.init != nil && f.init.op == xCall && !strings.HasPrefix(f.name, "$") {
				v.keys = append(v.keys, f.name)
			}
		}
	}
	if o := c.named["obj"]; o != nil && o.op != nil {
		v.base = o.op
	}
	return v
}

func (p *project) isSerializer(c *class) bool {
	return p.isA(c, "Serializer", "ModelSerializer", "ModelForm", "Form", "HyperlinkedModelSerializer", "ListSerializer", "UserCreationForm", "UserChangeForm", "BaseSerializer")
}

// classViews adds Flask-RESTX and FastAPI class routes written as class
// decorators: @ns.route("/x") class X(Resource).
func (p *project) classViews() {
	for _, f := range p.files {
		if f.lang != py {
			continue
		}
		for _, c := range f.classes {
			for _, d := range c.decos {
				j := strings.LastIndexByte(d.name, '.')
				if j < 0 || plain(d.name[j+1:]) != "route" {
					continue
				}
				e := p.newEv(f, 5000)
				e.quiet = true
				recv := e.eval(dottedExpr(d.name[:j], d.line), p.module(f).scope)
				if recv == nil || recv.router == nil || len(d.args) == 0 {
					continue
				}
				if t, ok := d.args[0].str(); ok {
					p.methodView(recv.router, t, c, nil, place{f, d.line, c.name})
				}
			}
		}
	}
}
