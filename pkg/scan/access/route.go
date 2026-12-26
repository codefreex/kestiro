// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package access reads the source of a web application and works out who may
// do what. It finds the routes of the common frameworks, the checks each
// request passes on the way to its handler, and what the handler does with
// the request, the signed-in caller and the stored records. From that it
// reports places where one user can reach the data or the rights of another,
// and other mistakes in the rules of the business.
//
// The analysis runs the code in its head, once, without real values. It
// never proves a flaw: every finding is "likely" or a lead to look into.
//
// Besides findings, Analyze returns the list of routes. Route is a stable,
// plain description of one way into the application, for other features that
// need to know what an application answers to: testing a running copy,
// drawing its map, reviewing a change.
package access

import (
	"context"
	"path"
	"sort"
	"strings"
)

// Input is one file of the project: source code, a template, a database
// schema or a settings file. Path is relative to the project, with slashes.
type Input struct {
	Path string
	Text string
}

// Options change how Analyze works. The zero value is the normal way.
type Options struct {
	// Only limits findings to these files. The whole input is still read,
	// because the rules of a route are often written somewhere else.
	Only map[string]bool
}

// Route is one address, action or operation of the application.
type Route struct {
	// Method is an HTTP method, "ANY", or "QUERY" and "MUTATION" for
	// GraphQL and tRPC, or "ACTION" for a Next.js server action.
	Method string `json:"method"`
	// Path is the address, with its parameters in braces whatever the
	// framework writes, or the name of the operation.
	Path string `json:"path"`
	// Params are the names of the parameters in Path.
	Params []string `json:"params,omitempty"`
	// Handler is the function that answers.
	Handler   string `json:"handler,omitempty"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Framework string `json:"framework"`
	// Checks are the names of the checks a request passes before the
	// handler, in order.
	Checks []string `json:"checks,omitempty"`
	// SignIn: the caller must be signed in. Role: the caller needs a special
	// role. Owner: the records it uses are chosen by who the caller is.
	SignIn bool `json:"sign_in"`
	Role   bool `json:"role"`
	Owner  bool `json:"owner"`
	// Reads and Writes name the stored records the handler uses.
	Reads  []string `json:"reads,omitempty"`
	Writes []string `json:"writes,omitempty"`
}

// Name writes the route the way messages do: "GET /orders/{id}".
func (r Route) Name() string {
	switch r.Method {
	case "ACTION", "QUERY", "MUTATION":
		return r.Path + "()"
	case "ANY":
		return r.Path
	}
	return r.Method + " " + r.Path
}

// Finding is one flaw. Rule is a short name; the texts are for people.
type Finding struct {
	Rule string
	File string
	Line int
	// Likely is false for a lead: something a person should look at.
	Likely bool
	Title  string
	// Detail says who could do what, and which other route does it right.
	Detail string
	Fix    string
	// Flow are the steps from the request to the place of the flaw.
	Flow []string
	// Route is the route it was found on, if it belongs to one.
	Route string
	// Sibling is a similar route that has the missing check.
	Sibling string
	// Private: money or personal data is involved.
	Private bool
	// Open: the route answers callers that are not signed in.
	Open bool
	// Severity is set when the case is worse or milder than the rule.
	Severity string
	// Case tells apart what one rule covers: "cookie", "header" and "token"
	// for a claimed identity; "code", "shell", "sql" and "html" for where
	// the answer of a model goes; "change" when another user's record can be
	// changed and not only read.
	Case string
}

// Result is everything Analyze found out.
type Result struct {
	Routes   []Route
	Findings []Finding
	// Records are the kinds of stored records whose fields are known.
	Records []Record
	// Cut is true when a part of the project was too big to follow.
	Cut bool
	// Files is the number of source files that were understood.
	Files int
	// Failed counts routes that could not be worked out because of an error in
	// this package. The rest of the result is still good.
	Failed int
	// Unread are the source files that could not be read, for example because
	// they are broken in a way that never ends.
	Unread []string
}

// Record is one kind of stored record, as the project declares it.
type Record struct {
	Name   string // as in Route.Reads and Route.Writes
	Owner  string // the field that says whose it is, empty when there is none
	Fields []string
	File   string
	Line   int
}

// records lists the declared kinds of records by name.
func (p *project) records() []Record {
	var out []Record
	for name, m := range p.models {
		if m == nil || len(m.fields) == 0 {
			continue
		}
		r := Record{Name: name, Owner: m.owner(), Line: int(m.at.line)}
		if m.at.file != nil {
			r.File = m.at.file.path
		}
		for _, f := range m.fields {
			r.Fields = append(r.Fields, f.name)
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Wants reports whether a file is useful to Analyze. Callers use it to
// choose what to read.
func Wants(name string) bool {
	if langOf(name) != noLang {
		return true
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".prisma", ".sql", ".html", ".htm", ".erb", ".ejs", ".hbs", ".twig", ".jinja", ".jinja2", ".j2", ".cshtml", ".vue", ".svelte", ".pug", ".rules":
		return true
	}
	switch path.Base(name) {
	case "security.yaml", "security.yml", "database.rules.json", "storage.rules", "application.properties", "application.yml", "application.yaml", ".htaccess":
		return true
	}
	return openAPIFile(name)
}

// Analyze reads the files and returns routes and findings. The result does
// not depend on the order of the files.
func Analyze(ctx context.Context, in []Input, opts Options) *Result {
	in = append([]Input(nil), in...)
	sort.Slice(in, func(i, j int) bool { return in[i].Path < in[j].Path })
	res := &Result{}
	p := newProject(in)
	p.ctx = ctx
	res.Files = len(p.files)
	p.find(in)
	if ctx.Err() != nil {
		return res
	}
	p.detect()
	placed := false
	for _, r := range p.routes {
		placed = placed || !r.loose
	}
	for _, r := range p.routes {
		if r.loose && placed {
			continue // a helper that only looks like a handler
		}
		x := r.export()
		if x.Framework == "chi" {
			x.Framework = p.goRouter()
		}
		res.Routes = append(res.Routes, x)
	}
	sort.SliceStable(res.Routes, func(i, j int) bool {
		a, b := res.Routes[i], res.Routes[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	for _, f := range p.finds {
		if len(opts.Only) == 0 || opts.Only[f.File] {
			res.Findings = append(res.Findings, f)
		}
	}
	p.try(func() { res.Records = p.records() })
	res.Cut, res.Failed, res.Unread = p.cut, p.failed, p.unread
	return res
}

// try runs one step. When it fails, only its own result is lost.
func (p *project) try(step func()) {
	defer func() {
		if r := recover(); r != nil {
			if strict {
				panic(r)
			}
			p.failed++
		}
	}()
	step()
}

var strict bool // tests want to see the failure

// find collects the routes of all frameworks and follows each of them.
func (p *project) find(in []Input) {
	for _, step := range []func(){func() { p.schemas(in) }, func() { p.uniques(in) }, p.wire, p.classViews, p.expandAll, p.classRoutes, p.nextRoutes, p.graphql,
		p.trpcRoutes, p.railsRoutes, p.wordpressRoutes, p.phpPages, p.openAPIRoutes, p.loose, p.oneEach} {
		if p.ctx.Err() != nil {
			return
		}
		p.try(step)
	}
	// Two rounds: what one route puts into the session or on the request,
	// another one reads.
	for round := 0; round < 2; round++ {
		before := p.known()
		for _, r := range p.routes {
			if p.ctx.Err() != nil {
				return
			}
			r.checks, r.hollow = nil, nil
			p.try(func() { p.visit(r) })
		}
		if p.known() == before {
			break
		}
	}
}

// known measures what routes have learned from each other.
func (p *project) known() int {
	n := 0
	for _, v := range p.sess {
		n += int(v) + 1
	}
	return n + len(p.attrs)
}

// oneEach drops routes that were found twice.
func (p *project) oneEach() {
	seen := map[string]bool{}
	keep := p.routes[:0]
	for _, r := range p.routes {
		k := r.method + " " + r.path + " " + r.name
		if r.file != nil {
			k += " " + r.file.path
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		keep = append(keep, r)
	}
	p.routes = keep
}

// goRouter names the library behind routes that work like those of net/http.
func (p *project) goRouter() string {
	for _, n := range [][2]string{{"go-chi/chi", "chi"}, {"gorilla/mux", "gorilla/mux"}, {"julienschmidt/httprouter", "httprouter"}, {"uptrace/bunrouter", "bunrouter"}} {
		for m := range p.used {
			if strings.Contains(m, n[0]) {
				return n[1]
			}
		}
	}
	return "net/http"
}

func (r *route) title() string {
	return Route{Method: r.method, Path: r.address()}.Name()
}

func (r *route) export() Route {
	out := Route{Method: r.method, Path: r.address(), Params: r.params, Handler: r.name, Line: int(r.line), Framework: r.kind}
	if r.file != nil {
		out.File = r.file.path
	}
	seen := map[string]bool{}
	for _, c := range r.checks {
		if c != "" && !seen[c] {
			seen[c] = true
			out.Checks = append(out.Checks, c)
		}
	}
	out.SignIn, out.Role = r.signedIn(), r.asksRole(fRole) || r.asksRole(fHere)
	if r.ev == nil {
		return out
	}
	rs, ws := map[string]bool{}, map[string]bool{}
	for _, o := range r.ev.ops {
		if o.res == "" || o.pre { // what a check in front of every route reads is not the work of this one
			continue
		}
		if o.write() {
			ws[o.res] = true
		} else {
			rs[o.res] = true
		}
	}
	out.Owner = r.ownersOnly()
	out.Reads, out.Writes = sorted(rs), sorted(ws)
	return out
}

func sorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// signedIn: no request reaches what the handler does without a signed-in
// caller.
func (r *route) signedIn() bool {
	if r.start.has(fSignIn) || r.start.has(fRole) {
		return true
	}
	if r.ev == nil {
		return false
	}
	n := 0
	for _, o := range r.ev.ops {
		if o.pre || userResource(o.res) && !o.write() || o.identity() != idNone {
			continue // looking up the caller
		}
		if sessionResource(o.res) && !o.facts.has(fSignIn) && !o.facts.has(fRole) {
			continue
		}
		if !o.facts.has(fSignIn) && !o.facts.has(fRole) && !o.scoped() {
			return false
		}
		n++
	}
	return n > 0
}

func (r *route) hasRole() bool { return r.asksRole(fRole) }

// ownersOnly: the records the route changes, or shows if it changes nothing,
// are chosen by who the caller is. That he is a member of the organization in
// the address says nothing yet about the project he deletes.
func (r *route) ownersOnly() bool {
	var main, rest []*dataOp
	for _, o := range r.ev.ops {
		switch {
		case o.res == "" || o.pre || sessionResource(o.res) || userResource(o.res) && !o.write() || r.beside(o):
		case o.kind == opUpdate || o.kind == opDelete:
			main = append(main, o)
		case !o.member():
			rest = append(rest, o)
		}
	}
	if len(main) == 0 {
		main = rest
	}
	n := 0
	for _, o := range main {
		if o.scoped() || anyOwned(o) {
			n++
		} else if o.kind != opCreate && (o.write() || o.shown) {
			return false
		}
	}
	return n > 0
}

// member: a look for the caller's own membership before the real work.
func (o *dataOp) member() bool { return !o.write() && !o.shown && o.byCaller() }

// asksRole: all of the work needs a special role, everywhere (fRole) or in one
// organization (fHere).
func (r *route) asksRole(k factKind) bool {
	if r.start.has(k) {
		return true
	}
	if r.ev == nil {
		return false
	}
	n := 0
	for _, o := range r.ev.ops {
		if o.pre || o.dirty || o.fresh || userResource(o.res) && !o.write() || sessionResource(o.res) || k == fHere && o.member() {
			continue
		}
		if !o.facts.has(k) {
			return false
		}
		n++
	}
	return n > 0
}
