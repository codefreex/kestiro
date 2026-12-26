// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"path"
	"strings"
)

// language is what the engine needs to know about one programming language
// besides its syntax: how its files name each other, and what the libraries
// its programs call do. Each language registers itself from its own file.
//
// Two families share the evaluator. Static languages (Java, C#, Kotlin)
// resolve calls through classes and their parents, and a bare name inside a
// method may be a field. Dynamic languages (Python, JavaScript, PHP, Ruby, Go)
// resolve names locally, then in the module, then through imports.
type language struct {
	name  string // the scan package's language name ("javascript")
	exts  []string
	parse func(path, src string) *file

	static bool // Java-like name and call resolution
	concat bool // "+" joins a string with any value ("a" + 1 is "a1")
	self   bool // methods take the object as their first parameter
	loose  bool // a call may pass more or fewer arguments than declared
	// modules returns the names other files import this file by, the full
	// name first. Nil: files do not import each other by name.
	modules func(f *file) []string
	// pkg: the files of one folder share their top-level names (Go). The
	// first name modules returns is then the folder's.
	pkg bool
	// global: top-level functions are visible from every file (PHP, Ruby).
	global bool
	// top: the module's top-level code is run once as an entry point, so
	// route handlers registered there are followed (JavaScript, Ruby).
	top bool
	// replaces: where this language's code was followed, its answer
	// replaces the line patterns for the same weakness. A language earns
	// this once its model has been measured; until then its findings are
	// added to the patterns' and never hide them.
	replaces bool

	// lib models a call into code outside the project: what it returns,
	// which arguments are dangerous, and what it makes safe. It runs only
	// when the callee is not project code.
	lib func(e *engine, c *callCtx) val
	// member reads a dotted name that names no variable, or a member of a
	// module-like value ("request.args"): ok false falls back.
	member func(e *engine, fr *frame, full string, x *expr) (val, bool)
	// index reads b[k] of a well-known object ("$_GET['id']").
	index func(e *engine, fr *frame, b, k val, x *expr) (val, bool)
	// param gives parameter i of f when f is followed as an entry point;
	// ok false leaves it unknown.
	param func(e *engine, fr *frame, f *fn, i int) (val, bool)
	// entry reports whether following f on its own can find something
	// beyond what reads finds: a route handler, a controller action.
	entry func(e *engine, f *fn) bool
	// reads reports an expression that reads request data by itself, for
	// the quick look into callees.
	reads func(f *file, x *expr) bool
	// ret handles what an entry point returns (a page body).
	ret func(e *engine, fr *frame, st *state, v val, s *stmt)
	// store handles a write b[k] = v that the server trusts (the session).
	store func(e *engine, fr *frame, st *state, b, k, v val, x *expr)
	// setField handles an assignment b.name = v that a library acts on: a
	// command's text, a response body, a redirect location.
	setField func(e *engine, fr *frame, st *state, b val, name string, v val, x *expr)
	// binop gives operators a library meaning ("/" joins paths).
	binop func(e *engine, fr *frame, st *state, x *expr, a, b val) (val, bool)
	// wellKnown gives the full name of a name nothing in the file defines.
	wellKnown map[string]string
}

var (
	languages = map[string]*language{}
	byExt     = map[string]*language{}
)

func registerLang(l *language) {
	languages[l.name] = l
	for _, x := range l.exts {
		byExt[x] = l
	}
}

// noLang stands in for a file of no registered language.
var noLang = &language{}

func (f *file) lang() *language {
	if l := languages[f.Lang]; l != nil {
		return l
	}
	return noLang
}

// Languages lists the languages the engine reads, by the scan package's
// names, and the file extensions of each.
func Languages() map[string][]string {
	out := map[string][]string{}
	for n, l := range languages {
		out[n] = append([]string(nil), l.exts...)
	}
	return out
}

// LangOf names the language a file is read as, or "" when it is not read.
func LangOf(p string) string {
	if l := byExt[strings.ToLower(path.Ext(p))]; l != nil {
		return l.name
	}
	return ""
}

func init() {
	registerLang(&language{name: "java", exts: []string{".java"}, parse: parseJava, static: true, concat: true, replaces: true})
	registerLang(&language{name: "python", exts: []string{".py"}, parse: parsePy, self: true, loose: true, modules: pyModules, replaces: true,
		member: func(e *engine, fr *frame, full string, x *expr) (val, bool) { return e.sourceMember(fr, full, x) },
		index:  func(e *engine, fr *frame, b, k val, x *expr) (val, bool) { return e.sourceIndex(fr, b, k, x) },
		store:  func(e *engine, fr *frame, st *state, b, k, v val, x *expr) { e.sinkStore(fr, st, b, k, v, x) },
		binop: func(e *engine, fr *frame, st *state, x *expr, a, b val) (val, bool) {
			return e.sinkOperator(fr, st, x, a, b)
		},
		wellKnown: pyWellKnown})
}

// pyModules: "app/db/users.py" is "app.db.users", and also "db.users" and
// "users" for code that runs from inside the folders.
func pyModules(f *file) []string {
	m := strings.TrimSuffix(strings.TrimSuffix(f.Path, ".py"), "/__init__")
	parts := strings.Split(m, "/")
	out := make([]string, 0, len(parts))
	for i := range parts {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// pathModules names a file by its path without the extension, and by each
// shorter tail of it: "src/db/users.js" is "src/db/users", "db/users" and
// "users". An "index" file is also its folder.
func pathModules(f *file) []string {
	m := strings.TrimSuffix(f.Path, path.Ext(f.Path))
	var out []string
	add := func(m string) {
		parts := strings.Split(m, "/")
		for i := range parts {
			out = append(out, strings.Join(parts[i:], "/"))
		}
	}
	add(m)
	if path.Base(m) == "index" && path.Dir(m) != "." {
		add(path.Dir(m))
	}
	return out
}

// dirModules names a file by its folder and each shorter tail of it, for
// languages whose packages are folders.
func dirModules(f *file) []string {
	d := path.Dir(f.Path)
	if d == "." {
		return []string{""}
	}
	parts := strings.Split(d, "/")
	out := make([]string, 0, len(parts))
	for i := range parts {
		out = append(out, strings.Join(parts[i:], "/"))
	}
	return out
}

// relModule resolves an import written relative to a file ("./db",
// "../lib/users") into a module name; other names are returned as they are.
func relModule(from, spec string) string {
	if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		p := path.Join(path.Dir(from), spec)
		// Only a source file's own extension is dropped: "./users.service"
		// names users.service.ts.
		if byExt[strings.ToLower(path.Ext(p))] != nil {
			p = strings.TrimSuffix(p, path.Ext(p))
		}
		return p
	}
	return spec
}

// handler runs a closure handed to a library as a route handler or
// callback, with the given arguments, in the current state.
func (e *engine) handler(c *callCtx, cl *closure, args []val) val {
	if cl == nil || cl.f == nil {
		return val{}
	}
	return e.apply(c, cl, args)
}

// module returns the files a module name means, or nil.
func (e *engine) module(name string) []*file { return e.mods[name] }

// pkgFiles are the files that share a file's top-level names: its folder
// for package languages, else the file itself.
func (e *engine) pkgFiles(f *file) []*file {
	l := f.lang()
	if l.pkg && l.modules != nil {
		if fs := e.mods[l.modules(f)[0]]; len(fs) > 0 {
			return fs
		}
	}
	return []*file{f}
}
