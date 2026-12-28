// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"sort"
	"strings"
)

type schema = map[string]any

// maxCalls stops following calls that go too deep to print anything.
const maxCalls = 12

// scope is one function being read, with what its parameters were given.
type scope struct {
	src    *source
	fn     ast.Node // *ast.FuncDecl or *ast.FuncLit
	bound  map[types.Object]bound
	parent *scope // the function a literal sits in
	depth  int
}

type bound struct {
	expr ast.Expr
	in   *scope
}

// generator builds the schema of one command.
type generator struct {
	l    *loader
	defs schema
	// found are the values printed as one JSON document, lines those
	// written one per line while the command runs.
	found, lines []schema
	// direct is true when the command writes bytes to standard output itself.
	direct bool
	// unread is a function in a variable that the command calls with its own
	// arguments, and whose code was not found.
	unread   string
	visiting map[ast.Node]bool
}

func newGenerator(l *loader) *generator {
	return &generator{l: l, defs: schema{}, visiting: map[ast.Node]bool{}}
}

// collect finds everything a function body prints as JSON.
func (g *generator) collect(sc *scope, body *ast.BlockStmt) {
	if g.visiting[body] || sc.depth > maxCalls {
		return
	}
	g.visiting[body] = true
	defer delete(g.visiting, body)
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if writesDirectly(sc.src, call) {
			g.direct = true
		}
		if v, lines, ok := g.printed(sc, call); ok {
			s := g.expr(sc, v, 0)
			if lines {
				g.lines = append(g.lines, s)
			} else {
				g.found = append(g.found, s)
			}
			return true
		}
		if f := callee(sc.src, call); f != nil {
			if fs := g.l.function(f); fs != nil && passesOutput(sc.src, call, f) {
				g.collect(g.enter(sc, fs, call), fs.decl.Body)
			}
			return true
		}
		// show(cmd), where show is a variable that holds a function.
		if id, ok := call.Fun.(*ast.Ident); ok {
			followed := false
			for _, d := range definitions(sc, sc.src.info.ObjectOf(id)) {
				if fl, ok := d.(*ast.FuncLit); ok {
					followed = true
					g.collect(&scope{src: sc.src, fn: fl, bound: map[types.Object]bound{}, parent: sc, depth: sc.depth + 1}, fl.Body)
				}
			}
			if !followed && isRunE(sc.src.info.ObjectOf(id)) {
				g.unread = id.Name
			}
		}
		return true
	})
}

// isRunE is true for a variable that holds the code of a command.
func isRunE(o types.Object) bool {
	v, ok := o.(*types.Var)
	if !ok {
		return false
	}
	sig, ok := v.Type().Underlying().(*types.Signature)
	return ok && sig.Params().Len() == 2 && sig.Results().Len() == 1 &&
		types.TypeString(sig.Params().At(0).Type(), nil) == "*github.com/spf13/cobra.Command"
}

// enter opens the scope of a called function and binds its parameters.
func (g *generator) enter(sc *scope, fs *fnSource, call *ast.CallExpr) *scope {
	in := &scope{src: fs.src, fn: fs.decl, bound: map[types.Object]bound{}, depth: sc.depth + 1}
	i := 0
	for _, f := range fs.decl.Type.Params.List {
		for _, name := range f.Names {
			if i < len(call.Args) {
				if o := fs.src.info.Defs[name]; o != nil {
					in.bound[o] = bound{call.Args[i], sc}
				}
			}
			i++
		}
	}
	return in
}

// printed reports whether a call writes JSON to the command's output, and
// which value. lines is true for output written line by line.
func (g *generator) printed(sc *scope, call *ast.CallExpr) (v ast.Expr, lines, ok bool) {
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel || len(call.Args) == 0 {
		return nil, false, false
	}
	f := callee(sc.src, call)
	if f == nil {
		return nil, false, false
	}
	switch f.FullName() {
	case "(*" + module + "/internal/cli.App).Print", "(" + module + "/pkg/hooks.Env).print":
		return call.Args[0], false, true
	case "(*encoding/json.Encoder).Encode":
		if w := g.encoderWriter(sc, sel.X); w != nil && isCommandOutput(sc.src, w) {
			return call.Args[0], true, true
		}
	}
	return nil, false, false
}

// encoderWriter returns X of the json.NewEncoder(X) behind an encoder value.
func (g *generator) encoderWriter(sc *scope, e ast.Expr) ast.Expr {
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if f := callee(sc.src, x); f != nil && f.FullName() == "encoding/json.NewEncoder" && len(x.Args) == 1 {
			return x.Args[0]
		}
	case *ast.Ident:
		for _, d := range definitions(sc, sc.src.info.ObjectOf(x)) {
			if w := g.encoderWriter(sc, d); w != nil {
				return w
			}
		}
	}
	return nil
}

// writesDirectly finds app.Out.Write(b), io.WriteString(app.Out, s) and a
// function of another package that is given app.Out to write a document to.
// fmt is left out: it writes text for people.
func writesDirectly(s *source, call *ast.CallExpr) bool {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Write" && isCommandOutput(s, sel.X) {
		return true
	}
	f := callee(s, call)
	if f == nil || f.Pkg() == nil || !strings.HasPrefix(f.Name(), "Write") || f.Pkg().Path() == module+"/internal/cli" || len(call.Args) == 0 {
		return false
	}
	if b, ok := s.info.Types[call.Args[0]].Type.Underlying().(*types.Basic); ok && b.Info()&types.IsString != 0 {
		return false // a file name, as in os.WriteFile
	}
	return isCommandOutput(s, call.Args[0])
}

func isCommandOutput(s *source, e ast.Expr) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == "Out"
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "OutOrStdout"
	case *ast.Ident:
		return x.Name == "out"
	}
	return false
}

func callee(s *source, call *ast.CallExpr) *types.Func {
	var id *ast.Ident
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	case *ast.IndexExpr:
		if x, ok := f.X.(*ast.Ident); ok {
			id = x
		}
	}
	if id == nil {
		return nil
	}
	f, _ := s.info.Uses[id].(*types.Func)
	return f
}

// passesOutput is true when a call can reach the command's output: it gets
// the App (or hook Env, or a type that holds one) as receiver or argument.
func passesOutput(s *source, call *ast.CallExpr, f *types.Func) bool {
	if sig, ok := f.Type().(*types.Signature); ok && sig.Recv() != nil && holdsApp(sig.Recv().Type(), 0) {
		return true
	}
	for _, a := range call.Args {
		if tv, ok := s.info.Types[a]; ok && holdsApp(tv.Type, 0) {
			return true
		}
	}
	return false
}

func holdsApp(t types.Type, depth int) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return false
	}
	switch n.Obj().Pkg().Path() + "." + n.Obj().Name() {
	case module + "/internal/cli.App", module + "/pkg/hooks.Env":
		return true
	}
	if depth > 0 || n.Obj().Pkg().Path() != module+"/internal/cli" {
		return false
	}
	st, ok := n.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		if holdsApp(st.Field(i).Type(), depth+1) {
			return true
		}
	}
	return false
}

// ---- expressions ----

// loose is true for types whose shape is only known from the code that
// fills them: any, and maps of any.
func loose(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Interface:
		return true
	case *types.Map:
		return loose(u.Elem())
	case *types.Slice:
		return loose(u.Elem())
	}
	return false
}

func (g *generator) expr(sc *scope, e ast.Expr, depth int) schema {
	e = ast.Unparen(e)
	if tv, ok := sc.src.info.Types[e]; ok && tv.Type != nil {
		if tv.IsNil() {
			return schema{"type": "null"}
		}
		if tv.Value != nil && tv.Value.Kind() != constant.Unknown {
			return g.typ(types.Default(tv.Type))
		}
		if !loose(tv.Type) {
			return g.typ(tv.Type)
		}
	}
	if depth > maxCalls {
		return schema{}
	}
	switch x := e.(type) {
	case *ast.CompositeLit:
		return g.composite(sc, x, depth)
	case *ast.Ident:
		return g.variable(sc, sc.src.info.ObjectOf(x), depth)
	case *ast.CallExpr:
		return g.result(sc, x, depth)
	}
	if tv, ok := sc.src.info.Types[e]; ok && tv.Type != nil {
		return g.typ(tv.Type)
	}
	return schema{}
}

func (g *generator) composite(sc *scope, x *ast.CompositeLit, depth int) schema {
	t := sc.src.info.Types[x].Type
	switch u := t.Underlying().(type) {
	case *types.Map:
		props, req := schema{}, []string{}
		for _, el := range x.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k := sc.src.info.Types[kv.Key].Value
			if k == nil || k.Kind() != constant.String {
				return g.typ(t)
			}
			name := constant.StringVal(k)
			props[name] = g.expr(sc, kv.Value, depth+1)
			req = append(req, name)
		}
		sort.Strings(req)
		return object(props, req)
	case *types.Slice:
		var items []schema
		for _, el := range x.Elts {
			items = append(items, g.expr(sc, el, depth+1))
		}
		_ = u
		return schema{"type": "array", "items": anyOf(items)}
	}
	return g.typ(t)
}

func object(props schema, required []string) schema {
	s := schema{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// variable joins every value a variable can hold.
func (g *generator) variable(sc *scope, o types.Object, depth int) schema {
	if o == nil {
		return schema{}
	}
	for s := sc; s != nil; s = s.parent {
		if b, ok := s.bound[o]; ok {
			return g.expr(b.in, b.expr, depth+1)
		}
	}
	defs := definitions(sc, o)
	var alts []schema
	for _, d := range defs {
		alts = append(alts, g.expr(sc, d, depth+1))
	}
	extra := schema{}
	for name, vals := range indexed(sc, o) {
		var vs []schema
		for _, v := range vals {
			vs = append(vs, g.expr(sc, v, depth+1))
		}
		extra[name] = anyOf(vs)
	}
	if len(alts) == 0 {
		if len(extra) > 0 {
			return object(extra, nil)
		}
		return g.typ(o.Type())
	}
	for _, a := range alts {
		props, ok := a["properties"].(schema)
		if !ok {
			continue
		}
		for name, s := range extra {
			if old, ok := props[name].(schema); ok {
				props[name] = anyOf([]schema{old, s.(schema)})
			} else {
				props[name] = s
			}
		}
	}
	return anyOf(alts)
}

// result joins every value a called function of this module returns.
func (g *generator) result(sc *scope, call *ast.CallExpr, depth int) schema {
	t := sc.src.info.Types[call].Type
	// A conversion such as any(x).
	if tv := sc.src.info.Types[call.Fun]; tv.IsType() && len(call.Args) == 1 {
		return g.expr(sc, call.Args[0], depth+1)
	}
	if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "append" && len(call.Args) > 0 {
		if _, builtin := sc.src.info.Uses[id].(*types.Builtin); builtin {
			var items []schema
			for _, a := range call.Args[1:] {
				items = append(items, g.expr(sc, a, depth+1))
			}
			return schema{"type": []string{"array", "null"}, "items": anyOf(items)}
		}
	}
	fs := g.l.function(callee(sc.src, call))
	if fs == nil || g.visiting[fs.decl] {
		if t != nil {
			return g.typ(t)
		}
		return schema{}
	}
	g.visiting[fs.decl] = true
	defer delete(g.visiting, fs.decl)
	in := g.enter(sc, fs, call)
	var alts []schema
	ast.Inspect(fs.decl.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) > 0 {
			if tv := in.src.info.Types[r.Results[0]]; !tv.IsNil() {
				alts = append(alts, g.expr(in, r.Results[0], depth+1))
			}
		}
		return true
	})
	return anyOf(alts)
}

// definitions lists every expression assigned to a variable.
func definitions(sc *scope, o types.Object) []ast.Expr {
	if o == nil {
		return nil
	}
	var out []ast.Expr
	root := outermost(sc, o)
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
				return true
			}
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || sc.src.info.ObjectOf(id) != o {
					continue
				}
				if len(x.Rhs) == len(x.Lhs) {
					out = append(out, x.Rhs[i])
				} else if i == 0 {
					out = append(out, x.Rhs[0])
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if sc.src.info.Defs[id] == o && i < len(x.Values) {
					out = append(out, x.Values[i])
				}
			}
		}
		return true
	})
	return out
}

// indexed lists x["name"] = value assignments to a map variable.
func indexed(sc *scope, o types.Object) map[string][]ast.Expr {
	out := map[string][]ast.Expr{}
	ast.Inspect(outermost(sc, o), func(n ast.Node) bool {
		a, ok := n.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != len(a.Rhs) {
			return true
		}
		for i, lhs := range a.Lhs {
			ix, ok := lhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			id, ok := ix.X.(*ast.Ident)
			if !ok || sc.src.info.ObjectOf(id) != o {
				continue
			}
			if k := sc.src.info.Types[ix.Index].Value; k != nil && k.Kind() == constant.String {
				out[constant.StringVal(k)] = append(out[constant.StringVal(k)], a.Rhs[i])
			}
		}
		return true
	})
	return out
}

// outermost is the declaration a variable lives in. Command functions are
// literals inside a constructor, and may use its variables.
func outermost(sc *scope, o types.Object) ast.Node {
	for _, f := range sc.src.files {
		if f.Pos() <= o.Pos() && o.Pos() < f.End() {
			for _, d := range f.Decls {
				if d.Pos() <= o.Pos() && o.Pos() < d.End() {
					return d
				}
			}
		}
	}
	return sc.fn
}

// ---- types ----

func (g *generator) typ(t types.Type) schema {
	switch x := t.(type) {
	case *types.Alias:
		return g.typ(types.Unalias(x))
	case *types.Pointer:
		s := g.typ(x.Elem())
		return anyOf([]schema{s, {"type": "null"}})
	case *types.Named:
		return g.named(x)
	case *types.Basic:
		return basic(x)
	case *types.Slice:
		if b, ok := x.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte {
			return schema{"type": []string{"string", "null"}, "contentEncoding": "base64"}
		}
		return schema{"type": []string{"array", "null"}, "items": g.typ(x.Elem())}
	case *types.Array:
		return schema{"type": "array", "items": g.typ(x.Elem())}
	case *types.Map:
		return schema{"type": []string{"object", "null"}, "additionalProperties": g.typ(x.Elem())}
	case *types.Struct:
		return g.structure(x)
	}
	return schema{}
}

// known are types with their own JSON form.
var known = map[string]schema{
	"time.Time":                   {"type": "string", "format": "date-time"},
	"time.Duration":               {"type": "integer", "description": "nanoseconds"},
	"encoding/json.RawMessage":    {},
	"encoding/json.Number":        {"type": "number"},
	module + "/pkg/autonomy.Gate": {"type": "object", "properties": schema{"gate": schema{"type": "integer"}, "label": schema{"type": "string"}}, "required": []string{"gate", "label"}},
	"github.com/google/uuid.UUID": {"type": "string", "format": "uuid"},
	"math/big.Int":                {"type": "integer"},
	"net/netip.Addr":              {"type": "string"},
	"net/netip.Prefix":            {"type": "string"},
	"database/sql.NullString":     {"type": "object"},
}

func (g *generator) named(n *types.Named) schema {
	obj := n.Obj()
	full := obj.Name()
	if obj.Pkg() != nil {
		full = obj.Pkg().Path() + "." + obj.Name()
	}
	if s, ok := known[full]; ok {
		return clone(s)
	}
	if hasMethod(n, "MarshalJSON") {
		return schema{}
	}
	if hasMethod(n, "MarshalText") {
		return schema{"type": "string"}
	}
	if _, ok := n.Underlying().(*types.Struct); !ok {
		return g.typ(n.Underlying())
	}
	name := obj.Name()
	if obj.Pkg() != nil {
		name = obj.Pkg().Name() + "." + obj.Name()
	}
	if a := n.TypeArgs(); a != nil {
		for i := 0; i < a.Len(); i++ {
			name += "_" + strings.NewReplacer("/", ".", "*", "", "[", "", "]", "").Replace(types.TypeString(a.At(i), func(p *types.Package) string { return p.Name() }))
		}
	}
	if _, ok := g.defs[name]; !ok {
		g.defs[name] = schema{} // stops recursion
		g.defs[name] = g.structure(n.Underlying().(*types.Struct))
	}
	return schema{"$ref": "#/$defs/" + name}
}

func hasMethod(t types.Type, name string) bool {
	for _, x := range []types.Type{t, types.NewPointer(t)} {
		ms := types.NewMethodSet(x)
		for i := 0; i < ms.Len(); i++ {
			if ms.At(i).Obj().Name() == name && len(ms.At(i).Index()) == 1 {
				return true
			}
		}
	}
	return false
}

func (g *generator) structure(st *types.Struct) schema {
	props, req := schema{}, []string{}
	g.fields(st, props, &req)
	sort.Strings(req)
	return object(props, req)
}

func (g *generator) fields(st *types.Struct, props schema, req *[]string) {
	// Embedded fields first: a field with the same name closer in wins.
	for pass := 0; pass < 2; pass++ {
		for i := 0; i < st.NumFields(); i++ {
			f := st.Field(i)
			tag := reflect.StructTag(st.Tag(i)).Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if tag == "-" {
				continue
			}
			ft := types.Unalias(f.Type())
			if f.Embedded() && name == "" {
				ptr := false
				if p, ok := ft.(*types.Pointer); ok {
					ft, ptr = p.Elem(), true
				}
				if es, ok := ft.Underlying().(*types.Struct); ok {
					if pass == 0 {
						inner := []string{}
						g.fields(es, props, &inner)
						if !ptr {
							*req = append(*req, inner...)
						}
					}
					continue
				}
			}
			if !f.Exported() || pass == 0 {
				continue
			}
			if name == "" {
				name = f.Name()
			}
			s := g.typ(f.Type())
			omit := false
			for _, o := range strings.Split(opts, ",") {
				switch o {
				case "omitempty", "omitzero":
					omit = true
				case "string":
					s = schema{"type": "string"}
				}
			}
			props[name] = s
			drop(req, name)
			if !omit {
				*req = append(*req, name)
			}
		}
	}
}

func drop(list *[]string, name string) {
	out := (*list)[:0]
	for _, x := range *list {
		if x != name {
			out = append(out, x)
		}
	}
	*list = out
}

func basic(b *types.Basic) schema {
	switch {
	case b.Info()&types.IsBoolean != 0:
		return schema{"type": "boolean"}
	case b.Info()&types.IsInteger != 0:
		return schema{"type": "integer"}
	case b.Info()&types.IsFloat != 0:
		return schema{"type": "number"}
	case b.Info()&types.IsString != 0:
		return schema{"type": "string"}
	}
	return schema{}
}

// anyOf joins alternatives, without repeats. An empty schema accepts
// anything, so it swallows the rest.
func anyOf(list []schema) schema {
	seen := map[string]bool{}
	var out []schema
	for _, s := range list {
		var flat []schema
		if inner, ok := s["anyOf"].([]schema); ok && len(s) == 1 {
			flat = inner
		} else {
			flat = []schema{s}
		}
		for _, f := range flat {
			if len(f) == 0 {
				return schema{}
			}
			b, _ := json.Marshal(f)
			if !seen[string(b)] {
				seen[string(b)] = true
				out = append(out, f)
			}
		}
	}
	switch len(out) {
	case 0:
		return schema{}
	case 1:
		return out[0]
	}
	return schema{"anyOf": out}
}

func clone(s schema) schema {
	out := schema{}
	for k, v := range s {
		out[k] = v
	}
	return out
}
