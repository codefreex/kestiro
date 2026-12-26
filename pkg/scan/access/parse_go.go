// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"go/ast"
	goparser "go/parser"
	gotoken "go/token"
	"strconv"
	"strings"
)

// Go source is read with the standard parser and turned into the shared
// tree.
type goConv struct {
	set *gotoken.FileSet
	f   *file
	fn  *fn
}

func parseGo(f *file, text string) bool {
	set := gotoken.NewFileSet()
	tree, err := goparser.ParseFile(set, f.path, text, goparser.SkipObjectResolution)
	if tree == nil || err != nil && len(tree.Decls) == 0 {
		return false
	}
	g := &goConv{set: set, f: f}
	f.pkg = tree.Name.Name
	for _, im := range tree.Imports {
		mod, _ := strconv.Unquote(im.Path.Value)
		name := lastName(strings.ReplaceAll(mod, "/", "."))
		if i := strings.LastIndexByte(mod, '/'); i >= 0 {
			name = mod[i+1:]
			if len(name) > 1 && name[0] == 'v' && isDigit(name[1]) { // .../chi/v5
				rest := mod[:i]
				name = rest[strings.LastIndexByte(rest, '/')+1:]
			}
		}
		if im.Name != nil {
			name = im.Name.Name
		}
		f.imports[name] = imp{mod, ""}
	}
	for _, d := range tree.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			fnn := &fn{name: d.Name.Name, file: f, line: g.line(d), end: int32(set.Position(d.End()).Line), exported: d.Name.IsExported()}
			if d.Recv != nil && len(d.Recv.List) > 0 {
				t := strings.TrimPrefix(goType(d.Recv.List[0].Type), "*")
				if i := strings.IndexByte(t, '<'); i > 0 {
					t = t[:i]
				}
				c := g.class(t)
				fnn.cls = c
				c.funcs = append(c.funcs, fnn)
				if n := d.Recv.List[0].Names; len(n) > 0 {
					// The receiver is the first parameter, like Python's self.
					fnn.params = append(fnn.params, param{name: n[0].Name, typ: "$recv"})
				}
			}
			fnn.params = append(fnn.params, g.params(d.Type)...)
			fnn.ret = g.result(d.Type)
			g.fn = fnn
			fnn.body = g.block(d.Body)
			g.fn = nil
			f.funcs = append(f.funcs, fnn)
		case *ast.GenDecl:
			g.gen(d, &f.top)
		}
	}
	return true
}

func (g *goConv) line(n ast.Node) int32 {
	if n == nil {
		return 0
	}
	return int32(g.set.Position(n.Pos()).Line)
}

func (g *goConv) class(name string) *class {
	if c := g.f.class(name); c != nil {
		return c
	}
	c := &class{name: name, file: g.f}
	g.f.classes = append(g.f.classes, c)
	return c
}

func (g *goConv) result(t *ast.FuncType) string {
	if t.Results == nil || len(t.Results.List) == 0 {
		return ""
	}
	return goType(t.Results.List[0].Type)
}

func (g *goConv) params(t *ast.FuncType) []param {
	var out []param
	if t.Params == nil {
		return nil
	}
	for _, p := range t.Params.List {
		typ := goType(p.Type)
		if len(p.Names) == 0 {
			out = append(out, param{name: "_", typ: typ})
		}
		for _, n := range p.Names {
			out = append(out, param{name: n.Name, typ: typ})
		}
	}
	return out
}

// goType writes a type: *Order, []Order as List<Order>, http.Request.
func goType(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return "*" + goType(e.X)
	case *ast.SelectorExpr:
		return goType(e.X) + "." + e.Sel.Name
	case *ast.ArrayType:
		return "List<" + strings.TrimPrefix(goType(e.Elt), "*") + ">"
	case *ast.Ellipsis:
		return "List<" + strings.TrimPrefix(goType(e.Elt), "*") + ">"
	case *ast.MapType:
		return "map"
	case *ast.FuncType:
		return "func"
	case *ast.InterfaceType:
		return "interface"
	case *ast.IndexExpr:
		return goType(e.X) + "<" + goType(e.Index) + ">"
	case *ast.ParenExpr:
		return goType(e.X)
	case *ast.StructType:
		return "struct"
	}
	return ""
}

func (g *goConv) gen(d *ast.GenDecl, out *[]*stmt) {
	for _, s := range d.Specs {
		switch s := s.(type) {
		case *ast.TypeSpec:
			c := g.class(s.Name.Name)
			c.line, c.end = g.line(s), int32(g.set.Position(s.End()).Line)
			switch t := s.Type.(type) {
			case *ast.StructType:
				g.fields(c, t)
			case *ast.InterfaceType:
				c.iface = true
				for _, m := range t.Methods.List {
					for _, n := range m.Names {
						c.wants = append(c.wants, n.Name)
					}
					if n := goType(m.Type); len(m.Names) == 0 && n != "" {
						c.bases = append(c.bases, lastName(n))
					}
				}
			case *ast.FuncType:
				c.call = true
			case *ast.Ident, *ast.SelectorExpr:
				if s.Assign.IsValid() { // type h = httpx.Handler
					c.bases = append(c.bases, lastName(goType(t)))
				}
			}
		case *ast.ValueSpec:
			for i, n := range s.Names {
				a := &expr{op: xAssign, name: "=", x: &expr{op: xIdent, name: n.Name, line: g.line(n)}, line: g.line(n)}
				v := &expr{op: xNone, line: a.line}
				if len(s.Values) == len(s.Names) {
					v = g.expr(s.Values[i])
				} else if len(s.Values) == 1 && i == 0 {
					v = g.expr(s.Values[0])
				}
				if s.Type != nil {
					typ := goType(s.Type)
					if t, ok := s.Type.(*ast.StructType); ok && g.fn != nil && t.Fields != nil && len(t.Fields.List) > 0 { // var body struct { Qty int `binding:"min=1"` }
						c := g.class("struct at line " + strconv.Itoa(int(a.line)))
						if c.line == 0 {
							c.line, c.end = a.line, int32(g.set.Position(s.End()).Line)
							g.fields(c, t)
						}
						typ = c.name
					}
					v = &expr{op: xTyped, name: typ, x: v, line: a.line}
				}
				a.args = []*expr{v}
				*out = append(*out, &stmt{kind: sExpr, x: a, line: a.line})
			}
		}
	}
}

// fields adds the fields of a struct to its class.
func (g *goConv) fields(c *class, t *ast.StructType) {
	for _, fl := range t.Fields.List {
		typ := goType(fl.Type)
		var ds []*deco
		if fl.Tag != nil {
			tag, _ := strconv.Unquote(fl.Tag.Value)
			ds = append(ds, &deco{name: "$tag", args: []*expr{{op: xStr, name: tag}}, line: g.line(fl)})
		}
		if len(fl.Names) == 0 {
			c.bases = append(c.bases, lastName(strings.TrimPrefix(typ, "*")))
			continue
		}
		for _, n := range fl.Names {
			c.fields = append(c.fields, &field{name: n.Name, typ: typ, decos: ds, line: g.line(fl)})
		}
	}
}

func (g *goConv) block(b *ast.BlockStmt) []*stmt {
	if b == nil {
		return nil
	}
	return g.stmts(b.List)
}

func (g *goConv) stmts(l []ast.Stmt) []*stmt {
	var out []*stmt
	for _, s := range l {
		g.stmt(s, &out)
	}
	return out
}

func (g *goConv) stmt(s ast.Stmt, out *[]*stmt) {
	add := func(st *stmt) { *out = append(*out, st) }
	line := g.line(s)
	switch s := s.(type) {
	case *ast.ExprStmt:
		add(&stmt{kind: sExpr, x: g.expr(s.X), line: line})
	case *ast.AssignStmt:
		add(&stmt{kind: sExpr, x: g.assign(s), line: line})
	case *ast.DeclStmt:
		if d, ok := s.Decl.(*ast.GenDecl); ok {
			g.gen(d, out)
		}
	case *ast.ReturnStmt:
		st := &stmt{kind: sReturn, line: line}
		switch len(s.Results) {
		case 0:
		case 1:
			st.x = g.expr(s.Results[0])
		default:
			st.x = &expr{op: xArr, name: "$multi", args: g.exprs(s.Results), line: line}
		}
		add(st)
	case *ast.IfStmt:
		if s.Init != nil {
			g.stmt(s.Init, out)
		}
		st := &stmt{kind: sIf, x: g.expr(s.Cond), body: g.block(s.Body), line: line}
		if s.Else != nil {
			g.stmt(s.Else, &st.alt)
		}
		add(st)
	case *ast.BlockStmt:
		add(&stmt{kind: sBlock, body: g.block(s), line: line})
	case *ast.ForStmt:
		if s.Init != nil {
			g.stmt(s.Init, out)
		}
		st := &stmt{kind: sLoop, body: g.block(s.Body), line: line}
		if s.Cond != nil {
			st.x = g.expr(s.Cond)
		}
		add(st)
	case *ast.RangeStmt:
		st := &stmt{kind: sLoop, x: g.expr(s.X), body: g.block(s.Body), line: line}
		if s.Value != nil {
			st.vars = g.expr(s.Value)
		}
		add(st)
	case *ast.SwitchStmt:
		if s.Init != nil {
			g.stmt(s.Init, out)
		}
		st := &stmt{kind: sSwitch, line: line}
		if s.Tag != nil {
			st.x = g.expr(s.Tag)
		}
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				cs := &stmt{kind: sBlock, line: g.line(cc), body: g.stmts(cc.Body)}
				for _, x := range cc.List {
					if cs.x == nil {
						cs.x = g.expr(x)
					} else {
						cs.x = &expr{op: xBin, name: "||", x: cs.x, args: []*expr{g.expr(x)}, line: cs.line}
					}
				}
				st.more = append(st.more, cs)
			}
		}
		add(st)
	case *ast.TypeSwitchStmt:
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				add(&stmt{kind: sBlock, line: g.line(cc), body: g.stmts(cc.Body)})
			}
		}
	case *ast.SelectStmt:
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CommClause); ok {
				add(&stmt{kind: sBlock, line: g.line(cc), body: g.stmts(cc.Body)})
			}
		}
	case *ast.DeferStmt:
		add(&stmt{kind: sExpr, x: g.expr(s.Call), line: line})
	case *ast.GoStmt:
		add(&stmt{kind: sExpr, x: g.expr(s.Call), line: line})
	case *ast.BranchStmt:
		add(&stmt{kind: sBreak, line: line})
	case *ast.LabeledStmt:
		g.stmt(s.Stmt, out)
	case *ast.IncDecStmt:
		add(&stmt{kind: sExpr, line: line, x: &expr{op: xAssign, name: s.Tok.String()[:1] + "=", x: g.expr(s.X), args: []*expr{{op: xNum, name: "1", line: line}}, line: line}})
	case *ast.SendStmt:
		add(&stmt{kind: sExpr, x: g.expr(s.Value), line: line})
	}
}

func (g *goConv) assign(s *ast.AssignStmt) *expr {
	line := g.line(s)
	name := s.Tok.String()
	if name == ":=" {
		name = "="
	}
	if len(s.Lhs) == len(s.Rhs) {
		var all []*expr
		for i := range s.Lhs {
			all = append(all, &expr{op: xAssign, name: name, x: g.expr(s.Lhs[i]), args: []*expr{g.expr(s.Rhs[i])}, line: line})
		}
		if len(all) == 1 {
			return all[0]
		}
		return &expr{op: xArr, args: all, line: line}
	}
	// a, err := f(): the pattern takes the values one by one.
	return &expr{op: xAssign, name: name, x: &expr{op: xArr, name: "$multi", args: g.exprs(s.Lhs), line: line}, args: []*expr{g.expr(s.Rhs[0])}, line: line}
}

func (g *goConv) exprs(l []ast.Expr) []*expr {
	out := make([]*expr, 0, len(l))
	for _, e := range l {
		out = append(out, g.expr(e))
	}
	return out
}

func (g *goConv) expr(e ast.Expr) *expr {
	line := g.line(e)
	switch e := e.(type) {
	case *ast.Ident:
		if c, ok := constWords[e.Name]; ok {
			return &expr{op: xConst, name: c, line: line}
		}
		return &expr{op: xIdent, name: e.Name, line: line}
	case *ast.BasicLit:
		if e.Kind == gotoken.STRING || e.Kind == gotoken.CHAR {
			s, _ := strconv.Unquote(e.Value)
			return &expr{op: xStr, name: s, line: line}
		}
		return &expr{op: xNum, name: e.Value, line: line}
	case *ast.SelectorExpr:
		return &expr{op: xMember, x: g.expr(e.X), name: e.Sel.Name, line: g.line(e.Sel)}
	case *ast.CallExpr:
		c := &expr{op: xCall, args: g.exprs(e.Args), line: line}
		switch f := e.Fun.(type) {
		case *ast.ArrayType, *ast.MapType, *ast.InterfaceType:
			if len(c.args) > 0 {
				return &expr{op: xTyped, name: goType(e.Fun), x: c.args[0], line: line}
			}
		case *ast.IndexExpr:
			c.name = goType(f.Index)
			c.x = g.expr(f.X)
			return c
		case *ast.Ident:
			if f.Name == "new" && len(e.Args) == 1 {
				if t := goType(e.Args[0]); t != "" {
					return &expr{op: xTyped, name: t, x: &expr{op: xNone, line: line}, line: line}
				}
			}
		}
		c.x = g.expr(e.Fun)
		return c
	case *ast.StarExpr:
		return &expr{op: xUn, name: "*", x: g.expr(e.X), line: line}
	case *ast.UnaryExpr:
		return &expr{op: xUn, name: e.Op.String(), x: g.expr(e.X), line: line}
	case *ast.BinaryExpr:
		return &expr{op: xBin, name: e.Op.String(), x: g.expr(e.X), args: []*expr{g.expr(e.Y)}, line: line}
	case *ast.ParenExpr:
		return g.expr(e.X)
	case *ast.IndexExpr:
		return &expr{op: xIndex, x: g.expr(e.X), args: []*expr{g.expr(e.Index)}, line: line}
	case *ast.SliceExpr:
		return &expr{op: xIndex, x: g.expr(e.X), args: []*expr{{op: xNone, line: line}}, line: line}
	case *ast.TypeAssertExpr:
		if e.Type == nil {
			return g.expr(e.X)
		}
		return &expr{op: xTyped, name: goType(e.Type), x: g.expr(e.X), line: line}
	case *ast.FuncLit:
		f := &fn{file: g.f, params: g.params(e.Type), line: line, end: int32(g.set.Position(e.End()).Line), lambda: true, outer: g.fn, ret: g.result(e.Type)}
		save := g.fn
		g.fn = f
		f.body = g.block(e.Body)
		g.fn = save
		return &expr{op: xLambda, fn: f, line: line}
	case *ast.CompositeLit:
		o := &expr{op: xObj, line: line}
		if at, ok := e.Type.(*ast.ArrayType); ok {
			o.op = xArr
			for _, el := range e.Elts { // []route{{Path: "/"}}: the type is written once
				if l, ok := el.(*ast.CompositeLit); ok && l.Type == nil {
					l.Type = at.Elt
					if s, ok := at.Elt.(*ast.StarExpr); ok {
						l.Type = s.X
					}
				}
			}
		}
		for _, el := range e.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				p := &expr{op: xPair, line: g.line(kv), args: []*expr{g.expr(kv.Value)}}
				if id, ok := kv.Key.(*ast.Ident); ok {
					p.name = id.Name
				} else {
					p.x = g.expr(kv.Key)
					if s, ok := p.x.str(); ok {
						p.name = s
					}
				}
				o.args = append(o.args, p)
				continue
			}
			o.args = append(o.args, g.expr(el))
		}
		if e.Type != nil {
			if t := goType(e.Type); t != "" && o.op == xObj && t != "map" {
				return &expr{op: xNew, name: t, x: &expr{op: xIdent, name: lastName(t), line: line}, args: []*expr{o}, line: line}
			}
		}
		return o
	case *ast.KeyValueExpr:
		return g.expr(e.Value)
	case *ast.ArrayType, *ast.MapType, *ast.FuncType, *ast.StructType, *ast.InterfaceType:
		return &expr{op: xIdent, name: goType(e), line: line}
	}
	return &expr{op: xNone, line: line}
}
