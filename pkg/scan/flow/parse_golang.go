// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
)

// Hidden helper calls the Go parser writes into the tree; lib_golang.go
// gives them their meaning.
const (
	goFnNew  = "\x00new"  // goFnNew("T", "field", value, ...): a struct value
	goFnItem = "\x00item" // goFnItem(v, i, call, n): item i of an n-value result
	goFnKey  = "\x00key"  // goFnKey(x): the key or index of a range loop over x
	goFnSetp = "\x00setp" // goFnSetp(p, v): *p = v
)

type goParser struct {
	t       []tok
	p       int
	depth   int
	f       *file
	imp     map[string]string
	noLit   int // > 0: "T {" opens a block, as in an if or for header
	types   map[string]*class
	methods []*fn
	recv    map[*fn]string
	named   [][]param // named results of the functions being read
	breaks  []byte    // 'l' loop, 's' switch or select
	ok      map[string][2]*expr
	regs    map[string]*expr // package variables holding a compiled pattern
	tmp     int
}

func (g *goParser) enter() {
	g.depth++
	if g.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (g *goParser) leave()    { g.depth-- }
func (g *goParser) cur() *tok { return &g.t[g.p] }
func (g *goParser) at(k int) *tok {
	if g.p+k >= len(g.t) {
		return &g.t[len(g.t)-1]
	}
	return &g.t[g.p+k]
}
func (g *goParser) next() *tok {
	t := &g.t[g.p]
	if g.p < len(g.t)-1 {
		g.p++
	}
	return t
}
func (g *goParser) is(s string) bool {
	c := g.cur()
	return (c.K == tOp || c.K == tIdent) && c.S == s
}
func (g *goParser) accept(s string) bool {
	if g.is(s) {
		g.next()
		return true
	}
	return false
}
func (g *goParser) want(s string) {
	if !g.accept(s) {
		panic(parseFail{})
	}
}
func (g *goParser) ident() string {
	c := g.next()
	if c.K != tIdent || goKeywords[c.S] {
		panic(parseFail{})
	}
	return c.S
}
func (g *goParser) try(f func()) bool {
	p, d, lit, b, n := g.p, g.depth, g.noLit, len(g.breaks), len(g.named)
	if guard(f) {
		return true
	}
	g.p, g.depth, g.noLit, g.breaks, g.named = p, d, lit, g.breaks[:b], g.named[:n]
	return false
}
func (g *goParser) lastLine() int {
	if g.p > 0 {
		return g.t[g.p-1].Line
	}
	return g.cur().Line
}
func (g *goParser) temp() string {
	g.tmp++
	return "\x00t" + strconv.Itoa(g.tmp)
}

// withLit reads f where composite literals are allowed again (inside
// brackets of an if or for header).
func (g *goParser) withLit(f func()) {
	n := g.noLit
	g.noLit = 0
	defer func() { g.noLit = n }()
	f()
}

func parseGolang(path, src string) *file {
	f := &file{Path: path, Lang: "go", Imports: map[string]string{}}
	g := &goParser{t: lexGo(src), f: f, imp: f.Imports, types: map[string]*class{}, recv: map[*fn]string{}, ok: map[string][2]*expr{}, regs: map[string]*expr{}}
	g.semis()
	if g.accept("package") {
		g.next()
	}
	g.semis()
	for g.is("import") {
		if !g.try(g.imports) {
			g.skipDecl()
		}
		g.semis()
	}
	for g.cur().K != tEOF {
		start := g.p
		if !g.try(g.topDecl) {
			g.p = start
			g.skipDecl()
		}
		if g.p == start {
			g.next()
		}
	}
	g.attach()
	g.rewriteRegs()
	return f
}

func (g *goParser) semis() {
	for g.accept(";") {
	}
}

// topStart reports a declaration keyword at the start of a line: where a
// function whose braces do not close is cut off.
func (g *goParser) topStart() bool {
	c := g.cur()
	return c.Glued && c.K == tIdent && (c.S == "func" || c.S == "type" || c.S == "var" || c.S == "const" || c.S == "import")
}

// skipDecl moves to the next top-level declaration: a keyword at the start
// of a line.
func (g *goParser) skipDecl() {
	g.next()
	for c := g.cur(); c.K != tEOF; c = g.cur() {
		if c.Glued && c.K == tIdent && (c.S == "func" || c.S == "type" || c.S == "var" || c.S == "const" || c.S == "import") {
			return
		}
		g.next()
	}
}

func (g *goParser) imports() {
	g.want("import")
	one := func() {
		alias := ""
		if c := g.cur(); c.K == tIdent || c.S == "." {
			alias = g.next().S
		}
		c := g.next()
		if c.K != tStr {
			panic(parseFail{})
		}
		switch alias {
		case "_", ".":
		case "":
			g.imp[goLocalName(c.S)] = c.S
		default:
			g.imp[alias] = c.S
		}
	}
	if g.accept("(") {
		for !g.is(")") && g.cur().K != tEOF && !g.topStart() {
			if !g.accept(";") {
				one()
			}
		}
		g.want(")")
	} else {
		one()
	}
}

func (g *goParser) topDecl() {
	switch c := g.cur(); {
	case c.S == ";":
		g.next()
	case c.K == tIdent && c.S == "func":
		g.funcDecl()
	case c.K == tIdent && c.S == "type":
		g.typeDecl()
	case c.K == tIdent && (c.S == "var" || c.S == "const"):
		g.f.Top = append(g.f.Top, g.varDecl(true)...)
	case c.K == tIdent && c.S == "import":
		g.imports()
	default:
		panic(parseFail{})
	}
}

// ------------------------------------------------------------------ types

var goStdRoots = map[string]bool{"archive": true, "bufio": true, "bytes": true, "cmp": true, "compress": true, "container": true, "context": true,
	"crypto": true, "database": true, "debug": true, "embed": true, "encoding": true, "errors": true, "expvar": true, "flag": true, "fmt": true,
	"go": true, "hash": true, "html": true, "image": true, "index": true, "io": true, "iter": true, "log": true, "maps": true, "math": true,
	"mime": true, "net": true, "os": true, "path": true, "plugin": true, "reflect": true, "regexp": true, "runtime": true, "slices": true,
	"sort": true, "strconv": true, "strings": true, "sync": true, "syscall": true, "testing": true, "text": true, "time": true, "unicode": true,
	"unique": true, "unsafe": true}

// goKnownLibs are third-party module paths the model knows; their types
// keep their package name.
var goKnownLibs = []string{"github.com/gin-gonic/", "github.com/labstack/echo", "github.com/gofiber/fiber", "github.com/gorilla/",
	"github.com/go-chi/chi", "github.com/julienschmidt/httprouter", "gorm.io/", "github.com/jinzhu/gorm", "github.com/jmoiron/sqlx",
	"github.com/jackc/pgx", "github.com/go-resty/resty", "github.com/google/uuid", "gopkg.in/", "github.com/lib/pq", "github.com/go-sql-driver/",
	"github.com/mattn/", "go.mongodb.org/", "golang.org/x/", "google.golang.org/", "github.com/microcosm-cc/bluemonday", "github.com/sirupsen/logrus",
	"go.uber.org/", "github.com/spf13/", "github.com/stretchr/", "github.com/redis/", "github.com/go-redis/"}

// goLibPath reports an import path that is not part of the project: the
// standard library or a known third-party module.
func goLibPath(p string) bool {
	root := p
	if i := strings.IndexByte(p, '/'); i >= 0 {
		root = p[:i]
	}
	if !strings.Contains(root, ".") {
		return goStdRoots[root]
	}
	for _, k := range goKnownLibs {
		if strings.HasPrefix(p, k) {
			return true
		}
	}
	return false
}

// goLibKey is the short name the model uses for a library: the standard
// library's full path ("net/http"), or a third-party package's own name
// ("github.com/labstack/echo/v4" is "echo").
func goLibKey(p string) string {
	if i := strings.IndexByte(p, '/'); i < 0 || !strings.Contains(p[:i], ".") {
		return p
	}
	return goLocalName(p)
}

// goLocalName is the name a package is used by when it is imported
// without an alias.
func goLocalName(p string) string {
	parts := strings.Split(p, "/")
	n := parts[len(parts)-1]
	if len(parts) > 1 && len(n) > 1 && n[0] == 'v' && strings.Trim(n[1:], "0123456789") == "" {
		n = parts[len(parts)-2]
	}
	if i := strings.Index(n, ".v"); i > 0 {
		n = n[:i]
	}
	n = strings.TrimPrefix(strings.TrimPrefix(n, "go-"), "go.")
	n = strings.TrimSuffix(n, "-go")
	return strings.ReplaceAll(n, "-", "_")
}

// goBuiltinType maps Go's predeclared types to the names the engine knows.
func goBuiltinType(n string) string {
	switch n {
	case "string":
		return "String"
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "rune":
		return "int"
	case "float32", "float64", "complex64", "complex128":
		return "double"
	case "bool":
		return "boolean"
	case "any":
		return ""
	}
	return n
}

func (g *goParser) qualType(pkg, name string) string {
	p, ok := g.imp[pkg]
	if !ok || !goLibPath(p) {
		return name
	}
	return goLibKey(p) + "." + name
}

// typeExpr reads a type and returns its simple name: pointers dropped,
// slices as "T[]", maps as "Map", library types as "net/http.Request".
func (g *goParser) typeExpr() string {
	g.enter()
	defer g.leave()
	c := g.cur()
	if c.K == tOp {
		switch c.S {
		case "*", "~":
			g.next()
			return g.typeExpr()
		case "(":
			g.next()
			t := g.typeExpr()
			g.want(")")
			return t
		case "[":
			g.next()
			if !g.accept("]") {
				g.skipTo("]")
				g.want("]")
			}
			return g.typeExpr() + "[]"
		case "...":
			g.next()
			return g.typeExpr() + "[]"
		case "<-":
			g.next()
			g.accept("chan")
			g.typeExpr()
			return "chan"
		}
		panic(parseFail{})
	}
	if c.K != tIdent {
		panic(parseFail{})
	}
	switch c.S {
	case "map":
		g.next()
		g.want("[")
		g.typeExpr()
		g.want("]")
		g.typeExpr()
		return "Map"
	case "chan":
		g.next()
		g.accept("<-")
		g.typeExpr()
		return "chan"
	case "func":
		g.next()
		g.params()
		g.results()
		return "func"
	case "struct":
		g.next()
		g.structBody(nil)
		return "struct"
	case "interface":
		g.next()
		g.skipGroup("{", "}")
		return ""
	}
	name := g.ident()
	t := goBuiltinType(name)
	if g.accept(".") {
		t = g.qualType(name, g.ident())
	}
	if g.is("[") {
		g.skipGroup("[", "]")
	}
	return t
}

// skipTo moves to the closing token s at this nesting level.
func (g *goParser) skipTo(s string) {
	depth := 0
	for c := g.cur(); c.K != tEOF; c = g.cur() {
		if g.topStart() {
			panic(parseFail{})
		}
		if c.K == tOp {
			switch c.S {
			case ";":
				if depth == 0 && s != "}" {
					panic(parseFail{}) // no statement ends inside [ ] or ( )
				}
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					if c.S == s {
						return
					}
					panic(parseFail{})
				}
				depth--
			}
		}
		g.next()
	}
	panic(parseFail{})
}

func (g *goParser) skipGroup(open, shut string) {
	g.want(open)
	g.skipTo(shut)
	g.want(shut)
}

// typeStart reports a token that can begin a type after a name.
func goTypeStart(t *tok) bool {
	return t.K == tIdent || t.K == tOp && (t.S == "*" || t.S == "(" || t.S == "..." || t.S == "<-" || t.S == "[")
}

type goParamEnt struct {
	name, bare, t string
	named, rest   bool
}

func (g *goParser) params() []param {
	g.want("(")
	ps := g.paramList(")")
	g.want(")")
	return ps
}

// paramList reads "a, b int, c string" or "int, string".
func (g *goParser) paramList(end string) []param {
	var ents []goParamEnt
	for !g.is(end) && g.cur().K != tEOF && !g.topStart() {
		var en goParamEnt
		c := g.cur()
		if c.K == tIdent && !goKeywords[c.S] && g.nameThenType() {
			en.name, en.named = g.next().S, true
		}
		if g.accept("...") {
			en.rest = true
		}
		if !en.named && c.K == tIdent && (g.at(1).S == "," || g.at(1).S == end) {
			en.bare = c.S
		}
		en.t = g.typeExpr()
		if en.rest {
			en.t += "[]"
		}
		ents = append(ents, en)
		if !g.accept(",") {
			break
		}
		g.semis()
	}
	any := false
	for _, en := range ents {
		any = any || en.named
	}
	out := make([]param, 0, len(ents))
	for i, en := range ents {
		p := param{Name: en.name, T: en.t, Rest: en.rest}
		if !any {
			p.Name = "_"
		} else if !en.named {
			p.Name = en.bare
			for _, nx := range ents[i+1:] {
				if nx.named {
					p.T, p.Rest = nx.t, nx.rest
					break
				}
			}
		}
		if p.Name == "" {
			p.Name = "_"
		}
		out = append(out, p)
	}
	return out
}

// nameThenType reports whether the name at the cursor is followed by a
// type ("x int"), so it is a parameter name and not a type.
func (g *goParser) nameThenType() bool {
	n := g.at(1)
	if n.K == tOp && n.S == "[" {
		if g.at(2).S == "]" {
			return true
		}
		depth := 0
		for k := 1; g.p+k < len(g.t) && k < 256; k++ {
			t := g.at(k)
			if t.K == tEOF || t.S == ";" {
				return false
			}
			switch t.S {
			case "[", "(", "{":
				depth++
			case "]", ")", "}":
				depth--
				if depth == 0 {
					return goTypeStart(g.at(k + 1))
				}
			}
		}
		return false
	}
	return goTypeStart(n)
}

func (g *goParser) results() []param {
	if g.is("(") {
		return g.params()
	}
	if c := g.cur(); c.K == tIdent && !goKeywords[c.S] || c.K == tIdent && (c.S == "map" || c.S == "chan" || c.S == "func" || c.S == "struct" || c.S == "interface") ||
		c.K == tOp && (c.S == "*" || c.S == "[" || c.S == "<-") {
		return []param{{Name: "_", T: g.typeExpr()}}
	}
	return nil
}

func (g *goParser) typeDecl() {
	g.want("type")
	if g.accept("(") {
		for !g.is(")") && g.cur().K != tEOF && !g.topStart() {
			if g.accept(";") {
				continue
			}
			if !g.try(g.typeSpec) {
				g.skipTo(")")
			}
		}
		g.want(")")
		return
	}
	g.typeSpec()
}

func (g *goParser) typeSpec() {
	name := g.ident()
	if g.is("[") && g.at(1).K == tIdent && g.at(2).S != "]" {
		g.skipGroup("[", "]")
	}
	g.accept("=")
	c := &class{Name: name, File: g.f, Fields: map[string]*field{}, Public: name != "" && name[0] >= 'A' && name[0] <= 'Z'}
	switch {
	case g.is("struct"):
		g.next()
		g.structBody(c)
	case g.is("interface"):
		g.next()
		c.Iface = true
		g.ifaceBody(c)
	default:
		g.typeExpr()
		return
	}
	g.f.Classes = append(g.f.Classes, c)
	g.types[name] = c
}

func (g *goParser) structBody(c *class) {
	g.want("{")
	var order []*expr
	for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
		if g.accept(";") {
			continue
		}
		line := g.cur().Line
		embedded := g.is("*") || g.cur().K == tIdent && (g.at(1).S == "." || g.at(1).S == ";" || g.at(1).S == "}" || g.at(1).K == tStr)
		var names []string
		if !embedded {
			names = append(names, g.ident())
			for g.accept(",") {
				names = append(names, g.ident())
			}
		}
		t := g.typeExpr()
		if g.cur().K == tStr {
			g.next()
		}
		if embedded {
			n := simple(strings.TrimSuffix(t, "[]"))
			names = []string{n}
			if c != nil {
				if c.Super == "" {
					c.Super = t
				} else {
					c.Ifaces = append(c.Ifaces, t)
				}
			}
		}
		if c != nil {
			for _, n := range names {
				c.Fields[n] = &field{Name: n, T: t, Line: line}
				order = append(order, &expr{K: eStr, S: n, Line: line})
			}
		}
		if !g.is("}") {
			g.want(";")
		}
	}
	g.want("}")
	if c != nil {
		c.Ann = append(c.Ann, annotation{Name: "\x00fields", Args: order})
	}
}

func (g *goParser) ifaceBody(c *class) {
	g.want("{")
	var ms []*expr
	for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
		if g.accept(";") {
			continue
		}
		if g.cur().K == tIdent && g.at(1).S == "(" {
			ms = append(ms, &expr{K: eStr, S: g.next().S})
			g.params()
			g.results()
		} else {
			start := g.p
			if !g.try(func() { t := g.typeExpr(); c.Ifaces = append(c.Ifaces, t) }) || !g.is(";") && !g.is("}") {
				g.p = start // a type union: skipped
				for !g.is(";") && !g.is("}") && g.cur().K != tEOF && !g.topStart() {
					g.next()
				}
			}
		}
		if !g.is("}") {
			g.want(";")
		}
	}
	g.want("}")
	c.Ann = append(c.Ann, annotation{Name: "\x00methods", Args: ms})
}

// ------------------------------------------------------------ functions

func (g *goParser) funcDecl() {
	line := g.next().Line
	f := &fn{File: g.f, Line: line}
	var recv []param
	if g.is("(") {
		recv = g.params()
	}
	f.Name = g.ident()
	f.Public = f.Name[0] >= 'A' && f.Name[0] <= 'Z'
	if g.is("[") {
		g.skipGroup("[", "]")
	}
	f.Params = g.params()
	res := g.results()
	if len(res) == 1 {
		f.Ret = res[0].T
	}
	if len(recv) > 0 {
		f.Params = append([]param{recv[0]}, f.Params...)
	}
	if g.is("{") {
		f.Body = g.fnBody(res)
	}
	f.End = g.lastLine()
	if len(recv) > 0 {
		g.recv[f] = strings.TrimSuffix(recv[0].T, "[]")
		g.methods = append(g.methods, f)
		return
	}
	g.f.Top = append(g.f.Top, &stmt{K: sDef, Fn: f, Line: line})
}

func (g *goParser) fnBody(res []param) []*stmt {
	var named []param
	for _, r := range res {
		if r.Name != "_" {
			named = append(named, r)
		}
	}
	if len(named) != len(res) {
		named = nil
	}
	g.named = append(g.named, named)
	b := g.breaks
	g.breaks = nil
	defer func() { g.named, g.breaks = g.named[:len(g.named)-1], b }()
	return g.block()
}

// attach gives each method its receiver's type. A method of a type
// declared in another file of the package gets a class of its own that
// only names the type; it is kept with the file's functions.
func (g *goParser) attach() {
	partial := map[string]*class{}
	for _, f := range g.methods {
		t := g.recv[f]
		if c := g.types[t]; c != nil && !c.Iface {
			f.Cls = c
			c.Fns = append(c.Fns, f)
			continue
		}
		c := partial[t]
		if c == nil {
			c = &class{Name: t, File: g.f, Fields: map[string]*field{}}
			partial[t] = c
		}
		f.Cls = c
		c.Fns = append(c.Fns, f)
		g.f.Top = append(g.f.Top, &stmt{K: sDef, Fn: f, Line: f.Line})
	}
}

// rewriteRegs writes "validID.MatchString(x)" for a package variable that
// holds regexp.MustCompile("^[a-z]+$") as a pattern check of x.
func (g *goParser) rewriteRegs() {
	if len(g.regs) == 0 {
		return
	}
	fix := func(x *expr) {
		if x.K == eCall && x.X != nil && x.X.K == eName && len(x.L) == 1 && (x.S == "MatchString" || x.S == "Match") {
			if p := g.regs[x.X.S]; p != nil {
				*x = expr{K: eCall, Line: x.Line, X: x.L[0], S: "matches", L: []*expr{p}}
			}
		}
	}
	walkStmts(g.f.Top, fix, nil)
	for _, s := range g.f.Top {
		if s.K == sDef {
			walkStmts(s.Fn.Body, fix, nil)
		}
	}
	for _, c := range g.f.Classes {
		for _, f := range c.Fns {
			walkStmts(f.Body, fix, nil)
		}
	}
}

// ----------------------------------------------------------- statements

func (g *goParser) block() []*stmt {
	g.enter()
	defer g.leave()
	g.want("{")
	var out []*stmt
	g.withLit(func() {
		for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
			start := g.p
			if !g.try(func() { out = append(out, g.stmt()...) }) {
				g.p = start
				g.skipStmt()
			}
			if g.p == start {
				g.next()
			}
		}
	})
	g.accept("}")
	return out
}

// skipStmt moves past a statement that could not be read: to the next ";"
// at its level, or to the "}" that closes the block.
func (g *goParser) skipStmt() {
	depth := 0
	for c := g.cur(); c.K != tEOF && !g.topStart(); c = g.cur() {
		if c.K == tOp {
			switch c.S {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return
				}
				depth--
			case ";":
				if depth == 0 {
					g.next()
					return
				}
			}
		}
		g.next()
	}
}

func (g *goParser) stmtsUntil(end func() bool) []*stmt {
	var out []*stmt
	for !end() && g.cur().K != tEOF && !g.topStart() {
		start := g.p
		if !g.try(func() { out = append(out, g.stmt()...) }) {
			g.p = start
			g.skipStmt()
		}
		if g.p == start {
			g.next()
		}
	}
	return out
}

func (g *goParser) semi() {
	if g.accept(";") || g.is("}") || g.is(")") || g.cur().K == tEOF {
		return
	}
	panic(parseFail{})
}

func (g *goParser) stmt() []*stmt {
	g.enter()
	defer g.leave()
	c := g.cur()
	line := c.Line
	if c.K == tOp && c.S == ";" {
		g.next()
		return nil
	}
	if c.K == tOp && c.S == "{" {
		return []*stmt{{K: sBlock, Body: g.block(), Line: line}}
	}
	if c.K == tIdent {
		switch c.S {
		case "var", "const":
			return g.varDecl(false)
		case "type":
			g.typeDecl()
			return nil
		case "if":
			return []*stmt{g.ifStmt()}
		case "for":
			return g.forStmt()
		case "switch":
			return g.switchStmt()
		case "select":
			return g.selectStmt()
		case "return":
			g.next()
			s := &stmt{K: sReturn, Line: line}
			if !g.is(";") && !g.is("}") {
				xs := g.exprList()
				s.E = xs[0]
				if len(xs) > 1 {
					s.E = &expr{K: eList, L: xs, Line: line}
				}
			} else if n := len(g.named); n > 0 && len(g.named[n-1]) > 0 {
				var xs []*expr
				for _, p := range g.named[n-1] {
					xs = append(xs, &expr{K: eName, S: p.Name, Line: line})
				}
				s.E = xs[0]
				if len(xs) > 1 {
					s.E = &expr{K: eList, L: xs, Line: line}
				}
			}
			g.semi()
			return []*stmt{s}
		case "break", "continue":
			g.next()
			label := g.cur().K == tIdent
			if label {
				g.next()
			}
			g.semi()
			if c.S == "break" && !label && len(g.breaks) > 0 && g.breaks[len(g.breaks)-1] == 's' {
				return nil // leaves the switch: the arm simply ends
			}
			k := sBreak
			if c.S == "continue" {
				k = sContinue
			}
			return []*stmt{{K: k, Line: line}}
		case "goto":
			g.next()
			g.next()
			g.semi()
			return nil
		case "fallthrough":
			g.next()
			g.semi()
			return []*stmt{{K: sExpr, E: &expr{K: eName, S: "\x00fallthrough", Line: line}, Line: line}}
		case "defer", "go":
			g.next()
			x := g.expr()
			g.semi()
			return []*stmt{{K: sExpr, E: x, Line: line}}
		}
		if !goKeywords[c.S] && g.at(1).K == tOp && g.at(1).S == ":" {
			g.next()
			g.next()
			g.semis()
			if g.is("}") {
				return nil
			}
			return g.stmt()
		}
	}
	ss := g.simpleStmt()
	g.semi()
	return ss
}

func (g *goParser) exprList() []*expr {
	xs := []*expr{g.expr()}
	for g.accept(",") {
		xs = append(xs, g.expr())
	}
	return xs
}

var goAssignOps = map[string]bool{"+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "&=": true, "|=": true, "^=": true, "<<=": true, ">>=": true, "&^=": true}

func (g *goParser) simpleStmt() []*stmt {
	line := g.cur().Line
	lhs := g.exprList()
	c := g.cur()
	if c.K == tOp {
		switch {
		case c.S == ":=" || c.S == "=":
			g.next()
			rhs := g.exprList()
			return g.assign(lhs, rhs, c.S == ":=", line)
		case goAssignOps[c.S]:
			g.next()
			y := g.expr()
			return []*stmt{{K: sExpr, E: &expr{K: eAssign, S: c.S, X: lhs[0], Y: y, Line: line}, Line: line}}
		case c.S == "++" || c.S == "--":
			g.next()
			return []*stmt{{K: sExpr, E: &expr{K: eUnary, S: c.S, X: lhs[0], Line: line}, Line: line}}
		case c.S == "<-":
			g.next()
			v := g.expr()
			return []*stmt{{K: sExpr, E: v, Line: line}}
		}
	}
	var out []*stmt
	for _, x := range lhs {
		s := &stmt{K: sExpr, E: x, Line: line}
		if g.stops(x) {
			s.K = sThrow
		}
		out = append(out, s)
	}
	return out
}

// stops reports a call that never returns: panic, os.Exit, log.Fatal.
func (g *goParser) stops(x *expr) bool {
	if x.K != eCall {
		return false
	}
	if x.X == nil {
		return x.S == "panic"
	}
	if x.X.K != eName {
		return false
	}
	switch g.imp[x.X.S] {
	case "os":
		return x.S == "Exit"
	case "log":
		return strings.HasPrefix(x.S, "Fatal") || strings.HasPrefix(x.S, "Panic")
	}
	return false
}

func goDeref(x *expr) bool { return x.K == eCond && x.S == "*" }

// assign writes one target; v is its value.
func (g *goParser) assignOne(to, v *expr, decl bool, line int) *stmt {
	switch {
	case to.K == eName && to.S == "_":
		return &stmt{K: sExpr, E: v, Line: line}
	case to.K == eName && decl:
		s := &stmt{K: sVar, Name: to.S, E: v, Line: line}
		if v.K == eDict {
			s.T = "Map"
		}
		return s
	case goDeref(to):
		return &stmt{K: sExpr, E: &expr{K: eCall, S: goFnSetp, L: []*expr{to.Y, v}, Line: line}, Line: line}
	}
	return &stmt{K: sExpr, E: &expr{K: eAssign, S: "=", X: to, Y: v, Line: line}, Line: line}
}

func (g *goParser) assign(lhs, rhs []*expr, decl bool, line int) []*stmt {
	var out []*stmt
	switch {
	case len(lhs) == 1 && len(rhs) == 1:
		out = append(out, g.assignOne(lhs[0], rhs[0], decl, line))
	case len(rhs) == 1:
		r := rhs[0]
		if r.K == eIndex && len(lhs) == 2 && lhs[1].K == eName {
			g.ok[lhs[1].S] = [2]*expr{r.X, r.Y}
		}
		call := int64(0)
		if r.K == eCall {
			call = 1
		}
		t := g.temp()
		out = append(out, &stmt{K: sVar, Name: t, E: r, Line: line})
		for i, to := range lhs {
			item := &expr{K: eCall, S: goFnItem, Line: line, L: []*expr{{K: eName, S: t, Line: line}, {K: eNum, I: int64(i), Line: line},
				{K: eNum, I: call, Line: line}, {K: eNum, I: int64(len(lhs)), Line: line}}}
			out = append(out, g.assignOne(to, item, decl, line))
		}
	case len(lhs) == len(rhs):
		if decl {
			for i := range lhs {
				out = append(out, g.assignOne(lhs[i], rhs[i], true, line))
			}
			break
		}
		var ts []string
		for _, r := range rhs {
			t := g.temp()
			ts = append(ts, t)
			out = append(out, &stmt{K: sVar, Name: t, E: r, Line: line})
		}
		for i, to := range lhs {
			out = append(out, g.assignOne(to, &expr{K: eName, S: ts[i], Line: line}, false, line))
		}
	default:
		for _, r := range rhs {
			out = append(out, &stmt{K: sExpr, E: r, Line: line})
		}
	}
	return out
}

// varDecl reads var and const declarations, alone or in a group.
func (g *goParser) varDecl(top bool) []*stmt {
	isConst := g.next().S == "const"
	var out []*stmt
	iota := int64(0)
	var last []*expr
	lastT := ""
	spec := func() {
		line := g.cur().Line
		names := []string{g.ident()}
		for g.accept(",") {
			names = append(names, g.ident())
		}
		t := ""
		if !g.is("=") && !g.is(";") && !g.is(")") {
			t = g.typeExpr()
		}
		var vals []*expr
		if g.accept("=") {
			vals = g.exprList()
			last, lastT = vals, t
		} else if isConst && last != nil {
			vals, t = last, lastT
		}
		if isConst {
			cp := make([]*expr, len(vals))
			for i, v := range vals {
				cp[i] = goIota(v, iota)
			}
			vals = cp
			iota++
		}
		var lhs []*expr
		for _, n := range names {
			lhs = append(lhs, &expr{K: eName, S: n, Line: line})
		}
		if len(vals) == 0 {
			for _, n := range names {
				s := &stmt{K: sVar, Name: n, T: t, Line: line}
				if goStructType(t) {
					s.E = &expr{K: eCall, S: goFnNew, L: []*expr{{K: eStr, S: t, Line: line}}, Line: line}
				}
				out = append(out, s)
			}
			return
		}
		ss := g.assign(lhs, vals, true, line)
		for _, s := range ss {
			if s.K == sVar && t != "" && !strings.HasPrefix(s.Name, "\x00") {
				s.T = t
			}
			if top && s.K == sVar && s.E != nil && s.E.K == eCall && s.E.X != nil && s.E.X.K == eName && g.imp[s.E.X.S] == "regexp" &&
				(s.E.S == "MustCompile" || s.E.S == "Compile") && len(s.E.L) == 1 && s.E.L[0].K == eStr {
				g.regs[s.Name] = s.E.L[0]
			}
		}
		out = append(out, ss...)
	}
	if g.accept("(") {
		for !g.is(")") && g.cur().K != tEOF && !g.topStart() {
			if g.accept(";") {
				continue
			}
			spec()
			if !g.is(")") {
				g.want(";")
			}
		}
		g.want(")")
	} else {
		spec()
	}
	if !top {
		g.semi()
	}
	return out
}

// goStructType reports a declared type that may name a struct of the
// project: a zero value of it is an empty object.
func goStructType(t string) bool {
	if t == "" || strings.ContainsAny(t, "./[") {
		return false
	}
	switch t {
	case "String", "int", "double", "boolean", "byte", "error", "Map", "chan", "func", "struct":
		return false
	}
	return true
}

func goIota(x *expr, n int64) *expr {
	if x == nil {
		return nil
	}
	if x.K == eName && x.S == "iota" {
		return &expr{K: eNum, I: n, Line: x.Line}
	}
	if x.K != eBin && x.K != eUnary && x.K != eCall {
		return x
	}
	c := *x
	c.X, c.Y = goIota(x.X, n), goIota(x.Y, n)
	if len(x.L) > 0 {
		c.L = make([]*expr, len(x.L))
		for i, a := range x.L {
			c.L[i] = goIota(a, n)
		}
	}
	return &c
}

func (g *goParser) header(f func()) {
	g.noLit++
	defer func() { g.noLit-- }()
	f()
}

func goOnlyExpr(ss []*stmt) *expr {
	if len(ss) != 1 || ss[0].K != sExpr && ss[0].K != sThrow {
		panic(parseFail{})
	}
	return ss[0].E
}

func (g *goParser) ifStmt() *stmt {
	line := g.next().Line
	var init []*stmt
	var cond *expr
	g.header(func() {
		first := g.simpleStmt()
		if g.accept(";") {
			init = first
			cond = g.expr()
		} else {
			cond = goOnlyExpr(first)
		}
	})
	s := &stmt{K: sIf, E: g.cond(cond), Body: g.block(), Line: line}
	if g.accept("else") {
		if g.is("if") {
			s.Else = []*stmt{g.ifStmt()}
		} else {
			s.Else = g.block()
		}
	}
	if init != nil {
		return &stmt{K: sBlock, Body: append(init, s), Line: line}
	}
	return s
}

// rangeAhead reports a "range" before the loop's body starts.
func (g *goParser) rangeAhead() bool {
	depth := 0
	for k := 0; g.p+k < len(g.t) && k < 4096; k++ {
		t := g.at(k)
		switch {
		case t.K == tEOF:
			return false
		case t.K == tIdent && t.S == "range" && depth == 0:
			return true
		case t.K == tOp && (t.S == "(" || t.S == "["):
			depth++
		case t.K == tOp && (t.S == ")" || t.S == "]"):
			depth--
		case t.K == tOp && (t.S == "{" || t.S == ";") && depth == 0:
			return false
		}
	}
	return false
}

func (g *goParser) forStmt() []*stmt {
	line := g.next().Line
	g.breaks = append(g.breaks, 'l')
	defer func() { g.breaks = g.breaks[:len(g.breaks)-1] }()
	s := &stmt{K: sLoop, Line: line}
	if g.rangeAhead() {
		var lhs []*expr
		var x *expr
		g.header(func() {
			if !g.is("range") {
				lhs = g.exprList()
				if !g.accept(":=") {
					g.want("=")
				}
			}
			g.want("range")
			x = g.expr()
		})
		return g.rangeLoop(lhs, x, g.block(), line)
	}
	g.header(func() {
		if g.is("{") {
			return
		}
		var first []*stmt
		if !g.is(";") {
			first = g.simpleStmt()
		}
		if !g.accept(";") {
			s.E = g.cond(goOnlyExpr(first))
			return
		}
		s.Init = first
		if !g.is(";") {
			s.E = g.cond(g.expr())
		}
		g.want(";")
		if !g.is("{") {
			s.Post = g.simpleStmt()
		}
	})
	s.Body = g.block()
	return []*stmt{s}
}

func (g *goParser) rangeLoop(lhs []*expr, x *expr, body []*stmt, line int) []*stmt {
	t := g.temp()
	each := &stmt{K: sEach, Name: "_", E: &expr{K: eName, S: t, Line: line}, Line: line}
	var pre []*stmt
	if len(lhs) > 0 && !(lhs[0].K == eName && lhs[0].S == "_") {
		pre = append(pre, g.assignOne(lhs[0], &expr{K: eCall, S: goFnKey, L: []*expr{{K: eName, S: t, Line: line}}, Line: line}, true, line))
	}
	if len(lhs) > 1 {
		if v := lhs[1]; v.K == eName {
			each.Name = v.S
		} else {
			each.Name, each.X = "", v
		}
	}
	each.Body = append(pre, body...)
	return []*stmt{{K: sVar, Name: t, E: x, Line: line}, each}
}

func goTypeAssert(x *expr) bool { return x != nil && x.K == eCast && x.T == "\x00type" }

func (g *goParser) switchStmt() []*stmt {
	line := g.next().Line
	var init, head []*stmt
	g.header(func() {
		if !g.is("{") && !g.is(";") {
			head = g.simpleStmt()
		}
		if g.accept(";") {
			init, head = head, nil
			if !g.is("{") {
				head = g.simpleStmt()
			}
		}
	})
	var tag *expr
	capture := ""
	typeSwitch := false
	if len(head) == 1 {
		switch h := head[0]; {
		case h.K == sVar && goTypeAssert(h.E):
			capture, tag, typeSwitch = h.Name, h.E.X, true
		case h.K == sExpr || h.K == sThrow:
			tag = h.E
			if goTypeAssert(tag) {
				tag, typeSwitch = tag.X, true
			}
		}
	}
	g.breaks = append(g.breaks, 's')
	defer func() { g.breaks = g.breaks[:len(g.breaks)-1] }()
	g.want("{")
	var arms []*arm
	for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
		a := &arm{Capture: capture}
		if g.accept("case") {
			for {
				if typeSwitch {
					a.Match = append(a.Match, &expr{K: eName, S: g.typeExpr(), Line: line})
				} else {
					a.Match = append(a.Match, g.expr())
				}
				if !g.accept(",") {
					break
				}
			}
		} else {
			g.want("default")
		}
		g.want(":")
		a.Body = g.stmtsUntil(func() bool { return g.is("case") || g.is("default") || g.is("}") })
		if n := len(a.Body); n > 0 && a.Body[n-1].K == sExpr && a.Body[n-1].E.K == eName && a.Body[n-1].E.S == "\x00fallthrough" {
			a.Body, a.Falls = a.Body[:n-1], true
		}
		arms = append(arms, a)
	}
	g.want("}")
	falls := false
	for _, a := range arms {
		falls = falls || a.Falls
	}
	var s *stmt
	switch {
	case tag == nil && !typeSwitch:
		s = g.ifChain(arms, line)
	case tag.K == eName && !typeSwitch && !falls:
		// "switch m { case "a": ... }" is "if m == "a"", which pins m.
		for _, a := range arms {
			for i, m := range a.Match {
				a.Match[i] = &expr{K: eBin, S: "==", X: tag, Y: m, Line: m.Line}
			}
		}
		s = g.ifChain(arms, line)
	default:
		s = &stmt{K: sSwitch, E: tag, Cases: arms, Line: line}
	}
	return append(init, s)
}

// ifChain turns a switch without a value into the if/else chain it means,
// so each case's condition narrows what it guards.
func (g *goParser) ifChain(arms []*arm, line int) *stmt {
	var def []*stmt
	var conds []*arm
	for _, a := range arms {
		if a.Match == nil {
			def = a.Body
		} else {
			conds = append(conds, a)
		}
	}
	out := def
	for i := len(conds) - 1; i >= 0; i-- {
		a := conds[i]
		c := a.Match[0]
		for _, m := range a.Match[1:] {
			c = &expr{K: eBin, S: "||", X: c, Y: m, Line: m.Line}
		}
		out = []*stmt{{K: sIf, E: g.cond(c), Body: a.Body, Else: out, Line: c.Line}}
	}
	if len(out) == 1 {
		return out[0]
	}
	return &stmt{K: sBlock, Body: out, Line: line}
}

func (g *goParser) selectStmt() []*stmt {
	line := g.next().Line
	g.breaks = append(g.breaks, 's')
	defer func() { g.breaks = g.breaks[:len(g.breaks)-1] }()
	g.want("{")
	var arms []*arm
	for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
		a := &arm{}
		var comm []*stmt
		if g.accept("case") {
			a.Match = []*expr{{K: eBad, Line: g.cur().Line}}
			comm = g.simpleStmt()
		} else {
			g.want("default")
		}
		g.want(":")
		a.Body = append(comm, g.stmtsUntil(func() bool { return g.is("case") || g.is("default") || g.is("}") })...)
		arms = append(arms, a)
	}
	g.want("}")
	return []*stmt{{K: sSwitch, Cases: arms, Line: line}}
}

// cond rewrites a condition into the checks the engine knows: a lookup in
// a map ("allowed[x]", "_, ok := allowed[x]; ok") is a containment check,
// and a URL's host compared with a value is an allowlist of one.
func (g *goParser) cond(x *expr) *expr {
	if x == nil {
		return nil
	}
	switch x.K {
	case eUnary:
		if x.S == "!" {
			x.X = g.cond(x.X)
		}
	case eBin:
		switch x.S {
		case "&&", "||":
			x.X, x.Y = g.cond(x.X), g.cond(x.Y)
		case "==", "!=":
			h, other := x.X, x.Y
			if !goHost(h) {
				h, other = x.Y, x.X
			}
			if goHost(h) {
				c := &expr{K: eCall, X: &expr{K: eList, L: []*expr{other}, Line: x.Line}, S: "contains", L: []*expr{goHostLower(h)}, Line: x.Line}
				if x.S == "!=" {
					return &expr{K: eUnary, S: "!", X: c, Line: x.Line}
				}
				return c
			}
		}
	case eName:
		if mk, ok := g.ok[x.S]; ok {
			return &expr{K: eCall, X: mk[0], S: "containsKey", L: []*expr{mk[1]}, Line: x.Line}
		}
	case eIndex:
		return &expr{K: eCall, X: x.X, S: "containsKey", L: []*expr{x.Y}, Line: x.Line}
	}
	return x
}

func goHost(x *expr) bool {
	return x.K == eField && x.S == "Host" || x.K == eCall && x.X != nil && x.S == "Hostname" && len(x.L) == 0
}

func goHostLower(x *expr) *expr {
	if x.K == eField && x.S == "Host" || x.K == eCall && x.S == "Hostname" {
		c := *x
		c.S = strings.ToLower(x.S)
		return &c
	}
	return x
}

// ----------------------------------------------------------- expressions

var goPrec = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 3, "<=": 3, ">": 3, ">=": 3, "+": 4, "-": 4, "|": 4, "^": 4,
	"*": 5, "/": 5, "%": 5, "<<": 5, ">>": 5, "&": 5, "&^": 5}

func (g *goParser) expr() *expr { return g.binary(1) }

func (g *goParser) binary(least int) *expr {
	g.enter()
	defer g.leave()
	x := g.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := g.cur()
		if c.K != tOp {
			return x
		}
		pr, ok := goPrec[c.S]
		if !ok || pr < least {
			return x
		}
		g.next()
		x = &expr{K: eBin, S: c.S, X: x, Y: g.binary(pr + 1), Line: x.Line}
	}
}

func (g *goParser) unary() *expr {
	g.enter()
	defer g.leave()
	c := g.cur()
	if c.K == tOp {
		switch c.S {
		case "+":
			g.next()
			return g.unary()
		case "-", "!":
			g.next()
			return &expr{K: eUnary, S: c.S, X: g.unary(), Line: c.Line}
		case "^":
			g.next()
			return &expr{K: eUnary, S: "~", X: g.unary(), Line: c.Line}
		case "*", "&":
			// Pointers are the value itself for data flow; the marker
			// keeps "&v" and "*p" recognisable.
			g.next()
			return &expr{K: eCond, S: c.S, X: &expr{K: eBool, I: 1, Line: c.Line}, Y: g.unary(), Line: c.Line}
		case "<-":
			g.next()
			return &expr{K: eUnary, S: "<-", X: g.unary(), Line: c.Line}
		}
	}
	return g.postfix(g.operand())
}

func goTypeTok(t *tok) bool {
	return t.K == tIdent && (t.S == "map" || t.S == "chan" || t.S == "struct" || t.S == "interface") || t.K == tOp && t.S == "["
}

func (g *goParser) operand() *expr {
	g.enter()
	defer g.leave()
	c := g.cur()
	switch c.K {
	case tStr:
		g.next()
		return &expr{K: eStr, S: c.S, Line: c.Line}
	case tChar:
		g.next()
		return &expr{K: eChar, S: c.S, Line: c.Line}
	case tNum:
		g.next()
		return numExpr(c.S, c.Line)
	case tIdent:
		switch c.S {
		case "func":
			return g.funcLit()
		case "nil":
			g.next()
			return &expr{K: eNull, Line: c.Line}
		case "true", "false":
			g.next()
			e := &expr{K: eBool, Line: c.Line}
			if c.S == "true" {
				e.I = 1
			}
			return e
		}
		if goTypeTok(c) {
			return g.typeOperand()
		}
		if goKeywords[c.S] {
			panic(parseFail{})
		}
		g.next()
		return &expr{K: eName, S: c.S, Line: c.Line}
	case tOp:
		switch c.S {
		case "(":
			g.next()
			var x *expr
			g.withLit(func() { x = g.expr() })
			g.want(")")
			return x
		case "[":
			return g.typeOperand()
		}
	}
	panic(parseFail{})
}

// typeOperand reads a type used as a value: a composite literal
// ("[]string{a}"), a conversion ("[]byte(s)") or the type itself.
func (g *goParser) typeOperand() *expr {
	line := g.cur().Line
	t := g.typeExpr()
	switch {
	case g.is("{"):
		return g.composite(t, line)
	case g.is("("):
		g.next()
		var x *expr
		g.withLit(func() {
			x = g.expr()
			g.accept(",")
		})
		g.want(")")
		return &expr{K: eCast, T: t, X: x, Line: line}
	}
	return &expr{K: eName, S: t, Line: line}
}

func (g *goParser) funcLit() *expr {
	line := g.next().Line
	f := &fn{Name: "<lambda>", File: g.f, Line: line}
	f.Params = g.params()
	res := g.results()
	if len(res) == 1 {
		f.Ret = res[0].T
	}
	if !g.is("{") {
		return &expr{K: eName, S: "func", Line: line}
	}
	g.withLit(func() { f.Body = g.fnBody(res) })
	f.End = g.lastLine()
	return &expr{K: eLambda, Fn: f, Line: line}
}

// typeName gives the type an expression names before a "{": "User",
// "store.User", "List[int]".
func (g *goParser) typeName(x *expr) (string, bool) {
	switch x.K {
	case eName:
		return goBuiltinType(x.S), true
	case eField:
		if x.X.K == eName {
			return g.qualType(x.X.S, x.S), true
		}
	case eIndex:
		return g.typeName(x.X)
	}
	return "", false
}

// generic reports "[T]" or "[K, V]" after a function name: type arguments,
// not an index.
func (g *goParser) generic() bool {
	if g.at(1).K == tOp && g.at(1).S == "]" {
		return false
	}
	depth, k := 0, 0
	upper := false
	for k = 1; g.p+k < len(g.t) && k < 256; k++ {
		t := g.at(k)
		switch {
		case t.K == tEOF:
			return false
		case t.K == tOp && (t.S == "[" || t.S == "("):
			depth++
		case t.K == tOp && t.S == ")":
			depth--
		case t.K == tOp && t.S == "]":
			if depth == 0 {
				n := g.at(k + 1)
				return upper && n.K == tOp && (n.S == "(" || n.S == "{")
			}
			depth--
		case t.K == tIdent:
			if goBuiltinType(t.S) != t.S || t.S == "error" || t.S == "byte" || t.S[0] >= 'A' && t.S[0] <= 'Z' || t.S == "map" || t.S == "chan" || t.S == "func" || t.S == "any" {
				upper = true
			}
		case t.K == tOp && (t.S == "." || t.S == "*" || t.S == ","):
		default:
			return false
		}
	}
	return false
}

func (g *goParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := g.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case ".":
			g.next()
			if g.accept("(") {
				if g.accept("type") {
					g.want(")")
					x = &expr{K: eCast, X: x, T: "\x00type", Line: c.Line}
					continue
				}
				t := g.typeExpr()
				g.want(")")
				x = &expr{K: eCast, X: x, T: t, Line: c.Line}
				continue
			}
			n := g.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
		case "(":
			g.next()
			var args []*expr
			g.withLit(func() {
				if x.K == eName && (x.S == "make" || x.S == "new") && !g.is(")") {
					args = append(args, &expr{K: eStr, S: g.typeExpr(), Line: c.Line})
					if !g.accept(",") {
						return
					}
					g.semis()
				}
				for !g.is(")") && g.cur().K != tEOF && !g.topStart() {
					a := g.expr()
					if g.accept("...") {
						a = &expr{K: eCond, S: "...", X: &expr{K: eBool, I: 1, Line: a.Line}, Y: a, Line: a.Line}
					}
					args = append(args, a)
					if !g.accept(",") {
						break
					}
					g.semis()
				}
			})
			g.want(")")
			x = g.call(x, args, x.Line)
		case "[":
			if (x.K == eName || x.K == eField) && g.generic() {
				g.skipGroup("[", "]")
				continue
			}
			g.next()
			var lo, hi *expr
			slice, step := false, false
			g.withLit(func() {
				if !g.is(":") {
					lo = g.expr()
				}
				if g.accept(":") {
					slice = true
					if !g.is("]") && !g.is(":") {
						hi = g.expr()
					}
					if g.accept(":") {
						step = true
						g.expr()
					}
				}
				for g.accept(",") { // more type arguments
					g.typeExpr()
				}
			})
			g.want("]")
			if slice {
				x = &expr{K: eSlice, X: x, Y: lo, Z: hi, Line: c.Line}
				if step {
					x.S = "step"
				}
			} else {
				x = &expr{K: eIndex, X: x, Y: lo, Line: c.Line}
			}
		case "{":
			if g.noLit > 0 {
				return x
			}
			t, ok := g.typeName(x)
			if !ok {
				return x
			}
			x = g.composite(t, x.Line)
		default:
			return x
		}
	}
}

// composite reads a composite literal of type t.
func (g *goParser) composite(t string, line int) *expr {
	g.enter()
	defer g.leave()
	g.want("{")
	elem := ""
	if strings.HasSuffix(t, "[]") {
		elem = strings.TrimSuffix(t, "[]")
	}
	var keys, vals []*expr
	keyed, named := false, true
	g.withLit(func() {
		for !g.is("}") && g.cur().K != tEOF && !g.topStart() {
			g.semis()
			if g.is("}") {
				break
			}
			var k, v *expr
			if g.is("{") {
				v = g.composite(elem, g.cur().Line)
			} else {
				v = g.expr()
			}
			if g.accept(":") {
				k = v
				if g.is("{") {
					v = g.composite(elem, g.cur().Line)
				} else {
					v = g.expr()
				}
				keyed = true
				named = named && k.K == eName
			}
			keys, vals = append(keys, k), append(vals, v)
			if !g.accept(",") {
				g.semis()
				break
			}
		}
	})
	g.want("}")
	switch {
	case elem != "":
		return &expr{K: eList, L: vals, T: t, Line: line}
	case t == "Map" || keyed && !named:
		d := &expr{K: eDict, Line: line}
		for i := range vals {
			k := keys[i]
			if k == nil {
				k = &expr{K: eBad, Line: line}
			}
			d.L = append(d.L, k, vals[i])
		}
		return d
	case t == "" && !keyed && len(vals) > 0:
		return &expr{K: eList, L: vals, Line: line}
	}
	call := &expr{K: eCall, S: goFnNew, L: []*expr{{K: eStr, S: t, Line: line}}, Line: line}
	for i, v := range vals {
		k := "#" + strconv.Itoa(i)
		if keys[i] != nil {
			k = keys[i].S
		}
		call.L = append(call.L, &expr{K: eStr, S: k, Line: line}, v)
	}
	return call
}

// call builds a call. A few checks are written the way the engine's
// branch narrowing knows them: strings.HasPrefix(p, base) as
// p.startsWith(base), regexp's MatchString(x) as x.matches(pattern).
func (g *goParser) call(fx *expr, args []*expr, line int) *expr {
	c := &expr{K: eCall, L: args, Line: line}
	switch fx.K {
	case eName:
		c.S = fx.S
	case eField:
		c.X, c.S = fx.X, fx.S
	default:
		c.X = fx
	}
	if c.X == nil {
		return c
	}
	method := func(recv *expr, name string, rest ...*expr) *expr {
		return &expr{K: eCall, X: recv, S: name, L: rest, Line: line}
	}
	if c.X.K == eName {
		switch g.imp[c.X.S] {
		case "strings":
			if len(args) == 2 {
				switch c.S {
				case "HasPrefix":
					return method(args[0], "startsWith", args[1])
				case "Contains":
					return method(args[0], "contains", args[1])
				case "EqualFold":
					return method(args[0], "equalsIgnoreCase", args[1])
				}
			}
		case "slices":
			if c.S == "Contains" && len(args) == 2 {
				return method(args[0], "contains", goHostLower(args[1]))
			}
		case "regexp":
			if (c.S == "MatchString" || c.S == "Match") && len(args) == 2 && args[0].K == eStr {
				return method(args[1], "matches", args[0])
			}
		}
	}
	if (c.S == "MatchString" || c.S == "Match") && len(args) == 1 && c.X.K == eCall && c.X.X != nil && c.X.X.K == eName && g.imp[c.X.X.S] == "regexp" &&
		(c.X.S == "MustCompile" || c.X.S == "Compile") && len(c.X.L) == 1 && c.X.L[0].K == eStr {
		return method(args[0], "matches", c.X.L[0])
	}
	return c
}
