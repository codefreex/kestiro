// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

// One small syntax tree is used for every language, so the analysis is
// written once. It keeps only what access checks need: calls, members,
// conditions, assignments, functions, classes and their annotations.

type lang uint8

const (
	noLang lang = iota
	js
	py
	php
	java
	cs
	kt
	golang
	rb
)

type op uint8

const (
	xNone   op = iota
	xIdent     // name
	xStr       // name is the text; holes are \x01 and args are their values
	xNum       // name
	xConst     // name is true, false or null
	xMember    // x.name
	xIndex     // x[args[0]]
	xCall      // x(args)
	xNew       // new x(args)
	xBin       // x name args[0]
	xUn        // name x
	xAssign    // x name args[0]
	xObj       // args are xPair or xSpread
	xPair      // name (or x) : args[0]
	xArr       // args
	xSpread    // x
	xLambda    // fn
	xCond      // x ? args[0] : args[1]
	xNamed     // name = args[0], a named argument
	xMarkup    // args are the values shown inside HTML-like markup
	xFor       // x for name in args[0] if args[1:]
	xTyped     // x seen as type name (cast, "is", "as")
)

type expr struct {
	op   op
	line int32
	name string
	x    *expr
	args []*expr
	fn   *fn
	opt  bool // a?.b
}

type stmtKind uint8

const (
	sExpr stmtKind = iota
	sIf
	sLoop
	sReturn
	sThrow
	sTry
	sBlock
	sSwitch
	sBreak
	sFunc
	sEcho
)

type stmt struct {
	kind stmtKind
	line int32
	x    *expr   // expression, condition, returned or thrown value, looped value
	vars *expr   // loop variable
	keys *expr   // $k in foreach ($xs as $k => $v)
	body []*stmt // then, loop or try body
	alt  []*stmt // else or finally
	more []*stmt // catch blocks and switch cases, each an sBlock
	fn   *fn     // sFunc
}

type deco struct {
	name string
	args []*expr
	line int32
}

type param struct {
	name, typ string
	pat       *expr // destructured names
	def       *expr
	decos     []*deco
}

type fn struct {
	name       string
	cls        *class
	file       *file
	params     []param
	decos      []*deco
	body       []*stmt
	line, end  int32
	lambda     bool
	arrow      bool // keeps "this" of where it was written
	exported   bool
	static     bool
	hidden     bool // private or protected
	ret        string
	outer      *fn
	directives []string // "use server"
}

type field struct {
	name, typ string
	decos     []*deco
	init      *expr
	line      int32
}

type class struct {
	name      string
	bases     []string
	decos     []*deco
	funcs     []*fn
	fields    []*field
	inner     []*class // Python: class Meta
	calls     []*expr  // Ruby and Python class-body calls (before_action ...)
	file      *file
	line, end int32
	iface     bool
	call      bool     // Go: a type of functions, type Handler func(w, r) error
	wants     []string // Go: the methods an interface asks for
}

// imp is an imported name: the module it comes from and its name there.
type imp struct{ mod, name string }

type file struct {
	path       string
	dir        string
	lang       lang
	top        []*stmt
	funcs      []*fn
	classes    []*class
	enums      []*class // enum OrderStatus { Pending, Paid }: only names, in fields
	imports    map[string]imp
	exports    map[string]*expr // JavaScript module exports
	directives []string
	pkg        string
	docs       map[int32]string // doc comments by the line they end on
	html       bool             // the PHP file prints markup of its own
	models     bool             // it only holds classes of stored records
	stored     map[string]bool  // PHP: names imported from a folder of stored records
}

func (f *file) class(name string) *class {
	for _, c := range f.classes {
		if c.name == name {
			return c
		}
	}
	return nil
}

// callee splits a call into what it is called on and the method name.
func callee(e *expr) (*expr, string) {
	if e == nil || e.op != xCall && e.op != xNew || e.x == nil {
		return nil, ""
	}
	switch e.x.op {
	case xIdent:
		return nil, e.x.name
	case xMember:
		return e.x.x, e.x.name
	}
	return e.x, ""
}

// arg returns the nth positional argument.
func arg(e *expr, n int) *expr {
	if e == nil {
		return nil
	}
	for _, a := range e.args {
		if a == nil || a.op == xNamed {
			continue
		}
		if n == 0 {
			return a
		}
		n--
	}
	return nil
}

func namedArg(args []*expr, names ...string) *expr {
	for _, n := range names {
		for _, a := range args {
			if a != nil && (a.op == xNamed || a.op == xPair) && a.name == n && len(a.args) > 0 {
				return a.args[0]
			}
		}
	}
	return nil
}

// key returns the value stored under one of the names in a literal object.
func (e *expr) key(names ...string) *expr {
	if e == nil || e.op != xObj && e.op != xArr {
		return nil
	}
	return namedArg(e.args, names...)
}

func (e *expr) str() (string, bool) {
	if e != nil && e.op == xStr {
		return e.name, true
	}
	return "", false
}

// dotted writes a chain such as req.body.id or auth().user.id. Parts it
// cannot write become "_".
func dotted(e *expr) string {
	if e == nil {
		return ""
	}
	switch e.op {
	case xIdent:
		return e.name
	case xMember:
		return dotted(e.x) + "." + e.name
	case xCall:
		return dotted(e.x) + "()"
	case xIndex:
		if len(e.args) == 1 && e.args[0] != nil && e.args[0].op == xStr {
			return dotted(e.x) + "." + e.args[0].name
		}
		return dotted(e.x) + "._"
	case xTyped, xSpread:
		return dotted(e.x)
	case xUn:
		if e.name == "await" || e.name == "&" || e.name == "*" {
			return dotted(e.x)
		}
	case xNew:
		return "new " + dotted(e.x) + "()"
	}
	return "_"
}

// walk visits e and everything below it, but not the bodies of functions.
func walk(e *expr, visit func(*expr) bool) {
	if e == nil || !visit(e) {
		return
	}
	walk(e.x, visit)
	for _, a := range e.args {
		walk(a, visit)
	}
}

// walkStmts visits every expression of a statement list, including those in
// nested functions when deep is set.
func walkStmts(ss []*stmt, deep bool, visit func(*expr) bool) {
	one := func(e *expr) {
		walk(e, func(x *expr) bool {
			if !visit(x) {
				return false
			}
			if deep && x.fn != nil {
				walkStmts(x.fn.body, deep, visit)
			}
			return true
		})
	}
	for _, s := range ss {
		one(s.x)
		one(s.vars)
		walkStmts(s.body, deep, visit)
		walkStmts(s.alt, deep, visit)
		walkStmts(s.more, deep, visit)
		if deep && s.fn != nil {
			walkStmts(s.fn.body, deep, visit)
		}
	}
}
