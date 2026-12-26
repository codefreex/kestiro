// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

// Package flow follows data through Java and Python programs. It parses each
// file into a small shared syntax tree and runs it on abstract values: where
// a value came from (request data), what it is when that is known (a
// constant), and what a list, map or object holds. Branches whose condition
// is known are followed on the taken side only, calls to code in the same
// project are followed into the callee, and escaping functions clear a value
// for the sinks they protect.
//
// It never runs or loads the code it reads. Every loop has a budget, so a
// hostile file costs bounded time; what the parser does not understand is
// skipped, never guessed.
package flow

type exprKind uint8

const (
	eBad    exprKind = iota
	eStr             // S
	eNum             // I (whole numbers) or S (anything else)
	eBool            // I is 0 or 1
	eNull            //
	eChar            // S
	eName            // S
	eField           // X.S
	eCall            // X.S(L), or S(L) when X is nil; S is "" for a call on a value
	eNew             // new T(L), Cls for an anonymous class
	eIndex           // X[Y]
	eSlice           // X[Y:Z]
	eBin             // X S Y
	eUnary           // S X
	eAssign          // X S Y ("=" or "+=", ...)
	eCond            // X ? Y : Z
	eList            // L: array, list, tuple, set
	eDict            // L holds key, value pairs
	eFormat          // L: parts of a format string
	eLambda          // Fn
	eCast            // (T) X
	eIs              // X instanceof T, S names the bound variable
	eSwitch          // St is a switch used as a value
	eComp            // comprehension: X element, St the loop
)

type expr struct {
	K       exprKind
	Line    int
	S       string
	I       int64
	X, Y, Z *expr
	L       []*expr
	Kw      []string // names of keyword arguments, aligned with L
	T       string   // simple type name
	Cls     *class
	Fn      *fn
	St      *stmt
}

type stmtKind uint8

const (
	sExpr     stmtKind = iota
	sVar               // T Name = E
	sIf                // if E Body else Else
	sLoop              // Init; while E (nil: always) Body; Post
	sEach              // for Name (or X) in E: Body
	sSwitch            // switch E Cases
	sTry               // Init, Body, Cases (handlers), Else (finally)
	sReturn            // E
	sThrow             // E
	sBreak             //
	sContinue          //
	sBlock             // Body
	sDef               // Fn (nested function)
	sYield             // E: value of a switch arm
)

type stmt struct {
	K       stmtKind
	Line    int
	Name    string
	T       string
	E       *expr
	X       *expr // assignment target of sEach when it is not a plain name
	Body    []*stmt
	Else    []*stmt
	Init    []*stmt
	Post    []*stmt
	Cases   []*arm
	Fn      *fn
	DoWhile bool
}

// arm is one case of a switch or one handler of a try.
type arm struct {
	Match   []*expr // nil: default
	Capture string  // pattern or exception variable
	Body    []*stmt
	Falls   bool // Java colon form: runs on into the next arm
}

type param struct {
	Name string
	T    string
	Ann  []string
	Def  *expr
	Rest bool
}

type fn struct {
	Name   string
	Ret    string
	Params []param
	Ann    []annotation
	Static bool
	Public bool
	Ctor   bool
	Body   []*stmt
	Line   int
	End    int
	Cls    *class
	File   *file
}

type annotation struct {
	Name string
	Args []*expr
}

type field struct {
	Name   string
	T      string
	Init   *expr
	Static bool
	Final  bool
	Line   int
	Ann    []annotation
}

type class struct {
	Name   string
	Super  string
	Ifaces []string
	Ann    []annotation
	Fields map[string]*field
	Fns    []*fn
	Inner  []*class
	Outer  *class
	File   *file
	Iface  bool
	Public bool
}

type file struct {
	Path    string
	Lang    string
	Classes []*class
	Fns     []*fn             // Python module functions
	Top     []*stmt           // Python module statements
	Imports map[string]string // local name -> full name
}

func hasAnn(as []annotation, names ...string) bool {
	for _, a := range as {
		for _, n := range names {
			if a.Name == n {
				return true
			}
		}
	}
	return false
}

// parseFail unwinds the parser when the text does not fit; the caller
// rewinds or skips.
type parseFail struct{}

const maxParseDepth = 180

// maxChain bounds one run of operators or calls ("a + b + c ..."): the tree
// it makes is as deep as the run is long.
const maxChain = 4000

// guard runs f and reports whether it finished without a parse failure.
func guard(f func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(parseFail); !is {
				panic(r)
			}
			ok = false
		}
	}()
	f()
	return true
}
