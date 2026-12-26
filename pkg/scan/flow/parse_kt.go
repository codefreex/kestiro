// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
)

// Hidden helper calls the Kotlin parser writes into the tree; lib_kt.go
// gives them their meaning.
const (
	ktFnGet  = "\x00kget"  // ktFnGet(x, "name"): the property x.name
	ktFnComp = "\x00kcomp" // ktFnComp(x, i): component i of a destructured value
	ktCall   = "\x00kcall" // the call object of a Ktor route handler
	ktExit   = "\x00exit"  // return, throw, break or continue used as a value
)

type ktParser struct {
	t     []ktTok
	p     int
	depth int
	f     *file
	nlOff []bool // per open bracket: line breaks do not end anything inside
	noLam int    // > 0: "x {" does not pass a trailing lambda
	funs  map[string]bool
	tmp   *int
}

type ktMods struct {
	ann []annotation
	f   int
}

const (
	kmPrivate = 1 << iota
	kmProtected
	kmAbstract
	kmOverride
	kmEnum
	kmCompanion
	kmVararg
	kmConst
)

var ktModWords = map[string]int{"public": 0, "private": kmPrivate, "protected": kmProtected, "internal": 0, "open": 0, "final": 0, "abstract": kmAbstract,
	"sealed": 0, "data": 0, "enum": kmEnum, "annotation": 0, "inner": 0, "value": 0, "override": kmOverride, "lateinit": 0, "const": kmConst,
	"suspend": 0, "inline": 0, "noinline": 0, "crossinline": 0, "tailrec": 0, "operator": 0, "infix": 0, "external": 0, "reified": 0,
	"vararg": kmVararg, "expect": 0, "actual": 0, "companion": kmCompanion, "out": 0, "in": 0}

var ktHard = map[string]bool{"as": true, "break": true, "class": true, "continue": true, "do": true, "else": true, "false": true, "for": true, "fun": true,
	"if": true, "in": true, "interface": true, "is": true, "null": true, "object": true, "package": true, "return": true, "super": true, "this": true,
	"throw": true, "true": true, "try": true, "typealias": true, "typeof": true, "val": true, "var": true, "when": true, "while": true}

// ktNoInfix are words that end an expression rather than call an infix
// function.
var ktNoInfix = map[string]bool{"else": true, "catch": true, "finally": true, "by": true, "where": true, "get": true, "set": true, "while": true,
	"as": true, "in": true, "is": true, "out": true, "constructor": true, "init": true}

var ktUseSite = map[string]bool{"field": true, "get": true, "set": true, "param": true, "property": true, "receiver": true, "setparam": true, "delegate": true, "file": true}

var ktTypeMap = map[string]string{"Int": "int", "Long": "long", "Short": "short", "Byte": "byte", "Double": "double", "Float": "float", "Boolean": "boolean",
	"Char": "char", "UInt": "int", "ULong": "long", "UShort": "short", "UByte": "byte", "MutableList": "List", "MutableMap": "Map", "MutableSet": "Set",
	"MutableCollection": "Collection", "Iterable": "Collection", "Sequence": "List", "ByteArray": "byte[]", "CharArray": "char[]", "IntArray": "int[]",
	"LongArray": "long[]", "CharSequence": "String", "Any": "Object", "Unit": "void", "Nothing": "void"}

// ktLibPrefixes are imports of libraries, not of project code.
var ktLibPrefixes = []string{"java.", "javax.", "jakarta.", "kotlin.", "kotlinx.", "io.ktor.", "io.javalin.", "org.springframework.", "org.jetbrains.",
	"org.apache.", "org.slf4j.", "com.fasterxml.", "org.jooq.", "okhttp3.", "com.google.", "android.", "androidx.", "io.micronaut.", "io.vertx.",
	"reactor.", "org.hibernate.", "io.netty.", "com.squareup.", "org.junit.", "io.mockk.", "org.mockito.", "ch.qos.", "mu.", "io.github.", "org.http4k.",
	"org.json.", "com.zaxxer.", "org.owasp.", "org.jsoup.", "org.yaml.", "com.thoughtworks.", "io.swagger.", "org.postgresql.", "com.mysql."}

func (k *ktParser) enter() {
	k.depth++
	if k.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (k *ktParser) leave()      { k.depth-- }
func (k *ktParser) cur() *ktTok { return &k.t[k.p] }
func (k *ktParser) at(n int) *ktTok {
	if k.p+n >= len(k.t) {
		return &k.t[len(k.t)-1]
	}
	return &k.t[k.p+n]
}
func (k *ktParser) next() *ktTok {
	t := &k.t[k.p]
	if k.p < len(k.t)-1 {
		k.p++
	}
	return t
}
func (k *ktParser) is(s string) bool {
	c := k.cur()
	return (c.K == tOp || c.K == tIdent) && c.S == s
}
func (k *ktParser) isOp(s string) bool { c := k.cur(); return c.K == tOp && c.S == s }
func (k *ktParser) accept(s string) bool {
	if k.is(s) {
		k.next()
		return true
	}
	return false
}
func (k *ktParser) want(s string) {
	if !k.accept(s) {
		panic(parseFail{})
	}
}
func (k *ktParser) try(f func()) bool {
	p, d, nl, nb := k.p, k.depth, append([]bool(nil), k.nlOff...), k.noLam
	if guard(f) {
		return true
	}
	k.p, k.depth, k.nlOff, k.noLam = p, d, nl, nb
	return false
}
func (k *ktParser) push(off bool) { k.nlOff = append(k.nlOff, off) }
func (k *ktParser) pop() {
	if len(k.nlOff) > 0 {
		k.nlOff = k.nlOff[:len(k.nlOff)-1]
	}
}

// brk: a line break ends the expression before the current token.
func (k *ktParser) brk() bool {
	return k.cur().NL && (len(k.nlOff) == 0 || !k.nlOff[len(k.nlOff)-1])
}
func (k *ktParser) lastLine() int {
	if k.p > 0 {
		return k.t[k.p-1].Line
	}
	return k.cur().Line
}
func (k *ktParser) temp() string {
	*k.tmp++
	return "\x00t" + strconv.Itoa(*k.tmp)
}
func (k *ktParser) ident() string {
	c := k.next()
	if c.K != tIdent || ktHard[c.S] {
		panic(parseFail{})
	}
	return c.S
}
func (k *ktParser) semis() {
	for k.accept(";") {
	}
}

func ktUpper(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }

func ktGet(x *expr, name string, line int) *expr {
	return &expr{K: eCall, S: ktFnGet, L: []*expr{x, {K: eStr, S: name, Line: line}}, Line: line}
}

func ktIsGet(x *expr) bool {
	return x != nil && x.K == eCall && x.X == nil && x.S == ktFnGet && len(x.L) == 2
}

// ktLHS turns a property read into an assignment target.
func ktLHS(x *expr) *expr {
	if ktIsGet(x) {
		return &expr{K: eField, X: x.L[0], S: x.L[1].S, Line: x.Line}
	}
	return x
}

func ktExitExpr(x *expr) bool { return x != nil && x.K == eBad && x.S == ktExit }

func parseKotlin(path, src string) *file {
	f := &file{Path: path, Lang: "kotlin", Imports: map[string]string{}}
	n := 0
	k := &ktParser{t: lexKt(src, 1), f: f, funs: map[string]bool{}, tmp: &n}
	k.prescan()
	script := strings.HasSuffix(path, ".kts")
	k.semis()
	for k.isOp("@") && k.at(1).S == "file" {
		if !k.try(func() { k.annotations() }) {
			k.next()
		}
	}
	if k.accept("package") {
		k.dotted()
	}
	k.semis()
	for k.is("import") {
		k.next()
		k.importDecl()
		k.semis()
	}
	for k.cur().K != tEOF {
		start := k.p
		var ss []*stmt
		if !k.try(func() { ss = k.topDecl(script) }) {
			k.p = start
			k.skipDecl()
		}
		f.Top = append(f.Top, ss...)
		if k.p == start {
			k.next()
		}
	}
	ktRewrite(f)
	return f
}

// prescan collects the names of the file's top-level functions, so that a
// call of a capitalised name that is no such function reads as a
// constructor.
func (k *ktParser) prescan() {
	depth := 0
	for i := 0; i < len(k.t); i++ {
		t := k.t[i]
		if t.K == tOp {
			switch t.S {
			case "{":
				depth++
			case "}":
				depth--
			}
			continue
		}
		if t.K != tIdent || t.S != "fun" || depth != 0 {
			continue
		}
		last := ""
		for j := i + 1; j < len(k.t) && j < i+40; j++ {
			u := k.t[j]
			if u.K == tIdent {
				last = u.S
			} else if u.K == tOp && u.S == "(" {
				break
			}
		}
		if last != "" {
			k.funs[last] = true
		}
	}
}

func (k *ktParser) dotted() string {
	var parts []string
	for k.cur().K == tIdent {
		parts = append(parts, k.next().S)
		if !k.isOp(".") || k.at(1).K != tIdent {
			break
		}
		k.next()
	}
	return strings.Join(parts, ".")
}

func (k *ktParser) importDecl() {
	name := k.dotted()
	star := false
	if k.isOp(".") && k.at(1).S == "*" {
		k.next()
		k.next()
		star = true
	}
	alias := ""
	if k.is("as") {
		k.next()
		if k.cur().K == tIdent {
			alias = k.next().S
		}
	}
	switch {
	case strings.HasPrefix(name, "io.ktor."):
		k.f.Imports["\x00ktor"] = "1"
	case strings.HasPrefix(name, "io.javalin"):
		k.f.Imports["\x00javalin"] = "1"
	case strings.HasPrefix(name, "org.jetbrains.exposed"):
		k.f.Imports["\x00exposed"] = "1"
	}
	if star || name == "" {
		return
	}
	for _, p := range ktLibPrefixes {
		if strings.HasPrefix(name, p) {
			return
		}
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return
	}
	local := name[i+1:]
	if alias != "" {
		local = alias
	}
	k.f.Imports[local] = strings.ReplaceAll(name[:i], ".", "/") + "." + name[i+1:]
}

var ktDeclStart = map[string]bool{"fun": true, "class": true, "interface": true, "object": true, "val": true, "var": true, "typealias": true}

// skipDecl skips to the next line that starts a declaration.
func (k *ktParser) skipDecl() {
	depth := 0
	first := true
	for k.cur().K != tEOF {
		c := k.cur()
		if !first && depth <= 0 && c.NL && c.K == tIdent && (ktDeclStart[c.S] || ktModWords[c.S] != 0 || c.S == "private" || c.S == "public" || c.S == "internal" || c.S == "data" || c.S == "open") {
			return
		}
		if !first && depth <= 0 && c.NL && c.K == tOp && c.S == "@" {
			return
		}
		first = false
		if c.K == tOp {
			switch c.S {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			}
		}
		k.next()
	}
}

func (k *ktParser) topDecl(script bool) []*stmt {
	k.semis()
	if k.cur().K == tEOF {
		return nil
	}
	start := k.p
	m := k.modifiers()
	switch {
	case k.is("fun") && k.at(1).S != "interface":
		f := k.function(nil, m)
		if f == nil {
			return nil
		}
		return []*stmt{{K: sDef, Fn: f, Line: f.Line}}
	case k.is("class") || k.is("interface") || k.is("object") || k.is("fun"):
		if c := k.classDecl(m, nil); c != nil {
			k.f.Classes = append(k.f.Classes, c)
		}
		return nil
	case k.is("val") || k.is("var"):
		if script {
			k.p = start
			return k.stmt()
		}
		return k.topProperty()
	case k.is("typealias"):
		k.skipLine()
		return nil
	}
	if script {
		k.p = start
		return k.stmt()
	}
	panic(parseFail{})
}

func (k *ktParser) skipLine() {
	k.next()
	depth := 0
	for k.cur().K != tEOF && (depth > 0 || !k.cur().NL) {
		if k.cur().K == tOp {
			switch k.cur().S {
			case "(", "{", "[":
				depth++
			case ")", "}", "]":
				depth--
			}
		}
		k.next()
	}
}

// modifiers reads annotations and modifier words before a declaration.
func (k *ktParser) modifiers() ktMods {
	var m ktMods
	for n := 0; n < 64; n++ {
		c := k.cur()
		if c.K == tOp && c.S == "@" {
			m.ann = append(m.ann, k.annotations()...)
			continue
		}
		if c.K != tIdent {
			return m
		}
		bit, ok := ktModWords[c.S]
		if !ok {
			return m
		}
		nx := k.at(1)
		if nx.K != tIdent && !(nx.K == tOp && nx.S == "@") || nx.NL && c.S != "companion" && !ktDeclStart[nx.S] {
			return m
		}
		m.f |= bit
		k.next()
	}
	return m
}

func (k *ktParser) annotations() []annotation {
	k.want("@")
	if k.isOp("[") {
		k.skipGroup("[", "]")
		return nil
	}
	name := k.next()
	if name.K != tIdent {
		panic(parseFail{})
	}
	n := name.S
	if k.isOp(":") && ktUseSite[n] {
		k.next()
		if k.isOp("[") {
			k.skipGroup("[", "]")
			return nil
		}
		n = k.ident()
	}
	for k.isOp(".") && k.at(1).K == tIdent {
		k.next()
		n = k.next().S
	}
	if k.isOp("<") {
		k.skipTypeArgs()
	}
	a := annotation{Name: n}
	if k.isOp("(") && !k.cur().NL {
		a.Args, _ = k.callArgs()
	}
	return []annotation{a}
}

func annNames(as []annotation) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.Name)
	}
	return out
}

func (k *ktParser) skipGroup(open, shut string) {
	depth := 0
	for k.cur().K != tEOF {
		c := k.next()
		if c.K != tOp {
			continue
		}
		switch c.S {
		case open:
			depth++
		case shut:
			depth--
			if depth <= 0 {
				return
			}
		}
	}
	panic(parseFail{})
}

// skipTypeArgs skips "<...>" in a type or a declaration.
func (k *ktParser) skipTypeArgs() {
	if !k.isOp("<") {
		return
	}
	depth := 0
	for n := 0; n < 4000; n++ {
		c := k.next()
		switch {
		case c.K == tOp && c.S == "<":
			depth++
		case c.K == tOp && c.S == ">":
			depth--
			if depth == 0 {
				return
			}
		case c.K == tOp && c.S == ">=":
			// "List<Int>= x": the ">" closes, "=" stays.
			depth--
			if depth == 0 {
				k.p--
				k.t[k.p] = ktTok{K: tOp, S: "=", Line: c.Line}
				return
			}
		case c.K == tIdent || c.K == tOp && strings.Contains(" . , ? * ( ) -> : @ ?. [ ] ", " "+c.S+" "):
		default:
			panic(parseFail{})
		}
	}
	panic(parseFail{})
}

// typeArgsAhead reports whether "<" starts the type arguments of a call
// ("listOf<String>()") rather than a comparison.
func (k *ktParser) typeArgsAhead() bool {
	depth := 0
	for i := k.p; i < len(k.t) && i < k.p+200; i++ {
		c := k.t[i]
		switch {
		case c.K == tOp && c.S == "<":
			depth++
		case c.K == tOp && c.S == ">":
			depth--
			if depth == 0 {
				n := k.t[min(i+1, len(k.t)-1)]
				if n.K == tOp {
					switch n.S {
					case "(", "::", ".", "?.", ")", ",", "]", "!!":
						return true
					case "{":
						return !n.NL
					}
				}
				return n.NL || n.K == tEOF
			}
		case c.K == tIdent && !ktHard[c.S] || c.K == tOp && strings.Contains(" . , ? * -> ?. ", " "+c.S+" "):
		default:
			return false
		}
	}
	return false
}

// typeArgsFirst reads "<A, B>" and returns the first type.
func (k *ktParser) typeArgsFirst() string {
	k.want("<")
	first := ""
	for n := 0; !k.isOp(">"); n++ {
		if n > 64 {
			panic(parseFail{})
		}
		if k.isOp("*") {
			k.next()
		} else {
			k.accept("out")
			k.accept("in")
			t := k.typeRef()
			if n == 0 {
				first = t
			}
		}
		if !k.accept(",") {
			break
		}
	}
	k.want(">")
	return first
}

// typeRef reads a type and returns its simple name.
func (k *ktParser) typeRef() string {
	k.enter()
	defer k.leave()
	for n := 0; n < 16; n++ {
		if k.isOp("@") {
			k.annotations()
			continue
		}
		if k.is("suspend") && (k.at(1).S == "(" || k.at(1).K == tIdent) {
			k.next()
			continue
		}
		break
	}
	name := ""
	if k.isOp("(") {
		k.skipGroup("(", ")")
		if k.isOp("->") {
			k.next()
			k.typeRef()
			return "Function"
		}
	} else {
		c := k.next()
		if c.K != tIdent {
			panic(parseFail{})
		}
		name = c.S
		elem := ""
		if k.isOp("<") {
			if name == "Array" {
				elem = k.typeArgsFirst()
			} else {
				k.skipTypeArgs()
			}
		}
		for k.isOp(".") && k.at(1).K == tIdent {
			k.next()
			name = k.next().S
			elem = ""
			if k.isOp("<") {
				k.skipTypeArgs()
			}
		}
		if elem != "" {
			name = elem + "[]"
		}
	}
	for k.isOp("?") {
		k.next()
	}
	if k.isOp(".") && k.at(1).S == "(" {
		k.next()
		k.skipGroup("(", ")")
		k.want("->")
		k.typeRef()
		return "Function"
	}
	if t, ok := ktTypeMap[name]; ok {
		return t
	}
	return name
}

// ktDeclParam is a parameter as declared, with what a primary constructor
// needs to know.
type ktDeclParam struct {
	param
	prop  bool
	final bool
	ann   []annotation
	line  int
}

func (k *ktParser) params() []ktDeclParam {
	k.want("(")
	k.push(true)
	var out []ktDeclParam
	for n := 0; !k.isOp(")"); n++ {
		if n > 512 {
			panic(parseFail{})
		}
		line := k.cur().Line
		m := k.modifiers()
		p := ktDeclParam{ann: m.ann, line: line}
		if k.is("val") || k.is("var") {
			p.prop, p.final = true, k.next().S == "val"
		}
		p.Name = k.ident()
		if k.accept(":") {
			p.T = k.typeRef()
		}
		if k.accept("=") {
			p.Def = k.expr()
		}
		p.Ann = annNames(m.ann)
		p.Rest = m.f&kmVararg != 0
		out = append(out, p)
		if !k.accept(",") {
			break
		}
	}
	k.pop()
	k.want(")")
	return out
}

func plainParams(ps []ktDeclParam) []param {
	out := make([]param, len(ps))
	for i, p := range ps {
		out[i] = p.param
	}
	return out
}

// funName reads "Name", "Recv.name" or "Recv<T>?.name" before the
// parameters and returns the receiver type and the name.
func (k *ktParser) funName() (string, string) {
	var segs []string
	for n := 0; n < 32; n++ {
		if k.isOp("(") && len(segs) == 0 {
			// A receiver of function type: "(A) -> B.name".
			k.skipGroup("(", ")")
			if k.accept("->") {
				k.typeRef()
			}
			segs = append(segs, "Function")
		} else {
			c := k.next()
			if c.K != tIdent {
				panic(parseFail{})
			}
			segs = append(segs, c.S)
		}
		if k.isOp("<") {
			k.skipTypeArgs()
		}
		k.accept("?")
		if (k.isOp(".") || k.isOp("?.")) && k.at(1).K == tIdent {
			k.next()
			continue
		}
		break
	}
	name := segs[len(segs)-1]
	if len(segs) == 1 {
		return "", name
	}
	recv := segs[len(segs)-2]
	if t, ok := ktTypeMap[recv]; ok {
		recv = t
	}
	return recv, name
}

func (k *ktParser) function(cls *class, m ktMods) *fn {
	line := k.cur().Line
	k.want("fun")
	if k.isOp("<") {
		k.skipTypeArgs()
	}
	recv, name := k.funName()
	ps := k.params()
	ret := ""
	if k.accept(":") {
		ret = k.typeRef()
	}
	k.whereClause()
	f := &fn{Name: name, Ret: ret, Params: plainParams(ps), Ann: m.ann, Public: m.f&(kmPrivate|kmProtected) == 0, Line: line, Cls: cls, File: k.f}
	if recv != "" {
		f.Params = append([]param{{Name: "this", T: recv}}, f.Params...)
		f.Ann = append(f.Ann, annotation{Name: "\x00ext"})
	}
	switch {
	case k.isOp("="):
		k.next()
		x := k.expr()
		f.Body = []*stmt{{K: sReturn, E: x, Line: x.Line}}
		if f.Ret == "" {
			f.Ret = ktInfer(x)
		}
	case k.isOp("{"):
		f.Body = k.block()
	}
	f.End = k.lastLine()
	return f
}

func (k *ktParser) whereClause() {
	if !k.is("where") {
		return
	}
	k.next()
	for n := 0; n < 32; n++ {
		k.ident()
		k.want(":")
		k.typeRef()
		if !k.accept(",") {
			return
		}
	}
}

// ktInfer guesses the type of a value from how it is written.
func ktInfer(x *expr) string {
	switch x.K {
	case eStr, eFormat:
		return "String"
	case eNew:
		return x.T
	case eNum:
		if x.S != "" {
			return "double"
		}
		return "int"
	case eBool:
		return "boolean"
	case eBin:
		if x.S == "+" {
			if t := ktInfer(x.X); t == "String" {
				return t
			}
		}
	case eCall:
		if x.X == nil {
			switch x.S {
			case "listOf", "mutableListOf", "arrayListOf":
				return "List"
			case "mapOf", "mutableMapOf", "hashMapOf":
				return "Map"
			case "setOf", "mutableSetOf", "hashSetOf":
				return "Set"
			}
		}
	}
	return ""
}

func (k *ktParser) classDecl(m ktMods, outer *class) *class {
	line := k.cur().Line
	iface, object := false, false
	switch {
	case k.accept("class"):
	case k.accept("interface"):
		iface = true
	case k.accept("object"):
		object = true
	case k.accept("fun"):
		k.want("interface")
		iface = true
	default:
		panic(parseFail{})
	}
	c := &class{Ann: m.ann, Fields: map[string]*field{}, File: k.f, Outer: outer, Iface: iface, Public: m.f&kmPrivate == 0}
	if k.cur().K == tIdent && !ktHard[k.cur().S] && !(k.cur().NL && object) {
		c.Name = k.next().S
	} else if m.f&kmCompanion != 0 {
		c.Name = "Companion"
	} else {
		panic(parseFail{})
	}
	if k.isOp("<") {
		k.skipTypeArgs()
	}
	var ctorPs []ktDeclParam
	hasCtor := false
	if !k.brk() || k.is("constructor") {
		pm := k.modifiers()
		_ = pm
		k.accept("constructor")
		if k.isOp("(") {
			ctorPs = k.params()
			hasCtor = true
		}
	}
	if k.isOp(":") {
		k.next()
		k.supertypes(c)
	}
	k.whereClause()
	var inits []*stmt
	var ctors []*fn
	static := object || m.f&kmCompanion != 0
	if k.isOp("{") {
		k.classBody(c, m.f&kmEnum != 0, static, &inits, &ctors)
	}
	// The primary constructor: its val and var parameters are properties,
	// then property initialisers and init blocks run in order.
	var body []*stmt
	var order []*expr
	for _, p := range ctorPs {
		order = append(order, &expr{K: eStr, S: p.Name})
		if !p.prop {
			continue
		}
		c.Fields[p.Name] = &field{Name: p.Name, T: p.T, Final: p.final, Line: p.line, Ann: p.ann}
		body = append(body, &stmt{K: sExpr, Line: p.line, E: &expr{K: eAssign, S: "=", Line: p.line,
			X: &expr{K: eField, X: &expr{K: eName, S: "this", Line: p.line}, S: p.Name, Line: p.line}, Y: &expr{K: eName, S: p.Name, Line: p.line}}})
	}
	if len(order) > 0 {
		c.Ann = append(c.Ann, annotation{Name: "\x00ktfields", Args: order})
	}
	body = append(body, inits...)
	c.Fns = append(c.Fns, ctors...)
	if (hasCtor || len(body) > 0) && !iface {
		c.Fns = append(c.Fns, &fn{Name: c.Name, Ctor: true, Params: plainParams(ctorPs), Body: body, Line: line, End: k.lastLine(), Cls: c, File: k.f, Public: c.Public})
	}
	return c
}

func (k *ktParser) supertypes(c *class) {
	for n := 0; n < 64; n++ {
		for k.isOp("@") {
			k.annotations()
		}
		t := k.typeRef()
		paren := false
		if k.isOp("(") && !k.brk() {
			k.skipGroup("(", ")")
			paren = true
		}
		if k.is("by") {
			k.next()
			k.noLam++
			k.expr()
			k.noLam--
		}
		if paren && c.Super == "" {
			c.Super = t
		} else {
			c.Ifaces = append(c.Ifaces, t)
		}
		if !k.accept(",") {
			break
		}
	}
	if c.Super == "" && len(c.Ifaces) > 0 && !c.Iface {
		c.Super, c.Ifaces = c.Ifaces[0], c.Ifaces[1:]
	}
}

func (k *ktParser) classBody(c *class, enum, static bool, inits *[]*stmt, ctors *[]*fn) {
	k.want("{")
	k.push(false)
	defer k.pop()
	if enum {
		depth := 0
		for k.cur().K != tEOF {
			t := k.cur()
			if t.K == tOp {
				if depth == 0 && (t.S == ";" || t.S == "}") {
					break
				}
				switch t.S {
				case "{", "(", "[":
					depth++
				case "}", ")", "]":
					depth--
				}
			}
			k.next()
		}
		k.accept(";")
	}
	for !k.isOp("}") && k.cur().K != tEOF {
		start := k.p
		if !k.try(func() { k.member(c, static, inits, ctors) }) {
			k.p = start
			k.skipMember()
		}
		if k.p == start {
			k.next()
		}
	}
	k.want("}")
}

// skipMember skips to the next line at this depth, or the end of the body.
func (k *ktParser) skipMember() {
	depth := 0
	first := true
	for k.cur().K != tEOF {
		c := k.cur()
		if depth == 0 && !first && (c.NL || c.K == tOp && c.S == "}") {
			return
		}
		first = false
		if c.K == tOp {
			switch c.S {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
				if depth < 0 {
					return
				}
			}
		}
		k.next()
	}
}

func (k *ktParser) member(c *class, static bool, inits *[]*stmt, ctors *[]*fn) {
	k.semis()
	if k.isOp("}") {
		return
	}
	m := k.modifiers()
	switch {
	case k.is("init") && k.at(1).S == "{":
		k.next()
		*inits = append(*inits, &stmt{K: sBlock, Body: k.block(), Line: k.cur().Line})
	case k.is("constructor"):
		line := k.next().Line
		ps := k.params()
		if k.accept(":") {
			k.next() // this or super
			if k.isOp("(") {
				k.skipGroup("(", ")")
			}
		}
		f := &fn{Name: c.Name, Ctor: true, Params: plainParams(ps), Line: line, Cls: c, File: k.f, Public: m.f&kmPrivate == 0}
		if k.isOp("{") {
			f.Body = k.block()
		}
		f.End = k.lastLine()
		*ctors = append(*ctors, f)
	case k.is("fun") && k.at(1).S != "interface":
		f := k.function(c, m)
		f.Static = static
		if len(f.Body) > 0 {
			c.Fns = append(c.Fns, f)
		}
	case k.is("val") || k.is("var"):
		k.property(c, m, static, inits)
	case k.is("class") || k.is("interface") || k.is("object") || k.is("fun"):
		in := k.classDecl(m, c)
		if m.f&kmCompanion == 0 {
			c.Inner = append(c.Inner, in)
			return
		}
		// A companion's members are reached through the class.
		for _, f := range in.Fns {
			if f.Ctor {
				continue
			}
			f.Cls, f.Static = c, true
			c.Fns = append(c.Fns, f)
		}
		for n, fd := range in.Fields {
			fd.Static = true
			if c.Fields[n] == nil {
				c.Fields[n] = fd
			}
		}
		for _, i := range in.Inner {
			i.Outer = c
			c.Inner = append(c.Inner, i)
		}
	case k.is("typealias"):
		k.skipLine()
	default:
		panic(parseFail{})
	}
}

// property reads a member property; its initialiser runs in the primary
// constructor.
func (k *ktParser) property(c *class, m ktMods, static bool, inits *[]*stmt) {
	line := k.cur().Line
	final := k.next().S == "val"
	if k.isOp("<") {
		k.skipTypeArgs()
	}
	name := k.ident()
	if k.isOp(".") || k.isOp("?.") || k.isOp("<") {
		// An extension property: skip it.
		k.skipLine()
		k.accessors()
		return
	}
	t := ""
	if k.accept(":") {
		t = k.typeRef()
	}
	var init *expr
	if k.accept("=") {
		init = k.expr()
	} else if k.is("by") {
		k.next()
		init = k.expr()
	}
	k.accessors()
	if t == "" && init != nil {
		t = ktInfer(init)
	}
	c.Fields[name] = &field{Name: name, T: t, Init: init, Final: final, Static: static, Line: line, Ann: m.ann}
	if init != nil && !static {
		*inits = append(*inits, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", Line: line,
			X: &expr{K: eField, X: &expr{K: eName, S: "this", Line: line}, S: name, Line: line}, Y: init}})
	}
}

// accessors skips "get() = ..." and "set(v) { ... }" after a property.
func (k *ktParser) accessors() {
	for n := 0; n < 4; n++ {
		save := k.p
		k.modifiers()
		if !k.is("get") && !k.is("set") {
			k.p = save
			return
		}
		k.next()
		if !k.isOp("(") {
			continue // "private set"
		}
		k.skipGroup("(", ")")
		if k.accept(":") {
			k.typeRef()
		}
		switch {
		case k.accept("="):
			k.expr()
		case k.isOp("{"):
			k.block()
		}
	}
}

func (k *ktParser) topProperty() []*stmt {
	line := k.cur().Line
	k.next()
	if k.isOp("<") {
		k.skipTypeArgs()
	}
	name := k.ident()
	if k.isOp(".") || k.isOp("?.") || k.isOp("<") {
		k.skipLine()
		k.accessors()
		return nil
	}
	t := ""
	if k.accept(":") {
		t = k.typeRef()
	}
	var init *expr
	if k.accept("=") {
		init = k.expr()
	} else if k.is("by") {
		k.next()
		init = k.expr()
	}
	k.accessors()
	if t == "" && init != nil {
		t = ktInfer(init)
	}
	return []*stmt{{K: sVar, Name: name, T: t, E: init, Line: line}}
}

// ------------------------------------------------------------ statements

func (k *ktParser) block() []*stmt {
	k.want("{")
	k.push(false)
	ss := k.stmtsUntil("}")
	k.pop()
	k.want("}")
	return ss
}

func (k *ktParser) stmtsUntil(end string) []*stmt {
	var out []*stmt
	for {
		k.semis()
		if k.isOp(end) || k.cur().K == tEOF {
			return out
		}
		start := k.p
		var ss []*stmt
		if !k.try(func() { ss = k.stmt() }) {
			k.p = start
			k.skipStmt()
		}
		out = append(out, ss...)
		if k.p == start {
			k.next()
		}
	}
}

// skipStmt skips to the next line, ";" or closing brace at this depth.
func (k *ktParser) skipStmt() {
	depth := 0
	first := true
	for k.cur().K != tEOF {
		c := k.cur()
		if depth == 0 && !first && (c.NL || c.K == tOp && (c.S == ";" || c.S == "}")) {
			return
		}
		first = false
		if c.K == tOp {
			switch c.S {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
				if depth < 0 {
					return
				}
			}
		}
		k.next()
	}
}

func (k *ktParser) label() {
	if k.isOp("@") && k.cur().Glued {
		k.next()
		if k.cur().K == tIdent {
			k.next()
		}
	}
}

func (k *ktParser) labelAhead() bool {
	return k.cur().K == tIdent && k.at(1).K == tOp && k.at(1).S == "@" && k.at(1).Glued
}

func (k *ktParser) endOfStmt() bool {
	c := k.cur()
	return c.NL || c.K == tEOF || c.K == tOp && (c.S == ";" || c.S == "}" || c.S == ")" || c.S == ",")
}

func (k *ktParser) stmt() []*stmt {
	k.enter()
	defer k.leave()
	line := k.cur().Line
	for k.isOp("@") {
		k.annotations()
	}
	if k.labelAhead() {
		switch k.at(2).S {
		case "for", "while", "do", "{":
			k.next()
			k.next()
		}
	}
	if c := k.cur(); c.K == tIdent {
		switch c.S {
		case "val", "var":
			return k.localVar()
		case "fun":
			if k.at(1).K == tIdent || k.at(1).S == "<" {
				f := k.function(nil, ktMods{})
				return []*stmt{{K: sDef, Fn: f, Line: line}}
			}
		case "class", "interface", "typealias":
			k.classDecl(ktMods{}, nil)
			return nil
		case "object":
			if k.at(1).K == tIdent {
				k.classDecl(ktMods{}, nil)
				return nil
			}
		case "data", "enum", "abstract", "open", "sealed", "private", "inline":
			if k.at(1).S == "class" || k.at(1).S == "fun" || k.at(1).S == "val" || k.at(1).S == "var" {
				m := k.modifiers()
				if k.is("fun") {
					f := k.function(nil, m)
					return []*stmt{{K: sDef, Fn: f, Line: line}}
				}
				if k.is("val") || k.is("var") {
					return k.localVar()
				}
				k.classDecl(m, nil)
				return nil
			}
		case "if":
			return []*stmt{k.ifStmt()}
		case "when":
			return k.whenStmt()
		case "for":
			return []*stmt{k.forStmt()}
		case "while":
			k.next()
			cond := k.paren()
			return []*stmt{{K: sLoop, E: cond, Body: k.branch(), Line: line}}
		case "do":
			k.next()
			var body []*stmt
			if k.isOp("{") {
				body = k.block()
			} else {
				body = k.stmt()
			}
			k.want("while")
			cond := k.paren()
			return []*stmt{{K: sLoop, E: cond, Body: body, DoWhile: true, Line: line}}
		case "return":
			k.next()
			k.label()
			var x *expr
			if !k.endOfStmt() {
				x = k.expr()
			}
			return []*stmt{{K: sReturn, E: x, Line: line}}
		case "throw":
			k.next()
			return []*stmt{{K: sThrow, E: k.expr(), Line: line}}
		case "break", "continue":
			k.next()
			k.label()
			if c.S == "break" {
				return []*stmt{{K: sBreak, Line: line}}
			}
			return []*stmt{{K: sContinue, Line: line}}
		case "try":
			return []*stmt{k.tryStmt()}
		}
	}
	x := k.expr()
	if c := k.cur(); c.K == tOp && !c.NL {
		switch c.S {
		case "=", "+=", "-=", "*=", "/=", "%=":
			k.next()
			y := k.expr()
			x = &expr{K: eAssign, S: c.S, X: ktLHS(x), Y: y, Line: line}
		}
	}
	if x.K == eCall && x.X == nil && (x.S == "require" || x.S == "check") && len(x.L) >= 1 && x.L[0].K != eLambda {
		// require(ok) throws when ok is false.
		return []*stmt{{K: sIf, E: &expr{K: eUnary, S: "!", X: x.L[0], Line: line}, Body: []*stmt{{K: sThrow, E: &expr{K: eBad}, Line: line}}, Line: line}}
	}
	return []*stmt{{K: sExpr, E: x, Line: line}}
}

func (k *ktParser) paren() *expr {
	k.want("(")
	k.push(true)
	x := k.expr()
	k.pop()
	k.want(")")
	return x
}

func (k *ktParser) localVar() []*stmt {
	line := k.cur().Line
	k.next()
	if k.isOp("(") {
		names := k.destructNames()
		if k.accept(":") {
			k.typeRef()
		}
		k.want("=")
		src := k.expr()
		tmp := k.temp()
		out := []*stmt{{K: sVar, Name: tmp, E: src, Line: line}}
		return append(out, ktDestructure(tmp, names, line)...)
	}
	name := k.ident()
	t := ""
	if k.accept(":") {
		t = k.typeRef()
	}
	var x *expr
	if k.accept("=") {
		x = k.expr()
	} else if k.is("by") {
		k.next()
		x = k.expr()
	}
	return []*stmt{{K: sVar, Name: name, T: t, E: x, Line: line}}
}

func ktDestructure(tmp string, names []string, line int) []*stmt {
	var out []*stmt
	for i, n := range names {
		if n == "_" {
			continue
		}
		out = append(out, &stmt{K: sVar, Name: n, Line: line, E: &expr{K: eCall, S: ktFnComp, Line: line,
			L: []*expr{{K: eName, S: tmp, Line: line}, {K: eNum, I: int64(i), Line: line}}}})
	}
	return out
}

func (k *ktParser) destructNames() []string {
	k.want("(")
	k.push(true)
	var names []string
	for n := 0; !k.isOp(")"); n++ {
		if n > 64 {
			panic(parseFail{})
		}
		names = append(names, k.ident())
		if k.accept(":") {
			k.typeRef()
		}
		if !k.accept(",") {
			break
		}
	}
	k.pop()
	k.want(")")
	return names
}

// branch reads the body of an if, else, loop or when arm.
func (k *ktParser) branch() []*stmt {
	if k.isOp("{") {
		return k.block()
	}
	if k.isOp(";") {
		return nil
	}
	return k.stmt()
}

func (k *ktParser) elseAhead() bool {
	if k.is("else") {
		return true
	}
	if k.isOp(";") && k.at(1).S == "else" {
		k.next()
		return true
	}
	return false
}

func (k *ktParser) ifStmt() *stmt {
	line := k.cur().Line
	k.want("if")
	cond := k.paren()
	body := k.branch()
	var els []*stmt
	if k.elseAhead() {
		k.next()
		els = k.branch()
	}
	return &stmt{K: sIf, E: cond, Body: body, Else: els, Line: line}
}

func (k *ktParser) forStmt() *stmt {
	line := k.cur().Line
	k.want("for")
	k.want("(")
	k.push(true)
	s := &stmt{K: sEach, Line: line}
	if k.isOp("(") {
		var l []*expr
		for _, n := range k.destructNames() {
			l = append(l, &expr{K: eName, S: n, Line: line})
		}
		s.X = &expr{K: eList, L: l, Line: line}
	} else {
		s.Name = k.ident()
	}
	if k.accept(":") {
		s.T = k.typeRef()
	}
	k.want("in")
	s.E = k.expr()
	k.pop()
	k.want(")")
	s.Body = k.branch()
	return s
}

func (k *ktParser) tryStmt() *stmt {
	line := k.cur().Line
	k.want("try")
	s := &stmt{K: sTry, Body: k.block(), Line: line}
	for k.is("catch") {
		k.next()
		k.want("(")
		name := k.ident()
		k.want(":")
		k.typeRef()
		k.want(")")
		s.Cases = append(s.Cases, &arm{Capture: name, Body: k.block()})
	}
	if k.accept("finally") {
		s.Else = k.block()
	}
	return s
}

type ktCond struct {
	x    *expr
	kind byte // 'e' expression, 'i' in, 'n' not in, 's' is
}

type ktArm struct {
	conds []ktCond
	els   bool
	body  []*stmt
}

func (k *ktParser) whenParts() (pre []*stmt, subj *expr, arms []ktArm, line int) {
	line = k.cur().Line
	k.want("when")
	if k.isOp("(") {
		k.next()
		k.push(true)
		if k.is("val") {
			k.next()
			n := k.ident()
			if k.accept(":") {
				k.typeRef()
			}
			k.want("=")
			pre = []*stmt{{K: sVar, Name: n, E: k.expr(), Line: line}}
			subj = &expr{K: eName, S: n, Line: line}
		} else {
			subj = k.expr()
		}
		k.pop()
		k.want(")")
	}
	k.want("{")
	k.push(false)
	for n := 0; ; n++ {
		k.semis()
		if k.isOp("}") || k.cur().K == tEOF || n > 4096 {
			break
		}
		var a ktArm
		if k.is("else") && k.at(1).S == "->" {
			k.next()
			a.els = true
		} else {
			k.push(true)
			for m := 0; m < 256; m++ {
				switch {
				case k.is("in"):
					k.next()
					a.conds = append(a.conds, ktCond{x: k.expr(), kind: 'i'})
				case k.isOp("!") && (k.at(1).S == "in" || k.at(1).S == "is") && k.at(1).Glued:
					k.next()
					if k.next().S == "in" {
						a.conds = append(a.conds, ktCond{x: k.expr(), kind: 'n'})
					} else {
						k.typeRef()
						a.conds = append(a.conds, ktCond{kind: 's'})
					}
				case k.is("is"):
					k.next()
					t := k.typeRef()
					a.conds = append(a.conds, ktCond{x: &expr{K: eIs, X: subj, T: t, Line: line}, kind: 's'})
				default:
					a.conds = append(a.conds, ktCond{x: k.expr(), kind: 'e'})
				}
				if !k.accept(",") || k.isOp("->") {
					break
				}
			}
			k.pop()
		}
		k.want("->")
		if k.isOp("{") {
			a.body = k.block()
		} else {
			a.body = k.stmt()
		}
		arms = append(arms, a)
	}
	k.pop()
	k.want("}")
	return
}

// whenTree turns a when into a switch on its subject, or into an if chain
// when it has none.
func whenTree(pre []*stmt, subj *expr, arms []ktArm, line int, value bool) []*stmt {
	tail := func(ss []*stmt) []*stmt {
		if value {
			return ktTail(ss, sYield)
		}
		return ss
	}
	if subj != nil {
		s := &stmt{K: sSwitch, E: subj, Line: line}
		for _, a := range arms {
			r := &arm{Body: tail(a.body)}
			if !a.els {
				for _, c := range a.conds {
					if c.kind == 'e' {
						r.Match = append(r.Match, c.x)
					} else {
						r.Match = append(r.Match, &expr{K: eBad, Line: line})
					}
				}
			}
			s.Cases = append(s.Cases, r)
		}
		return append(pre, s)
	}
	var root []*stmt
	at := &root
	for _, a := range arms {
		if a.els {
			*at = tail(a.body)
			break
		}
		var cond *expr
		for _, c := range a.conds {
			if c.x == nil {
				continue
			}
			if cond == nil {
				cond = c.x
			} else {
				cond = &expr{K: eBin, S: "||", X: cond, Y: c.x, Line: line}
			}
		}
		if cond == nil {
			cond = &expr{K: eBad, Line: line}
		}
		s := &stmt{K: sIf, E: cond, Body: tail(a.body), Line: line}
		*at = []*stmt{s}
		at = &s.Else
	}
	return append(pre, root...)
}

func (k *ktParser) whenStmt() []*stmt {
	pre, subj, arms, line := k.whenParts()
	return whenTree(pre, subj, arms, line, false)
}

// ktTail makes the last expression of a body its value (sYield) or its
// result (sReturn).
func ktTail(ss []*stmt, kind stmtKind) []*stmt {
	if len(ss) == 0 {
		return ss
	}
	last := ss[len(ss)-1]
	switch last.K {
	case sExpr:
		if last.E != nil && last.E.K != eAssign && !ktExitExpr(last.E) {
			ss[len(ss)-1] = &stmt{K: kind, E: last.E, Line: last.Line}
		}
	case sIf:
		last.Body = ktTail(last.Body, kind)
		last.Else = ktTail(last.Else, kind)
	case sBlock:
		last.Body = ktTail(last.Body, kind)
	case sTry:
		last.Body = ktTail(last.Body, kind)
		for _, a := range last.Cases {
			a.Body = ktTail(a.Body, kind)
		}
	case sSwitch:
		for _, a := range last.Cases {
			a.Body = ktTail(a.Body, kind)
		}
	}
	return ss
}

// ktValue makes statements whose last expression is the value usable as an
// expression.
func ktValue(ss []*stmt, line int) *expr {
	if len(ss) == 1 && ss[0].K == sExpr && ss[0].E != nil && ss[0].E.K != eAssign {
		return ss[0].E
	}
	return &expr{K: eSwitch, Line: line, St: &stmt{K: sSwitch, Line: line, Cases: []*arm{{Body: ktTail(ss, sYield)}}}}
}

func single(ss []*stmt) (*expr, bool) {
	if len(ss) == 1 && ss[0].K == sExpr && ss[0].E != nil && ss[0].E.K != eAssign && !ktExitExpr(ss[0].E) {
		return ss[0].E, true
	}
	return nil, false
}

// ----------------------------------------------------------- expressions

var ktLevels = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3, "===": 3, "!==": 3, "<": 4, ">": 4, "<=": 4, ">=": 4,
	"?:": 6, "..": 8, "..<": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

func (k *ktParser) expr() *expr {
	k.enter()
	defer k.leave()
	return k.binary(1)
}

// infixAhead: an identifier between two operands calls an infix function
// ("a to b").
func (k *ktParser) infixAhead() bool {
	c, n := k.cur(), k.at(1)
	if c.K != tIdent || ktHard[c.S] || ktNoInfix[c.S] || c.NL || n.NL {
		return false
	}
	switch n.K {
	case tIdent:
		return !ktNoInfix[n.S] || n.S == "in"
	case tNum, tStr, tFStr, tChar:
		return true
	case tOp:
		return n.S == "(" || n.S == "!" || n.S == "-" || n.S == "::"
	}
	return false
}

func (k *ktParser) binary(least int) *expr {
	x := k.unary()
	for n := 0; n < maxChain; n++ {
		c := k.cur()
		op, lvl := "", 0
		switch {
		case c.K == tOp:
			if l, ok := ktLevels[c.S]; ok {
				op, lvl = c.S, l
			} else if c.S == "!" && k.at(1).Glued && k.at(1).K == tIdent && (k.at(1).S == "in" || k.at(1).S == "is") {
				op, lvl = "!"+k.at(1).S, 5
			}
		case c.K == tIdent && (c.S == "in" || c.S == "is"):
			op, lvl = c.S, 5
		case k.infixAhead():
			op, lvl = "\x00infix", 7
		}
		if lvl == 0 || lvl < least {
			return x
		}
		if k.brk() && op != "||" && op != "&&" && op != "?:" {
			return x
		}
		line := c.Line
		switch op {
		case "is", "!is":
			if op == "!is" {
				k.next()
			}
			k.next()
			y := &expr{K: eIs, X: x, T: k.typeRef(), Line: line}
			if op == "!is" {
				y = &expr{K: eUnary, S: "!", X: y, Line: line}
			}
			x = y
		case "in", "!in":
			if op == "!in" {
				k.next()
			}
			k.next()
			s := "in"
			if op == "!in" {
				s = "not in"
			}
			x = &expr{K: eBin, S: s, X: x, Y: k.binary(lvl + 1), Line: line}
		case "\x00infix":
			name := k.next().S
			x = ktInfix(name, x, k.binary(lvl+1), line)
		case "?:":
			k.next()
			y := k.binary(lvl + 1)
			if !ktExitExpr(y) {
				x = &expr{K: eCond, X: &expr{K: eBad, Line: line}, Y: x, Z: y, Line: line}
			}
		default:
			k.next()
			s := op
			switch s {
			case "===":
				s = "=="
			case "!==":
				s = "!="
			}
			x = &expr{K: eBin, S: s, X: x, Y: k.binary(lvl + 1), Line: line}
		}
	}
	panic(parseFail{})
}

func ktInfix(name string, x, y *expr, line int) *expr {
	switch name {
	case "to":
		return &expr{K: eList, L: []*expr{x, y}, T: "Pair", Line: line}
	case "until", "downTo", "step":
		return &expr{K: eBin, S: "..", X: x, Y: y, Line: line}
	case "and", "or", "xor", "shl", "shr", "ushr":
		return &expr{K: eBin, S: "&", X: x, Y: y, Line: line}
	case "matches":
		return ktMatches(x, y, line)
	}
	return &expr{K: eCall, X: x, S: name, L: []*expr{y}, Line: line}
}

// ktRegexLit returns the pattern text of Regex("...") or "...".toRegex().
func ktRegexLit(x *expr) *expr {
	switch {
	case x.K == eNew && x.T == "Regex" && len(x.L) >= 1 && x.L[0].K == eStr:
		return x.L[0]
	case x.K == eCall && x.S == "toRegex" && x.X != nil && x.X.K == eStr:
		return x.X
	}
	return nil
}

// ktMatches writes s.matches(pattern) in the form the shared branch
// narrowing knows: the receiver is the text, the argument the pattern.
func ktMatches(s, re *expr, line int) *expr {
	if p := ktRegexLit(re); p != nil {
		re = p
	}
	return &expr{K: eCall, X: s, S: "matches", L: []*expr{re}, Line: line}
}

func (k *ktParser) unary() *expr {
	k.enter()
	defer k.leave()
	c := k.cur()
	line := c.Line
	if c.K == tOp {
		switch c.S {
		case "-", "+":
			k.next()
			x := k.unary()
			if c.S == "-" && x.K == eNum && x.S == "" {
				x.I = -x.I
				return x
			}
			return &expr{K: eUnary, S: c.S, X: x, Line: line}
		case "!":
			k.next()
			return &expr{K: eUnary, S: "!", X: k.unary(), Line: line}
		case "++", "--":
			k.next()
			return &expr{K: eUnary, S: c.S, X: ktLHS(k.unary()), Line: line}
		case "@":
			k.annotations()
			return k.unary()
		case "*":
			k.next() // spread
			return k.unary()
		}
	}
	if k.labelAhead() && k.at(2).S == "{" {
		k.next()
		k.next()
	}
	x := k.postfix(k.primary())
	for n := 0; n < 64 && k.is("as") && !k.brk(); n++ {
		k.next()
		if k.isOp("?") {
			k.next()
		}
		x = &expr{K: eCast, X: x, T: k.typeRef(), Line: line}
	}
	return x
}

func (k *ktParser) callArgs() ([]*expr, []string) {
	k.want("(")
	k.push(true)
	var args []*expr
	var kw []string
	named := false
	for n := 0; !k.isOp(")"); n++ {
		if n > 4096 {
			panic(parseFail{})
		}
		name := ""
		if k.cur().K == tIdent && k.at(1).K == tOp && k.at(1).S == "=" {
			name = k.next().S
			k.next()
			named = true
		}
		args = append(args, k.expr())
		kw = append(kw, name)
		if !k.accept(",") {
			break
		}
	}
	k.pop()
	k.want(")")
	if !named {
		kw = nil
	}
	return args, kw
}

// trailing reads a lambda passed after the arguments ("get("/x") { }").
func (k *ktParser) trailing() *expr {
	if k.noLam > 0 || k.brk() {
		return nil
	}
	if k.isOp("{") {
		return k.lambda()
	}
	if k.labelAhead() && k.at(2).S == "{" {
		k.next()
		k.next()
		return k.lambda()
	}
	return nil
}

func addArg(x, a *expr) {
	x.L = append(x.L, a)
	if x.Kw != nil {
		x.Kw = append(x.Kw, "")
	}
}

func (k *ktParser) postfix(x *expr) *expr {
	for n := 0; n < maxChain; n++ {
		c := k.cur()
		line := c.Line
		if c.K != tOp {
			return x
		}
		switch {
		case c.S == "." || c.S == "?.":
			if k.at(1).K != tIdent {
				return x
			}
			k.next()
			name := k.next().S
			targs := ""
			if k.isOp("<") && k.typeArgsAhead() {
				targs = k.typeArgsFirst()
			}
			switch {
			case k.isOp("(") && !k.brk():
				args, kw := k.callArgs()
				x = k.memberCall(x, name, args, kw, targs, line)
				if l := k.trailing(); l != nil {
					addArg(x, l)
				}
			default:
				if l := k.trailing(); l != nil {
					x = k.memberCall(x, name, []*expr{l}, nil, targs, line)
				} else {
					x = ktGet(x, name, line)
				}
			}
		case c.S == "::":
			k.next()
			if k.cur().K == tIdent {
				k.next()
			}
			x = &expr{K: eName, S: "\x00ref", Line: line}
		case c.S == "(" && !k.brk():
			args, kw := k.callArgs()
			x = k.callOn(x, args, kw, line)
			if l := k.trailing(); l != nil {
				addArg(x, l)
			}
		case c.S == "[" && !k.brk():
			k.next()
			k.push(true)
			idx := k.expr()
			for k.accept(",") {
				k.expr()
			}
			k.pop()
			k.want("]")
			x = &expr{K: eIndex, X: x, Y: idx, Line: line}
		case c.S == "{" && x.K == eName && !strings.HasPrefix(x.S, "\x00") && x.S != "this" && x.S != "super":
			l := k.trailing()
			if l == nil {
				return x
			}
			x = k.callOn(x, []*expr{l}, nil, line)
		case c.S == "!!":
			k.next()
		case (c.S == "++" || c.S == "--") && !k.brk():
			k.next()
			x = &expr{K: eUnary, S: c.S, X: ktLHS(x), Line: line}
		case c.S == "<" && x.K == eName && k.typeArgsAhead():
			x.T = k.typeArgsFirst()
		default:
			return x
		}
	}
	panic(parseFail{})
}

func (k *ktParser) memberCall(recv *expr, name string, args []*expr, kw []string, targs string, line int) *expr {
	if name == "matches" && len(args) == 1 {
		if p := ktRegexLit(recv); p != nil {
			return &expr{K: eCall, X: args[0], S: "matches", L: []*expr{p}, Line: line}
		}
		return ktMatches(recv, args[0], line)
	}
	if ktUpper(name) && (recv.K == eName && !strings.HasPrefix(recv.S, "\x00") || ktIsGet(recv)) {
		// A nested class or a class named by its package: a constructor.
		return &expr{K: eNew, T: name, L: args, Kw: kw, Line: line}
	}
	return &expr{K: eCall, X: recv, S: name, L: args, Kw: kw, T: targs, Line: line}
}

func (k *ktParser) callOn(x *expr, args []*expr, kw []string, line int) *expr {
	if x.K == eName && !strings.HasPrefix(x.S, "\x00") {
		if x.S == "this" || x.S == "super" {
			return &expr{K: eBad, Line: line}
		}
		if ktUpper(x.S) && !k.funs[x.S] {
			return &expr{K: eNew, T: x.S, L: args, Kw: kw, Line: line}
		}
		return &expr{K: eCall, S: x.S, L: args, Kw: kw, T: x.T, Line: line}
	}
	return &expr{K: eCall, X: x, L: args, Kw: kw, Line: line}
}

func ktNum(s string, line int) *expr {
	t := strings.ToLower(s)
	if !strings.HasPrefix(t, "0x") {
		t = strings.TrimRight(t, "fdlu")
	} else {
		t = strings.TrimRight(t, "lu")
	}
	t = strings.ReplaceAll(t, "_", "")
	if n, err := strconv.ParseInt(t, 0, 64); err == nil {
		return &expr{K: eNum, I: n, Line: line}
	}
	return &expr{K: eNum, S: s, Line: line}
}

func (k *ktParser) primary() *expr {
	c := k.cur()
	line := c.Line
	switch c.K {
	case tNum:
		k.next()
		return ktNum(c.S, line)
	case tStr:
		k.next()
		return &expr{K: eStr, S: c.S, Line: line}
	case tFStr:
		k.next()
		return k.template(c)
	case tChar:
		k.next()
		return &expr{K: eChar, S: c.S, Line: line}
	case tOp:
		switch c.S {
		case "(":
			return k.paren()
		case "{":
			return k.lambda()
		case "::":
			k.next()
			if k.cur().K == tIdent {
				k.next()
			}
			return &expr{K: eName, S: "\x00ref", Line: line}
		case "[":
			// A collection literal, as annotation arguments use.
			k.next()
			k.push(true)
			x := &expr{K: eList, Line: line}
			for n := 0; !k.isOp("]") && n < 4096; n++ {
				x.L = append(x.L, k.expr())
				if !k.accept(",") {
					break
				}
			}
			k.pop()
			k.want("]")
			return x
		}
	case tIdent:
		switch c.S {
		case "true", "false":
			k.next()
			b := int64(0)
			if c.S == "true" {
				b = 1
			}
			return &expr{K: eBool, I: b, Line: line}
		case "null":
			k.next()
			return &expr{K: eNull, Line: line}
		case "this":
			k.next()
			k.label()
			return &expr{K: eName, S: "this", Line: line}
		case "super":
			k.next()
			if k.isOp("<") {
				k.skipTypeArgs()
			}
			k.label()
			return &expr{K: eName, S: "super", Line: line}
		case "if":
			return k.ifExpr()
		case "when":
			pre, subj, arms, ln := k.whenParts()
			return ktValue(whenTree(pre, subj, arms, ln, true), ln)
		case "try":
			s := k.tryStmt()
			return ktValue([]*stmt{s}, line)
		case "object":
			k.next()
			if k.accept(":") {
				tmp := &class{}
				k.noLam++
				k.supertypes(tmp)
				k.noLam--
			}
			if k.isOp("{") {
				k.skipGroup("{", "}")
			}
			return &expr{K: eBad, Line: line}
		case "fun":
			k.next()
			ps := k.params()
			if k.accept(":") {
				k.typeRef()
			}
			f := &fn{Name: "<lambda>", Params: plainParams(ps), Line: line, File: k.f}
			if k.accept("=") {
				f.Body = []*stmt{{K: sReturn, E: k.expr(), Line: line}}
			} else {
				f.Body = k.block()
			}
			f.End = k.lastLine()
			return &expr{K: eLambda, Fn: f, Line: line}
		case "return":
			k.next()
			k.label()
			if !k.endOfStmt() {
				k.expr()
			}
			return &expr{K: eBad, S: ktExit, Line: line}
		case "throw":
			k.next()
			k.expr()
			return &expr{K: eBad, S: ktExit, Line: line}
		case "break", "continue":
			k.next()
			k.label()
			return &expr{K: eBad, S: ktExit, Line: line}
		}
		if ktHard[c.S] {
			panic(parseFail{})
		}
		k.next()
		return &expr{K: eName, S: c.S, Line: line}
	}
	panic(parseFail{})
}

func (k *ktParser) ifExpr() *expr {
	line := k.cur().Line
	k.want("if")
	cond := k.paren()
	a := k.branch()
	var b []*stmt
	hasElse := false
	if k.elseAhead() {
		k.next()
		b = k.branch()
		hasElse = true
	}
	if ea, ok := single(a); ok {
		eb, ok2 := single(b)
		if !hasElse {
			eb, ok2 = &expr{K: eNull, Line: line}, true
		}
		if ok2 {
			return &expr{K: eCond, X: cond, Y: ea, Z: eb, Line: line}
		}
	}
	return ktValue([]*stmt{{K: sIf, E: cond, Body: a, Else: b, Line: line}}, line)
}

func (k *ktParser) lambda() *expr {
	line := k.cur().Line
	k.want("{")
	k.push(false)
	var ps []param
	var pre []*stmt
	start := k.p
	if !k.try(func() { ps, pre = k.lambdaParams() }) {
		k.p = start
		ps, pre = []param{{Name: "it"}}, nil
	}
	body := k.stmtsUntil("}")
	k.pop()
	k.want("}")
	body = append(pre, ktTail(body, sReturn)...)
	f := &fn{Name: "<lambda>", Params: ps, Body: body, Line: line, End: k.lastLine(), File: k.f}
	return &expr{K: eLambda, Fn: f, Line: line}
}

func (k *ktParser) lambdaParams() ([]param, []*stmt) {
	var ps []param
	var pre []*stmt
	for n := 0; !k.isOp("->"); n++ {
		if n > 64 {
			panic(parseFail{})
		}
		if k.isOp("(") {
			names := k.destructNames()
			tmp := k.temp()
			ps = append(ps, param{Name: tmp})
			pre = append(pre, ktDestructure(tmp, names, k.cur().Line)...)
		} else {
			ps = append(ps, param{Name: k.ident()})
		}
		if k.accept(":") {
			ps[len(ps)-1].T = k.typeRef()
		}
		if !k.accept(",") {
			break
		}
	}
	k.want("->")
	return ps, pre
}

// template turns a string with holes into a format expression.
func (k *ktParser) template(c *ktTok) *expr {
	x := &expr{K: eFormat, Line: c.Line}
	for _, p := range c.Parts {
		if !p.code {
			x.L = append(x.L, &expr{K: eStr, S: p.s, Line: c.Line})
			continue
		}
		x.L = append(x.L, k.subExpr(p.s, p.line))
	}
	return x
}

func (k *ktParser) subExpr(src string, line int) *expr {
	if k.depth+8 > maxParseDepth {
		return &expr{K: eBad, Line: line}
	}
	sub := &ktParser{t: lexKt(src, line), f: k.f, funs: k.funs, tmp: k.tmp, depth: k.depth + 1}
	var x *expr
	if !guard(func() { x = sub.expr() }) || x == nil {
		return &expr{K: eBad, Line: line}
	}
	return x
}

// ------------------------------------------------------------- rewriting

// ktRewrite writes what Kotlin leaves implicit: a property or method of the
// enclosing class used without "this", and the call object of a Ktor
// handler.
func ktRewrite(f *file) {
	ktor := f.Imports["\x00ktor"] != ""
	top := &ktRw{ktor: ktor, local: map[string]bool{}, consts: map[string]*expr{}}
	for _, s := range f.Top {
		if s.K == sVar {
			if ktConstColl(s.E) {
				top.consts[s.Name] = s.E
			} else {
				top.local[s.Name] = true
			}
		}
	}
	for _, s := range f.Top {
		top.stmt(s)
	}
	var classes func(cs []*class)
	classes = func(cs []*class) {
		for _, c := range cs {
			r := &ktRw{ktor: ktor, props: map[string]bool{}, methods: map[string]bool{}, consts: map[string]*expr{}}
			for n, v := range top.consts {
				r.consts[n] = v
			}
			for n, fd := range c.Fields {
				if fd.Final && ktConstColl(fd.Init) {
					r.consts[n] = fd.Init
				} else {
					r.props[n] = true
				}
			}
			for _, m := range c.Fns {
				if !m.Ctor {
					r.methods[m.Name] = true
				}
			}
			for _, m := range c.Fns {
				r.fn(m)
			}
			classes(c.Inner)
		}
	}
	classes(f.Classes)
}

type ktRw struct {
	ktor    bool
	props   map[string]bool
	methods map[string]bool
	local   map[string]bool
	// consts are read-only collections of constants ("val allowed =
	// setOf(...)"), written in place of their name so that a check against
	// them is known to be an allowlist.
	consts map[string]*expr
}

// ktConstColl: a list, set or map made of constants only.
func ktConstColl(x *expr) bool {
	if x == nil || x.K != eCall || x.X != nil || !ktCollMaker[x.S] {
		return false
	}
	for _, a := range x.L {
		switch a.K {
		case eStr, eNum, eBool, eChar:
		case eList:
			for _, b := range a.L {
				switch b.K {
				case eStr, eNum, eBool, eChar:
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

var ktCollMaker = map[string]bool{"listOf": true, "setOf": true, "mapOf": true, "arrayOf": true, "hashSetOf": true, "linkedSetOf": true, "sortedSetOf": true,
	"mutableListOf": true, "mutableSetOf": true, "hashMapOf": true, "mutableMapOf": true, "linkedMapOf": true}

// fn rewrites a function with its own names as locals.
func (r *ktRw) fn(f *fn) {
	local := map[string]bool{}
	for k := range r.local {
		local[k] = true
	}
	for _, p := range f.Params {
		local[p.Name] = true
	}
	walkStmts(f.Body, func(x *expr) {
		if x.K == eLambda {
			for _, p := range x.Fn.Params {
				local[p.Name] = true
			}
		}
	}, func(s *stmt) {
		switch s.K {
		case sVar:
			local[s.Name] = true
		case sEach:
			if s.Name != "" {
				local[s.Name] = true
			}
			if s.X != nil {
				for _, n := range s.X.L {
					local[n.S] = true
				}
			}
		case sDef:
			local[s.Fn.Name] = true
		case sTry, sSwitch:
			for _, a := range s.Cases {
				if a.Capture != "" {
					local[a.Capture] = true
				}
			}
		}
	})
	sub := &ktRw{ktor: r.ktor, props: r.props, methods: r.methods, local: local, consts: r.consts}
	for i := range f.Params {
		f.Params[i].Def = sub.ex(f.Params[i].Def, false)
	}
	for _, s := range f.Body {
		sub.stmt(s)
	}
}

func (r *ktRw) stmt(s *stmt) {
	if s == nil {
		return
	}
	if s.K == sDef {
		r.fn(s.Fn)
		return
	}
	s.E = r.ex(s.E, false)
	if s.X != nil && s.K != sEach {
		s.X = r.ex(s.X, true)
	}
	for _, l := range [][]*stmt{s.Init, s.Body, s.Else, s.Post} {
		for _, t := range l {
			r.stmt(t)
		}
	}
	for _, a := range s.Cases {
		for i, m := range a.Match {
			a.Match[i] = r.ex(m, false)
		}
		for _, t := range a.Body {
			r.stmt(t)
		}
	}
}

func (r *ktRw) ex(x *expr, lhs bool) *expr {
	if x == nil {
		return nil
	}
	switch x.K {
	case eName:
		if r.local[x.S] {
			return x
		}
		if c := r.consts[x.S]; c != nil && !lhs {
			return c
		}
		if x.S == "call" && r.ktor && !r.props["call"] {
			return &expr{K: eName, S: ktCall, Line: x.Line}
		}
		if r.props[x.S] {
			this := &expr{K: eName, S: "this", Line: x.Line}
			if lhs {
				return &expr{K: eField, X: this, S: x.S, Line: x.Line}
			}
			return ktGet(this, x.S, x.Line)
		}
		return x
	case eCall:
		if x.X == nil && x.S != "" && x.S[0] != 0 && r.methods[x.S] && !r.local[x.S] {
			x.X = &expr{K: eName, S: "this", Line: x.Line}
		} else {
			x.X = r.ex(x.X, false)
		}
		for i, a := range x.L {
			x.L[i] = r.ex(a, false)
		}
		return x
	case eAssign:
		x.X = r.ex(x.X, true)
		x.Y = r.ex(x.Y, false)
		return x
	case eUnary:
		x.X = r.ex(x.X, x.S == "++" || x.S == "--")
		return x
	case eLambda:
		for _, s := range x.Fn.Body {
			r.stmt(s)
		}
		return x
	}
	x.X = r.ex(x.X, false)
	x.Y = r.ex(x.Y, false)
	x.Z = r.ex(x.Z, false)
	for i, a := range x.L {
		x.L[i] = r.ex(a, false)
	}
	if x.St != nil {
		r.stmt(x.St)
	}
	return x
}
