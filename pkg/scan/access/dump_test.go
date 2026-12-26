// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"fmt"
	"strings"
)

// dump writes a tree as text, so tests can compare it.
func dump(f *file) string {
	var b strings.Builder
	for _, c := range f.classes {
		fmt.Fprintf(&b, "class %s < %s", c.name, strings.Join(c.bases, ","))
		dumpDecos(&b, c.decos)
		b.WriteString("\n")
		for _, x := range c.fields {
			fmt.Fprintf(&b, "  field %s:%s", x.name, x.typ)
			dumpDecos(&b, x.decos)
			if x.init != nil {
				b.WriteString(" = " + ex(x.init))
			}
			b.WriteString("\n")
		}
		for _, x := range c.calls {
			b.WriteString("  call " + ex(x) + "\n")
		}
		for _, x := range c.funcs {
			dumpFn(&b, x, "  ")
		}
	}
	for _, c := range f.enums {
		fmt.Fprintf(&b, "enum %s", c.name)
		for _, x := range c.fields {
			fmt.Fprintf(&b, " %s=%s", x.name, ex(x.init))
		}
		b.WriteString("\n")
	}
	dumpStmts(&b, f.top, "")
	return b.String()
}

func dumpDecos(b *strings.Builder, ds []*deco) {
	for _, d := range ds {
		fmt.Fprintf(b, " @%s(%s)", d.name, exs(d.args))
	}
}

func dumpFn(b *strings.Builder, f *fn, in string) {
	fmt.Fprintf(b, "%sfn %s(", in, f.name)
	for i, p := range f.params {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.name)
		if p.pat != nil {
			b.WriteString(ex(p.pat))
		}
		if p.typ != "" {
			b.WriteString(":" + p.typ)
		}
		if p.def != nil {
			b.WriteString("=" + ex(p.def))
		}
		dumpDecos(b, p.decos)
	}
	b.WriteString(")" + f.ret)
	dumpDecos(b, f.decos)
	b.WriteString("\n")
	dumpStmts(b, f.body, in+"  ")
}

var kindNames = [...]string{"", "if", "loop", "return", "throw", "try", "block", "switch", "break", "func", "echo"}

func dumpStmts(b *strings.Builder, ss []*stmt, in string) {
	for _, s := range ss {
		if s.kind == sFunc {
			dumpFn(b, s.fn, in)
			continue
		}
		b.WriteString(in + kindNames[s.kind])
		if s.vars != nil {
			b.WriteString(" " + ex(s.vars) + " of")
		}
		if s.x != nil {
			b.WriteString(" " + ex(s.x))
		}
		b.WriteString("\n")
		dumpStmts(b, s.body, in+"  ")
		if len(s.alt) > 0 {
			b.WriteString(in + "else\n")
			dumpStmts(b, s.alt, in+"  ")
		}
		dumpStmts(b, s.more, in+"  | ")
	}
}

func exs(es []*expr) string {
	var o []string
	for _, e := range es {
		o = append(o, ex(e))
	}
	return strings.Join(o, ", ")
}

func ex(e *expr) string {
	if e == nil {
		return "nil"
	}
	switch e.op {
	case xNone:
		return "?"
	case xIdent, xNum, xConst:
		return e.name
	case xStr:
		s := strings.ReplaceAll(e.name, holeMark, "#")
		if len(e.args) > 0 {
			return fmt.Sprintf("%q{%s}", s, exs(e.args))
		}
		return fmt.Sprintf("%q", s)
	case xMember:
		return ex(e.x) + "." + e.name
	case xIndex:
		return ex(e.x) + "[" + exs(e.args) + "]"
	case xCall:
		return ex(e.x) + "(" + exs(e.args) + ")"
	case xNew:
		return "new " + ex(e.x) + "(" + exs(e.args) + ")"
	case xBin, xAssign:
		return "(" + ex(e.x) + " " + e.name + " " + exs(e.args) + ")"
	case xUn:
		return e.name + "(" + ex(e.x) + ")"
	case xObj:
		return "{" + exs(e.args) + "}"
	case xPair, xNamed:
		k := e.name
		if e.x != nil && k == "" {
			k = ex(e.x)
		}
		return k + ": " + exs(e.args)
	case xArr:
		return "[" + exs(e.args) + "]"
	case xSpread:
		return "..." + ex(e.x)
	case xLambda:
		var b strings.Builder
		dumpFn(&b, e.fn, "")
		return "<" + strings.ReplaceAll(strings.TrimSpace(b.String()), "\n", "; ") + ">"
	case xCond:
		return "(" + ex(e.x) + " ? " + ex(e.args[0]) + " : " + ex(e.args[1]) + ")"
	case xMarkup:
		return "<markup " + exs(e.args) + ">"
	case xFor:
		return "[" + ex(e.x) + " for " + exs(e.args) + "]"
	case xTyped:
		return "(" + e.name + ")" + ex(e.x)
	}
	return "!"
}
