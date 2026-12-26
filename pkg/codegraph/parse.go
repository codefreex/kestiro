// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codegraph

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
)

type fnDecl struct {
	Name string
	Line int
}

type callRef struct {
	From string
	Name string
}

type parsedFile struct {
	file    string
	Funcs   []fnDecl
	Calls   []callRef
	Imports []string
	funcs   []fnDecl
}

func parseFile(rel string, src []byte) parsedFile {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go":
		return parseGo(rel, src)
	case ".py", ".pyi":
		return parsePython(src)
	default:
		return parseJS(src)
	}
}

func parseGo(rel string, src []byte) parsedFile {
	var out parsedFile
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil && f == nil {
		return out
	}
	for _, im := range f.Imports {
		if im.Path != nil {
			out.Imports = append(out.Imports, strings.Trim(im.Path.Value, `"`))
		}
	}
	var current string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Name != nil {
				current = x.Name.Name
				out.Funcs = append(out.Funcs, fnDecl{Name: x.Name.Name, Line: fset.Position(x.Pos()).Line})
			}
		case *ast.CallExpr:
			name := callName(x.Fun)
			if name != "" && current != "" {
				out.Calls = append(out.Calls, callRef{From: current, Name: name})
			}
		}
		return true
	})
	return out
}

func callName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if x.Sel != nil {
			return x.Sel.Name
		}
	}
	return ""
}

var (
	jsFunc   = regexp.MustCompile(`(?m)(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\())`)
	jsCall   = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*\(`)
	jsImport = regexp.MustCompile(`(?:from\s+|require\()\s*['"]([^'"]+)['"]`)
	pyFunc   = regexp.MustCompile(`(?m)^(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(`)
	pyCall   = regexp.MustCompile(`\b([A-Za-z_][\w]*)\s*\(`)
	pyImport = regexp.MustCompile(`(?m)^(?:from\s+(\S+)\s+import|import\s+(\S+))`)
)

func parseJS(src []byte) parsedFile {
	text := string(src)
	var out parsedFile
	for _, m := range jsFunc.FindAllStringSubmatchIndex(text, -1) {
		name := ""
		if m[2] >= 0 {
			name = text[m[2]:m[3]]
		} else if m[4] >= 0 {
			name = text[m[4]:m[5]]
		}
		if name == "" {
			continue
		}
		out.Funcs = append(out.Funcs, fnDecl{Name: name, Line: 1 + strings.Count(text[:m[0]], "\n")})
	}
	for _, m := range jsImport.FindAllStringSubmatch(text, -1) {
		out.Imports = append(out.Imports, m[1])
	}
	current := ""
	lines := strings.Split(text, "\n")
	funcAt := map[int]string{}
	for _, f := range out.Funcs {
		funcAt[f.Line] = f.Name
	}
	for i, line := range lines {
		if n, ok := funcAt[i+1]; ok {
			current = n
		}
		if current == "" {
			continue
		}
		for _, m := range jsCall.FindAllStringSubmatch(line, -1) {
			if m[1] == current || isJSKeyword(m[1]) {
				continue
			}
			out.Calls = append(out.Calls, callRef{From: current, Name: m[1]})
		}
	}
	return out
}

func parsePython(src []byte) parsedFile {
	text := string(src)
	var out parsedFile
	for _, m := range pyFunc.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		out.Funcs = append(out.Funcs, fnDecl{Name: name, Line: 1 + strings.Count(text[:m[0]], "\n")})
	}
	for _, m := range pyImport.FindAllStringSubmatch(text, -1) {
		spec := m[1]
		if spec == "" {
			spec = m[2]
		}
		out.Imports = append(out.Imports, strings.ReplaceAll(spec, ".", "/"))
	}
	current := ""
	funcAt := map[int]string{}
	for _, f := range out.Funcs {
		funcAt[f.Line] = f.Name
	}
	for i, line := range strings.Split(text, "\n") {
		if n, ok := funcAt[i+1]; ok {
			current = n
		}
		if current == "" {
			continue
		}
		for _, m := range pyCall.FindAllStringSubmatch(line, -1) {
			if m[1] == current || m[1] == "def" {
				continue
			}
			out.Calls = append(out.Calls, callRef{From: current, Name: m[1]})
		}
	}
	return out
}

func isJSKeyword(s string) bool {
	switch s {
	case "if", "for", "while", "switch", "catch", "function", "return", "typeof", "new":
		return true
	}
	return false
}
