// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const module = "github.com/codefreex/kestiro"

// source is one type-checked package of this module.
type source struct {
	path  string
	files []*ast.File
	info  *types.Info
	pkg   *types.Package
}

// loader type-checks packages of this module from source and reads every
// other package from the compiler's export data.
type loader struct {
	fset   *token.FileSet
	export map[string]string   // import path -> export data file
	goFile map[string][]string // import path -> source files
	imp    types.Importer
	done   map[string]*source
	// funcs finds the source of a function by its full name.
	funcs map[string]*fnSource
}

type fnSource struct {
	src  *source
	decl *ast.FuncDecl
}

func newLoader(moduleDir string) (*loader, error) {
	cmd := exec.Command("go", "list", "-export", "-deps", "-json=ImportPath,Export,Dir,GoFiles", module+"/internal/cli")
	cmd.Dir = moduleDir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w\n%s", err, stderr.String())
	}
	l := &loader{fset: token.NewFileSet(), export: map[string]string{}, goFile: map[string][]string{}, done: map[string]*source{}, funcs: map[string]*fnSource{}}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p struct {
			ImportPath, Export, Dir string
			GoFiles                 []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		l.export[p.ImportPath] = p.Export
		if strings.HasPrefix(p.ImportPath, module+"/") {
			for _, f := range p.GoFiles {
				l.goFile[p.ImportPath] = append(l.goFile[p.ImportPath], filepath.Join(p.Dir, f))
			}
		}
	}
	l.imp = importer.ForCompiler(l.fset, "gc", func(path string) (io.ReadCloser, error) {
		f := l.export[path]
		if f == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	})
	return l, nil
}

// load type-checks one package of this module.
func (l *loader) load(path string) (*source, error) {
	if s, ok := l.done[path]; ok {
		return s, nil
	}
	names, ok := l.goFile[path]
	if !ok {
		return nil, fmt.Errorf("%s is not a package of this module", path)
	}
	s := &source{path: path, info: &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
		Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
	}}
	for _, n := range names {
		f, err := parser.ParseFile(l.fset, n, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, f)
	}
	conf := types.Config{Importer: l.imp}
	pkg, err := conf.Check(path, l.fset, s.files, s.info)
	if err != nil {
		return nil, fmt.Errorf("type-check %s: %w", path, err)
	}
	s.pkg = pkg
	l.done[path] = s
	for _, f := range s.files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				if o, ok := s.info.Defs[fd.Name].(*types.Func); ok {
					l.funcs[o.FullName()] = &fnSource{s, fd}
				}
			}
		}
	}
	return s, nil
}

// function returns the source of f when it belongs to this module.
func (l *loader) function(f *types.Func) *fnSource {
	if f == nil || f.Pkg() == nil || !strings.HasPrefix(f.Pkg().Path(), module+"/") {
		return nil
	}
	f = f.Origin()
	if s, ok := l.funcs[f.FullName()]; ok {
		return s
	}
	if _, err := l.load(f.Pkg().Path()); err != nil {
		return nil
	}
	return l.funcs[f.FullName()]
}

// literalAt finds the function literal or declaration that starts at a
// file and line, as reported by the runtime.
func (l *loader) literalAt(file string, line int) (*source, ast.Node, *ast.BlockStmt) {
	for _, s := range l.done {
		for _, f := range s.files {
			if !sameFile(l.fset.Position(f.Pos()).Filename, file) {
				continue
			}
			var node ast.Node
			var body *ast.BlockStmt
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncLit:
					if l.fset.Position(x.Pos()).Line == line {
						node, body = x, x.Body
						return false
					}
				case *ast.FuncDecl:
					if x.Body != nil && l.fset.Position(x.Pos()).Line == line {
						node, body = x, x.Body
						return false
					}
				}
				return node == nil
			})
			if node != nil {
				return s, node, body
			}
		}
	}
	return nil, nil, nil
}

func sameFile(a, b string) bool {
	return strings.EqualFold(filepath.ToSlash(filepath.Clean(a)), filepath.ToSlash(filepath.Clean(b)))
}
