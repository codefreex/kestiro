// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package codegraph is a local map of a project's code: files, the
// functions they declare, the calls between those functions, and the
// imports between files. It reads Go with the standard parser and other
// languages with a line reader. It never follows a path out of the project
// and never treats a file as instructions.
package codegraph

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan"
)

// Node is one file or one function.
type Node struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // file or func
	File string `json:"file"`
	Name string `json:"name"`
	Line int    `json:"line,omitempty"`
}

// Edge is a call or an import.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // calls or imports
}

// Graph is the map of one project.
type Graph struct {
	Root  string `json:"root"`
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

const maxFiles = 8000
const maxBytes = 1 << 20

// Build reads the project in root and returns its graph.
func Build(ctx context.Context, root string) (*Graph, error) {
	if root == "" {
		return nil, fmt.Errorf("no project folder")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	files, err := scan.ListFiles(ctx, os.DirFS(abs))
	if err != nil {
		return nil, fmt.Errorf("list files: %w", err)
	}
	g := &Graph{Root: abs, Nodes: []Node{}, Edges: []Edge{}}
	byName := map[string][]string{} // function name -> node ids
	fileID := map[string]string{}
	var pending []parsedFile
	n := 0
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f.Built || f.Test || !readable(f.Rel) {
			continue
		}
		if n >= maxFiles {
			break
		}
		n++
		full := filepath.Join(abs, filepath.FromSlash(f.Rel))
		st, err := os.Stat(full)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
			continue
		}
		src, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		fid := "file:" + f.Rel
		fileID[f.Rel] = fid
		g.Nodes = append(g.Nodes, Node{ID: fid, Kind: "file", File: f.Rel, Name: filepath.Base(f.Rel)})
		parsed := parseFile(f.Rel, src)
		for _, fn := range parsed.Funcs {
			id := fmt.Sprintf("func:%s:%s:%d", f.Rel, fn.Name, fn.Line)
			g.Nodes = append(g.Nodes, Node{ID: id, Kind: "func", File: f.Rel, Name: fn.Name, Line: fn.Line})
			byName[fn.Name] = append(byName[fn.Name], id)
			g.Edges = append(g.Edges, Edge{From: fid, To: id, Kind: "declares"})
		}
		for _, im := range parsed.Imports {
			if to := resolveImport(f.Rel, im, fileID, files); to != "" {
				g.Edges = append(g.Edges, Edge{From: fid, To: to, Kind: "imports"})
			}
		}
		parsed.file = f.Rel
		parsed.funcs = parsed.Funcs
		// Calls are resolved after every function is known.
		pending = append(pending, parsed)
	}
	for _, p := range pending {
		fromFile := fileID[p.file]
		for _, c := range p.Calls {
			tos := byName[c.Name]
			from := fromFile
			if c.From != "" {
				for _, fn := range p.funcs {
					if fn.Name == c.From {
						from = fmt.Sprintf("func:%s:%s:%d", p.file, fn.Name, fn.Line)
						break
					}
				}
			}
			if len(tos) == 0 {
				continue
			}
			// Prefer a function in the same file, then any one match.
			pick := tos[0]
			for _, id := range tos {
				if strings.Contains(id, ":"+p.file+":") || strings.HasPrefix(id, "func:"+p.file+":") {
					pick = id
					break
				}
			}
			if from != "" && pick != from {
				g.Edges = append(g.Edges, Edge{From: from, To: pick, Kind: "calls"})
			}
		}
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].To != g.Edges[j].To {
			return g.Edges[i].To < g.Edges[j].To
		}
		return g.Edges[i].Kind < g.Edges[j].Kind
	})
	return g, nil
}

func readable(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".pyi":
		return true
	}
	return false
}

func resolveImport(from, spec string, known map[string]string, files []scan.File) string {
	spec = strings.Trim(spec, `"'`)
	if spec == "" {
		return ""
	}
	// Relative JS/TS/Python imports.
	if strings.HasPrefix(spec, ".") {
		base := filepath.ToSlash(filepath.Join(filepath.Dir(from), spec))
		for _, ext := range []string{"", ".js", ".ts", ".tsx", ".jsx", ".py", "/index.js", "/index.ts"} {
			if id, ok := known[base+ext]; ok {
				return id
			}
		}
	}
	// Go package path ending: match a file whose folder ends with the last part.
	last := spec
	if i := strings.LastIndex(spec, "/"); i >= 0 {
		last = spec[i+1:]
	}
	for _, f := range files {
		if strings.HasSuffix(filepath.ToSlash(filepath.Dir(f.Rel)), "/"+last) || filepath.Base(filepath.Dir(f.Rel)) == last {
			if id, ok := known[f.Rel]; ok {
				return id
			}
		}
	}
	return ""
}

// Callers returns the functions that call name.
func (g *Graph) Callers(name string) []Node {
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "func" && n.Name == name {
			ids[n.ID] = true
		}
	}
	seen := map[string]bool{}
	var out []Node
	byID := map[string]Node{}
	for _, n := range g.Nodes {
		byID[n.ID] = n
	}
	for _, e := range g.Edges {
		if e.Kind == "calls" && ids[e.To] && !seen[e.From] {
			seen[e.From] = true
			if n, ok := byID[e.From]; ok {
				out = append(out, n)
			}
		}
	}
	return out
}

// Callees returns the functions that name calls.
func (g *Graph) Callees(name string) []Node {
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "func" && n.Name == name {
			ids[n.ID] = true
		}
	}
	seen := map[string]bool{}
	var out []Node
	byID := map[string]Node{}
	for _, n := range g.Nodes {
		byID[n.ID] = n
	}
	for _, e := range g.Edges {
		if e.Kind == "calls" && ids[e.From] && !seen[e.To] {
			seen[e.To] = true
			if n, ok := byID[e.To]; ok {
				out = append(out, n)
			}
		}
	}
	return out
}
