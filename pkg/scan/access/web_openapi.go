// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/safeyaml"
	"go.yaml.in/yaml/v3"
)

// Some Python applications (Connexion) keep their addresses in an OpenAPI
// file: each operation names the function that answers it.

// openAPIFile: a file name that such a description usually has.
func openAPIFile(name string) bool {
	low := strings.ToLower(name)
	if e := path.Ext(low); e != ".yaml" && e != ".yml" {
		return false
	}
	return hasAny(low, "openapi", "swagger") || strings.HasPrefix(path.Base(low), "api.") || strings.HasPrefix(path.Base(low), "spec.")
}

type openAPIOp struct {
	OperationID string            `yaml:"operationId"`
	Controller  string            `yaml:"x-openapi-router-controller"`
	Swagger     string            `yaml:"x-swagger-router-controller"`
	Security    *[]map[string]any `yaml:"security"`
}

func (p *project) openAPIRoutes() {
	if p.langs[py] == 0 {
		return
	}
	for _, t := range p.texts {
		if !openAPIFile(t.Path) || !strings.Contains(t.Text, "operationId") {
			continue
		}
		var doc struct {
			BasePath string                          `yaml:"basePath"`
			Security []map[string]any                `yaml:"security"`
			Paths    map[string]map[string]yaml.Node `yaml:"paths"`
		}
		if safeyaml.Unmarshal([]byte(t.Text), &doc) != nil {
			continue
		}
		for _, pa := range slices.Sorted(maps.Keys(doc.Paths)) {
			item := doc.Paths[pa]
			for _, m := range slices.Sorted(maps.Keys(item)) {
				method := strings.ToUpper(m)
				switch method {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
				default:
					continue
				}
				node := item[m]
				var op openAPIOp
				if node.Decode(&op) != nil || op.OperationID == "" {
					continue
				}
				ctl := op.Controller
				if ctl == "" {
					ctl = op.Swagger
				}
				x := p.pyFunc(ctl, op.OperationID)
				if x == nil {
					continue
				}
				r := &route{kind: "flask", method: method, path: joinPath(doc.BasePath, pa), name: x.name, file: x.file, line: x.line,
					h: step{h: &val{fn: &closure{fn: x, env: p.module(x.file).scope}}, name: x.name}}
				need := doc.Security
				if op.Security != nil {
					need = *op.Security
				}
				if len(need) > 0 && len(need[0]) > 0 {
					at := place{name: t.Path}
					r.steps = append(r.steps, step{h: &val{guard: &guard{name: "security in " + t.Path, facts: facts{{k: fSignIn, at: at}}}}, name: "security", at: at})
				}
				p.addRoute(r)
			}
		}
	}
}

// pyFunc finds the function behind "api.users.get_user" or behind a module
// and a name.
func (p *project) pyFunc(module, name string) *fn {
	if module != "" {
		name = module + "." + name
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return nil
	}
	mod, fnName := strings.ReplaceAll(name[:i], ".", "/"), name[i+1:]
	for _, f := range p.files {
		if f.lang != py {
			continue
		}
		at := strings.TrimSuffix(strings.TrimSuffix(f.path, ".py"), "/__init__")
		if at != mod && !strings.HasSuffix(at, "/"+mod) {
			continue
		}
		for _, x := range f.funcs {
			if x.name == fnName && x.cls == nil && !x.lambda {
				return x
			}
		}
	}
	return nil
}
