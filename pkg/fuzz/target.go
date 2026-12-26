// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package fuzz finds fuzz targets in a project, fuzzes them inside the
// sandbox for a bounded time, replays every crash three times in fresh
// sandboxes, and records the result.
//
// A crash becomes a confirmed finding only when all three replays crash in
// the same place and a signed proof is written; a crash that does not
// replay stays a lead marked "not reproduced". Fuzz targets are untrusted
// code: they never run on the basic runner, only in a container or a
// virtual machine (sandbox.PurposeVerify).
//
// Engines: Go native fuzzing (go test -fuzz), libFuzzer (clang) and AFL++,
// whose tools run inside the sandbox image, and Kestiro's own small runners
// for Rust, C#, PHP, Ruby, Python and JavaScript (languages.go).
package fuzz

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Engine is a fuzzing engine.
type Engine string

const (
	EngineAuto      Engine = "auto"
	EngineGo        Engine = "go"
	EngineLibFuzzer Engine = "libfuzzer"
	EngineAFL       Engine = "aflplusplus"
	EngineRust      Engine = "rust"
	EngineCSharp    Engine = "csharp"
	EnginePHP       Engine = "php"
	EngineRuby      Engine = "ruby"
	EnginePython    Engine = "python"
	EngineNode      Engine = "javascript"
)

// ParseEngine reads an engine name.
func ParseEngine(s string) (Engine, error) {
	switch e := Engine(strings.ToLower(strings.TrimSpace(s))); e {
	case "", EngineAuto:
		return EngineAuto, nil
	case EngineGo, EngineLibFuzzer, EngineAFL:
		return e, nil
	case "afl", "afl++":
		return EngineAFL, nil
	case EngineRust, EngineCSharp, EnginePHP, EngineRuby, EnginePython, EngineNode:
		return e, nil
	}
	return "", fmt.Errorf("unknown fuzzing engine %q (use %s)", s, EngineNames())
}

// EngineNames lists what ParseEngine takes.
func EngineNames() string {
	return "auto, go, libfuzzer, aflplusplus, rust, csharp, php, ruby, python or javascript"
}

// Target is one fuzz harness in a project.
type Target struct {
	// Engine is go for Go fuzz tests, libfuzzer for C and C++ harnesses
	// (which AFL++ can also run), and the language for the others.
	Engine Engine `json:"engine"`
	// Path is the harness file, relative to the project root, with slashes.
	Path string `json:"path"`
	// Name is the Go fuzz function (FuzzParse) or the harness file's base name.
	Name string `json:"name"`
	// Dir is the folder the engine runs in, relative to the root.
	Dir string `json:"dir"`
}

// ID is how a target is named on the command line: path for C harnesses,
// path:FuzzName for Go.
func (t Target) ID() string {
	if t.Engine == EngineGo {
		return t.Path + ":" + t.Name
	}
	return t.Path
}

// Limits of discovery.
const (
	maxWalkFiles = 50000
	maxFileBytes = 1 << 20
)

var (
	goFuzzFunc = regexp.MustCompile(`(?m)^func (Fuzz[A-Za-z0-9_]*)\(\s*\w+ \*testing\.F\s*\)`)
	cHarness   = regexp.MustCompile(`\bLLVMFuzzerTestOneInput\s*\(`)
	skipDirs   = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".kestiro": true, "third_party": true, "build": true, "dist": true, "target": true}
)

var cExts = map[string]bool{".c": true, ".cc": true, ".cpp": true, ".cxx": true}

// Discover lists the fuzz harnesses under root.
func Discover(root string) ([]Target, error) {
	var out []Target
	n := 0
	err := walk(root, func(rel string, data []byte) {
		n++
		switch {
		case strings.HasSuffix(rel, "_test.go"):
			for _, m := range goFuzzFunc.FindAllSubmatch(data, -1) {
				out = append(out, Target{Engine: EngineGo, Path: rel, Name: string(m[1]), Dir: dirOf(rel)})
			}
		case cExts[strings.ToLower(filepath.Ext(rel))] && cHarness.Match(data):
			out = append(out, Target{Engine: EngineLibFuzzer, Path: rel, Name: strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel)), Dir: dirOf(rel)})
		default:
			if l := languageFor(rel); l != nil && l.harness.Match(data) {
				out = append(out, Target{Engine: l.engine, Path: rel, Name: strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel)), Dir: dirOf(rel)})
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out, err
}

func dirOf(rel string) string {
	d := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
	if d == "" {
		return "."
	}
	return d
}

// walk visits source files under root that discovery and suggestions read.
func walk(root string, visit func(rel string, data []byte)) error {
	count := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".go" && !cExts[ext] && !headerExts[ext] && languageFor(filepath.ToSlash(p)) == nil {
			return nil
		}
		count++
		if count > maxWalkFiles {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFileBytes {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		visit(filepath.ToSlash(rel), b)
		return nil
	})
}

// FindTarget resolves a target id (path or path:FuzzName) against root.
func FindTarget(root, id string) (Target, error) {
	ts, err := Discover(root)
	if err != nil {
		return Target{}, err
	}
	id = filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(id), "./"))
	var matches []Target
	for _, t := range ts {
		if t.ID() == id || t.Path == id || t.Name == id {
			matches = append(matches, t)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		var names []string
		for _, t := range ts {
			names = append(names, t.ID())
		}
		if len(names) == 0 {
			return Target{}, fmt.Errorf("no fuzz target %q, and the project has no fuzz targets yet; see kestiro fuzz plan for suggestions", id)
		}
		return Target{}, fmt.Errorf("no fuzz target %q (found: %s)", id, strings.Join(names, ", "))
	}
	var names []string
	for _, t := range matches {
		names = append(names, t.ID())
	}
	return Target{}, fmt.Errorf("%q matches more than one fuzz target (%s); name one", id, strings.Join(names, ", "))
}

// Suggestion is a parser-like function that has no fuzz harness yet, with
// a starting harness the person can review and save.
type Suggestion struct {
	Engine   Engine `json:"engine"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Why      string `json:"why"`
	Harness  string `json:"harness"`
	SaveAs   string `json:"save_as"`
}

var (
	goParser = regexp.MustCompile(`^func ((?:Parse|Decode|Unmarshal|Read|Load|Unpack|Deserialize)[A-Za-z0-9_]*)\(\s*(\w+) (\[\]byte|string)\s*\)`)
	goPkg    = regexp.MustCompile(`(?m)^package (\w+)`)
	cParser  = regexp.MustCompile(`^[A-Za-z_][\w \*]*?\b((?:\w*_)?(?:parse|decode|read|load|unpack)\w*)\s*\(\s*(?:const\s+)?(?:uint8_t|unsigned char|char|void)\s*\*\s*\w+\s*,\s*(?:size_t|int|unsigned(?:\s+int)?|uint32_t)\s+\w+\s*\)\s*\{?\s*$`)
)

// Suggest lists parser-like functions that no harness covers yet.
func Suggest(root string) ([]Suggestion, error) {
	targets, err := Discover(root)
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, t := range targets {
		if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(t.Path))); err == nil {
			for _, w := range regexp.MustCompile(`\b[A-Za-z_]\w*\b`).FindAll(b, -1) {
				covered[string(w)] = true
			}
		}
	}
	var out []Suggestion
	saved := map[string]bool{}
	err = walk(root, func(rel string, data []byte) {
		ext := strings.ToLower(filepath.Ext(rel))
		if strings.HasSuffix(rel, "_test.go") || headerExts[ext] {
			return
		}
		if cExts[ext] && ext != ".c" {
			if cHarness.Match(data) {
				return
			}
			for _, s := range cppSuggestions(root, rel, data) {
				if !covered[s.Function] && !saved[s.SaveAs] {
					saved[s.SaveAs] = true
					out = append(out, s)
				}
			}
			return
		}
		if l := languageFor(rel); l != nil {
			if l.harness.Match(data) {
				return
			}
			l.suggest(root, rel, data, func(line int, s Suggestion) {
				if fn := s.Function[strings.LastIndexAny(s.Function, ".:#")+1:]; !covered[fn] && !saved[s.SaveAs] {
					saved[s.SaveAs] = true
					s.Path, s.Line = rel, line
					out = append(out, s)
				}
			})
			return
		}
		isGo := strings.HasSuffix(rel, ".go")
		pkg := ""
		if isGo {
			if m := goPkg.FindSubmatch(data); m != nil {
				pkg = string(m[1])
			}
			if pkg == "main" {
				return
			}
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		line := 0
		for sc.Scan() {
			line++
			text := sc.Text()
			if isGo {
				m := goParser.FindStringSubmatch(text)
				if m == nil || covered[m[1]] {
					continue
				}
				out = append(out, goSuggestion(rel, line, pkg, m[1], m[3]))
				continue
			}
			if cHarness.MatchString(text) {
				return
			}
			m := cParser.FindStringSubmatch(text)
			if m == nil || covered[m[1]] || strings.HasPrefix(strings.TrimSpace(text), "static") {
				continue
			}
			out = append(out, cSuggestion(root, rel, line, m[1], text))
		}
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Line < out[j].Line
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out, err
}

func goSuggestion(rel string, line int, pkg, fn, typ string) Suggestion {
	arg := "data"
	if typ == "string" {
		arg = "string(data)"
	}
	h := fmt.Sprintf(`package %s

import "testing"

// Fuzz%s feeds random input to %s. Start the corpus with real examples.
func Fuzz%s(f *testing.F) {
	f.Add([]byte("example input"))
	f.Fuzz(func(t *testing.T, data []byte) {
		%s(%s)
	})
}
`, pkg, fn, fn, fn, fn, arg)
	return Suggestion{Engine: EngineGo, Path: rel, Line: line, Function: fn, Harness: h,
		Why:    "It reads raw input, which is where malformed data causes crashes.",
		SaveAs: filepath.ToSlash(filepath.Join(dirOf(rel), strings.ToLower(fn)+"_fuzz_test.go"))}
}

func cSuggestion(root, rel string, line int, fn, decl string) Suggestion {
	decl = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(decl), "{"))
	how := fmt.Sprintf("\n/* Declared in %s. Adjust the call if the function needs more set-up. */\n%s;\n", rel, strings.TrimSuffix(decl, ";"))
	if h := headerFor(root, rel, fn); h != "" {
		how = "\n#include \"" + h + "\"\n"
	}
	call := fmt.Sprintf("\t%s((const void *)data, size);\n", fn)
	if !strings.Contains(decl[strings.IndexByte(decl, '('):], "const") { // the function may write to it
		call = fmt.Sprintf("\tuint8_t *copy = malloc(size ? size : 1);\n\tif (!copy)\n\t\treturn 0;\n\tmemcpy(copy, data, size);\n\t%s((void *)copy, size);\n\tfree(copy);\n", fn)
	}
	h := "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n" + how +
		"\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n" + call + "\treturn 0;\n}\n"
	return Suggestion{Engine: EngineLibFuzzer, Path: rel, Line: line, Function: fn, Harness: h,
		Why:    "It parses a buffer and its length, which is where malformed data causes memory errors.",
		SaveAs: filepath.ToSlash(filepath.Join(dirOf(rel), "fuzz_"+fn+".c"))}
}
