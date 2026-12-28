// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command genschemas writes the JSON Schema of every command's --json output
// (CLI-003) by reading the source of the one command tree: it follows each
// command to the values it prints and turns their Go types into a schema, so
// the published format cannot drift from the code.
//
//	go run ./scripts/genschemas            write docs/schemas/*.json
//	go run ./scripts/genschemas -check     exit 1 if the files differ (CI)
//
// A command that prints nothing gets the schema of the short answer every
// successful command gives (commandDone). Commands that speak another protocol
// are listed in special below with the reason.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/docs/schemas"
	"github.com/codefreex/kestiro/internal/cli"
)

func main() {
	module := flag.String("module", ".", "the cli module folder")
	check := flag.Bool("check", false, "compare instead of writing; exit 1 on any difference")
	flag.Parse()
	if err := run(*module, *check, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "genschemas:", err)
		os.Exit(1)
	}
}

func run(moduleDir string, check bool, out io.Writer) error {
	files, err := Generate(moduleDir)
	if err != nil {
		return err
	}
	dir := filepath.Join(moduleDir, "docs", "schemas")
	old, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	var diffs []string
	for _, p := range old {
		if _, ok := files[filepath.Base(p)]; !ok {
			diffs = append(diffs, filepath.Base(p)+" is for a command that no longer exists")
			if !check {
				if err := os.Remove(p); err != nil {
					return err
				}
			}
		}
	}
	for name, want := range files {
		p := filepath.Join(dir, name)
		got, _ := os.ReadFile(p)
		if bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
			continue
		}
		diffs = append(diffs, name+" does not match the code")
		if !check {
			if err := os.WriteFile(p, want, 0o644); err != nil {
				return err
			}
		}
	}
	if check && len(diffs) > 0 {
		sort.Strings(diffs)
		return fmt.Errorf("the published output formats are out of date:\n  %s\nrun: go run ./scripts/genschemas", strings.Join(diffs, "\n  "))
	}
	fmt.Fprintf(out, "genschemas: %d schemas, %d changed\n", len(files), len(diffs))
	return nil
}

// helpType is what commands that only group others print.
const helpType = module + "/internal/cli.commandHelp"

// doneType is what a command that only does something prints.
const doneType = module + "/internal/cli.commandDone"

// special are commands whose standard output is not a JSON document even with
// --json, with the reason. They get a schema that says so.
var special = map[string]string{
	"completion bash":       "Prints a shell script.",
	"completion zsh":        "Prints a shell script.",
	"completion fish":       "Prints a shell script.",
	"completion powershell": "Prints a shell script.",
	"help":                  "Prints help text; use --help --json on the command itself for JSON.",
	"guard hook":            "Speaks the hook protocol of the coding agent that called it.",
	"guard proxy":           "Speaks MCP on standard input and output.",
	"mcp serve":             "Speaks MCP on standard input and output.",
	"model-test serve":      "Serves a test agent until it is stopped.",
	"recover store listen":  "Runs until it is stopped.",
}

// written are commands that write a document of another published format.
var written = map[string]string{
	"guard policy schema": "The JSON Schema of Guard policies.",
	"memory export":       "An export of fix memory, for kestiro memory import. With --output, the usual answer of a command that only does something.",
}

// documents are commands that write a whole document to standard output when no
// file is asked for. It is not a value given to App.Print, so it is named here.
// Generate refuses a command that writes to standard output directly and is
// not in this list, and one that hands its work to a function held in a
// variable whose code it cannot find.
var documents = map[string][]document{
	// Checks its flags, then calls the RunE that rolloutFor gave every place.
	"rollout servers": {{typ: module + "/pkg/rollout.Record"}},
	"scan":            {{typ: module + "/pkg/report.jsonReport"}, sarif},
	"report":          {{typ: module + "/pkg/report.jsonReport"}, sarif},
	"findings export": {{typ: module + "/pkg/findings.ExportDoc"}, sarif},
	"sbom generate":   {cycloneDX, {title: "SPDX 2.3, with --format spdx", required: []string{"spdxVersion"}}},
	"sbom cbom":       {cycloneDX},
}

// document is one of Kestiro's own types, or a document whose format is
// published by someone else.
type document struct {
	typ      string
	title    string
	required []string
}

var (
	sarif     = document{title: "SARIF 2.1.0, with --format sarif", required: []string{"runs", "version"}}
	cycloneDX = document{title: "CycloneDX 1.6", required: []string{"bomFormat", "specVersion"}}
)

// forPeople are commands that write to standard output directly, but never
// with --json.
var forPeople = map[string]bool{
	"findings review-comments": true,
	"threat-model":             true,
}

// Generate builds every schema file by name.
func Generate(moduleDir string) (map[string][]byte, error) {
	l, err := newLoader(moduleDir)
	if err != nil {
		return nil, err
	}
	for _, p := range []string{module + "/internal/cli", module + "/pkg/hooks"} {
		if _, err := l.load(p); err != nil {
			return nil, err
		}
	}
	_ = os.Unsetenv("NO_COLOR")
	root := cli.Root(&cli.App{Out: io.Discard, Err: io.Discard})
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	files := map[string][]byte{}
	var missing []string
	walk(root, func(c *cobra.Command) {
		name := strings.TrimPrefix(strings.TrimPrefix(c.CommandPath(), "kestiro"), " ")
		doc, err := one(l, c, name)
		if err != nil {
			missing = append(missing, fmt.Sprintf("kestiro %s: %v", name, err))
			return
		}
		b, err := encode(doc)
		if err != nil {
			missing = append(missing, fmt.Sprintf("kestiro %s: %v", name, err))
			return
		}
		files[schemas.FileName(name)] = b
	})
	if len(missing) > 0 {
		return nil, errors.New("no JSON output found for:\n  " + strings.Join(missing, "\n  "))
	}
	return files, nil
}

func walk(c *cobra.Command, fn func(*cobra.Command)) {
	if c.Hidden {
		return
	}
	fn(c)
	kids := append([]*cobra.Command(nil), c.Commands()...)
	sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
	for _, k := range kids {
		walk(k, fn)
	}
}

func one(l *loader, c *cobra.Command, name string) (schema, error) {
	doc := schema{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"$id":         "https://kestiro.io/schemas/cli/" + schemas.FileName(name),
		"title":       strings.TrimSpace("kestiro "+name) + " --json",
		"description": c.Short,
	}
	if why, ok := special[name]; ok {
		doc["description"] = c.Short + ". " + why
		doc["x-kestiro-output"] = "text"
		return doc, nil
	}
	g := newGenerator(l)
	if c.RunE == nil && c.Run == nil {
		s, err := g.byName(helpType)
		if err != nil {
			return nil, err
		}
		g.found = append(g.found, s)
	} else {
		fn := reflect.ValueOf(c.RunE)
		if c.RunE == nil {
			fn = reflect.ValueOf(c.Run)
		}
		rf := runtime.FuncForPC(fn.Pointer())
		file, line := rf.FileLine(rf.Entry())
		src, node, body := l.literalAt(file, line)
		if node == nil {
			return nil, fmt.Errorf("its code at %s:%d was not found", file, line)
		}
		g.collect(&scope{src: src, fn: node, bound: map[types.Object]bound{}}, body)
		if callsHelp(body) {
			s, err := g.byName(helpType)
			if err != nil {
				return nil, err
			}
			g.found = append(g.found, s)
		}
	}
	if why, ok := written[name]; ok {
		doc["description"] = c.Short + ". " + why
		doc["x-kestiro-output"] = "document"
		doc["type"] = "object"
		return doc, nil
	}
	docs := documents[name]
	if g.direct && len(docs) == 0 && !forPeople[name] {
		return nil, errors.New("it writes to standard output directly; name what it writes in documents (scripts/genschemas/main.go)")
	}
	if g.unread != "" && len(docs) == 0 && len(g.found) == 0 && len(g.lines) == 0 {
		return nil, fmt.Errorf("it hands its work to %s, whose code was not found; name what it prints in documents (scripts/genschemas/main.go)", g.unread)
	}
	for _, d := range docs {
		s := schema{"type": "object", "title": d.title, "required": d.required}
		if d.typ != "" {
			var err error
			if s, err = g.byName(d.typ); err != nil {
				return nil, err
			}
		}
		g.found = append(g.found, s)
	}
	if len(g.found) == 0 && len(g.lines) == 0 {
		s, err := g.byName(doneType)
		if err != nil {
			return nil, err
		}
		g.found = append(g.found, s)
	}
	switch {
	case len(g.found) == 0:
		doc["x-kestiro-output"] = "lines"
		doc["description"] = c.Short + ". One JSON document per line, while the command runs."
	default:
		doc["x-kestiro-output"] = "document"
	}
	for k, v := range anyOf(append(g.found, g.lines...)) {
		doc[k] = v
	}
	if len(g.defs) > 0 {
		doc["$defs"] = g.defs
	}
	return doc, nil
}

// byName finds a type written as "import/path.Name".
func (g *generator) byName(full string) (schema, error) {
	i := strings.LastIndex(full, ".")
	src, err := g.l.load(full[:i])
	if err != nil {
		return nil, err
	}
	o := src.pkg.Scope().Lookup(full[i+1:])
	if o == nil {
		return nil, fmt.Errorf("there is no type %s", full)
	}
	return g.typ(o.Type()), nil
}

// callsHelp is true for commands that print their help when run alone.
func callsHelp(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Help" && len(c.Args) == 0 {
				found = true
			}
		}
		return !found
	})
	return found
}

func encode(doc schema) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(doc)
	return b.Bytes(), err
}
