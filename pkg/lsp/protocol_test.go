// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests talk the protocol to the server as an editor does, over pipes.

const (
	goodPy = "import subprocess\n\n\ndef run():\n    subprocess.run([\"ls\"])\n"
	badPy  = "import os\nfrom flask import request\n\n\ndef run():\n    os.system(\"ls \" + request.args[\"d\"])\n"
)

type diagnostic struct {
	Range struct {
		Start, End struct{ Line, Character int }
	}
	Severity      int
	Code, Message string
}

type published struct {
	URI         string
	Version     *int
	Diagnostics []diagnostic
}

type message struct {
	ID     *int
	Method string
	Result json.RawMessage
	Params json.RawMessage
}

type editor struct {
	t    *testing.T
	in   *io.PipeWriter
	msgs chan message
	done chan error
	next int
}

// edit starts a server with serve and opens the project folders.
func edit(t *testing.T, serve func(context.Context, io.Reader, io.Writer) error, folders ...string) *editor {
	t.Helper()
	t.Setenv("KESTIRO_HOME", t.TempDir())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	e := &editor{t: t, in: inW, msgs: make(chan message, 10000), done: make(chan error, 1)}
	go func() {
		err := serve(context.Background(), inR, outW)
		inR.Close()
		outW.Close()
		e.done <- err
	}()
	go func() {
		defer close(e.msgs)
		r := bufio.NewReader(outR)
		for {
			n := 0
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l = strings.TrimSpace(l); l == "" {
					break
				}
				if v, ok := strings.CutPrefix(l, "Content-Length: "); ok {
					n, _ = strconv.Atoi(v)
				}
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			var m message
			if err := json.Unmarshal(b, &m); err != nil {
				t.Errorf("the server sent bad JSON: %v", err)
				return
			}
			e.msgs <- m
		}
	}()
	t.Cleanup(func() { e.in.Close() })
	params := map[string]any{"capabilities": map[string]any{}}
	var fs []map[string]any
	for _, f := range folders {
		fs = append(fs, map[string]any{"uri": uriOf(f), "name": filepath.Base(f)})
	}
	if len(fs) > 0 {
		params["rootUri"], params["workspaceFolders"] = fs[0]["uri"], fs
	}
	e.request("initialize", params)
	e.send("initialized", map[string]any{})
	return e
}

func uriOf(p string) string {
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + strings.Replace(p, ":", "%3A", 1) // as VS Code writes it
	}
	return "file://" + strings.ReplaceAll(p, " ", "%20")
}

func (e *editor) raw(v map[string]any) {
	e.t.Helper()
	v["jsonrpc"] = "2.0"
	b, _ := json.Marshal(v)
	if _, err := fmt.Fprintf(e.in, "Content-Length: %d\r\n\r\n%s", len(b), b); err != nil {
		e.t.Fatalf("the server stopped reading: %v", err)
	}
}

func (e *editor) send(method string, params any) {
	e.t.Helper()
	e.raw(map[string]any{"method": method, "params": params})
}

// get waits for the next message that want accepts; others are dropped.
func (e *editor) get(what string, want func(message) bool) message {
	e.t.Helper()
	end := time.After(60 * time.Second)
	for {
		select {
		case m, ok := <-e.msgs:
			if !ok {
				e.t.Fatalf("the server ended while waiting for %s", what)
			}
			if want(m) {
				return m
			}
		case <-end:
			e.t.Fatalf("no %s", what)
		}
	}
}

func (e *editor) request(method string, params any) message {
	e.t.Helper()
	e.next++
	id := e.next
	e.raw(map[string]any{"id": id, "method": method, "params": params})
	return e.get("answer to "+method, func(m message) bool { return m.ID != nil && *m.ID == id })
}

func (e *editor) open(uri, lang, text string, version int) {
	e.t.Helper()
	e.send("textDocument/didOpen", map[string]any{"textDocument": map[string]any{"uri": uri, "languageId": lang, "version": version, "text": text}})
}

func (e *editor) change(uri, text string, version int) {
	e.t.Helper()
	e.send("textDocument/didChange", map[string]any{"textDocument": map[string]any{"uri": uri, "version": version}, "contentChanges": []any{map[string]any{"text": text}}})
}

func asResults(m message) (p published, ok bool) {
	return p, m.Method == "textDocument/publishDiagnostics" && json.Unmarshal(m.Params, &p) == nil
}

// results waits for findings for a version of a document that ok accepts.
func (e *editor) results(uri string, version int, ok func([]diagnostic) bool) published {
	e.t.Helper()
	var p published
	e.get(fmt.Sprintf("fitting results for version %d of %s", version, uri), func(m message) bool {
		got, is := asResults(m)
		if !is || got.URI != uri || got.Version == nil || *got.Version != version || !ok(got.Diagnostics) {
			return false
		}
		p = got
		return true
	})
	return p
}

func (e *editor) quit() {
	e.t.Helper()
	e.request("shutdown", nil)
	e.send("exit", nil)
	select {
	case err := <-e.done:
		if err != nil {
			e.t.Errorf("the server ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		e.t.Fatal("the server did not end")
	}
}

func some(ds []diagnostic) bool { return len(ds) > 0 }
func none(ds []diagnostic) bool { return len(ds) == 0 }

func put(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUnsavedTextIsChecked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my shop") // a space, as in many folder names
	file := put(t, dir, "app/run.py", goodPy)
	e := edit(t, Serve, dir)
	uri := uriOf(file)
	e.open(uri, "python", goodPy, 1)
	e.results(uri, 1, none)
	e.change(uri, badPy, 2)
	d := e.results(uri, 2, some).Diagnostics[0]
	if d.Range.Start.Line != 5 || d.Range.Start.Character != 4 || d.Range.End.Line != 5 || d.Range.End.Character != 40 {
		t.Errorf("the finding is at %+v", d.Range)
	}
	e.change(uri, goodPy, 3)
	e.results(uri, 3, none)
	e.quit()
	if b, _ := os.ReadFile(file); string(b) != goodPy {
		t.Error("the file on disk changed")
	}
	if ents, _ := os.ReadDir(filepath.Dir(file)); len(ents) != 1 {
		t.Errorf("the server left files in the project: %v", ents)
	}
}

func TestNewAndUntitledFiles(t *testing.T) {
	dir := t.TempDir()
	e := edit(t, Serve, dir)
	for i, f := range []struct{ uri, lang string }{
		{uriOf(filepath.Join(dir, "new", "run.py")), "python"},
		{uriOf(filepath.Join(t.TempDir(), "elsewhere.py")), "python"},
		{"untitled:Untitled-1", "python"},
		{"untitled:" + strings.TrimPrefix(uriOf(filepath.Join(dir, "later.py")), "file://"), "python"},
	} {
		e.open(f.uri, f.lang, badPy, i+1)
		e.results(f.uri, i+1, some)
	}
	// Old versions and output panes are not files.
	e.open("git:/run.py?HEAD", "python", badPy, 9)
	e.open("untitled:Untitled-2", "plaintext", "hello\n", 1)
	e.get("results", func(m message) bool {
		p, ok := asResults(m)
		if ok && strings.HasPrefix(p.URI, "git:") {
			t.Error("an old version was checked")
		}
		return ok && p.URI == "untitled:Untitled-2"
	})
	e.quit()
}

func TestSaveChecksAgain(t *testing.T) {
	dir := t.TempDir()
	app := "const { find } = require('./dao');\napp.get('/u', (req, res) => { res.json(find(req.query.name)); });\n"
	put(t, dir, "app.js", app)
	bad := "const db = require('./db');\nfunction find(name) {\n  return db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n}\nmodule.exports = { find };\n"
	dao := put(t, dir, "dao.js", bad)
	e := edit(t, Serve, dir)
	init := e.request("initialize", map[string]any{"rootUri": uriOf(dir)})
	var caps struct {
		Capabilities struct {
			TextDocumentSync struct {
				OpenClose bool
				Change    int
				Save      *struct{}
			}
		}
	}
	if err := json.Unmarshal(init.Result, &caps); err != nil || !caps.Capabilities.TextDocumentSync.OpenClose || caps.Capabilities.TextDocumentSync.Change != 1 || caps.Capabilities.TextDocumentSync.Save == nil {
		t.Errorf("open, change and save are not announced: %s", init.Result)
	}
	uri := uriOf(dao)
	e.open(uri, "javascript", bad, 1)
	e.results(uri, 1, some)
	e.send("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": uri}})
	e.results(uri, 1, some)
	e.quit()
}
