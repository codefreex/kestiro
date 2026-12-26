// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func frame(v any) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(b), b)
}

func TestServeInitializeAndScan(t *testing.T) {
	dir := t.TempDir()
	src := "package main\nimport \"os/exec\"\nfunc run(c string) { exec.Command(c).Run() }\n"
	path := filepath.Join(dir, "main.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	uri := "file:///" + filepath.ToSlash(path)
	if !strings.HasPrefix(filepath.ToSlash(path), "/") {
		uri = "file:///" + filepath.ToSlash(path)
	}
	in := frame(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"rootUri": "file:///" + filepath.ToSlash(dir)}}) +
		frame(map[string]any{"jsonrpc": "2.0", "method": "initialized", "params": map[string]any{}}) +
		frame(map[string]any{"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": map[string]any{
			"textDocument": map[string]any{"uri": uri, "languageId": "go", "version": 1, "text": src},
		}}) +
		frame(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "shutdown"}) +
		frame(map[string]any{"jsonrpc": "2.0", "method": "exit"})
	var out bytes.Buffer
	if err := Serve(t.Context(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `"name":"kestiro"`) && !strings.Contains(got, `"name": "kestiro"`) {
		t.Errorf("initialize answer missing: %s", got)
	}
	if !strings.Contains(got, "publishDiagnostics") {
		t.Errorf("no diagnostics published: %s", got)
	}
}
