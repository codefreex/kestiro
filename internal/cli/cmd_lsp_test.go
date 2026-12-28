// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// openInEditor sends a file to kestiro lsp as an editor does and returns the
// rules of the findings that come back, and everything the program wrote.
func openInEditor(t *testing.T, dir, name, text string, flags ...string) (rules []string, all string) {
	t.Helper()
	uri := "file:///" + strings.TrimPrefix(filepath.ToSlash(dir), "/")
	var in, out, errb bytes.Buffer
	for i, m := range []struct {
		method string
		params any
	}{
		{"initialize", map[string]any{"rootUri": uri}},
		{"textDocument/didOpen", map[string]any{"textDocument": map[string]any{"uri": uri + "/" + name, "languageId": "x", "version": 1, "text": text}}},
		{"shutdown", nil},
		{"exit", nil},
	} {
		msg := map[string]any{"jsonrpc": "2.0", "method": m.method, "params": m.params}
		if i%2 == 0 {
			msg["id"] = i
		}
		b, _ := json.Marshal(msg)
		fmt.Fprintf(&in, "Content-Length: %d\r\n\r\n%s", len(b), b)
	}
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs(append([]string{"lsp"}, flags...))
	root.SetIn(&in)
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		t.Fatalf("kestiro lsp: %v\n%s", err, errb.String())
	}
	i := strings.LastIndex(out.String(), `"method":"textDocument/publishDiagnostics"`)
	if i < 0 {
		t.Fatalf("no results: %s", out.String())
	}
	for _, m := range regexp.MustCompile(`"code":"([^"]+)"`).FindAllStringSubmatch(out.String()[strings.LastIndex(out.String()[:i], "Content-Length"):], -1) {
		rules = append(rules, m[1])
	}
	return rules, out.String()
}

func TestEditorUsesDecisionsAndSettings(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	const saved = "import hashlib\n\nh = hashlib.md5(password)\n"
	const added = "import hashlib\nimport os\nfrom flask import request\n\nh = hashlib.md5(password)\nos.system(\"ls \" + request.args[\"d\"])\n"
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}

	// Before the first scan there is no database, and the editor makes none.
	rules, all := openInEditor(t, dir, "a.py", added)
	if len(rules) != 2 {
		t.Fatalf("found %v: %s", rules, all)
	}
	if ents, _ := os.ReadDir(home); len(ents) != 0 {
		t.Errorf("the editor wrote to the settings folder: %v", ents)
	}

	// A risk that was accepted is not shown, also when its line moved.
	if out, errs, code := runCLI(t, "scan", dir, "--offline", "--no-review", "--verify=false"); code != 0 && code != 1 {
		t.Fatalf("scan: %d %s %s", code, out, errs)
	}
	if out, errs, code := runCLI(t, "--project", dir, "findings", "update", "KST-1", "--status", "accepted", "--reason", "Only a cache key", "--approver", "Ana", "--expires", "30d"); code != 0 {
		t.Fatalf("accept: %s %s", out, errs)
	}
	rules, all = openInEditor(t, dir, "a.py", added)
	if len(rules) != 1 || !strings.Contains(rules[0], "command-injection") {
		t.Errorf("after accepting: %v: %s", rules, all)
	}

	// The project settings outside the repository count, those in it do not.
	p, err := config.UserProjectPath(home, dir)
	if err != nil {
		t.Fatal(err)
	}
	suppress := "suppressions:\n  - rule: code.command-injection.python\n    reason: test tool\n    approver: Ana\n    expires: " + time.Now().AddDate(0, 0, 30).Format("2006-01-02") + "\n"
	write := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, ".kestiro", "suppressions.yaml"), suppress)
	if rules, _ = openInEditor(t, dir, "a.py", added); len(rules) != 1 {
		t.Errorf("a file of the repository changed the results: %v", rules)
	}
	mine := filepath.Join(filepath.Dir(p), "suppressions.yaml")
	write(mine, suppress)
	if rules, _ = openInEditor(t, dir, "a.py", added); len(rules) != 0 {
		t.Errorf("the suppressions were not used: %v", rules)
	}
}

// TestEditorAsksForStdio: the usual clients for editors, that of VS Code too,
// add --stdio to the command when they are told to use standard input.
func TestEditorAsksForStdio(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	if rules, all := openInEditor(t, t.TempDir(), "a.py", "import hashlib\n\nh = hashlib.md5(password)\n", "--stdio"); len(rules) != 1 {
		t.Errorf("found %v: %s", rules, all)
	}
	out, errs, code := runCLI(t, "lsp", "--help")
	if code != 0 || strings.Contains(out+errs, "--stdio") {
		t.Errorf("a flag that does nothing is in the help: %d %s %s", code, out, errs)
	}
}

// TestVSCodeExtension runs the tests of the extension, which need Node.
func TestVSCodeExtension(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not installed")
	}
	cmd := exec.Command(node, "--test", filepath.Join("test", "extension.test.js"))
	cmd.Dir = filepath.Join("..", "..", "editors", "vscode")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
