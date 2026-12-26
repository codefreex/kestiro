// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mcpSession runs `kestiro mcp serve` with the given JSON-RPC lines on
// stdin and returns the responses by id.
func mcpSession(t *testing.T, project string, lines ...string) map[string]map[string]any {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs([]string{"--project", project, "mcp", "serve"})
	root.SetIn(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		t.Fatalf("mcp serve: %v\n%s", err, errb.String())
	}
	got := map[string]map[string]any{}
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("stdout is not JSON-RPC: %q", sc.Text())
		}
		id, _ := json.Marshal(m["id"])
		got[string(id)] = m
	}
	return got
}

func mcpText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resp)
	}
	content := res["content"].([]any)
	isErr, _ := res["isError"].(bool)
	return content[0].(map[string]any)["text"].(string), isErr
}

// TestREQ_CON003_MCPClientListsAndCallsKestiroTools: an MCP client
// initialises, lists Kestiro's tools and calls them over stdio.
func TestREQ_CON003_MCPClientListsAndCallsKestiroTools(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	proj := t.TempDir()
	src := "package main\n\nconst awsKey = \"" + "AKIA" + "Z7Q3LMN4PX2RTW5V" + "\"\nconst awsSecret = \"" + "q8Vt2mZr" + "6Kx1Lw9Pd3Nf7Hs5" + "Jb0Gc4Ye8Ua2Ti6R" + "\"\n"
	if err := os.WriteFile(filepath.Join(proj, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := runCLI(t, "scan", proj, "--no-review", "-o", filepath.Join(t.TempDir(), "r.md")); code != 0 && code != 1 {
		t.Fatalf("scan: %d %s", code, errs)
	}

	resp := mcpSession(t, proj,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_finding","arguments":{"id":"KST-1"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_finding","arguments":{"id":"KST-999"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_findings","arguments":{"bogus":1}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"push_to_main","arguments":{}}}`,
		`not json`,
		`{"jsonrpc":"2.0","id":8,"method":"ping"}`,
	)
	init := resp["1"]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" || init["serverInfo"].(map[string]any)["name"] != "kestiro" {
		t.Fatalf("initialize: %v", init)
	}
	if _, ok := resp["null"]; !ok {
		t.Error("an unparsable line must get a parse error")
	}
	tools := resp["2"]["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"list_findings", "get_finding", "scan_diff", "check_package"} {
		if !names[want] {
			t.Errorf("tool %s missing from tools/list", want)
		}
	}
	text, isErr := mcpText(t, resp["3"])
	if isErr || !strings.Contains(text, "KST-1") {
		t.Fatalf("list_findings: %v %s", isErr, text)
	}
	if strings.Contains(text, "q8Vt2mZr"+"6Kx1Lw9Pd3Nf7Hs5"+"Jb0Gc4Ye8Ua2Ti6R") {
		t.Fatal("the secret value reached the agent")
	}
	if text, isErr = mcpText(t, resp["4"]); isErr || !strings.Contains(text, `"id": "KST-1"`) {
		t.Fatalf("get_finding: %v %s", isErr, text)
	}
	if text, isErr = mcpText(t, resp["5"]); !isErr || !strings.Contains(text, "no finding KST-999") {
		t.Fatalf("missing finding: %v %s", isErr, text)
	}
	if _, isErr = mcpText(t, resp["6"]); !isErr {
		t.Fatal("unknown arguments must be refused")
	}
	if e, ok := resp["7"]["error"].(map[string]any); !ok || e["code"].(float64) != -32602 {
		t.Fatalf("unknown tool: %v", resp["7"])
	}
	if _, ok := resp["8"]["result"]; !ok {
		t.Fatalf("ping: %v", resp["8"])
	}
}

// TestMCPScanDiffScansChangedFiles runs scan_diff in a git repository.
func TestMCPScanDiffScansChangedFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("KESTIRO_HOME", t.TempDir())
	proj := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = proj
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	_ = os.WriteFile(filepath.Join(proj, "README.md"), []byte("hello\n"), 0o600)
	git("add", ".")
	git("commit", "-q", "-m", "init")
	src := "package main\n\nconst awsKey = \"" + "AKIA" + "Z7Q3LMN4PX2RTW5V" + "\"\nconst awsSecret = \"" + "q8Vt2mZr" + "6Kx1Lw9Pd3Nf7Hs5" + "Jb0Gc4Ye8Ua2Ti6R" + "\"\n"
	_ = os.WriteFile(filepath.Join(proj, "main.go"), []byte(src), 0o600)
	git("add", "main.go")

	resp := mcpSession(t, proj,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_diff","arguments":{"ref":"HEAD"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_diff","arguments":{"ref":"--output=/tmp/x"}}}`,
	)
	text, isErr := mcpText(t, resp["1"])
	if isErr || !strings.Contains(text, "KST-") {
		t.Fatalf("scan_diff: %v %s", isErr, text)
	}
	if _, isErr = mcpText(t, resp["2"]); !isErr {
		t.Fatal("an option-looking ref must be refused")
	}
}
