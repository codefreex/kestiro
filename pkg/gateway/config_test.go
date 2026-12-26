// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exe = `C:\Tools\kestiro.exe`

func TestRewriteConfig(t *testing.T) {
	rw := Rewriter{Exe: exe, HTTPBase: "http://127.0.0.1:41000/run/s3cret/mcp/"}
	tests := []struct {
		name   string
		src    string
		routed map[string]string // server -> transport (routed)
		notes  map[string]string // server -> note fragment (not routed)
		check  func(t *testing.T, out map[string]any)
	}{
		{name: "claude desktop", src: `{"mcpServers":{"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"],"env":{"GITHUB_TOKEN":"ghp_x"}},"remote":{"type":"http","url":"https://mcp.example.com/mcp?key=abc","headers":{"Authorization":"Bearer t"}}},"other":{"keep":true}}`,
			routed: map[string]string{"github": "stdio", "remote": "http"},
			check: func(t *testing.T, out map[string]any) {
				g := out["mcpServers"].(map[string]any)["github"].(map[string]any)
				args := g["args"].([]any)
				if g["command"] != exe || args[0] != "guard" || args[3] != "github" || args[4] != "--" || args[5] != "npx" || args[7] != "@modelcontextprotocol/server-github" {
					t.Fatalf("stdio entry: %v", g)
				}
				if g["env"].(map[string]any)["GITHUB_TOKEN"] != "ghp_x" {
					t.Fatal("env lost")
				}
				r := out["mcpServers"].(map[string]any)["remote"].(map[string]any)
				if r["url"] != "http://127.0.0.1:41000/run/s3cret/mcp/remote" || r["headers"] == nil {
					t.Fatalf("http entry: %v", r)
				}
				if out["other"].(map[string]any)["keep"] != true {
					t.Fatal("other keys lost")
				}
			}},
		{name: "vs code jsonc", src: "{\n // servers\n \"servers\": { \"fs\": { \"type\": \"stdio\", \"command\": \"node\", \"args\": [\"fs.js\"], }, },\n}",
			routed: map[string]string{"fs": "stdio"}},
		{name: "vs code settings", src: `{"editor.fontSize":12,"mcp":{"servers":{"db":{"command":"db-mcp"}}}}`,
			routed: map[string]string{"db": "stdio"},
			check: func(t *testing.T, out map[string]any) {
				if out["editor.fontSize"] != float64(12) {
					t.Fatal("settings lost")
				}
				db := out["mcp"].(map[string]any)["servers"].(map[string]any)["db"].(map[string]any)
				if db["command"] != exe {
					t.Fatalf("%v", db)
				}
			}},
		{name: "opencode", src: `{"mcp":{"files":{"type":"local","command":["npx","-y","files"]},"off":{"type":"local","command":["x"],"enabled":false},"api":{"type":"remote","url":"https://api.example.com/mcp"}}}`,
			routed: map[string]string{"files": "stdio", "api": "http"}, notes: map[string]string{"off": "turned off"},
			check: func(t *testing.T, out map[string]any) {
				cmd := out["mcp"].(map[string]any)["files"].(map[string]any)["command"].([]any)
				if cmd[0] != exe || cmd[5] != "--" || cmd[6] != "npx" || len(cmd) != 9 {
					t.Fatalf("%v", cmd)
				}
			}},
		{name: "legacy sse and already routed", src: `{"mcpServers":{"old":{"url":"https://x.example.com/sse"},"typed":{"type":"sse","url":"https://y.example.com/events"},"done":{"command":"kestiro","args":["guard","proxy","--name","done","--","x"]}}}`,
			notes: map[string]string{"old": "older SSE", "typed": "older SSE", "done": "already"}},
		{name: "windsurf serverUrl", src: `{"mcpServers":{"w":{"serverUrl":"https://w.example.com/mcp"}}}`, routed: map[string]string{"w": "http"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, routes, err := rw.Rewrite([]byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]Route{}
			for _, r := range routes {
				got[r.Server] = r
			}
			for s, tr := range tc.routed {
				if r := got[s]; !r.Routed || r.Transport != tr {
					t.Errorf("%s: %+v", s, r)
				}
			}
			for s, n := range tc.notes {
				if r := got[s]; r.Routed || !strings.Contains(r.Note, n) {
					t.Errorf("%s: %+v", s, r)
				}
			}
			var m map[string]any
			if err := json.Unmarshal(out, &m); err != nil {
				t.Fatalf("output is not JSON: %v\n%s", err, out)
			}
			if tc.check != nil {
				tc.check(t, m)
			}
			// Rewriting twice changes nothing more.
			again, routes2, err := rw.Rewrite(out)
			if err != nil || string(again) != string(out) {
				t.Fatalf("not idempotent: %v", err)
			}
			for _, r := range routes2 {
				if r.Routed {
					t.Fatalf("routed twice: %+v", r)
				}
			}
		})
	}
	// The original URL is kept for the gateway, not in JSON output.
	_, routes, _ := rw.Rewrite([]byte(`{"mcpServers":{"remote":{"url":"https://mcp.example.com/mcp?key=abc"}}}`))
	if routes[0].URL != "https://mcp.example.com/mcp?key=abc" {
		t.Fatalf("%+v", routes[0])
	}
	b, _ := json.Marshal(routes)
	if strings.Contains(string(b), "key=abc") {
		t.Fatal("route JSON leaks the upstream URL")
	}
}

func TestMergeConfigs(t *testing.T) {
	rw := Rewriter{Exe: exe, HTTPBase: "http://127.0.0.1:1/run/x/mcp/"}
	srcs := map[string][]byte{
		"a.json": []byte(`{"mcpServers":{"gh":{"command":"npx","args":["gh"]}}}`),
		"b.json": []byte(`{"mcp":{"files":{"type":"local","command":["npx","files"],"environment":{"A":"1"}},"gh":{"command":"other"}}}`),
	}
	out, routes, err := rw.Merge(srcs, []string{"a.json", "b.json"})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.MCPServers) != 2 || m.MCPServers["files"]["command"] != exe || m.MCPServers["files"]["env"] == nil {
		t.Fatalf("%s", out)
	}
	dup := false
	for _, r := range routes {
		if r.Server == "gh" && strings.Contains(r.Note, "twice") {
			dup = true
		}
	}
	if !dup {
		t.Fatalf("duplicate not reported: %+v", routes)
	}
}

// TestREQ_GRD001_RunRestoresConfigByteIdentical: guard run swaps the
// agent's MCP config for the run and puts the original bytes back.
func TestREQ_GRD001_RunRestoresConfigByteIdentical(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, ".mcp.json")
	orig := []byte("{\n  // project servers\n  \"mcpServers\": {\"gh\": {\"command\": \"npx\", \"args\": [\"gh\"]}},\n}\n")
	if err := os.WriteFile(cfg, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	j := &Journal{Dir: filepath.Join(dir, "run")}
	rw := Rewriter{Exe: exe}
	content, _, err := rw.Rewrite(orig)
	if err != nil {
		t.Fatal(err)
	}
	e, err := j.Swap(cfg, content)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(cfg)
	if !strings.Contains(string(now), "guard") {
		t.Fatal("not swapped")
	}
	res, err := j.Restore(e)
	if err != nil || !res.Exact {
		t.Fatalf("%v %+v", err, res)
	}
	back, _ := os.ReadFile(cfg)
	if string(back) != string(orig) {
		t.Fatalf("not byte-identical:\n%s", back)
	}
}

func TestJournalMergesChangesMadeDuringRun(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	orig := []byte(`{"mcpServers":{"gh":{"command":"npx","args":["gh"]}}}`)
	_ = os.WriteFile(cfg, orig, 0o600)
	j := &Journal{Dir: filepath.Join(dir, "run")}
	content, _, _ := Rewriter{Exe: exe}.Rewrite(orig)
	e, err := j.Swap(cfg, content)
	if err != nil {
		t.Fatal(err)
	}
	// During the run the person adds a server through the agent.
	var doc map[string]map[string]any
	_ = json.Unmarshal(content, &doc)
	doc["mcpServers"]["new"] = map[string]any{"command": "uvx", "args": []string{"new-server"}}
	changed, _ := json.Marshal(doc)
	_ = os.WriteFile(cfg, changed, 0o600)
	res, err := j.Restore(e)
	if err != nil || !res.Merged || res.KeptCopy == "" {
		t.Fatalf("%v %+v", err, res)
	}
	back, _ := os.ReadFile(cfg)
	var got map[string]map[string]map[string]any
	_ = json.Unmarshal(back, &got)
	if got["mcpServers"]["gh"]["command"] != "npx" || got["mcpServers"]["new"]["command"] != "uvx" {
		t.Fatalf("merge: %s", back)
	}
}

func TestJournalRecoversCrashedRun(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	orig := []byte(`{"mcpServers":{"gh":{"command":"npx"}}}`)
	_ = os.WriteFile(cfg, orig, 0o600)
	crashed := &Journal{Dir: filepath.Join(dir, "run"), PID: 999999, Alive: func(int) bool { return false }}
	content, _, _ := Rewriter{Exe: exe}.Rewrite(orig)
	if _, err := crashed.Swap(cfg, content); err != nil {
		t.Fatal(err)
	}
	next := &Journal{Dir: filepath.Join(dir, "run"), Alive: func(pid int) bool { return false }}
	res, err := next.RecoverStale()
	if err != nil || len(res) != 1 || !res[0].Exact {
		t.Fatalf("%v %+v", err, res)
	}
	back, _ := os.ReadFile(cfg)
	if string(back) != string(orig) {
		t.Fatalf("%s", back)
	}
	// A live run's file is refused to a second run.
	live := &Journal{Dir: filepath.Join(dir, "run"), PID: 4242, Alive: func(int) bool { return true }}
	if _, err := live.Swap(cfg, content); err != nil {
		t.Fatal(err)
	}
	other := &Journal{Dir: filepath.Join(dir, "run"), PID: 4343, Alive: func(int) bool { return true }}
	if _, err := other.Swap(cfg, content); err == nil || !strings.Contains(err.Error(), "another kestiro guard run") {
		t.Fatalf("second run not refused: %v", err)
	}
}
