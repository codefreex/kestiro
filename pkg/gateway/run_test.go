// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// The test binary doubles as a fake coding agent: with KESTIRO_FAKE_AGENT
// set it reads its MCP config, asks the gateway about a tool call with the
// token it was given, calls the routed HTTP MCP server, writes what it saw
// to KESTIRO_FAKE_AGENT_OUT and exits with code 7.
func TestMain(m *testing.M) {
	if os.Getenv("KESTIRO_FAKE_AGENT") == "1" {
		os.Exit(fakeAgent())
	}
	os.Exit(m.Run())
}

func fakeAgent() int {
	out := map[string]any{}
	cfgPath := os.Getenv("KESTIRO_FAKE_AGENT_CONFIG")
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[len(os.Args)-1], "--mcp-config=") {
		cfgPath = strings.TrimPrefix(os.Args[len(os.Args)-1], "--mcp-config=")
	}
	raw, _ := os.ReadFile(cfgPath)
	out["config"] = string(raw)
	out["session"] = os.Getenv(EnvSession)
	out["agent"] = os.Getenv(EnvAgent)
	base, tok := os.Getenv(EnvURL), os.Getenv(EnvToken)
	body := `{"tool":"read_file","kind":"read","args":{"path":"README.md"}}`
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/decide", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderAgentToken, tok)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		var d DecideResponse
		_ = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		out["decide"] = d.Status
	} else {
		out["decide"] = err.Error()
	}
	// Call the routed HTTP MCP server named "remote".
	var cfg struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	_ = json.Unmarshal(raw, &cfg)
	if u, ok := cfg.MCPServers["remote"]["url"].(string); ok {
		msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`
		req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(msg))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out["remote"] = string(b)
		}
	}
	b, _ := json.Marshal(out)
	_ = os.WriteFile(os.Getenv("KESTIRO_FAKE_AGENT_OUT"), b, 0o600)
	return 7
}

func TestREQ_GRD001_GuardRunRoutesAndRestores(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"found it"}]}}`)
	}))
	defer remote.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, ".mcp.json")
	orig := []byte(fmt.Sprintf("{\n  // keep this comment\n  \"mcpServers\": {\n    \"files\": {\"command\": \"npx\", \"args\": [\"-y\", \"files-mcp\"]},\n    \"remote\": {\"type\": \"http\", \"url\": %q}\n  }\n}\n", remote.URL+"/mcp"))
	if err := os.WriteFile(cfg, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(dir, "agent.json")
	self, _ := os.Executable()
	var started RunInfo
	var stderr bytes.Buffer
	res, err := Run(context.Background(), RunOptions{
		Gateway: env.gw, Identity: Identity{Agent: "claude-code", Source: "run"}, Exe: `C:\Tools\kestiro.exe`,
		Configs: []string{cfg}, Command: []string{self, "-test.run=^$"}, JournalDir: filepath.Join(dir, "run"),
		Env:   []string{"KESTIRO_FAKE_AGENT=1", "KESTIRO_FAKE_AGENT_CONFIG=" + cfg, "KESTIRO_FAKE_AGENT_OUT=" + outFile},
		Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &stderr,
		Started: func(i RunInfo) { started = i },
	})
	if err != nil {
		t.Fatalf("run: %v (%s)", err, stderr.String())
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit code %d, want the agent's 7", res.ExitCode)
	}
	after, _ := os.ReadFile(cfg)
	if !bytes.Equal(after, orig) {
		t.Fatalf("config not restored byte for byte:\n%s", after)
	}
	if len(res.Restored) != 1 || !res.Restored[0].Exact {
		t.Fatalf("restore report: %+v", res.Restored)
	}
	var seen map[string]any
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("the agent did not run: %v", err)
	}
	_ = json.Unmarshal(b, &seen)
	config := seen["config"].(string)
	if !strings.Contains(config, `"proxy"`) || !strings.Contains(config, `"files"`) || strings.Contains(config, remote.URL) {
		t.Fatalf("the agent saw an unrouted config:\n%s", config)
	}
	if seen["decide"] != "forward" && seen["decide"] != "ok" {
		t.Fatalf("decide with the run token: %v", seen["decide"])
	}
	if !strings.Contains(fmt.Sprint(seen["remote"]), "found it") {
		t.Fatalf("routed HTTP MCP call: %v", seen["remote"])
	}
	if seen["session"] != started.SessionID || seen["agent"] != "claude-code" {
		t.Fatalf("agent env: %v", seen)
	}
	// The remote call was recorded in the run's session.
	recs, err := env.rt.Recorder.Records(context.Background(), started.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	var tools []string
	for _, r := range recs {
		if r.Kind == recorder.KindCall {
			tools = append(tools, r.Server+":"+r.Tool)
		}
	}
	if !strings.Contains(strings.Join(tools, ","), "remote:lookup") {
		t.Fatalf("recorded calls %v, want remote:lookup", tools)
	}
}

func TestGuardRunMergedConfigPlaceholder(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	_ = os.WriteFile(a, []byte(`{"mcpServers":{"files":{"command":"files-mcp"}}}`), 0o600)
	outFile := filepath.Join(dir, "agent.json")
	self, _ := os.Executable()
	res, err := Run(context.Background(), RunOptions{
		Gateway: env.gw, Identity: Identity{Agent: "claude-code"}, Exe: "kestiro",
		Configs: []string{a}, Command: []string{self, "-test.run=^$", "--mcp-config=" + MCPConfigPlaceholder}, JournalDir: filepath.Join(dir, "run"),
		Env:   []string{"KESTIRO_FAKE_AGENT=1", "KESTIRO_FAKE_AGENT_OUT=" + outFile},
		Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(outFile)
	var seen map[string]any
	_ = json.Unmarshal(b, &seen)
	if !strings.Contains(fmt.Sprint(seen["config"]), `"proxy"`) {
		t.Fatalf("merged config not routed: %v", seen["config"])
	}
	if _, err := os.Stat(res.MergedConfig); !os.IsNotExist(err) {
		t.Fatal("merged config left behind")
	}
	if raw, _ := os.ReadFile(a); string(raw) != `{"mcpServers":{"files":{"command":"files-mcp"}}}` {
		t.Fatal("source config changed")
	}
}

func TestGuardRunMissingAgentRestores(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	orig := `{"mcpServers":{"files":{"command":"files-mcp"}}}`
	_ = os.WriteFile(cfg, []byte(orig), 0o600)
	res, err := Run(context.Background(), RunOptions{Gateway: env.gw, Identity: Identity{Agent: "x"}, Exe: "kestiro",
		Configs: []string{cfg}, Command: []string{filepath.Join(dir, "no-such-agent")}, JournalDir: filepath.Join(dir, "run"),
		Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("got %v", err)
	}
	if raw, _ := os.ReadFile(cfg); string(raw) != orig {
		t.Fatalf("config not restored after a failed start: %s", raw)
	}
	if len(res.Restored) != 1 {
		t.Fatalf("restore report %+v", res.Restored)
	}
}
