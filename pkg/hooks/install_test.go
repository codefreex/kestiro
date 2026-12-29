// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

func newManager(t *testing.T) (*Manager, string, string) {
	t.Helper()
	root := t.TempDir()
	home, project := filepath.Join(root, "home"), filepath.Join(root, "proj")
	for _, d := range []string{home, project} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manager{Dir: Dir{Root: filepath.Join(home, ".kestiro", "guard", "hooks")}, Project: project,
		Exe: `C:\Program Files\Kestiro\kestiro.exe`, Actor: "dana",
		Discovery: agents.Options{Home: home, Project: project, GOOS: "linux", Exe: `C:\Program Files\Kestiro\kestiro.exe`,
			LookPath: func(string) (string, error) { return "", errors.New("no") }, Getenv: func(string) string { return "" }}}
	return m, home, project
}

func put(t *testing.T, p, c string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestREQ_GRD019_InstallEveryAgentIdempotentAndRestore installs the hook for
// each supported agent in its documented format, installs again (no
// change), and uninstalls (original files restored byte for byte).
func TestREQ_GRD019_InstallEveryAgentIdempotentAndRestore(t *testing.T) {
	m, home, project := newManager(t)
	claude := filepath.Join(home, ".claude", "settings.json")
	claudeOrig := `{"model": "opus", "permissions": {"allow": ["Read"]}, "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}]}}`
	put(t, claude, claudeOrig)
	gemini := filepath.Join(home, ".gemini", "settings.json")
	geminiOrig := `{"theme": "Dracula"}`
	put(t, gemini, geminiOrig)
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codeium", "windsurf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".copilot"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := m.Install(InstallOptions{Mode: policy.Enforce})
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, r := range res {
		status[r.Agent] = r.Status
	}
	want := map[string]string{agents.ClaudeCode: StUpdated, agents.GeminiCLI: StUpdated, agents.Cursor: StInstalled,
		agents.Windsurf: StInstalled, agents.OpenCode: StInstalled, agents.CopilotCLI: StInstalled, agents.Codex: StUnsupported}
	for a, s := range want {
		if status[a] != s {
			t.Errorf("%s: %q, want %q (%+v)", a, status[a], s, res)
		}
	}
	cmd := `\"C:/Program Files/Kestiro/kestiro.exe\" guard hook --agent `
	// Claude Code: our hook first, the person's own hook and settings kept, key order kept.
	c := read(t, claude)
	if !strings.Contains(c, cmd+"claude-code") || !strings.Contains(c, "./mine.sh") || strings.Index(c, `"model"`) > strings.Index(c, `"permissions"`) {
		t.Errorf("claude settings: %s", c)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(c), &doc); err != nil {
		t.Fatal(err)
	}
	pre := doc["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(pre) != 2 || pre[0].(map[string]any)["matcher"] != "*" {
		t.Errorf("claude PreToolUse: %v", pre)
	}
	if g := read(t, gemini); !strings.Contains(g, `"BeforeTool"`) || !strings.Contains(g, "kestiro-guard") || !strings.Contains(g, "Dracula") {
		t.Errorf("gemini: %s", g)
	}
	cur := read(t, filepath.Join(home, ".cursor", "hooks.json"))
	for _, ev := range []string{"beforeShellExecution", "beforeMCPExecution", "beforeReadFile", `"version": 1`} {
		if !strings.Contains(cur, ev) {
			t.Errorf("cursor missing %s: %s", ev, cur)
		}
	}
	ws := read(t, filepath.Join(home, ".codeium", "windsurf", "hooks.json"))
	for _, ev := range []string{"pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use"} {
		if !strings.Contains(ws, ev) {
			t.Errorf("windsurf missing %s", ev)
		}
	}
	plugin := read(t, filepath.Join(home, ".config", "opencode", "plugin", "kestiro-guard.js"))
	if !strings.Contains(plugin, `"tool.execute.before"`) || !strings.Contains(plugin, `const KESTIRO = "C:\\Program Files\\Kestiro\\kestiro.exe";`) {
		t.Errorf("opencode plugin: %s", plugin)
	}
	cp := read(t, filepath.Join(project, ".github", "hooks", "kestiro-guard.json"))
	if !strings.Contains(cp, `"preToolUse"`) || !strings.Contains(cp, cmd+"copilot-cli") {
		t.Errorf("copilot: %s", cp)
	}
	// The installed files are found by discovery as Kestiro hooks.
	inv, _ := agents.Discover(m.Discovery)
	ours := 0
	for _, h := range inv.Hooks {
		if h.Kestiro {
			ours++
		}
	}
	if ours < 6 {
		t.Errorf("discovery sees %d Kestiro hooks: %+v", ours, inv.Hooks)
	}

	// Installing again changes nothing.
	before := map[string]string{claude: read(t, claude), gemini: read(t, gemini)}
	res, err = m.Install(InstallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Status != StAlready && r.Status != StUnsupported {
			t.Errorf("second install %s: %s %s", r.Agent, r.Status, r.Message)
		}
	}
	for p, b := range before {
		if read(t, p) != b {
			t.Errorf("%s changed on the second install", p)
		}
	}
	st, _ := LoadState(m.Dir)
	if st.Mode != policy.Enforce || len(st.Installs) != 6 {
		t.Errorf("state: mode %s installs %d", st.Mode, len(st.Installs))
	}

	rep, err := m.Status(map[string]time.Time{agents.ClaudeCode: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rep.Agents {
		if a.Support != SupportNone && !a.Installed {
			t.Errorf("status: %s not installed: %+v", a.Agent, a)
		}
		if a.Agent == agents.ClaudeCode && a.LastCall == nil {
			t.Errorf("status: last call missing")
		}
	}

	// Uninstall restores everything.
	res, err = m.Uninstall(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Status != StRestored {
			t.Errorf("uninstall %s: %s %s", r.Agent, r.Status, r.Message)
		}
	}
	if read(t, claude) != claudeOrig || read(t, gemini) != geminiOrig {
		t.Error("originals not restored byte for byte")
	}
	for _, p := range []string{filepath.Join(home, ".cursor", "hooks.json"), filepath.Join(project, ".github", "hooks", "kestiro-guard.json"),
		filepath.Join(home, ".config", "opencode", "plugin", "kestiro-guard.js")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be removed", p)
		}
	}
	st, _ = LoadState(m.Dir)
	if len(st.Installs) != 0 {
		t.Errorf("installs left: %+v", st.Installs)
	}
}

// TestREQ_GRD019_UninstallKeepsLaterChanges: when the agent (or the person)
// changed its settings after install, uninstall removes only Kestiro's hook.
func TestREQ_GRD019_UninstallKeepsLaterChanges(t *testing.T) {
	m, home, _ := newManager(t)
	claude := filepath.Join(home, ".claude", "settings.json")
	put(t, claude, `{"model": "opus"}`)
	if _, err := m.Install(InstallOptions{Agents: []string{agents.ClaudeCode}}); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.Unmarshal([]byte(read(t, claude)), &doc)
	doc["model"] = "sonnet"
	b, _ := json.Marshal(doc)
	put(t, claude, string(b))
	res, err := m.Uninstall([]string{agents.ClaudeCode})
	if err != nil || len(res) != 1 || res[0].Status != StRemoved {
		t.Fatalf("%v %+v", err, res)
	}
	got := read(t, claude)
	if strings.Contains(got, "guard hook") || !strings.Contains(got, "sonnet") || strings.Contains(got, "hooks") {
		t.Errorf("after uninstall: %s", got)
	}
}

func TestInstallRefusesFilesWithComments(t *testing.T) {
	m, home, _ := newManager(t)
	gemini := filepath.Join(home, ".gemini", "settings.json")
	orig := "{\n  // my settings\n  \"theme\": \"x\",\n}"
	put(t, gemini, orig)
	res, err := m.Install(InstallOptions{Agents: []string{agents.GeminiCLI}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Status != StFailed || !strings.Contains(res[0].Message, "BeforeTool") {
		t.Fatalf("%+v", res)
	}
	if read(t, gemini) != orig {
		t.Error("a file with comments must not be rewritten")
	}
}

func TestInstallSkipsMissingAgentsAndDryRun(t *testing.T) {
	m, home, _ := newManager(t)
	res, err := m.Install(InstallOptions{Agents: []string{agents.Cursor}})
	if err != nil || len(res) != 1 || res[0].Status != StSkipped {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = m.Install(InstallOptions{Agents: []string{agents.Cursor}, Force: true, DryRun: true})
	if err != nil || res[0].Status != StWouldInstall {
		t.Fatalf("%v %+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "hooks.json")); !os.IsNotExist(err) {
		t.Error("dry run wrote a file")
	}
	if _, err := m.Install(InstallOptions{Agents: []string{"nope"}}); err == nil {
		t.Error("unknown agent accepted")
	}
}

func TestAdaptersParseAndRespond(t *testing.T) {
	ads := Adapters()
	cases := []struct {
		agent string
		in    string
		kind  Kind
		check func(Action) bool
	}{
		{agents.ClaudeCode, `{"session_id":"s","tool_name":"mcp__github__create_issue","tool_input":{"title":"x"}}`, KindMCP,
			func(a Action) bool {
				return a.Server == "github" && a.MCPTool == "create_issue" && a.CanonicalTool() == "mcp.github.create_issue"
			}},
		{agents.ClaudeCode, `{"tool_name":"MultiEdit","tool_input":{"file_path":"/a/b.go"}}`, KindWrite, func(a Action) bool { return a.Path == "/a/b.go" }},
		{agents.Cursor, `{"hook_event_name":"beforeMCPExecution","tool_name":"query","tool_input":"{\"sql\":\"select 1\"}","url":"https://x.example/mcp"}`, KindMCP,
			func(a Action) bool { return strings.Contains(string(a.Input), "select 1") && a.URL != "" }},
		{agents.GeminiCLI, `{"tool_name":"web_fetch","tool_input":{"prompt":"summarize https://a.example/x please"}}`, KindFetch,
			func(a Action) bool { return a.URL == "https://a.example/x" }},
		{agents.Windsurf, `{"agent_action_name":"pre_mcp_tool_use","tool_info":{"mcp_server_name":"s","mcp_tool_name":"t","mcp_tool_arguments":{"a":1}}}`, KindMCP,
			func(a Action) bool { return a.Server == "s" && string(a.Input) == `{"a":1}` }},
		{agents.CopilotCLI, `{"toolName":"view","toolArgs":"{\"path\":\"README.md\"}"}`, KindRead, func(a Action) bool { return a.Path == "README.md" }},
		{agents.OpenCode, `{"tool":"edit","args":{"filePath":"x.go"}}`, KindWrite, func(a Action) bool { return a.Path == "x.go" }},
	}
	for _, c := range cases {
		a, err := ads[c.agent].Parse([]byte(c.in))
		if err != nil || a.Kind != c.kind || !c.check(a) {
			t.Errorf("%s %s: %v %+v", c.agent, c.in, err, a)
		}
	}
	for _, bad := range []string{`{}`, `nope`} {
		if _, err := ads[agents.ClaudeCode].Parse([]byte(bad)); err == nil {
			t.Errorf("%q should not parse", bad)
		}
	}
	// Agents without their own prompt turn "ask" into "deny".
	r := ads[agents.Windsurf].Respond(Verdict{Decision: Ask, Reason: "x"}, Action{Kind: KindShell})
	if r.Exit != 2 {
		t.Errorf("windsurf ask: %+v", r)
	}
	r = ads[agents.Cursor].Respond(Verdict{Decision: Ask, Reason: "x"}, Action{Kind: KindRead})
	if !strings.Contains(string(r.Stdout), `"deny"`) {
		t.Errorf("cursor read ask: %s", r.Stdout)
	}
}
