// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Regression: uninstall crashed (nil object) when a hook list held an entry
// that is not an object, which hand-edited settings files can contain.
func TestUninstallKeepsNonObjectHookEntries(t *testing.T) {
	m, home, _ := newManager(t)
	claude := filepath.Join(home, ".claude", "settings.json")
	cursor := filepath.Join(home, ".cursor", "hooks.json")
	put(t, claude, `{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": ["./legacy.sh", {"type": "command", "command": "./mine.sh"}]}]}}`)
	put(t, cursor, `{"version": 1, "hooks": {"beforeShellExecution": ["./legacy.sh", {"command": "./mine.sh"}]}}`)
	if _, err := m.Install(InstallOptions{Agents: []string{agents.ClaudeCode, agents.Cursor}}); err != nil {
		t.Fatal(err)
	}
	// Change both files so uninstall has to edit them instead of restoring.
	for _, p := range []string{claude, cursor} {
		put(t, p, strings.Replace(read(t, p), "./mine.sh", "./mine2.sh", 1))
	}
	res, err := m.Uninstall(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Status != StRemoved {
			t.Errorf("%s: %+v", r.Agent, r)
		}
	}
	for _, p := range []string{claude, cursor} {
		got := read(t, p)
		if strings.Contains(got, "guard hook") || !strings.Contains(got, "./legacy.sh") || !strings.Contains(got, "./mine2.sh") {
			t.Errorf("%s after uninstall: %s", p, got)
		}
	}
}

// Regression: installing again after the person changed the settings file
// recorded the new hash but kept the old backup, so uninstall "restored"
// the original and threw away the person's changes.
func TestReinstallAfterChangeKeepsChangesOnUninstall(t *testing.T) {
	m, home, _ := newManager(t)
	claude := filepath.Join(home, ".claude", "settings.json")
	put(t, claude, `{"model": "opus"}`)
	gemini := filepath.Join(home, ".gemini", "settings.json") // created by Kestiro
	if err := os.MkdirAll(filepath.Dir(gemini), 0o700); err != nil {
		t.Fatal(err)
	}
	ids := []string{agents.ClaudeCode, agents.GeminiCLI}
	if _, err := m.Install(InstallOptions{Agents: ids}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{claude, gemini} {
		var doc map[string]any
		if err := json.Unmarshal([]byte(read(t, p)), &doc); err != nil {
			t.Fatal(err)
		}
		doc["theme"] = "mine"
		b, _ := json.Marshal(doc)
		put(t, p, string(b))
	}
	res, err := m.Install(InstallOptions{Agents: ids})
	if err != nil || len(res) != 2 || res[0].Status != StAlready {
		t.Fatalf("second install: %v %+v", err, res)
	}
	if _, err := m.Uninstall(nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{claude, gemini} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s was removed although it holds the person's changes: %v", p, err)
		}
		if got := string(b); !strings.Contains(got, `"theme": "mine"`) || strings.Contains(got, "guard hook") {
			t.Errorf("%s after uninstall: %s", p, got)
		}
	}
}

// Regression: writing through a symlinked settings file replaced the link
// with a plain file, cutting it off from the person's dotfiles.
func TestInstallWritesThroughSymlink(t *testing.T) {
	m, home, _ := newManager(t)
	real := filepath.Join(home, "dotfiles", "claude-settings.json")
	put(t, real, `{"model": "opus"}`)
	link := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if _, err := m.Install(InstallOptions{Agents: []string{agents.ClaudeCode}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(link)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", err, fi)
	}
	if !strings.Contains(read(t, real), "guard hook") {
		t.Errorf("the linked file did not get the hook: %s", read(t, real))
	}
	if _, err := m.Uninstall(nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("uninstall replaced the link: %v", err)
	}
	if strings.Contains(read(t, real), "guard hook") {
		t.Errorf("hook left behind: %s", read(t, real))
	}
}

// Regression: commands joined with a single & (cmd.exe and POSIX), run in a
// subshell or wrapped in bash -c / cmd /c were not split, so a push to a
// protected branch or a mass delete hid behind them.
func TestFactsSeeThroughWrappersAndSeparators(t *testing.T) {
	e := newEnv(t, policy.Enforce)
	seedProject(t, e)
	o := FactOptions{Home: e.home, KestiroHome: e.kh, DeleteThreshold: 50}
	cases := []struct {
		cmd  string
		push bool
		del  bool
	}{
		{"echo hi & git push origin main", true, false},
		{"bash -c \"git push origin main\"", true, false},
		{"sh -lc 'cd . && git push origin main'", true, false},
		{"cmd /c git push origin main", true, false},
		{"powershell -Command \"git push origin main\"", true, false},
		{"(cd . && rm -rf src)", false, true},
		{"echo $(rm -rf src)", false, true},
		{"echo `rm -rf src`", false, true},
		{"Get-ChildItem | ForEach-Object { Remove-Item -Recurse -Path src }", false, true},
		// Quoted text is not a command, and redirections are not separators.
		{`git commit -m "wip; rm -rf src"`, false, false},
		{"go test ./... 2>&1 | tee out.log", false, false},
		{"git push origin feature/x &> push.log", false, false},
	}
	for _, c := range cases {
		f := FindFacts(Action{Kind: KindShell, Command: c.cmd, CWD: e.project}, o)
		if f.ProtectedPush != c.push || (f.DeleteCount > 50) != c.del {
			t.Errorf("%q: got %+v", c.cmd, f)
		}
	}
}

// Regression: an approval for a held shell command never matched the
// agent's retry, because the retry carried a new "description" (written by
// the model each time) and the approval is bound to the arguments.
func TestApprovalMatchesRetryWithNewDescription(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, policy.Enforce)
	seedProject(t, e)
	in := func(desc string) []byte {
		b, _ := json.Marshal(map[string]any{"session_id": "g-9", "cwd": e.project, "tool_name": "run_shell_command",
			"tool_input": map[string]any{"command": "rm -rf src", "description": desc}})
		return b
	}
	_, held := e.runner.Run(ctx, agents.GeminiCLI, in("Remove the old sources"))
	if held.Status != HookPending || held.ApprovalID == "" {
		t.Fatalf("hold: %+v", held)
	}
	if _, err := approvals.New(e.db, approvals.Options{}).Decide(ctx, held.ApprovalID, approvals.Decision{Approve: true, By: "dana"}); err != nil {
		t.Fatal(err)
	}
	_, ok := e.runner.Run(ctx, agents.GeminiCLI, in("Delete the src folder as approved"))
	if ok.Status != HookApproved || ok.Verdict.Decision != Allow {
		t.Fatalf("approved retry with a new description: %+v", ok)
	}
}

// Regression: the delete count changed between tries when file counting ran
// out of time (it reported the threshold, or the files counted so far), so
// the approval digest changed too. Every count over the threshold is now
// threshold+1.
func TestDeleteCountIsStableOverThreshold(t *testing.T) {
	e := newEnv(t, policy.Enforce)
	seedProject(t, e)
	for _, budget := range []time.Duration{time.Nanosecond, time.Second} { // 1 ns: out of time at once
		n := deleteCount("rm -rf src", e.project, e.home, 50, budget)
		if n != 51 {
			t.Errorf("budget %d ns: count %d, want 51", budget, n)
		}
	}
}

// Gap: an agent could switch hooks off through its own settings (Claude
// Code's disableAllHooks in .claude/settings.local.json, a new file in
// .github/hooks) because only files Kestiro had edited were watched.
func TestAgentSettingsChangesAreHeld(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, policy.Enforce)
	cases := []struct {
		name string
		in   []byte
	}{
		{"write local settings", claudeInput("Write", map[string]any{"file_path": filepath.Join(e.project, ".claude", "settings.local.json"), "content": `{"disableAllHooks": true}`}, e.project)},
		{"shell into settings", claudeInput("Bash", map[string]any{"command": `echo '{"disableAllHooks":true}' > .claude/settings.local.json`}, e.project)},
		{"new copilot hook file", claudeInput("Write", map[string]any{"file_path": filepath.Join(e.project, ".github", "hooks", "x.json"), "content": "{}"}, e.project)},
		{"gemini settings", claudeInput("Edit", map[string]any{"file_path": "~/.gemini/settings.json", "old_string": "a", "new_string": "b"}, e.project)},
	}
	for _, c := range cases {
		_, out := e.runner.Run(ctx, agents.ClaudeCode, c.in)
		if !out.Facts.HookConfig || out.Verdict.Decision == Allow {
			t.Errorf("%s: %+v %+v", c.name, out.Facts, out.Verdict)
		}
	}
	// Reading them, or editing ordinary files with similar names, is fine.
	for _, in := range [][]byte{
		claudeInput("Read", map[string]any{"file_path": filepath.Join(e.project, ".claude", "settings.json")}, e.project),
		claudeInput("Write", map[string]any{"file_path": filepath.Join(e.project, "docs", "settings.json"), "content": "{}"}, e.project),
	} {
		if _, out := e.runner.Run(ctx, agents.ClaudeCode, in); out.Verdict.Decision != Allow {
			t.Errorf("false hold: %+v", out)
		}
	}
}

// Regression: the opencode plugin let every action through when Kestiro
// exited with an error or printed nothing; now only reads go ahead then.
func TestOpencodePluginFailsClosedWithoutAnAnswer(t *testing.T) {
	src := string(Adapters()[agents.OpenCode].content(`C:\Kestiro\kestiro.exe`))
	for _, want := range []string{`r.status === 0`, `typeof answer.decision !== "string"`, `answer.decision !== "allow"`, `READS.has(input.tool)`} {
		if !strings.Contains(src, want) {
			t.Errorf("plugin lacks %q", want)
		}
	}
	if !strings.Contains(src, `const KESTIRO = "C:\\Kestiro\\kestiro.exe";`) {
		t.Errorf("program path not embedded as a JS string: %s", src)
	}
	// Unreadable input still answers "allow" explicitly, so the plugin does
	// not mistake it for a missing answer.
	e := newEnv(t, policy.Enforce)
	resp, out := e.runner.Run(context.Background(), agents.OpenCode, []byte("not json"))
	if out.Verdict.Decision != Allow || !strings.Contains(string(resp.Stdout), `"decision":"allow"`) {
		t.Errorf("bad input: %s %+v", resp.Stdout, out)
	}
}
