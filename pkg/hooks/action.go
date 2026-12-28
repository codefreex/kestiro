// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Kind is what a coding-agent action does.
type Kind string

const (
	KindShell  Kind = "shell"
	KindRead   Kind = "read"
	KindWrite  Kind = "write"
	KindSearch Kind = "search"
	KindFetch  Kind = "fetch"
	KindWeb    Kind = "web_search"
	KindMCP    Kind = "mcp"
	KindOther  Kind = "other"
)

// Action is one tool call a coding agent is about to make, in a form that
// is the same for every agent.
type Action struct {
	Agent string `json:"agent"`
	// Event is the agent's hook event (PreToolUse, beforeShellExecution ...).
	Event string `json:"event,omitempty"`
	// Session is the agent's own session or conversation id.
	Session string `json:"session,omitempty"`
	CWD     string `json:"cwd,omitempty"`
	// AgentTool is the agent's name for the tool (Bash, run_shell_command).
	AgentTool string `json:"agent_tool"`
	Kind      Kind   `json:"kind"`
	Command   string `json:"command,omitempty"`
	Path      string `json:"path,omitempty"`
	URL       string `json:"url,omitempty"`
	Server    string `json:"server,omitempty"`
	MCPTool   string `json:"mcp_tool,omitempty"`
	// CallID is the agent's own id of this one call, when it has one. The
	// report after the action carries the same id.
	CallID string `json:"call_id,omitempty"`
	// Input is the agent's tool input as sent (may be large).
	Input json.RawMessage `json:"-"`
}

// Destructive reports whether the action could destroy or send something.
// When Guard itself fails, destructive actions are refused and reads go
// ahead (08 A7). Ordinary file edits count as not destructive: they are
// the agent's everyday work and version control can undo them.
func (a Action) Destructive(facts Facts) bool {
	switch a.Kind {
	case KindRead, KindSearch, KindWeb:
		return false
	case KindShell:
		return facts.DeleteCount > 0 || facts.ProtectedPush || facts.GuardTamper || facts.Network || facts.HookConfig ||
			shellDanger(a.Command)
	case KindWrite:
		return facts.GuardTamper || facts.HookConfig
	case KindFetch:
		return false
	case KindMCP, KindOther:
		name := a.MCPTool
		if name == "" {
			name = a.AgentTool
		}
		return policy.GuessKind(name) == policy.KindWrite
	}
	return true
}

// Facts are what the hook works out about an action before asking the
// engine. They are passed to the policy as args.kestiro.*.
type Facts struct {
	Network       bool   `json:"network"`
	ProtectedPush bool   `json:"protected_push"`
	DeleteCount   int    `json:"delete_count"`
	GuardTamper   bool   `json:"guard_tamper"`
	HookConfig    bool   `json:"hook_config"`
	Branch        string `json:"branch,omitempty"`
}

// FactOptions configure fact finding.
type FactOptions struct {
	Home              string
	KestiroHome       string
	ProtectedBranches []string
	DeleteThreshold   int
	// HookFiles are agent settings files hooks were installed into.
	HookFiles []string
	// Budget bounds the file counting for deletes (default 10ms).
	Budget time.Duration
}

// FindFacts works out the facts for an action. It reads the file system
// (to count files a delete would remove and to find the current git
// branch) but never changes anything.
func FindFacts(a Action, o FactOptions) Facts {
	var f Facts
	switch a.Kind {
	case KindShell:
		f.Network = networkCommand(a.Command)
		f.ProtectedPush, f.Branch = protectedPush(a.Command, a.CWD, o.ProtectedBranches)
		f.DeleteCount = deleteCount(a.Command, a.CWD, o.Home, o.DeleteThreshold, o.Budget)
		f.GuardTamper = tamperCommand(a.Command) || touchesKestiro(a.Command, o)
		f.HookConfig = mentionsHookFile(a.Command, o)
	case KindWrite:
		f.GuardTamper = underKestiro(a.Path, a.CWD, o)
		f.HookConfig = isHookFile(a.Path, a.CWD, o)
	case KindFetch, KindMCP:
		f.Network = true
	case KindOther:
		f.Network = a.URL != ""
	}
	return f
}

// CanonicalTool is the policy tool name for an action.
func (a Action) CanonicalTool() string {
	switch a.Kind {
	case KindShell:
		return ToolShell
	case KindRead:
		return ToolFileRead
	case KindWrite:
		return ToolFileWrite
	case KindSearch:
		return ToolFileSearch
	case KindFetch:
		return ToolWebFetch
	case KindWeb:
		return ToolWebSearch
	case KindMCP:
		return "mcp." + safeName(a.Server) + "." + safeName(a.MCPTool)
	}
	return "agent." + safeName(a.AgentTool)
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_\-]+`)

func safeName(s string) string {
	s = unsafeName.ReplaceAllString(s, "_")
	if s == "" {
		return "unknown"
	}
	return s
}

// Call builds the engine call for an action.
func (a Action) Call(sessionID string, facts Facts, now time.Time) *engine.Call {
	args := map[string]any{}
	if len(a.Input) > 0 {
		var m map[string]any
		if json.Unmarshal(a.Input, &m) == nil {
			args = m
		}
	}
	switch a.Kind {
	case KindRead:
		// A read hook may carry the file's content; it is not leaving the
		// machine, so it is not scanned as outgoing data.
		delete(args, "content")
	case KindShell:
		// The agent's note about the command (Claude Code, Gemini CLI and
		// Copilot send one) changes from one try to the next. It does not
		// change what runs, so it is left out of the checked arguments and an
		// approval given for the command still matches the retry.
		delete(args, "description")
	}
	args["kestiro"] = map[string]any{
		"network": facts.Network, "protected_push": facts.ProtectedPush, "delete_count": float64(facts.DeleteCount),
		"guard_tamper": facts.GuardTamper, "hook_config": facts.HookConfig, "agent_tool": a.AgentTool,
	}
	raw := a.Input
	if a.Kind == KindRead {
		raw, _ = json.Marshal(map[string]any{"path": a.Path})
	}
	c := &engine.Call{SessionID: sessionID, AgentID: a.Agent, TeamID: Team, Server: a.Server, Tool: a.CanonicalTool(),
		Args: args, RawArgs: raw, Command: a.Command, Path: a.Path, Dir: a.CWD, Time: now}
	switch a.Kind {
	case KindRead, KindSearch, KindWeb, KindFetch:
		c.Kind = policy.KindRead
	case KindShell, KindWrite:
		c.Kind = policy.KindWrite
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			c.Recipients = []string{u.Hostname()}
		}
	}
	return c
}

// Team is the team every coding agent belongs to, so
// `kestiro guard kill --team coding-agents` stops all of them.
const Team = "coding-agents"

// ---- shell helpers ----

// splitCommands cuts a command line into simple commands at the
// separators of POSIX shells, cmd.exe and PowerShell (; && || | & and new
// lines), and at parentheses, braces and backticks that open subshells. Text
// inside quotes is never split, and redirections such as 2>&1 or &> are not
// separators.
func splitCommands(cmd string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	rs := []rune(cmd)
	in := rune(0)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if in != 0 {
			cur.WriteRune(r)
			if r == '\\' && in == '"' && i+1 < len(rs) {
				i++
				cur.WriteRune(rs[i])
				continue
			}
			if r == in {
				in = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			in = r
			cur.WriteRune(r)
		case '\\':
			cur.WriteRune(r)
			if i+1 < len(rs) {
				i++
				cur.WriteRune(rs[i])
			}
		case ';', '\n', '\r', '|', '(', ')', '{', '}', '`':
			flush()
		case '&':
			prev := rune(0)
			if i > 0 {
				prev = rs[i-1]
			}
			next := rune(0)
			if i+1 < len(rs) {
				next = rs[i+1]
			}
			if prev == '>' || prev == '<' || (next == '>' && prev != '&') {
				cur.WriteRune(r) // 2>&1, >&2, &>file
				continue
			}
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// words splits one simple command into words, honouring quotes.
func words(seg string) []string {
	var out []string
	var cur strings.Builder
	in := rune(0)
	has := false
	for _, r := range seg {
		switch {
		case in != 0:
			if r == in {
				in = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			in, has = r, true
		case r == ' ' || r == '\t':
			if cur.Len() > 0 || has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 || has {
		out = append(out, cur.String())
	}
	return out
}

// segments returns the simple commands of a command line as words. Leading
// environment assignments and wrappers (sudo, env, time ...) are skipped, and
// the script given to a nested shell (bash -c "...", cmd /c ...,
// powershell -Command ...) is split as well, so wrapping a command does not
// hide it.
func segments(cmd string) [][]string { return segmentsDepth(cmd, 0) }

func segmentsDepth(cmd string, depth int) [][]string {
	var out [][]string
	for _, s := range splitCommands(cmd) {
		w := words(s)
		for len(w) > 0 {
			x := strings.ToLower(w[0])
			if strings.Contains(w[0], "=") && !strings.HasPrefix(w[0], "-") && !strings.Contains(w[0], "/") {
				w = w[1:]
				continue
			}
			if x == "sudo" || x == "env" || x == "time" || x == "nohup" || x == "command" || x == "exec" || x == "eval" ||
				x == "$" || x == "@" {
				w = w[1:]
				continue
			}
			break
		}
		if len(w) == 0 {
			continue
		}
		if inner, ok := nestedScript(w); ok && depth < 4 {
			out = append(out, segmentsDepth(inner, depth+1)...)
			continue
		}
		out = append(out, w)
	}
	return out
}

// nestedScript returns the script a shell program is asked to run.
func nestedScript(w []string) (string, bool) {
	p := prog(w[0])
	switch p {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash":
		for i := 1; i < len(w)-1; i++ {
			a := w[i]
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c") {
				return w[i+1], true
			}
		}
	case "cmd":
		for i := 1; i < len(w); i++ {
			if a := strings.ToLower(w[i]); a == "/c" || a == "/k" || a == "/s/c" {
				return strings.Join(w[i+1:], " "), i+1 < len(w)
			}
		}
	case "powershell", "pwsh":
		for i := 1; i < len(w); i++ {
			a := strings.ToLower(w[i])
			if a == "-c" || a == "-command" || a == "/c" || a == "-com" {
				return strings.Join(w[i+1:], " "), i+1 < len(w)
			}
		}
	}
	return "", false
}

func prog(w string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(w, `\`, "/")))
	return strings.TrimSuffix(strings.TrimSuffix(b, ".exe"), ".cmd")
}

var netProgs = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "scp": true, "sftp": true,
	"ftp": true, "ssh": true, "telnet": true, "rsync": true, "socat": true, "invoke-webrequest": true, "iwr": true,
	"invoke-restmethod": true, "irm": true, "http": true, "https": true, "xh": true, "aria2c": true}

var urlRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)

// networkCommand reports whether a command sends data to another machine.
func networkCommand(cmd string) bool {
	for _, w := range segments(cmd) {
		p := prog(w[0])
		if netProgs[p] {
			return true
		}
		if p == "git" {
			for i := 1; i < len(w); i++ {
				if w[i] == "-C" || w[i] == "-c" {
					i++
					continue
				}
				if strings.HasPrefix(w[i], "-") {
					continue
				}
				if w[i] == "push" || w[i] == "send-email" {
					return true
				}
				break
			}
		}
		if (p == "npm" || p == "pnpm" || p == "yarn") && len(w) > 1 && w[1] == "publish" {
			return true
		}
		if p == "gh" && len(w) > 1 && (w[1] == "api" || w[1] == "gist" || w[1] == "secret") {
			return true
		}
		if (p == "python" || p == "python3" || p == "node" || p == "ruby" || p == "perl" || p == "pwsh" || p == "powershell") &&
			urlRe.MatchString(strings.Join(w, " ")) {
			return true
		}
	}
	return false
}

func shellDanger(cmd string) bool {
	l := strings.ToLower(cmd)
	for _, x := range []string{"rm ", "rm\t", "del ", "rmdir", "remove-item", "git push", "git reset", "git clean", "mkfs", "dd ", "format ",
		"chmod", "chown", "truncate", "drop ", "kill", "shutdown", "reboot", "curl", "wget", "| sh", "|sh", "| bash", "iex"} {
		if strings.Contains(l, x) {
			return true
		}
	}
	return false
}

// protectedPush reports a git push to a protected branch.
func protectedPush(cmd, cwd string, protected []string) (bool, string) {
	if len(protected) == 0 {
		protected = DefaultProtectedBranches
	}
	for _, w := range segments(cmd) {
		if prog(w[0]) != "git" {
			continue
		}
		i := 1
		for i < len(w) && strings.HasPrefix(w[i], "-") { // git -C dir push
			if w[i] == "-C" || w[i] == "-c" {
				if w[i] == "-C" && i+1 < len(w) {
					cwd = resolve(w[i+1], cwd)
				}
				i++
			}
			i++
		}
		if i >= len(w) || w[i] != "push" {
			continue
		}
		var pos []string
		all := false
		for _, a := range w[i+1:] {
			switch {
			case a == "--all" || a == "--mirror":
				all = true
			case a == "--delete" || a == "-d":
				// deleting a protected branch is a push to it too
			case strings.HasPrefix(a, "-"):
			default:
				pos = append(pos, a)
			}
		}
		if all {
			return true, "every branch"
		}
		var refs []string
		if len(pos) > 1 {
			refs = pos[1:]
		}
		if len(refs) == 0 {
			if b := currentBranch(cwd); b != "" {
				refs = []string{b}
			}
		}
		for _, r := range refs {
			r = strings.TrimPrefix(r, "+")
			if _, dst, ok := strings.Cut(r, ":"); ok {
				r = dst
			}
			if r == "HEAD" || r == "" {
				r = currentBranch(cwd)
			}
			r = strings.TrimPrefix(r, "refs/heads/")
			for _, p := range protected {
				if ok, _ := path.Match(p, r); ok || r == p {
					return true, r
				}
			}
		}
	}
	return false, ""
}

// currentBranch reads .git/HEAD in dir or a parent (no git process).
func currentBranch(dir string) string {
	if dir == "" {
		dir, _ = os.Getwd()
	}
	for i := 0; i < 32 && dir != ""; i++ {
		head := filepath.Join(dir, ".git", "HEAD")
		if b, err := os.ReadFile(head); err == nil {
			s := strings.TrimSpace(string(b))
			if strings.HasPrefix(s, "ref: refs/heads/") {
				return strings.TrimPrefix(s, "ref: refs/heads/")
			}
			return ""
		}
		if fi, err := os.Stat(filepath.Join(dir, ".git")); err == nil && !fi.IsDir() {
			// A worktree: .git is a file "gitdir: <path>".
			b, _ := os.ReadFile(filepath.Join(dir, ".git"))
			if g := strings.TrimSpace(strings.TrimPrefix(string(b), "gitdir:")); g != "" {
				if hb, err := os.ReadFile(filepath.Join(resolve(g, dir), "HEAD")); err == nil {
					return strings.TrimPrefix(strings.TrimSpace(string(hb)), "ref: refs/heads/")
				}
			}
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func resolve(p, cwd string) string {
	if filepath.IsAbs(p) || cwd == "" {
		return filepath.Clean(p)
	}
	return filepath.Join(cwd, p)
}

var kestiroControl = regexp.MustCompile(`(?i)\b(?:kestiro|kst)(?:\.exe)?["']?\s+(?:[^|;&\n]*\s)?(?:guard\s+(?:hooks\s+(?:uninstall|pause|resume|mode|install)|resume|policy\s+sign|approvals\s+(?:approve|deny)|notices\s+(?:[^|;&\n]*\s)?answer|memory\s+(?:[^|;&\n]*\s)?(?:keep|remove)|devices\s+(?:add|remove|reset))|cloud\s+(?:link|unlink|settings\s+(?:[^|;&\n]*\s)?--(?:approvals|history|content|background|hook-wait)|phones\s+(?:trust|remove))|mcp\s+pin|uninstall)\b`)

// kestiroConsole matches starting the local console (kestiro ui), with any
// flags before or after it. The console can approve held calls and lift
// stops, so an agent that starts its own console could answer its own
// approvals. Only global flags (starting with "-") may sit between the
// program and "ui", so "kestiro scan ui" (a folder named ui) is not matched.
var kestiroConsole = regexp.MustCompile(`(?i)\b(?:kestiro|kst)(?:\.exe)?["']?\s+(?:-[^|;&\n]*\s)?ui(?:\s|$|["'|;&])`)

// tamperCommand reports a shell command that switches Guard off, answers
// its approvals, starts the local console (which can answer them), or
// approves MCP tool definitions (mcp pin would accept a tool that changed
// after approval, which Guard otherwise blocks).
func tamperCommand(cmd string) bool {
	return kestiroControl.MatchString(cmd) || kestiroConsole.MatchString(cmd)
}

func touchesKestiro(cmd string, o FactOptions) bool {
	if o.KestiroHome == "" {
		return false
	}
	l := strings.ToLower(strings.ReplaceAll(cmd, `\`, "/"))
	kh := strings.ToLower(filepath.ToSlash(o.KestiroHome))
	writes := false
	for _, w := range segments(cmd) {
		switch prog(w[0]) {
		case "rm", "del", "rmdir", "rd", "mv", "move", "cp", "copy", "remove-item", "set-content", "out-file", "tee", "truncate", "sed", "chmod", "attrib", "sqlite3":
			writes = true
		}
	}
	if strings.Contains(l, ">") {
		writes = true
	}
	if !writes {
		return false
	}
	return strings.Contains(l, kh) || strings.Contains(l, "~/.kestiro") || strings.Contains(l, "$home/.kestiro") ||
		strings.Contains(l, "%userprofile%/.kestiro")
}

func underKestiro(p, cwd string, o FactOptions) bool {
	if p == "" || o.KestiroHome == "" {
		return false
	}
	abs := strings.ToLower(filepath.ToSlash(resolve(expandHome(p, o.Home), cwd)))
	kh := strings.ToLower(filepath.ToSlash(filepath.Clean(o.KestiroHome)))
	return abs == kh || strings.HasPrefix(abs, kh+"/")
}

// agentSettings are the files (relative to a project or the home folder)
// where coding agents keep the settings that control their hooks and
// permissions. An agent that changes one of them could switch Guard off
// (for example Claude Code's "disableAllHooks"), so changes are held.
var agentSettings = []string{
	".claude/settings.json", ".claude/settings.local.json", ".claude.json",
	".cursor/hooks.json", ".cursor/cli.json", ".cursor/cli-config.json",
	".gemini/settings.json",
	".windsurf/hooks.json", ".codeium/windsurf/hooks.json",
	".codex/config.toml",
	".copilot/config.json",
	"opencode.json", "opencode.jsonc", ".config/opencode/opencode.json", ".config/opencode/opencode.jsonc",
	// MCP server lists: an agent that adds a server here gets new tools
	// (and a new program started on this machine) without anyone asking.
	".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
	".codeium/windsurf/mcp_config.json", ".copilot/mcp-config.json", "claude/claude_desktop_config.json",
	"code/user/mcp.json", "code - insiders/user/mcp.json", "vscodium/user/mcp.json",
}

// agentSettingsDirs are folders whose files agents load as hooks or plugins.
var agentSettingsDirs = []string{".github/hooks/", ".opencode/plugin/", ".config/opencode/plugin/"}

// isAgentSettings reports whether an absolute, lower-case, slash path is a
// coding agent's settings, hook or plugin file.
func isAgentSettings(abs string) bool {
	for _, s := range agentSettings {
		if abs == s || strings.HasSuffix(abs, "/"+s) {
			return true
		}
	}
	for _, d := range agentSettingsDirs {
		if strings.Contains(abs, "/"+d) || strings.HasPrefix(abs, d) {
			return true
		}
	}
	return false
}

func isHookFile(p, cwd string, o FactOptions) bool {
	if p == "" {
		return false
	}
	abs := strings.ToLower(filepath.ToSlash(resolve(expandHome(p, o.Home), cwd)))
	if isAgentSettings(abs) {
		return true
	}
	for _, h := range o.HookFiles {
		if abs == strings.ToLower(filepath.ToSlash(filepath.Clean(h))) {
			return true
		}
	}
	return false
}

var fileChangeRe = regexp.MustCompile(`(?i)\b(?:rm|del|mv|cp|sed|tee|set-content|out-file|remove-item|add-content|copy-item|move-item|jq|perl|python3?|node)\b`)

func mentionsHookFile(cmd string, o FactOptions) bool {
	if !strings.ContainsAny(cmd, ">") && !fileChangeRe.MatchString(cmd) {
		return false
	}
	l := strings.ToLower(strings.ReplaceAll(cmd, `\`, "/"))
	for _, w := range words(l) {
		w = strings.Trim(w, `<>"'`)
		if w != "" && isAgentSettings(w) {
			return true
		}
	}
	for _, h := range o.HookFiles {
		hs := strings.ToLower(filepath.ToSlash(h))
		if strings.Contains(l, hs) {
			return true
		}
		if o.Home != "" {
			rel := strings.TrimPrefix(hs, strings.ToLower(filepath.ToSlash(o.Home)))
			if rel != hs && strings.Contains(l, "~"+rel) {
				return true
			}
		}
	}
	return false
}

func expandHome(p, home string) string {
	if home == "" {
		return p
	}
	for _, h := range []string{"~", "$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE"} {
		if p == h {
			return home
		}
		if strings.HasPrefix(p, h+"/") || strings.HasPrefix(p, h+`\`) {
			return filepath.Join(home, p[len(h)+1:])
		}
	}
	return p
}

// ---- mass delete ----

// deleteCount estimates how many files a command deletes. It counts real
// files under the targets, up to threshold+1, within a time budget; when the
// budget runs out it returns threshold+1 (enough to hold the command). Every
// count above the threshold is reported as threshold+1, so retrying the same
// command gives the same facts and an approval given for it still matches.
func deleteCount(cmd, cwd, home string, threshold int, budget time.Duration) int {
	if threshold <= 0 {
		threshold = DefaultDeleteThreshold
	}
	if budget <= 0 {
		budget = 10 * time.Millisecond
	}
	deadline := time.Now().Add(budget)
	total := 0
	for _, w := range segments(cmd) {
		targets, recursive := deleteTargets(w)
		if targets == nil {
			continue
		}
		if len(targets) == 0 { // find ... -delete in the current folder, git clean
			targets = []string{"."}
			recursive = true
		}
		for _, t := range targets {
			t = expandHome(t, home)
			p := resolve(t, cwd)
			matches := []string{p}
			if strings.ContainsAny(filepath.Base(p), "*?[") {
				matches, _ = filepath.Glob(p)
			}
			for _, m := range matches {
				n, ok := countFiles(m, recursive, threshold+1-total, deadline)
				total += n
				if !ok {
					return threshold + 1
				}
				if total > threshold {
					return total
				}
			}
		}
	}
	return total
}

// deleteTargets returns the paths a delete command removes, or nil when
// the command does not delete.
func deleteTargets(w []string) ([]string, bool) {
	p := prog(w[0])
	args := w[1:]
	recursive := false
	var out []string
	// cmd.exe options look like /s; for rm, "/a" is a path.
	winStyle := p == "del" || p == "erase" || p == "rmdir" || p == "rd"
	flags := func(rec ...string) {
		for _, a := range args {
			if strings.HasPrefix(a, "-") || (winStyle && strings.HasPrefix(a, "/") && len(a) == 2) {
				la := strings.ToLower(a)
				for _, r := range rec {
					if la == r || (len(r) == 2 && r[0] == '-' && !strings.HasPrefix(la, "--") && strings.Contains(la, r[1:])) {
						recursive = true
					}
				}
				continue
			}
			out = append(out, a)
		}
	}
	switch p {
	case "rm", "unlink", "shred":
		flags("-r", "-R", "--recursive")
	case "rmdir", "rd":
		flags("/s", "-r", "--recursive")
		recursive = recursive || p == "rd"
	case "del", "erase":
		flags("/s")
	case "remove-item", "ri":
		for i := 0; i < len(args); i++ {
			la := strings.ToLower(args[i])
			switch {
			case la == "-recurse" || la == "-r":
				recursive = true
			case la == "-path" || la == "-literalpath":
				if i+1 < len(args) {
					out = append(out, args[i+1])
					i++
				}
			case strings.HasPrefix(la, "-"):
			default:
				out = append(out, args[i])
			}
		}
	case "git":
		if len(args) > 0 && args[0] == "rm" {
			args = args[1:]
			flags("-r")
		} else if len(args) > 0 && args[0] == "clean" {
			return []string{}, true
		} else {
			return nil, false
		}
	case "find":
		del := false
		for _, a := range args {
			if a == "-delete" || a == "rm" {
				del = true
			}
		}
		if !del {
			return nil, false
		}
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			return []string{args[0]}, true
		}
		return []string{}, true
	case "xargs":
		for _, a := range args {
			if prog(a) == "rm" {
				return []string{}, true // unknown list: count the folder
			}
		}
		return nil, false
	default:
		return nil, false
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, recursive
}

// countFiles counts files at p (one for a file, everything below a folder
// when recursive). ok is false when the time budget ran out.
func countFiles(p string, recursive bool, limit int, deadline time.Time) (int, bool) {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0, true
	}
	if !fi.IsDir() {
		return 1, true
	}
	if !recursive {
		return 0, true
	}
	n := 0
	ok := true
	_ = filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if time.Now().After(deadline) {
			ok = false
			return filepath.SkipAll
		}
		if !d.IsDir() {
			n++
			if n >= limit {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return n, ok
}
