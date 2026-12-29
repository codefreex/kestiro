// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
)

// HookMarker is part of every hook command Kestiro installs.
const HookMarker = "guard hook --agent"

// kstProgram matches the short program name kst (kst, kst.exe, .../kst).
var kstProgram = regexp.MustCompile(`(?:^|[\\/"'\s])kst(?:\.exe)?["']?\s+guard hook --agent`)

// IsKestiroHook reports whether a hook command was installed by Kestiro. The
// program may be called kestiro or, when installed under its short name,
// kst.
func IsKestiroHook(cmd string) bool {
	l := strings.ToLower(cmd)
	if !strings.Contains(l, HookMarker) {
		return false
	}
	return strings.Contains(l, "kestiro") || kstProgram.MatchString(l)
}

func parseConfig(inv *Inventory, f *ConfigFile, project string) {
	switch f.Format {
	case "text":
		return
	case "js":
		inv.Hooks = append(inv.Hooks, HookCommand{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: 1,
			Event: "plugin", Command: filepath.Base(f.Path), Kestiro: IsOpenCodePlugin(f.Raw, inv.exe)})
		return
	case "toml":
		parseCodex(inv, f)
		return
	}
	clean := StripJSONC(f.Raw)
	if len(strings.TrimSpace(string(clean))) == 0 {
		return // an empty file is fine
	}
	var doc map[string]any
	if err := json.Unmarshal(clean, &doc); err != nil {
		f.Problem = "is not valid JSON (" + jsonErr(err) + ")"
		return
	}
	raw := clean
	switch f.Agent {
	case ClaudeCode:
		addServers(inv, f, raw, doc, "mcpServers", "")
		if f.Kind == KindMCP && filepath.Base(f.Path) == ".claude.json" {
			if projs, ok := doc["projects"].(map[string]any); ok {
				names := sortedAnyKeys(projs)
				for _, p := range names {
					pm, _ := projs[p].(map[string]any)
					if pm == nil {
						continue
					}
					addServers(inv, f, raw, pm, "mcpServers", p)
					if allowed, ok := pm["allowedTools"].([]any); ok {
						for _, a := range allowed {
							if s, _ := a.(string); broadShellRule(s, "Bash") {
								inv.Permissions = append(inv.Permissions, perm(f, raw, "projects."+p+".allowedTools", s, "shell",
									"Claude Code runs any shell command in "+p+" without asking."))
							}
						}
					}
				}
			}
		}
		claudeSettings(inv, f, raw, doc)
	case ClaudeDesktop:
		addServers(inv, f, raw, doc, "mcpServers", "")
	case Cursor:
		addServers(inv, f, raw, doc, "mcpServers", "")
		if f.Kind == KindHooks {
			flatHooks(inv, f, raw, doc)
		}
		if f.Kind == KindSettings {
			if p, ok := doc["permissions"].(map[string]any); ok {
				for _, a := range anyStrings(p["allow"]) {
					if broadShellRule(a, "Shell") {
						inv.Permissions = append(inv.Permissions, perm(f, raw, "permissions.allow", a, "shell",
							"Cursor's agent runs any shell command without asking."))
					}
				}
			}
		}
	case OpenCode:
		if m, ok := doc["mcp"].(map[string]any); ok {
			addServerMap(inv, f, raw, m, keyOffset(raw, "mcp"), "")
		}
		openCodePermissions(inv, f, raw, doc)
	case CopilotCLI:
		addServers(inv, f, raw, doc, "mcpServers", "")
		if f.Kind == KindHooks {
			flatHooks(inv, f, raw, doc)
		}
		if f.Kind == KindSettings {
			for _, t := range anyStrings(doc["trusted_folders"]) {
				if broadFolder(t, inv.Home) {
					inv.Permissions = append(inv.Permissions, perm(f, raw, "trusted_folders", t, "trust",
						"Copilot CLI trusts "+t+", so it can read and change everything inside without asking."))
				}
			}
			if b, _ := doc["allow_all_tools"].(bool); b {
				inv.Permissions = append(inv.Permissions, perm(f, raw, "allow_all_tools", "true", "all",
					"Copilot CLI runs every tool, including shell commands, without asking."))
			}
		}
	case GeminiCLI:
		addServers(inv, f, raw, doc, "mcpServers", "")
		geminiSettings(inv, f, raw, doc)
	case VSCode:
		if f.Kind == KindMCP {
			addServers(inv, f, raw, doc, "servers", "")
		} else {
			if m, ok := doc["mcp"].(map[string]any); ok {
				if s, ok := m["servers"].(map[string]any); ok {
					addServerMap(inv, f, raw, s, keyOffset(raw, "mcp"), "")
				}
			}
			vscodeSettings(inv, f, raw, doc)
		}
	case Windsurf:
		addServers(inv, f, raw, doc, "mcpServers", "")
		if f.Kind == KindHooks {
			flatHooks(inv, f, raw, doc)
		}
	}
}

func jsonErr(err error) string {
	if se, ok := err.(*json.SyntaxError); ok {
		return fmt.Sprintf("problem near byte %d: %s", se.Offset, se.Error())
	}
	return err.Error()
}

func perm(f *ConfigFile, raw []byte, setting, value, level, effect string) Permission {
	last := setting
	if i := strings.LastIndex(setting, "."); i >= 0 {
		last = setting[i+1:]
	}
	return Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: keyLine(raw, last, 0),
		Setting: setting, Value: value, Level: level, Effect: effect}
}

func addServers(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any, key, project string) {
	m, ok := doc[key].(map[string]any)
	if !ok {
		return
	}
	from := keyOffset(raw, key)
	if project != "" {
		if p := keyOffset(raw, project); p >= 0 {
			from = p
		}
	}
	addServerMap(inv, f, raw, m, from, project)
}

func addServerMap(inv *Inventory, f *ConfigFile, raw []byte, m map[string]any, from int, project string) {
	for _, name := range sortedAnyKeys(m) {
		e, ok := m[name].(map[string]any)
		if !ok {
			continue
		}
		s := serverFrom(name, e)
		s.Agent, s.ConfigPath, s.Scope, s.Project = f.Agent, f.Path, f.Scope, project
		if s.Project != "" {
			s.Scope = ScopeProject
		}
		s.Line = keyLine(raw, name, from)
		inv.Servers = append(inv.Servers, s)
	}
}

// serverFrom reads one server entry in any of the JSON dialects.
func serverFrom(name string, e map[string]any) Server {
	s := Server{Name: name}
	typ, _ := e["type"].(string)
	switch c := e["command"].(type) {
	case string:
		s.Command = c
	case []any:
		for i, part := range c {
			if i == 0 {
				s.Command = fmt.Sprint(part)
			} else {
				s.Args = append(s.Args, fmt.Sprint(part))
			}
		}
	}
	s.Args = append(s.Args, anyStrings(e["args"])...)
	for _, k := range []string{"url", "serverUrl", "httpUrl", "endpoint", "uri"} {
		if u, ok := e[k].(string); ok && u != "" {
			s.URL = u
			break
		}
	}
	s.Env = stringMap(e["env"])
	if s.Env == nil {
		s.Env = stringMap(e["environment"])
	}
	s.Headers = stringMap(e["headers"])
	if s.Headers == nil {
		s.Headers = stringMap(e["http_headers"])
	}
	if ri, ok := e["requestInit"].(map[string]any); ok && s.Headers == nil {
		s.Headers = stringMap(ri["headers"])
	}
	for _, k := range []string{"oauth", "auth", "authProviderType", "authorization", "oauth_resource"} {
		if v, ok := e[k]; ok && v != nil && v != false {
			s.OAuth = true
		}
	}
	if v, ok := e["bearer_token_env_var"].(string); ok {
		s.AuthEnv = v
	}
	s.CWD, _ = e["cwd"].(string)
	s.AutoApprove = append(anyStrings(e["autoApprove"]), anyStrings(e["alwaysAllow"])...)
	s.Trusted, _ = e["trust"].(bool)
	disabled, _ := e["disabled"].(bool)
	enabled, hasEnabled := e["enabled"].(bool)
	s.Disabled = disabled || (hasEnabled && !enabled)
	switch {
	case s.URL != "" || typ == "http" || typ == "sse" || typ == "streamable-http" || typ == "remote":
		s.Transport = "http"
	default:
		s.Transport = "stdio"
	}
	return s
}

func claudeSettings(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	if p, ok := doc["permissions"].(map[string]any); ok {
		if m, _ := p["defaultMode"].(string); m == "bypassPermissions" {
			inv.Permissions = append(inv.Permissions, perm(f, raw, "permissions.defaultMode", m, "all",
				"Claude Code runs every tool, including shell commands and file changes, without asking."))
		}
		for _, a := range anyStrings(p["allow"]) {
			if broadShellRule(a, "Bash") {
				inv.Permissions = append(inv.Permissions, perm(f, raw, "permissions.allow", a, "shell",
					"Claude Code runs any shell command without asking."))
			}
		}
	}
	if b, _ := doc["enableAllProjectMcpServers"].(bool); b {
		inv.Permissions = append(inv.Permissions, perm(f, raw, "enableAllProjectMcpServers", "true", "tools",
			"Claude Code starts every MCP server a project's .mcp.json lists, without asking first."))
	}
	nestedHooks(inv, f, raw, doc)
}

// nestedHooks reads the Claude Code and Gemini CLI form:
// hooks.<Event>[].hooks[].command.
func nestedHooks(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		return
	}
	for _, ev := range sortedAnyKeys(hooks) {
		groups, _ := hooks[ev].([]any)
		for _, g := range groups {
			gm, _ := g.(map[string]any)
			list, _ := gm["hooks"].([]any)
			for _, h := range list {
				hm, _ := h.(map[string]any)
				if cmd, _ := hm["command"].(string); cmd != "" {
					inv.Hooks = append(inv.Hooks, HookCommand{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope,
						Line: valueLine(raw, cmd), Event: ev, Command: cmd, Kestiro: IsExactKestiroHook(cmd, inv.exe, f.Agent)})
				}
			}
		}
	}
}

// flatHooks reads the Cursor, Windsurf and Copilot form:
// hooks.<event>[].command (or bash and powershell: each system runs its own,
// so both are read).
func flatHooks(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		return
	}
	for _, ev := range sortedAnyKeys(hooks) {
		list, _ := hooks[ev].([]any)
		for _, h := range list {
			hm, _ := h.(map[string]any)
			for _, k := range []string{"command", "bash", "powershell"} {
				if cmd, _ := hm[k].(string); cmd != "" {
					inv.Hooks = append(inv.Hooks, HookCommand{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope,
						Line: valueLine(raw, cmd), Event: ev, Command: cmd, Kestiro: IsExactKestiroHook(cmd, inv.exe, f.Agent)})
				}
			}
		}
	}
}

func openCodePermissions(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	p, ok := doc["permission"].(map[string]any)
	if !ok {
		return
	}
	allows := func(v any) bool {
		switch t := v.(type) {
		case string:
			return t == "allow"
		case map[string]any:
			s, _ := t["*"].(string)
			return s == "allow"
		}
		return false
	}
	if allows(p["bash"]) {
		inv.Permissions = append(inv.Permissions, perm(f, raw, "permission.bash", "allow", "shell",
			"opencode runs any shell command without asking."))
	}
}

func geminiSettings(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	yolo := func(v any) bool { s, _ := v.(string); return strings.EqualFold(s, "yolo") }
	for _, k := range []string{"approvalMode", "defaultApprovalMode"} {
		if yolo(doc[k]) {
			inv.Permissions = append(inv.Permissions, perm(f, raw, k, "yolo", "all",
				"Gemini CLI runs every tool, including shell commands, without asking."))
		}
	}
	for _, sec := range []string{"general", "tools", "security"} {
		m, _ := doc[sec].(map[string]any)
		for _, k := range []string{"approvalMode", "defaultApprovalMode"} {
			if yolo(m[k]) {
				inv.Permissions = append(inv.Permissions, perm(f, raw, sec+"."+k, "yolo", "all",
					"Gemini CLI runs every tool, including shell commands, without asking."))
			}
		}
		if b, _ := m["autoAccept"].(bool); b {
			inv.Permissions = append(inv.Permissions, perm(f, raw, sec+".autoAccept", "true", "tools",
				"Gemini CLI runs tools it considers safe without asking."))
		}
	}
	if b, _ := doc["autoAccept"].(bool); b {
		inv.Permissions = append(inv.Permissions, perm(f, raw, "autoAccept", "true", "tools",
			"Gemini CLI runs tools it considers safe without asking."))
	}
	nestedHooks(inv, f, raw, doc)
}

func vscodeSettings(inv *Inventory, f *ConfigFile, raw []byte, doc map[string]any) {
	for _, k := range []string{"chat.tools.autoApprove", "chat.tools.global.autoApprove"} {
		if b, _ := doc[k].(bool); b {
			inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope,
				Line: keyLine(raw, k, 0), Setting: k, Value: "true", Level: "all",
				Effect: "VS Code agent mode runs every tool, including terminal commands, without asking."})
		}
	}
	if m, ok := doc["chat.tools.terminal.autoApprove"].(map[string]any); ok {
		for _, k := range sortedAnyKeys(m) {
			if b, _ := m[k].(bool); b && (k == "/.*/" || k == "/.+/" || k == "*" || k == "/^.*$/") {
				inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope,
					Line: keyLine(raw, k, 0), Setting: "chat.tools.terminal.autoApprove", Value: k, Level: "shell",
					Effect: "VS Code agent mode runs any terminal command without asking."})
			}
		}
	}
}

func parseCodex(inv *Inventory, f *ConfigFile) {
	doc, err := parseTOML(f.Raw)
	if err != nil {
		f.Problem = "is not valid TOML (" + err.Error() + ")"
		return
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	check := func(m map[string]any, prefix string) {
		ap, sm := str(m, "approval_policy"), str(m, "sandbox_mode")
		apLine, smLine := doc.lines[prefix+"approval_policy"], doc.lines[prefix+"sandbox_mode"]
		switch {
		case ap == "never" && sm == "danger-full-access":
			inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: apLine,
				Setting: prefix + "approval_policy + " + prefix + "sandbox_mode", Value: "never + danger-full-access", Level: "all",
				Effect: "Codex runs every command without asking and without isolation."})
		case sm == "danger-full-access":
			inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: smLine,
				Setting: prefix + "sandbox_mode", Value: sm, Level: "trust",
				Effect: "Codex runs commands without isolation, with full access to this machine."})
		case ap == "never":
			inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: apLine,
				Setting: prefix + "approval_policy", Value: ap, Level: "shell",
				Effect: "Codex runs every command without asking (kept inside its isolated area)."})
		}
	}
	check(doc.root, "")
	if profiles, ok := doc.root["profiles"].(map[string]any); ok {
		for _, n := range sortedAnyKeys(profiles) {
			if m, ok := profiles[n].(map[string]any); ok {
				check(m, "profiles."+n+".")
			}
		}
	}
	if projs, ok := doc.root["projects"].(map[string]any); ok {
		for _, p := range sortedAnyKeys(projs) {
			m, _ := projs[p].(map[string]any)
			if str(m, "trust_level") == "trusted" && broadFolder(p, inv.Home) {
				inv.Permissions = append(inv.Permissions, Permission{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope,
					Line: doc.lines["projects."+p+".trust_level"], Setting: "projects." + p + ".trust_level", Value: "trusted", Level: "trust",
					Effect: "Codex trusts " + p + ", which covers far more than one project."})
			}
		}
	}
	if n := anyStrings(doc.root["notify"]); len(n) > 0 {
		cmd := strings.Join(n, " ")
		inv.Hooks = append(inv.Hooks, HookCommand{Agent: f.Agent, ConfigPath: f.Path, Scope: f.Scope, Line: doc.lines["notify"],
			Event: "notify", Command: cmd, Kestiro: IsExactKestiroHook(cmd, inv.exe, f.Agent)})
	}
	servers, _ := doc.root["mcp_servers"].(map[string]any)
	for _, name := range sortedAnyKeys(servers) {
		e, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		s := serverFrom(name, e)
		if hm := stringMap(e["env_http_headers"]); len(hm) > 0 {
			s.OAuth = true // headers filled from environment variables
		}
		s.Agent, s.ConfigPath, s.Scope = f.Agent, f.Path, f.Scope
		s.Line = doc.lines["mcp_servers."+name]
		if s.Line == 0 {
			s.Line = doc.lines["mcp_servers."+name+".command"]
		}
		inv.Servers = append(inv.Servers, s)
	}
}

// broadShellRule reports whether an allow-list entry lets every shell
// command run, e.g. "Bash", "Bash(*)", "Bash(*:*)", "Shell(*)".
func broadShellRule(s, tool string) bool {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, tool) {
		return true
	}
	if !strings.HasPrefix(strings.ToLower(s), strings.ToLower(tool)+"(") || !strings.HasSuffix(s, ")") {
		return false
	}
	inner := strings.TrimSpace(s[len(tool)+1 : len(s)-1])
	switch inner {
	case "", "*", "*:*", "**", ":*":
		return true
	}
	return false
}

// broadFolder reports whether a trusted folder covers the home folder or
// the whole disk.
func broadFolder(p, home string) bool {
	c := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/")
	h := strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")
	switch strings.ToLower(c) {
	case "", "~", "$home", "%userprofile%":
		return true
	}
	if len(c) == 2 && c[1] == ':' { // C:
		return true
	}
	if h != "" && strings.EqualFold(c, h) {
		return true
	}
	return c == "/Users" || c == "/home"
}

func valueLine(raw []byte, v string) int {
	b, _ := json.Marshal(v)
	needle := string(b)
	if i := strings.Index(string(raw), needle); i >= 0 {
		return lineOf(raw, i)
	}
	return 0
}

func anyStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, x := range m {
		switch t := x.(type) {
		case string:
			out[k] = t
		case nil:
			out[k] = ""
		default:
			out[k] = fmt.Sprint(t)
		}
	}
	return out
}

func sortedAnyKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// secretFlagRe matches option names that are followed by a secret value.
var secretFlagRe = regexp.MustCompile(`(?i)^--?[a-z0-9_.-]*(?:token|key|secret|password|passwd|pwd|auth|credential|bearer|cookie)[a-z0-9_.-]*$`)

// secretFlag wraps secretFlagRe and leaves out names that only contain
// "auth" as part of another word (--author, --oauth-client-id is kept).
var secretFlag = flagMatcher{}

type flagMatcher struct{}

func (flagMatcher) MatchString(s string) bool {
	if !secretFlagRe.MatchString(s) {
		return false
	}
	l := strings.ToLower(s)
	if strings.Contains(l, "author") && !strings.Contains(l, "authorization") {
		rest := strings.ReplaceAll(l, "author", "")
		return secretFlagRe.MatchString(rest)
	}
	return true
}

// MaskArgs hides secret values in command arguments: values after options
// such as --api-key, --token=..., and known key formats anywhere.
func MaskArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if k, _, ok := strings.Cut(a, "="); ok && secretFlag.MatchString(k) {
			out[i] = k + "=[REDACTED]"
			continue
		}
		if i > 0 && secretFlag.MatchString(args[i-1]) && !strings.HasPrefix(a, "-") {
			out[i] = "[REDACTED]"
			continue
		}
		out[i] = redact.String(a)
	}
	return out
}

// SecretArgs reports which arguments carry a secret value inline: a known key
// format, or a literal value after a secret-named option (values that only
// name an environment variable, such as $TOKEN or ${TOKEN}, do not count).
func SecretArgs(args []string) []int {
	var out []int
	for i, a := range args {
		if redact.Contains(a) && !onlyEmailOrIP(a) {
			out = append(out, i)
			continue
		}
		if k, v, ok := strings.Cut(a, "="); ok && secretFlag.MatchString(k) && literalSecret(v) {
			out = append(out, i)
			continue
		}
		if i > 0 && secretFlag.MatchString(args[i-1]) && !strings.HasPrefix(a, "-") && literalSecret(a) {
			out = append(out, i)
		}
	}
	return out
}

func onlyEmailOrIP(s string) bool {
	for _, m := range redact.Find(s, redact.Options{}) {
		if m.Kind != redact.KindEmail && m.Kind != redact.KindIPv4 {
			return false
		}
	}
	return true
}

var envRef = regexp.MustCompile(`^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|\$\{(?:env|input):[^}]+\})$`)

// literalSecret reports whether v looks like a real secret value rather than
// a reference to one (an environment variable or an input prompt).
func literalSecret(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 8 || envRef.MatchString(v) {
		return false
	}
	switch strings.ToLower(v) {
	case "changeme", "your-api-key", "your_api_key", "<your-token>", "placeholder", "xxxxxxxx":
		return false
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return false
	}
	return true
}

// LiteralSecret is exported for the audit: it reports whether an
// environment or header value is a literal secret rather than a reference.
func LiteralSecret(v string) bool { return literalSecret(v) }

// MaskURL hides a password, every query value and key-like path parts.
func MaskURL(u string) string {
	if u == "" {
		return u
	}
	p, err := url.Parse(u)
	if err != nil {
		return redact.String(u)
	}
	if p.User != nil {
		p.User = url.User("REDACTED")
	}
	if p.RawQuery != "" {
		q := p.Query()
		for k := range q {
			q.Set(k, "REDACTED")
		}
		p.RawQuery = q.Encode()
	}
	p.Fragment = ""
	if m := redact.String(p.Path); m != p.Path {
		p.Path, p.RawPath = m, ""
	}
	return p.String()
}
