// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/agents"
)

// Decision is the hook's answer to the agent.
type Decision string

const (
	Allow Decision = "allow"
	Deny  Decision = "deny"
	// Ask hands the decision to the person at the keyboard, in the agent's
	// own approval prompt (agents that support it).
	Ask Decision = "ask"
)

// Verdict is what the hook tells the agent.
type Verdict struct {
	Decision Decision `json:"decision"`
	// Reason is shown to the person and the agent.
	Reason string `json:"reason,omitempty"`
	// Approved is set when a person approved exactly this action.
	Approved bool `json:"approved,omitempty"`
}

// Response is the hook process output in the agent's format.
type Response struct {
	Stdout []byte
	Stderr string
	Exit   int
}

// Support says where an agent's hook can be installed.
type Support string

const (
	SupportUser    Support = "user"    // user settings (and project settings)
	SupportProject Support = "project" // only inside a project
	SupportNone    Support = "none"
)

// Adapter knows one agent's hook format.
type Adapter struct {
	ID      string
	Support Support
	// Why explains SupportNone.
	Why string
	// OwnFile: Kestiro writes a whole file of its own (removed on
	// uninstall) instead of editing the agent's settings.
	OwnFile bool
	path    func(o agents.Options, project string, projectScope bool) string
	edit    func(doc *object, cmd string) bool
	remove  func(doc *object) bool
	present func(doc *object) bool
	content func(exe string) []byte
	parse   func(in []byte) (Action, error)
	respond func(v Verdict, a Action) Response
	canAsk  func(a Action) bool
	// after reads the agent's report that an action finished (see After).
	after func(m map[string]any, in []byte) (After, bool, error)
}

// An agent goes ahead when its hook takes longer than the agent waits, so a
// waiting hook always answers before. Hooks installed now give Kestiro
// hookTimeout seconds and say so in the command (--time), long enough to
// answer on a phone. A command without it was installed earlier, with
// oldHookTimeout.
const (
	hookTimeout    = 150
	oldHookTimeout = 30
)

type editFuncs struct {
	edit            func(*object, string) bool
	remove, present func(*object) bool
}

func funcs(edit func(*object, string) bool, remove, present func(*object) bool) editFuncs {
	return editFuncs{edit, remove, present}
}

// withResults joins the hook that decides with the hooks that report
// results. Only the first one protects, so only it counts as installed.
func withResults(decide editFuncs, results ...editFuncs) (func(*object, string) bool, func(*object) bool, func(*object) bool) {
	edit := func(doc *object, cmd string) bool {
		changed := decide.edit(doc, cmd)
		for _, r := range results {
			changed = r.edit(doc, cmd) || changed
		}
		return changed
	}
	remove := func(doc *object) bool {
		changed := decide.remove(doc)
		for _, r := range results {
			changed = r.remove(doc) || changed
		}
		return changed
	}
	return edit, remove, decide.present
}

// Path is where the hook goes for this agent.
func (ad *Adapter) Path(o agents.Options, project string, projectScope bool) string {
	if ad.path == nil {
		return ""
	}
	return ad.path(o, project, projectScope)
}

// Parse reads the agent's hook input.
func (ad *Adapter) Parse(in []byte) (Action, error) {
	a, err := ad.parse(in)
	if err != nil {
		return Action{}, err
	}
	a.Agent = ad.ID
	if len(a.Input) == 0 {
		a.Input = json.RawMessage("{}")
	}
	return a, nil
}

// Respond formats a verdict.
func (ad *Adapter) Respond(v Verdict, a Action) Response {
	if v.Decision == Ask && (ad.canAsk == nil || !ad.canAsk(a)) {
		v.Decision = Deny
	}
	return ad.respond(v, a)
}

// CanAsk reports whether the agent can ask the person itself.
func (ad *Adapter) CanAsk(a Action) bool { return ad.canAsk != nil && ad.canAsk(a) }

// HookCommand is the command line agents run, with forward slashes so it
// works in cmd, PowerShell and POSIX shells.
func HookCommand(exe, agent string) string {
	cmd := fmt.Sprintf("%q guard hook --agent %s", slashed(exe), agent)
	switch agent {
	case agents.ClaudeCode, agents.GeminiCLI, agents.CopilotCLI, agents.Cursor:
		cmd += fmt.Sprintf(" --time %d", hookTimeout) // the time limit written next to it
	}
	return cmd
}

// Adapters returns every agent adapter, keyed by agent ID.
func Adapters() map[string]*Adapter {
	return map[string]*Adapter{
		agents.ClaudeCode: claudeAdapter(),
		agents.Cursor:     cursorAdapter(),
		agents.GeminiCLI:  geminiAdapter(),
		agents.Windsurf:   windsurfAdapter(),
		agents.CopilotCLI: copilotAdapter(),
		agents.OpenCode:   opencodeAdapter(),
		agents.Codex: {ID: agents.Codex, Support: SupportNone,
			Why: "Codex has no hook that runs before each action, so Kestiro cannot check its actions one by one. Kestiro still audits its config (kestiro mcp audit); guard its MCP servers with the Guard gateway."},
		agents.VSCode: {ID: agents.VSCode, Support: SupportNone,
			Why: "VS Code agent mode has no pre-tool hook Kestiro can install. Kestiro audits its MCP config; guard its MCP servers with the Guard gateway."},
		agents.ClaudeDesktop: {ID: agents.ClaudeDesktop, Support: SupportNone,
			Why: "Claude Desktop has no hooks. Kestiro audits its MCP config; guard its MCP servers with the Guard gateway."},
	}
}

// ---- shared JSON edits ----

// raiseLimit makes sure that an installed hook gets at least the time its
// command says it has. A person's longer limit stays.
func raiseLimit(hook *object, limit any) bool {
	want, ok := limitNumber(limit)
	if !ok {
		return false
	}
	if have, ok := limitNumber(hook.vals["timeout"]); ok && have >= want {
		return false
	}
	hook.set("timeout", fromPlain(limit))
	return true
}

func limitNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// nestedEdit installs {matcher, hooks: [{type: command, command}]} under
// hooks.<event> (Claude Code, Gemini CLI).
func nestedEdit(event string, group func(cmd string) map[string]any) (func(*object, string) bool, func(*object) bool, func(*object) bool) {
	find := func(doc *object) (*object, bool) {
		hooks := doc.obj("hooks")
		if hooks == nil {
			return nil, false
		}
		groups, _ := hooks.vals[event].([]any)
		for _, g := range groups {
			gm, _ := g.(*object)
			if gm == nil {
				continue
			}
			list, _ := gm.vals["hooks"].([]any)
			for _, h := range list {
				hm, _ := h.(*object)
				if hm == nil {
					continue
				}
				if c, _ := hm.vals["command"].(string); agents.IsKestiroHook(c) {
					return hm, true
				}
			}
		}
		return nil, false
	}
	edit := func(doc *object, cmd string) bool {
		if hm, ok := find(doc); ok {
			var limit any
			if own, _ := group(cmd)["hooks"].([]any); len(own) > 0 {
				limit = own[0].(map[string]any)["timeout"]
			}
			changed := raiseLimit(hm, limit)
			if c, _ := hm.vals["command"].(string); c != cmd {
				hm.set("command", cmd)
				changed = true
			}
			return changed
		}
		hooks := doc.obj("hooks")
		if hooks == nil {
			hooks = newObject()
			doc.set("hooks", hooks)
		}
		groups, _ := hooks.vals[event].([]any)
		// Kestiro goes first so it answers before other hooks run.
		hooks.set(event, append([]any{fromPlain(group(cmd), "matcher", "hooks", "name", "type", "command", "timeout")}, groups...))
		return true
	}
	remove := func(doc *object) bool {
		hooks := doc.obj("hooks")
		if hooks == nil {
			return false
		}
		groups, _ := hooks.vals[event].([]any)
		changed := false
		var keep []any
		for _, g := range groups {
			gm, _ := g.(*object)
			if gm == nil {
				keep = append(keep, g)
				continue
			}
			list, _ := gm.vals["hooks"].([]any)
			var rest []any
			for _, h := range list {
				// Entries that are not objects are kept as they are (reading
				// a field of a nil object would crash the uninstall).
				if hm, _ := h.(*object); hm != nil {
					if c, _ := hm.vals["command"].(string); agents.IsKestiroHook(c) {
						changed = true
						continue
					}
				}
				rest = append(rest, h)
			}
			if len(rest) == 0 && len(list) > 0 {
				continue
			}
			if len(rest) != len(list) {
				gm.set("hooks", rest)
			}
			keep = append(keep, gm)
		}
		if !changed {
			return false
		}
		if len(keep) == 0 {
			hooks.del(event)
		} else {
			hooks.set(event, keep)
		}
		if len(hooks.keys) == 0 {
			doc.del("hooks")
		}
		return true
	}
	present := func(doc *object) bool { _, ok := find(doc); return ok }
	return edit, remove, present
}

// flatEdit installs {command} under hooks.<event> for each event (Cursor,
// Windsurf).
func flatEdit(events []string, entry func(cmd string) map[string]any, top map[string]any) (func(*object, string) bool, func(*object) bool, func(*object) bool) {
	edit := func(doc *object, cmd string) bool {
		changed := false
		for k, v := range top {
			if _, ok := doc.get(k); !ok {
				doc.set(k, fromPlain(v))
				changed = true
			}
		}
		hooks := doc.obj("hooks")
		if hooks == nil {
			hooks = newObject()
			doc.set("hooks", hooks)
		}
		for _, ev := range events {
			list, _ := hooks.vals[ev].([]any)
			found := false
			for _, e := range list {
				em, _ := e.(*object)
				if em == nil {
					continue
				}
				if c, _ := em.vals["command"].(string); agents.IsKestiroHook(c) {
					found = true
					if c != cmd {
						em.set("command", cmd)
						changed = true
					}
					if raiseLimit(em, entry(cmd)["timeout"]) {
						changed = true
					}
				}
			}
			if !found {
				hooks.set(ev, append([]any{fromPlain(entry(cmd), "command", "timeout")}, list...))
				changed = true
			}
		}
		return changed
	}
	remove := func(doc *object) bool {
		hooks := doc.obj("hooks")
		if hooks == nil {
			return false
		}
		changed := false
		for _, ev := range append([]string(nil), hooks.keys...) {
			list, _ := hooks.vals[ev].([]any)
			var keep []any
			for _, e := range list {
				if em, _ := e.(*object); em != nil {
					if c, _ := em.vals["command"].(string); agents.IsKestiroHook(c) {
						changed = true
						continue
					}
				}
				keep = append(keep, e)
			}
			if len(keep) != len(list) {
				if len(keep) == 0 {
					hooks.del(ev)
				} else {
					hooks.set(ev, keep)
				}
			}
		}
		if changed && len(hooks.keys) == 0 {
			doc.del("hooks")
		}
		return changed
	}
	present := func(doc *object) bool {
		hooks := doc.obj("hooks")
		if hooks == nil {
			return false
		}
		for _, ev := range events {
			list, _ := hooks.vals[ev].([]any)
			for _, e := range list {
				em, _ := e.(*object)
				if em == nil {
					continue
				}
				if c, _ := em.vals["command"].(string); agents.IsKestiroHook(c) {
					return true
				}
			}
		}
		return false
	}
	return edit, remove, present
}

// ---- input helpers ----

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func obj(m map[string]any, k string) map[string]any {
	switch t := m[k].(type) {
	case map[string]any:
		return t
	case string: // some agents send the input as a JSON string
		var out map[string]any
		if json.Unmarshal([]byte(t), &out) == nil {
			return out
		}
	}
	return nil
}

func rawOf(v map[string]any) json.RawMessage {
	if v == nil {
		return json.RawMessage("{}")
	}
	b, _ := json.Marshal(v)
	return b
}

var firstURL = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

// splitMCP reads names such as mcp__server__tool.
func splitMCP(name string) (server, tool string, ok bool) {
	n := strings.TrimPrefix(name, "mcp__")
	if n == name && !strings.Contains(name, "__") {
		return "", "", false
	}
	s, t, ok := strings.Cut(n, "__")
	if !ok || s == "" || t == "" {
		return "", "", false
	}
	return s, t, true
}

func decode(in []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(in, &m); err != nil {
		return nil, errors.New("the hook input is not valid JSON")
	}
	return m, nil
}

// ---- Claude Code ----

func claudeAdapter() *Adapter {
	group := func(cmd string) map[string]any {
		return map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": cmd, "timeout": hookTimeout}}}
	}
	edit, remove, present := withResults(funcs(nestedEdit("PreToolUse", group)), funcs(nestedEdit("PostToolUse", group)), funcs(nestedEdit("PostToolUseFailure", group)))
	ad := &Adapter{ID: agents.ClaudeCode, Support: SupportUser,
		path: func(o agents.Options, project string, ps bool) string {
			if ps && project != "" {
				return filepath.Join(project, ".claude", "settings.json")
			}
			return filepath.Join(agents.ClaudeDir(o), "settings.json")
		},
		edit: edit, remove: remove, present: present,
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			ti := obj(m, "tool_input")
			a := Action{Event: str(m, "hook_event_name"), Session: str(m, "session_id"), CWD: str(m, "cwd"),
				AgentTool: str(m, "tool_name"), CallID: str(m, "tool_use_id"), Input: rawOf(ti)}
			if a.AgentTool == "" {
				return Action{}, errors.New("the hook input has no tool_name")
			}
			switch a.AgentTool {
			case "Bash":
				a.Kind, a.Command = KindShell, str(ti, "command")
			case "Read", "NotebookRead":
				a.Kind, a.Path = KindRead, str(ti, "file_path", "notebook_path")
			case "Write", "Edit", "MultiEdit", "NotebookEdit":
				a.Kind, a.Path = KindWrite, str(ti, "file_path", "notebook_path")
			case "Glob", "Grep", "LS":
				a.Kind, a.Path = KindSearch, str(ti, "path")
			case "WebFetch":
				a.Kind, a.URL = KindFetch, str(ti, "url")
			case "WebSearch":
				a.Kind = KindWeb
			default:
				if s, t, ok := splitMCP(a.AgentTool); ok {
					a.Kind, a.Server, a.MCPTool = KindMCP, s, t
				} else {
					a.Kind = KindOther
				}
			}
			return a, nil
		},
		canAsk: func(Action) bool { return true },
		respond: func(v Verdict, a Action) Response {
			if v.Decision == Allow && !v.Approved {
				return Response{} // Claude Code's own permission rules still apply
			}
			// A person already approved exactly this action, perhaps on a phone:
			// Claude Code does not ask the empty chair again. Its deny rules
			// still win.
			out, _ := json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
				"hookEventName": "PreToolUse", "permissionDecision": string(v.Decision), "permissionDecisionReason": v.Reason}})
			return Response{Stdout: out}
		},
	}
	ad.after = claudeAfter(ad.parse)
	return ad
}

// ---- Gemini CLI ----

func geminiAdapter() *Adapter {
	group := func(cmd string) map[string]any {
		return map[string]any{"matcher": ".*", "hooks": []any{map[string]any{"name": "kestiro-guard", "type": "command", "command": cmd, "timeout": hookTimeout * 1000}}}
	}
	edit, remove, present := withResults(funcs(nestedEdit("BeforeTool", group)), funcs(nestedEdit("AfterTool", group)))
	ad := &Adapter{ID: agents.GeminiCLI, Support: SupportUser,
		path: func(o agents.Options, project string, ps bool) string {
			if ps && project != "" {
				return filepath.Join(project, ".gemini", "settings.json")
			}
			return filepath.Join(agents.GeminiDir(o), "settings.json")
		},
		edit: edit, remove: remove, present: present,
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			ti := obj(m, "tool_input")
			a := Action{Event: str(m, "hook_event_name"), Session: str(m, "session_id"), CWD: str(m, "cwd"),
				AgentTool: str(m, "tool_name"), Input: rawOf(ti)}
			if a.AgentTool == "" {
				return Action{}, errors.New("the hook input has no tool_name")
			}
			switch a.AgentTool {
			case "run_shell_command":
				a.Kind, a.Command = KindShell, str(ti, "command")
				if d := str(ti, "directory", "dir_path"); d != "" {
					a.CWD = resolve(d, a.CWD)
				}
			case "read_file", "read_many_files":
				a.Kind, a.Path = KindRead, str(ti, "absolute_path", "file_path", "path")
				if a.Path == "" {
					if ps, ok := ti["paths"].([]any); ok && len(ps) > 0 {
						a.Path, _ = ps[0].(string)
					}
				}
			case "write_file", "replace", "edit":
				a.Kind, a.Path = KindWrite, str(ti, "file_path", "absolute_path", "path")
			case "glob", "search_file_content", "list_directory", "grep":
				a.Kind, a.Path = KindSearch, str(ti, "path", "dir_path")
			case "web_fetch":
				a.Kind = KindFetch
				a.URL = firstURL.FindString(str(ti, "url", "prompt"))
			case "google_web_search":
				a.Kind = KindWeb
			default:
				if s, t, ok := splitMCP(a.AgentTool); ok {
					a.Kind, a.Server, a.MCPTool = KindMCP, s, t
				} else {
					a.Kind = KindOther
				}
			}
			return a, nil
		},
		respond: func(v Verdict, a Action) Response {
			if v.Decision == Allow {
				return Response{}
			}
			return Response{Exit: 2, Stderr: v.Reason}
		},
	}
	ad.after = geminiAfter(ad.parse)
	return ad
}

// ---- Cursor ----

func cursorAdapter() *Adapter {
	events := []string{"beforeShellExecution", "beforeMCPExecution", "beforeReadFile"}
	entry := func(cmd string) map[string]any { return map[string]any{"command": cmd, "timeout": hookTimeout} }
	edit, remove, present := withResults(funcs(flatEdit(events, entry, map[string]any{"version": 1})),
		funcs(flatEdit([]string{"afterShellExecution", "afterMCPExecution", "afterFileEdit"}, entry, nil)))
	return &Adapter{ID: agents.Cursor, Support: SupportUser, after: cursorAfter,
		path: func(o agents.Options, project string, ps bool) string {
			if ps && project != "" {
				return filepath.Join(project, ".cursor", "hooks.json")
			}
			return filepath.Join(agents.CursorDir(o), "hooks.json")
		},
		edit: edit, remove: remove, present: present,
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			a := Action{Event: str(m, "hook_event_name"), Session: str(m, "conversation_id"), CWD: str(m, "cwd")}
			if a.CWD == "" {
				if roots, ok := m["workspace_roots"].([]any); ok && len(roots) > 0 {
					a.CWD, _ = roots[0].(string)
				}
			}
			switch a.Event {
			case "beforeShellExecution":
				a.Kind, a.AgentTool, a.Command = KindShell, "shell", str(m, "command")
				a.Input = rawOf(map[string]any{"command": a.Command})
			case "beforeReadFile":
				a.Kind, a.AgentTool, a.Path = KindRead, "read_file", str(m, "file_path")
				a.Input = rawOf(map[string]any{"file_path": a.Path})
			case "beforeMCPExecution":
				ti := obj(m, "tool_input")
				a.Kind, a.AgentTool, a.MCPTool = KindMCP, str(m, "tool_name"), str(m, "tool_name")
				a.Server = str(m, "server", "server_name")
				if a.Server == "" {
					a.Server = "cursor"
				}
				a.URL = str(m, "url")
				a.Input = rawOf(ti)
			default:
				return Action{}, fmt.Errorf("Kestiro does not handle the Cursor event %q", a.Event)
			}
			return a, nil
		},
		canAsk: func(a Action) bool { return a.Kind != KindRead },
		respond: func(v Verdict, a Action) Response {
			out := map[string]any{"permission": string(v.Decision)}
			if v.Reason != "" {
				out["userMessage"], out["agentMessage"] = v.Reason, v.Reason
			}
			if a.Kind == KindRead && v.Decision == Ask {
				out["permission"] = string(Deny)
			}
			b, _ := json.Marshal(out)
			return Response{Stdout: b}
		},
	}
}

// ---- Windsurf ----

func windsurfAdapter() *Adapter {
	events := []string{"pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use"}
	edit, remove, present := withResults(
		funcs(flatEdit(events, func(cmd string) map[string]any { return map[string]any{"command": cmd, "show_output": true} }, nil)),
		funcs(flatEdit([]string{"post_run_command", "post_read_code", "post_write_code", "post_mcp_tool_use"},
			func(cmd string) map[string]any { return map[string]any{"command": cmd, "show_output": false} }, nil)))
	return &Adapter{ID: agents.Windsurf, Support: SupportUser, after: windsurfAfter,
		path: func(o agents.Options, project string, ps bool) string {
			if ps && project != "" {
				return filepath.Join(project, ".windsurf", "hooks.json")
			}
			return filepath.Join(agents.WindsurfDir(o), "hooks.json")
		},
		edit: edit, remove: remove, present: present,
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			ti := obj(m, "tool_info")
			a := Action{Event: str(m, "agent_action_name"), Session: str(m, "trajectory_id"), CWD: str(ti, "cwd"), Input: rawOf(ti)}
			switch a.Event {
			case "pre_run_command":
				a.Kind, a.AgentTool, a.Command = KindShell, "run_command", str(ti, "command_line", "command")
			case "pre_read_code":
				a.Kind, a.AgentTool, a.Path = KindRead, "read_code", str(ti, "file_path")
			case "pre_write_code":
				a.Kind, a.AgentTool, a.Path = KindWrite, "write_code", str(ti, "file_path")
			case "pre_mcp_tool_use":
				a.Kind, a.Server, a.MCPTool = KindMCP, str(ti, "mcp_server_name"), str(ti, "mcp_tool_name")
				a.AgentTool = a.MCPTool
				if args := obj(ti, "mcp_tool_arguments"); args != nil {
					a.Input = rawOf(args)
				}
			default:
				return Action{}, fmt.Errorf("Kestiro does not handle the Windsurf event %q", a.Event)
			}
			return a, nil
		},
		respond: func(v Verdict, a Action) Response {
			if v.Decision == Allow {
				return Response{}
			}
			return Response{Exit: 2, Stderr: v.Reason}
		},
	}
}

// ---- GitHub Copilot CLI ----

func copilotAdapter() *Adapter {
	ad := &Adapter{ID: agents.CopilotCLI, Support: SupportProject, OwnFile: true,
		path: func(o agents.Options, project string, ps bool) string {
			if project == "" {
				return ""
			}
			return filepath.Join(project, ".github", "hooks", "kestiro-guard.json")
		},
		content: func(exe string) []byte {
			cmd := HookCommand(exe, agents.CopilotCLI)
			entry := func(comment string) []any {
				return []any{map[string]any{"type": "command", "bash": cmd, "powershell": "& " + cmd, "timeoutSec": hookTimeout, "comment": comment}}
			}
			doc := map[string]any{"version": 1, "hooks": map[string]any{
				"preToolUse":  entry("Kestiro Guard checks each action first. Remove with: kestiro guard hooks uninstall --agent copilot-cli"),
				"postToolUse": entry("Kestiro Guard records what the action returned and changed.")}}
			return encode(fromPlain(doc, "version", "hooks", "preToolUse", "postToolUse", "type", "bash", "powershell", "timeoutSec", "comment"))
		},
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			ti := obj(m, "toolArgs")
			a := Action{Event: "preToolUse", Session: str(m, "sessionId"), CWD: str(m, "cwd"), AgentTool: str(m, "toolName"), Input: rawOf(ti)}
			if a.AgentTool == "" {
				return Action{}, errors.New("the hook input has no toolName")
			}
			switch strings.ToLower(a.AgentTool) {
			case "bash", "shell", "powershell":
				a.Kind, a.Command = KindShell, str(ti, "command")
			case "view", "read", "read_file":
				a.Kind, a.Path = KindRead, str(ti, "path", "file_path")
			case "create", "edit", "write", "str_replace", "str_replace_editor", "write_file":
				a.Kind, a.Path = KindWrite, str(ti, "path", "file_path")
			case "fetch", "web_fetch":
				a.Kind, a.URL = KindFetch, str(ti, "url")
			case "glob", "grep", "search":
				a.Kind, a.Path = KindSearch, str(ti, "path")
			default:
				if s, t, ok := splitMCP(a.AgentTool); ok {
					a.Kind, a.Server, a.MCPTool = KindMCP, s, t
				} else {
					a.Kind = KindOther
				}
			}
			return a, nil
		},
		respond: func(v Verdict, a Action) Response {
			if v.Decision == Allow {
				return Response{}
			}
			b, _ := json.Marshal(map[string]any{"permissionDecision": "deny", "permissionDecisionReason": v.Reason})
			return Response{Stdout: b}
		},
	}
	ad.after = copilotAfter(ad.parse)
	return ad
}

// ---- opencode ----

func opencodeAdapter() *Adapter {
	ad := &Adapter{ID: agents.OpenCode, Support: SupportUser, OwnFile: true,
		path: func(o agents.Options, project string, ps bool) string {
			if ps && project != "" {
				return filepath.Join(project, ".opencode", "plugin", "kestiro-guard.js")
			}
			return filepath.Join(agents.OpenCodeDir(o), "plugin", "kestiro-guard.js")
		},
		content: agents.OpenCodePlugin,
		parse: func(in []byte) (Action, error) {
			m, err := decode(in)
			if err != nil {
				return Action{}, err
			}
			ti := obj(m, "args")
			a := Action{Event: "tool.execute.before", Session: str(m, "sessionID"), CWD: str(m, "cwd"), AgentTool: str(m, "tool"), CallID: str(m, "callID"), Input: rawOf(ti)}
			if a.AgentTool == "" {
				return Action{}, errors.New("the hook input has no tool")
			}
			switch a.AgentTool {
			case "bash":
				a.Kind, a.Command = KindShell, str(ti, "command")
			case "read":
				a.Kind, a.Path = KindRead, str(ti, "filePath", "file_path", "path")
			case "write", "edit", "patch", "multiedit":
				a.Kind, a.Path = KindWrite, str(ti, "filePath", "file_path", "path")
			case "glob", "grep", "list":
				a.Kind, a.Path = KindSearch, str(ti, "path")
			case "webfetch":
				a.Kind, a.URL = KindFetch, str(ti, "url")
			default:
				a.Kind = KindOther
			}
			return a, nil
		},
		respond: func(v Verdict, a Action) Response {
			b, _ := json.Marshal(map[string]any{"decision": string(v.Decision), "reason": v.Reason})
			return Response{Stdout: b}
		},
	}
	ad.after = opencodeAfter(ad.parse)
	return ad
}

// slashed writes a Windows path with forward slashes, whichever system this
// runs on. A backslash in a Unix path is part of a name and stays.
func slashed(p string) string {
	if len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`) {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return filepath.ToSlash(p)
}
