// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// Agents tell a hook about an action twice: before it runs (Kestiro then
// decides) and after it finished (Kestiro then records what it returned and
// changed). After is the second report. It never decides anything.
type After struct {
	Action
	// Result is what the tool returned, as the agent sent it.
	Result json.RawMessage
	Failed bool
	// Took is how long the tool ran, when the agent says so.
	Took time.Duration
	// Edits are the changes the agent reports itself.
	Edits []recorder.Change
}

// readAfter reads an after-action report. ok is false when in is not one,
// so it is a request for a decision.
func readAfter(ad *Adapter, in []byte) (after After, ok bool, err error) {
	if ad.after == nil {
		return After{}, false, nil
	}
	m, err := decode(in)
	if err != nil {
		return After{}, false, nil // the decision path reports unreadable input
	}
	after, ok, err = ad.after(m, in)
	if ok {
		after.Agent = ad.ID
		if len(after.Input) == 0 {
			after.Input = json.RawMessage("{}")
		}
	}
	return after, ok, err
}

func rawValue(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func millis(m map[string]any, key string) time.Duration {
	if f, ok := m[key].(float64); ok && f > 0 && f < 1e12 {
		return time.Duration(f * float64(time.Millisecond))
	}
	return 0
}

// claudeAfter: PostToolUse carries tool_response, PostToolUseFailure error.
func claudeAfter(parse func([]byte) (Action, error)) func(map[string]any, []byte) (After, bool, error) {
	return func(m map[string]any, in []byte) (After, bool, error) {
		ev := str(m, "hook_event_name")
		if ev != "PostToolUse" && ev != "PostToolUseFailure" {
			return After{}, false, nil
		}
		a, err := parse(in)
		out := After{Action: a, Result: rawValue(m["tool_response"]), Took: millis(m, "duration_ms")}
		if ev == "PostToolUseFailure" {
			out.Failed, out.Result = true, rawValue(map[string]any{"error": str(m, "error"), "interrupted": m["is_interrupt"] == true})
		}
		return out, true, err
	}
}

func geminiAfter(parse func([]byte) (Action, error)) func(map[string]any, []byte) (After, bool, error) {
	return func(m map[string]any, in []byte) (After, bool, error) {
		if str(m, "hook_event_name") != "AfterTool" {
			return After{}, false, nil
		}
		a, err := parse(in)
		out := After{Action: a, Result: rawValue(m["tool_response"])}
		if r, _ := m["tool_response"].(map[string]any); r != nil && r["error"] != nil {
			out.Failed = true
		}
		return out, true, err
	}
}

// cursorAfter: Cursor has one event per kind of action, and tells about
// file edits only after they were made.
func cursorAfter(m map[string]any, _ []byte) (After, bool, error) {
	a := Action{Event: str(m, "hook_event_name"), Session: str(m, "conversation_id"), CWD: str(m, "cwd")}
	if a.CWD == "" {
		if roots, ok := m["workspace_roots"].([]any); ok && len(roots) > 0 {
			a.CWD, _ = roots[0].(string)
		}
	}
	out := After{Took: millis(m, "duration")}
	switch a.Event {
	case "afterShellExecution":
		a.Kind, a.AgentTool, a.Command = KindShell, "shell", str(m, "command")
		a.Input = rawOf(map[string]any{"command": a.Command})
		out.Result = rawValue(map[string]any{"output": str(m, "output")})
	case "afterMCPExecution":
		a.Kind, a.AgentTool, a.MCPTool = KindMCP, str(m, "tool_name"), str(m, "tool_name")
		a.Server = str(m, "server", "server_name", "mcp_server_name")
		if a.Server == "" {
			a.Server = "cursor"
		}
		a.Input = rawOf(obj(m, "tool_input"))
		out.Result = textOrJSON(str(m, "result_json"))
	case "afterFileEdit":
		a.Kind, a.AgentTool, a.Path = KindWrite, "edit_file", str(m, "file_path")
		a.Input = rawOf(map[string]any{"file_path": a.Path})
		out.Edits = edits(a.Path, m["edits"])
	default:
		return After{}, false, nil
	}
	out.Action = a
	return out, true, nil
}

func windsurfAfter(m map[string]any, _ []byte) (After, bool, error) {
	ev := str(m, "agent_action_name")
	if !strings.HasPrefix(ev, "post_") {
		return After{}, false, nil
	}
	ti := obj(m, "tool_info")
	a := Action{Event: ev, Session: str(m, "trajectory_id"), CWD: str(ti, "cwd"), Input: rawOf(ti)}
	var out After
	switch ev {
	case "post_run_command":
		a.Kind, a.AgentTool, a.Command = KindShell, "run_command", str(ti, "command_line", "command")
	case "post_read_code":
		a.Kind, a.AgentTool, a.Path = KindRead, "read_code", str(ti, "file_path")
	case "post_write_code":
		a.Kind, a.AgentTool, a.Path = KindWrite, "write_code", str(ti, "file_path")
		out.Edits = edits(a.Path, ti["edits"])
	case "post_mcp_tool_use":
		a.Kind, a.Server, a.MCPTool = KindMCP, str(ti, "mcp_server_name"), str(ti, "mcp_tool_name")
		a.AgentTool = a.MCPTool
		if args := obj(ti, "mcp_tool_arguments"); args != nil {
			a.Input = rawOf(args)
		}
		out.Result = textOrJSON(str(ti, "mcp_result"))
		if out.Result == nil {
			out.Result = rawValue(ti["mcp_result"])
		}
	default:
		return After{}, true, fmt.Errorf("Kestiro does not handle the Windsurf event %q", ev)
	}
	out.Action = a
	return out, true, nil
}

func copilotAfter(parse func([]byte) (Action, error)) func(map[string]any, []byte) (After, bool, error) {
	return func(m map[string]any, in []byte) (After, bool, error) {
		r, ok := m["toolResult"].(map[string]any)
		if !ok {
			return After{}, false, nil
		}
		a, err := parse(in)
		a.Event = "postToolUse"
		return After{Action: a, Result: rawValue(r), Failed: str(r, "resultType") != "" && str(r, "resultType") != "success"}, true, err
	}
}

func opencodeAfter(parse func([]byte) (Action, error)) func(map[string]any, []byte) (After, bool, error) {
	return func(m map[string]any, in []byte) (After, bool, error) {
		if str(m, "event") != "after" {
			return After{}, false, nil
		}
		a, err := parse(in)
		a.Event = "tool.execute.after"
		return After{Action: a, Result: rawValue(m["result"])}, true, err
	}
}

// edits reads [{old_string, new_string}].
func edits(path string, v any) []recorder.Change {
	list, _ := v.([]any)
	var out []recorder.Change
	for _, e := range list {
		m, _ := e.(map[string]any)
		if m == nil || len(out) == maxFiles {
			continue
		}
		out = append(out, changeOf(path, kept(path, str(m, "old_string")), kept(path, str(m, "new_string"))))
	}
	return out
}

func textOrJSON(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	return rawValue(s)
}

// waitLimit is how long the agent waits for its hook: what the command says
// (said), but never more than the files say it is installed in, because an
// agent whose hook takes too long goes ahead with the action. 0 means that
// the time is short or unknown, so a held action never waits: it is refused
// with a ticket, or asked in the agent's prompt.
func (ad *Adapter) waitLimit(st *State, said time.Duration) time.Duration {
	switch ad.ID {
	case agents.ClaudeCode, agents.GeminiCLI, agents.CopilotCLI, agents.Cursor:
	case agents.OpenCode:
		return oldHookTimeout * time.Second // written into the plugin
	default:
		return 0
	}
	if said <= 0 {
		said = oldHookTimeout * time.Second
	}
	limit, found := said, false
	for _, in := range st.Installs {
		if in.Agent != ad.ID {
			continue
		}
		b, err := os.ReadFile(in.Path)
		if err != nil {
			continue
		}
		var doc any
		if json.Unmarshal(agents.StripJSONC(trimBOM(b)), &doc) != nil {
			return 0
		}
		eachLimit(doc, func(t float64, set bool) {
			found = true
			switch {
			case !set && ad.ID == agents.Cursor:
				t = 0 // Cursor's own limit can be a few seconds
			case !set:
				t = oldHookTimeout // these agents wait at least that long
			case ad.ID == agents.GeminiCLI:
				t /= 1000
			}
			limit = min(limit, time.Duration(t*float64(time.Second)))
		})
	}
	if ad.ID == agents.Cursor && !found || limit < oldHookTimeout*time.Second {
		return 0
	}
	return limit
}

// eachLimit calls f with the time limit of every Kestiro hook in a hooks
// file.
func eachLimit(v any, f func(limit float64, set bool)) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			eachLimit(e, f)
		}
	case map[string]any:
		cmd, _ := x["command"].(string)
		if cmd == "" {
			cmd, _ = x["bash"].(string)
		}
		if agents.IsKestiroHook(cmd) {
			t, set := x["timeout"].(float64)
			if !set {
				t, set = x["timeoutSec"].(float64)
			}
			f(t, set)
			return
		}
		for _, e := range x {
			eachLimit(e, f)
		}
	}
}
