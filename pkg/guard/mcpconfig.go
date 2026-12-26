// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
)

// MCPServer is one server entry from an agent's MCP config. Environment
// variable values are never kept, only their names. Secrets in arguments
// (--token xyz, --api-key=xyz, known key formats) and in URLs (passwords,
// query values) are masked, because configs often carry them inline. The
// result is for showing and for building policies, not for starting servers.
type MCPServer struct {
	Name      string   `json:"name"`
	Transport string   `json:"transport"` // stdio or http
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	EnvKeys   []string `json:"env_keys,omitempty"`
	Disabled  bool     `json:"disabled,omitempty"`
}

// ParseMCPConfig reads the JSON MCP config formats used by Claude Desktop,
// Claude Code (.mcp.json), Cursor, Windsurf ("mcpServers"), VS Code
// ("servers", or "mcp.servers" in settings.json) and opencode ("mcp").
// Comments (// and /* */) and trailing commas, which VS Code allows, are
// accepted.
func ParseMCPConfig(raw []byte) ([]MCPServer, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // Windows editors add a byte-order mark
	clean := stripJSONC(raw)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(clean, &doc); err != nil {
		if bytes.Contains(raw, []byte("[mcp_servers")) {
			return nil, fmt.Errorf("this looks like a TOML config (Codex); export it as JSON with an \"mcpServers\" block first")
		}
		return nil, fmt.Errorf("the MCP config is not valid JSON: %w", err)
	}
	var block json.RawMessage
	for _, key := range []string{"mcpServers", "servers", "mcp_servers", "context_servers"} {
		if b, ok := doc[key]; ok {
			block = b
			break
		}
	}
	if block == nil {
		if m, ok := doc["mcp"]; ok {
			var inner map[string]json.RawMessage
			if json.Unmarshal(m, &inner) == nil {
				if s, ok := inner["servers"]; ok {
					block = s
				} else {
					block = m // opencode: "mcp": { name: {...} }
				}
			}
		}
	}
	if block == nil {
		return nil, fmt.Errorf("no MCP servers found (looked for mcpServers, servers and mcp)")
	}
	var entries map[string]map[string]json.RawMessage
	if err := json.Unmarshal(block, &entries); err != nil {
		return nil, fmt.Errorf("the MCP servers block is not a set of named servers: %w", err)
	}
	var out []MCPServer
	for name, e := range entries {
		s := MCPServer{Name: name}
		var typ string
		_ = json.Unmarshal(e["type"], &typ)
		var cmd any
		if c, ok := e["command"]; ok {
			_ = json.Unmarshal(c, &cmd)
		}
		switch c := cmd.(type) {
		case string:
			s.Command = c
		case []any: // opencode: "command": ["npx", "-y", "server"]
			for i, part := range c {
				str := fmt.Sprint(part)
				if i == 0 {
					s.Command = str
				} else {
					s.Args = append(s.Args, str)
				}
			}
		}
		var args []string
		if json.Unmarshal(e["args"], &args) == nil {
			s.Args = append(s.Args, args...)
		}
		for _, k := range []string{"url", "serverUrl", "httpUrl", "endpoint"} {
			var u string
			if json.Unmarshal(e[k], &u) == nil && u != "" {
				s.URL = u
				break
			}
		}
		var env map[string]json.RawMessage
		for _, k := range []string{"env", "environment"} {
			if json.Unmarshal(e[k], &env) == nil {
				for key := range env {
					s.EnvKeys = append(s.EnvKeys, key)
				}
			}
		}
		sort.Strings(s.EnvKeys)
		var disabled bool
		_ = json.Unmarshal(e["disabled"], &disabled)
		var enabled *bool
		_ = json.Unmarshal(e["enabled"], &enabled)
		s.Disabled = disabled || (enabled != nil && !*enabled)
		switch {
		case s.URL != "" || typ == "http" || typ == "sse" || typ == "streamable-http" || typ == "remote":
			s.Transport = "http"
		default:
			s.Transport = "stdio"
		}
		if s.Command == "" && s.URL == "" {
			return nil, fmt.Errorf("server %q has neither a command nor a url", name)
		}
		s.Command = redact.String(s.Command)
		s.Args = maskArgs(s.Args)
		s.URL = maskURL(s.URL)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// stripJSONC removes // and /* */ comments and trailing commas outside
// strings.
func stripJSONC(b []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out.WriteByte('\n')
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			j := i + 1
			for j < len(b) && strings.ContainsRune(" \t\r\n", rune(b[j])) {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// secretFlag matches option names that are followed by a secret.
var secretFlag = regexp.MustCompile(`(?i)^--?[a-z0-9_.-]*(?:token|key|secret|password|passwd|pwd|auth|credential|bearer|cookie)[a-z0-9_.-]*$`)

// maskArgs hides secret values in command arguments.
func maskArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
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

// maskURL hides a password and every query value in a server URL.
func maskURL(u string) string {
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
		p.Path, p.RawPath = m, "" // a token in the path, e.g. /sse/<key>
	}
	return p.String()
}
