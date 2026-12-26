// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/agents"
)

// Route says what happened to one server entry of an agent's MCP config.
type Route struct {
	Server    string `json:"server"`
	Transport string `json:"transport"` // stdio, http or sse
	Routed    bool   `json:"routed"`
	Note      string `json:"note,omitempty"`
	// URL is the original address of an HTTP server (the gateway's
	// upstream). It may carry credentials, so it is never shown or logged.
	URL string `json:"-"`
}

// Rewriter routes MCP server entries through Kestiro: stdio servers are
// started through `kestiro guard proxy`, HTTP servers are pointed at the
// gateway.
type Rewriter struct {
	// Exe is the kestiro executable the agent will start.
	Exe string
	// HTTPBase is the gateway address HTTP servers are reached through; the
	// server name is appended (for example http://127.0.0.1:41000/run/x/mcp/).
	HTTPBase string
	// URLMeansSSE marks configs (Gemini CLI) where "url" names the older
	// SSE transport and "httpUrl" the Streamable HTTP one.
	URLMeansSSE bool
}

// configDoc is a parsed MCP config with the location of its server block.
type configDoc struct {
	top     map[string]json.RawMessage
	outer   string // top-level key holding the block
	inner   string // key inside outer ("servers" for VS Code settings), or ""
	entries map[string]map[string]json.RawMessage
}

func parseConfigDoc(raw []byte) (*configDoc, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	clean := agents.StripJSONC(raw)
	d := &configDoc{}
	if err := json.Unmarshal(clean, &d.top); err != nil {
		return nil, fmt.Errorf("the MCP config is not valid JSON: %w", err)
	}
	var block json.RawMessage
	for _, k := range []string{"mcpServers", "servers", "mcp_servers", "context_servers"} {
		if b, ok := d.top[k]; ok {
			block, d.outer = b, k
			break
		}
	}
	if block == nil {
		if m, ok := d.top["mcp"]; ok {
			var inner map[string]json.RawMessage
			if json.Unmarshal(m, &inner) == nil {
				if s, ok := inner["servers"]; ok {
					block, d.outer, d.inner = s, "mcp", "servers"
				} else {
					block, d.outer = m, "mcp" // opencode
				}
			}
		}
	}
	if block == nil {
		return nil, errors.New("no MCP servers found (looked for mcpServers, servers and mcp)")
	}
	if err := json.Unmarshal(block, &d.entries); err != nil {
		return nil, fmt.Errorf("the MCP servers block is not a set of named servers: %w", err)
	}
	return d, nil
}

func (d *configDoc) encode() ([]byte, error) {
	block, err := json.Marshal(d.entries)
	if err != nil {
		return nil, err
	}
	if d.inner != "" {
		var outer map[string]json.RawMessage
		_ = json.Unmarshal(d.top[d.outer], &outer)
		outer[d.inner] = block
		block, _ = json.Marshal(outer)
	}
	d.top[d.outer] = block
	b, err := json.Marshal(d.top)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func str(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func isKestiroProxy(command string, args []string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(command, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	if base != "kestiro" && base != "kst" {
		return false
	}
	for i, a := range args {
		if a == "proxy" && i > 0 && args[i-1] == "guard" {
			return true
		}
	}
	return false
}

// rewriteEntry routes one server entry in place and says what it did.
func (rw Rewriter) rewriteEntry(name string, e map[string]json.RawMessage) Route {
	r := Route{Server: name}
	var disabled, enabled bool = false, true
	_ = json.Unmarshal(e["disabled"], &disabled)
	if v, ok := e["enabled"]; ok {
		_ = json.Unmarshal(v, &enabled)
	}
	typ := strings.ToLower(str(e["type"]))
	if cmdRaw, ok := e["command"]; ok {
		r.Transport = "stdio"
		if disabled || !enabled {
			r.Note = "turned off in the config"
			return r
		}
		var cmd string
		var list []string
		if json.Unmarshal(cmdRaw, &cmd) != nil {
			if json.Unmarshal(cmdRaw, &list) != nil || len(list) == 0 {
				r.Note = "the command is not readable"
				return r
			}
		}
		var args []string
		_ = json.Unmarshal(e["args"], &args)
		if list != nil {
			if isKestiroProxy(list[0], list[1:]) {
				r.Note = "already goes through Kestiro"
				return r
			}
			nl := append([]string{rw.Exe, "guard", "proxy", "--name", name, "--"}, list...)
			e["command"], _ = json.Marshal(nl)
		} else {
			if strings.TrimSpace(cmd) == "" {
				r.Note = "the command is empty"
				return r
			}
			if isKestiroProxy(cmd, args) {
				r.Note = "already goes through Kestiro"
				return r
			}
			e["command"], _ = json.Marshal(rw.Exe)
			e["args"], _ = json.Marshal(append([]string{"guard", "proxy", "--name", name, "--", cmd}, args...))
		}
		r.Routed = true
		return r
	}
	key := ""
	switch {
	case e["httpUrl"] != nil:
		key = "httpUrl"
	case e["serverUrl"] != nil:
		key = "serverUrl"
	case e["url"] != nil:
		key = "url"
	}
	if key == "" {
		r.Note = "no command or address"
		return r
	}
	r.Transport = "http"
	addr := str(e[key])
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		r.Note = "the address is not an http(s) URL"
		return r
	}
	if typ == "sse" || (key == "url" && rw.URLMeansSSE) || (typ == "" && key != "httpUrl" && strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/sse")) {
		r.Transport = "sse"
		r.Note = "uses the older SSE transport, which Kestiro cannot check yet; it is left unchanged"
		return r
	}
	if disabled || !enabled {
		r.Note = "turned off in the config"
		return r
	}
	if rw.HTTPBase == "" {
		r.Note = "no gateway address for HTTP servers"
		return r
	}
	if strings.HasPrefix(addr, rw.HTTPBase) {
		r.Note = "already goes through Kestiro"
		return r
	}
	r.URL = addr
	e[key], _ = json.Marshal(rw.HTTPBase + url.PathEscape(name))
	r.Routed = true
	return r
}

// Rewrite routes every server in an MCP config (any of the JSON formats
// ParseMCPConfig reads) and returns the new file content. Comments are not
// kept: the file is restored byte for byte after the run.
func (rw Rewriter) Rewrite(raw []byte) ([]byte, []Route, error) {
	d, err := parseConfigDoc(raw)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(d.entries))
	for n := range d.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var routes []Route
	for _, n := range names {
		routes = append(routes, rw.rewriteEntry(n, d.entries[n]))
	}
	out, err := d.encode()
	if err != nil {
		return nil, nil, err
	}
	return out, routes, nil
}

// Merge builds one config in the common mcpServers format from several
// config files, routing every server, for agents that take a config path
// (`kestiro guard run -- claude --mcp-config {mcp_config}`). A server name
// seen twice keeps its first entry.
func (rw Rewriter) Merge(sources map[string][]byte, order []string) ([]byte, []Route, error) {
	out := map[string]map[string]json.RawMessage{}
	var routes []Route
	for _, path := range order {
		d, err := parseConfigDoc(sources[path])
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		names := make([]string, 0, len(d.entries))
		for n := range d.entries {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if _, dup := out[n]; dup {
				routes = append(routes, Route{Server: n, Note: "defined twice; the first definition is used"})
				continue
			}
			e := normalizeEntry(d.entries[n])
			r := rw.rewriteEntry(n, e)
			routes = append(routes, r)
			out[n] = e
		}
	}
	b, err := json.MarshalIndent(map[string]any{"mcpServers": out}, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(b, '\n'), routes, nil
}

// normalizeEntry converts other formats to the common one: opencode's
// command list and "environment", "httpUrl"/"serverUrl".
func normalizeEntry(e map[string]json.RawMessage) map[string]json.RawMessage {
	n := map[string]json.RawMessage{}
	for k, v := range e {
		n[k] = v
	}
	var list []string
	if json.Unmarshal(e["command"], &list) == nil && len(list) > 0 {
		n["command"], _ = json.Marshal(list[0])
		n["args"], _ = json.Marshal(list[1:])
	}
	if env, ok := e["environment"]; ok && e["env"] == nil {
		n["env"] = env
		delete(n, "environment")
	}
	for _, k := range []string{"httpUrl", "serverUrl"} {
		if v, ok := e[k]; ok && e["url"] == nil {
			n["url"] = v
			delete(n, k)
			if n["type"] == nil {
				n["type"], _ = json.Marshal("http")
			}
		}
	}
	if t := strings.ToLower(str(n["type"])); t == "local" || t == "remote" {
		if t == "local" {
			n["type"], _ = json.Marshal("stdio")
		} else {
			n["type"], _ = json.Marshal("http")
		}
	}
	enabled := true
	if v, ok := e["enabled"]; ok {
		_ = json.Unmarshal(v, &enabled)
	}
	delete(n, "enabled")
	if !enabled {
		n["disabled"] = json.RawMessage("true")
	}
	return n
}
