// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package agents finds the coding agents installed on this machine and reads
// their MCP server, permission and hook settings (DET-013, GRD-019).
//
// Discovery is read-only: it never writes, never starts a server and never
// follows a config's instructions. Values that may be secrets (environment
// values, headers, URLs, arguments) stay in memory for the audit and are
// masked whenever a Server is turned into JSON.
//
// Supported: Claude Code, Claude Desktop, Cursor, Codex, opencode,
// GitHub Copilot CLI, Gemini CLI, VS Code and Windsurf, on Windows, macOS and
// Linux, at user level and for the current project.
package agents

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Agent IDs. They are also the --agent values of the CLI.
const (
	ClaudeCode    = "claude-code"
	ClaudeDesktop = "claude-desktop"
	Cursor        = "cursor"
	Codex         = "codex"
	OpenCode      = "opencode"
	CopilotCLI    = "copilot-cli"
	GeminiCLI     = "gemini-cli"
	VSCode        = "vscode"
	Windsurf      = "windsurf"
)

// IDs lists every known agent in display order.
func IDs() []string {
	return []string{ClaudeCode, Cursor, Codex, OpenCode, CopilotCLI, GeminiCLI, VSCode, Windsurf, ClaudeDesktop}
}

var names = map[string]string{
	ClaudeCode:    "Claude Code",
	ClaudeDesktop: "Claude Desktop",
	Cursor:        "Cursor",
	Codex:         "Codex",
	OpenCode:      "opencode",
	CopilotCLI:    "GitHub Copilot CLI",
	GeminiCLI:     "Gemini CLI",
	VSCode:        "VS Code",
	Windsurf:      "Windsurf",
}

// Name is the display name of an agent ID.
func Name(id string) string {
	if n, ok := names[id]; ok {
		return n
	}
	return id
}

// Known reports whether id is a known agent.
func Known(id string) bool { _, ok := names[id]; return ok }

// Scope says whether a file belongs to the user or to the current project.
type Scope string

const (
	ScopeUser    Scope = "user"
	ScopeProject Scope = "project"
)

// Kind is what a config file holds.
type Kind string

const (
	KindMCP      Kind = "mcp"      // MCP server list
	KindSettings Kind = "settings" // permissions, hooks and MCP together
	KindHooks    Kind = "hooks"    // hook definitions only
	KindRules    Kind = "rules"    // instructions the agent reads (CLAUDE.md, AGENTS.md ...)
	KindPlugin   Kind = "plugin"   // code the agent loads (opencode plugins)
)

// ConfigFile is one file an agent reads.
type ConfigFile struct {
	Agent  string `json:"agent,omitempty"`
	Path   string `json:"path"`
	Kind   Kind   `json:"kind"`
	Scope  Scope  `json:"scope"`
	Format string `json:"format"` // json, jsonc, toml, text, js
	Exists bool   `json:"exists"`
	// Problem is a user-facing note when the file could not be read.
	Problem string `json:"problem,omitempty"`
	// Raw is the file content (kept for audits; never printed).
	Raw []byte `json:"-"`
}

// Agent is one coding agent and what was found for it.
type Agent struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Installed bool     `json:"installed"`
	Evidence  []string `json:"evidence,omitempty"`
	Files     []string `json:"files,omitempty"`
	Servers   int      `json:"servers"`
}

// Server is one MCP server entry. Raw values may contain secrets; the JSON
// form masks them (see MarshalJSON).
type Server struct {
	Name       string `json:"name"`
	Agent      string `json:"agent"`
	ConfigPath string `json:"config_path"`
	Scope      Scope  `json:"scope"`
	Line       int    `json:"line,omitempty"`
	// Project is the project folder for per-project entries in a user file
	// (Claude Code's ~/.claude.json).
	Project   string   `json:"project,omitempty"`
	Transport string   `json:"transport"` // stdio or http
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"`
	CWD       string   `json:"cwd,omitempty"`
	Env       map[string]string
	Headers   map[string]string
	// AuthEnv names an environment variable the agent reads a token from
	// (Codex bearer_token_env_var).
	AuthEnv string `json:"auth_env,omitempty"`
	// OAuth is set when the entry configures OAuth or another sign-in.
	OAuth bool `json:"oauth,omitempty"`
	// AutoApprove lists tools the agent runs without asking.
	AutoApprove []string `json:"auto_approve,omitempty"`
	// Trusted is set when every tool of the server runs without asking
	// (Gemini CLI "trust": true).
	Trusted  bool `json:"trusted,omitempty"`
	Disabled bool `json:"disabled,omitempty"`
}

// Launch is a short display form of how the server starts, with secrets
// masked.
func (s Server) Launch() string {
	if s.Transport == "http" {
		return MaskURL(s.URL)
	}
	parts := append([]string{s.Command}, MaskArgs(s.Args)...)
	return strings.Join(parts, " ")
}

// MarshalJSON masks secrets: environment and header values are left out
// (only their names are shown), arguments and URLs are masked.
func (s Server) MarshalJSON() ([]byte, error) {
	type view struct {
		Name        string   `json:"name"`
		Agent       string   `json:"agent"`
		ConfigPath  string   `json:"config_path"`
		Scope       Scope    `json:"scope"`
		Line        int      `json:"line,omitempty"`
		Project     string   `json:"project,omitempty"`
		Transport   string   `json:"transport"`
		Command     string   `json:"command,omitempty"`
		Args        []string `json:"args,omitempty"`
		URL         string   `json:"url,omitempty"`
		EnvKeys     []string `json:"env_keys,omitempty"`
		HeaderKeys  []string `json:"header_keys,omitempty"`
		AuthEnv     string   `json:"auth_env,omitempty"`
		OAuth       bool     `json:"oauth,omitempty"`
		AutoApprove []string `json:"auto_approve,omitempty"`
		Trusted     bool     `json:"trusted,omitempty"`
		Disabled    bool     `json:"disabled,omitempty"`
	}
	return json.Marshal(view{Name: s.Name, Agent: s.Agent, ConfigPath: s.ConfigPath, Scope: s.Scope, Line: s.Line,
		Project: s.Project, Transport: s.Transport, Command: MaskArgs([]string{s.Command})[0], Args: MaskArgs(s.Args),
		URL: MaskURL(s.URL), EnvKeys: sortedKeys(s.Env), HeaderKeys: sortedKeys(s.Headers), AuthEnv: s.AuthEnv,
		OAuth: s.OAuth, AutoApprove: s.AutoApprove, Trusted: s.Trusted, Disabled: s.Disabled})
}

// Permission is an agent setting that lets the agent act without asking.
type Permission struct {
	Agent      string `json:"agent"`
	ConfigPath string `json:"config_path"`
	Scope      Scope  `json:"scope"`
	Line       int    `json:"line,omitempty"`
	// Setting is the setting as written, e.g. permissions.defaultMode.
	Setting string `json:"setting"`
	Value   string `json:"value"`
	// Level: "all" (every tool, no sandbox), "shell" (any shell command),
	// "tools" (a server's tools or a broad list), "trust" (folders).
	Level string `json:"level"`
	// Effect is a plain-language description.
	Effect string `json:"effect"`
}

// HookCommand is a command an agent runs by itself on an event.
type HookCommand struct {
	Agent      string `json:"agent"`
	ConfigPath string `json:"config_path"`
	Scope      Scope  `json:"scope"`
	Line       int    `json:"line,omitempty"`
	Event      string `json:"event"`
	Command    string `json:"command"`
	// Kestiro is set for hooks that are exactly what this program installs.
	// A hook that only mentions Kestiro (for example in a comment) or runs
	// another program of that name is not
	// trusted and is audited like any other.
	Kestiro bool `json:"kestiro"`
}

// Inventory is everything Discover found.
type Inventory struct {
	Home        string        `json:"home"`
	Project     string        `json:"project,omitempty"`
	OS          string        `json:"os"`
	Agents      []Agent       `json:"agents"`
	Files       []ConfigFile  `json:"files"`
	Servers     []Server      `json:"servers"`
	Permissions []Permission  `json:"permissions"`
	Hooks       []HookCommand `json:"hooks"`
	// Problems are files that exist but could not be read.
	Problems []string `json:"problems,omitempty"`

	exe string // the program whose hooks are Kestiro's own
}

// Agent returns the entry for id.
func (inv *Inventory) Agent(id string) (Agent, bool) {
	for _, a := range inv.Agents {
		if a.ID == id {
			return a, true
		}
	}
	return Agent{}, false
}

// Installed lists the IDs of agents that look installed.
func (inv *Inventory) Installed() []string {
	var out []string
	for _, a := range inv.Agents {
		if a.Installed {
			out = append(out, a.ID)
		}
	}
	return out
}

// Options control discovery. Every field has a working default, and tests
// set them to point at a fake home folder.
type Options struct {
	// Home is the user's home folder.
	Home string
	// Project is the project folder; empty skips project files.
	Project string
	// GOOS selects the platform's file locations (default runtime.GOOS).
	GOOS string
	// Getenv reads environment variables (default os.Getenv).
	Getenv func(string) string
	// LookPath finds programs on PATH (default exec.LookPath). Set it to a
	// function returning an error to rely on files only.
	LookPath func(string) (string, error)
	// Exe is the kestiro program whose hooks are Kestiro's own (default this
	// program).
	Exe string
	// Agents limits discovery to these IDs (default all).
	Agents []string
	// MaxFileSize skips larger files (default 4 MiB).
	MaxFileSize int64
}

func (o *Options) fill() error {
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.LookPath == nil {
		o.LookPath = exec.LookPath
	}
	if o.Home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		o.Home = h
	}
	if o.Exe == "" {
		o.Exe = ownProgram()
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = 4 << 20
	}
	return nil
}

// Discover finds agents and reads their config files. It only reads.
func Discover(o Options) (*Inventory, error) {
	if err := o.fill(); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range o.Agents {
		want[id] = true
	}
	inv := &Inventory{Home: o.Home, Project: o.Project, OS: o.GOOS, exe: o.Exe}
	seen := map[string]bool{}
	for _, id := range IDs() {
		if len(want) > 0 && !want[id] {
			continue
		}
		loc := locate(id, &o)
		a := Agent{ID: id, Name: Name(id)}
		for _, d := range loc.dirs {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				a.Installed = true
				a.Evidence = append(a.Evidence, d)
			}
		}
		for _, bin := range loc.bins {
			if p, err := o.LookPath(bin); err == nil {
				a.Installed = true
				a.Evidence = append(a.Evidence, p)
				break
			}
		}
		for _, spec := range loc.files {
			for _, path := range expand(spec.path) {
				key := strings.ToLower(filepath.Clean(path))
				if spec.kind == KindRules && seen[key] {
					continue // shared files such as AGENTS.md are listed once
				}
				f := readConfig(id, path, spec, o.MaxFileSize)
				if !f.Exists {
					continue
				}
				seen[key] = true
				if spec.kind != KindRules {
					a.Installed = true
					a.Files = append(a.Files, path)
				} else {
					f.Agent = ""
				}
				inv.Files = append(inv.Files, f)
				if f.Problem != "" {
					inv.Problems = append(inv.Problems, f.Path+": "+f.Problem)
					continue
				}
				n := len(inv.Servers)
				parseConfig(inv, &f, o.Project)
				a.Servers += len(inv.Servers) - n
				// Parsing may have found a problem (for example invalid JSON).
				inv.Files[len(inv.Files)-1] = f
				if f.Problem != "" {
					inv.Problems = append(inv.Problems, f.Path+": "+f.Problem)
				}
			}
		}
		inv.Agents = append(inv.Agents, a)
	}
	sort.SliceStable(inv.Servers, func(i, j int) bool {
		if inv.Servers[i].Agent != inv.Servers[j].Agent {
			return order(inv.Servers[i].Agent) < order(inv.Servers[j].Agent)
		}
		if inv.Servers[i].ConfigPath != inv.Servers[j].ConfigPath {
			return inv.Servers[i].ConfigPath < inv.Servers[j].ConfigPath
		}
		return inv.Servers[i].Name < inv.Servers[j].Name
	})
	return inv, nil
}

func order(id string) int {
	for i, x := range IDs() {
		if x == id {
			return i
		}
	}
	return len(IDs())
}

// expand resolves a glob in the last path element ("rules/*.mdc").
func expand(p string) []string {
	if !strings.ContainsAny(filepath.Base(p), "*?[") {
		return []string{p}
	}
	m, _ := filepath.Glob(p)
	sort.Strings(m)
	if len(m) > 50 {
		m = m[:50]
	}
	return m
}

func readConfig(agent, path string, spec fileSpec, max int64) ConfigFile {
	f := ConfigFile{Agent: agent, Path: path, Kind: spec.kind, Scope: spec.scope, Format: spec.format}
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f
	}
	f.Exists = true
	switch {
	case err != nil:
		f.Problem = "could not be read: " + err.Error()
	case st.IsDir():
		f.Exists = false
	case st.Size() > max:
		f.Problem = "is too large to read"
	default:
		b, err := os.ReadFile(path)
		if err != nil {
			f.Problem = "could not be read: " + err.Error()
		} else {
			f.Raw = b
		}
	}
	return f
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
