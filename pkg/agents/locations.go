// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import (
	"path/filepath"
)

type fileSpec struct {
	path   string
	kind   Kind
	scope  Scope
	format string
}

type location struct {
	dirs  []string // folders whose presence means the agent is installed
	bins  []string // program names on PATH
	files []fileSpec
}

// Dirs are the platform folders configs live in.
type Dirs struct {
	Home string
	// AppData is %APPDATA% on Windows, ~/Library/Application Support on
	// macOS and $XDG_CONFIG_HOME (or ~/.config) on Linux.
	AppData string
	// XDG is $XDG_CONFIG_HOME or ~/.config on every platform (tools such as
	// opencode use it on Windows and macOS too).
	XDG string
}

// PlatformDirs resolves the config folders for o.
func PlatformDirs(o Options) Dirs {
	_ = o.fill()
	d := Dirs{Home: o.Home}
	d.XDG = o.Getenv("XDG_CONFIG_HOME")
	if d.XDG == "" {
		d.XDG = filepath.Join(o.Home, ".config")
	}
	switch o.GOOS {
	case "windows":
		d.AppData = o.Getenv("APPDATA")
		if d.AppData == "" {
			d.AppData = filepath.Join(o.Home, "AppData", "Roaming")
		}
	case "darwin":
		d.AppData = filepath.Join(o.Home, "Library", "Application Support")
	default:
		d.AppData = d.XDG
	}
	return d
}

// ClaudeDir is Claude Code's user folder ($CLAUDE_CONFIG_DIR or ~/.claude).
func ClaudeDir(o Options) string {
	_ = o.fill()
	if v := o.Getenv("CLAUDE_CONFIG_DIR"); v != "" {
		return v
	}
	return filepath.Join(o.Home, ".claude")
}

// CodexDir is Codex's folder ($CODEX_HOME or ~/.codex).
func CodexDir(o Options) string {
	_ = o.fill()
	if v := o.Getenv("CODEX_HOME"); v != "" {
		return v
	}
	return filepath.Join(o.Home, ".codex")
}

// CopilotDir is GitHub Copilot CLI's folder ($COPILOT_HOME, or
// $XDG_CONFIG_HOME/.copilot when XDG_CONFIG_HOME is set, else ~/.copilot).
func CopilotDir(o Options) string {
	_ = o.fill()
	if v := o.Getenv("COPILOT_HOME"); v != "" {
		return v
	}
	if x := o.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, ".copilot")
	}
	return filepath.Join(o.Home, ".copilot")
}

// OpenCodeDir is opencode's user folder.
func OpenCodeDir(o Options) string {
	return filepath.Join(PlatformDirs(o).XDG, "opencode")
}

// GeminiDir is Gemini CLI's user folder.
func GeminiDir(o Options) string {
	_ = o.fill()
	return filepath.Join(o.Home, ".gemini")
}

// CursorDir is Cursor's user folder.
func CursorDir(o Options) string {
	_ = o.fill()
	return filepath.Join(o.Home, ".cursor")
}

// WindsurfDir is Windsurf's (Codeium) user folder.
func WindsurfDir(o Options) string {
	_ = o.fill()
	return filepath.Join(o.Home, ".codeium", "windsurf")
}

func locate(id string, o *Options) location {
	d := PlatformDirs(*o)
	p := o.Project
	user := func(path string, k Kind, format string) fileSpec {
		return fileSpec{path: path, kind: k, scope: ScopeUser, format: format}
	}
	proj := func(rel string, k Kind, format string) []fileSpec {
		if p == "" {
			return nil
		}
		return []fileSpec{{path: filepath.Join(p, rel), kind: k, scope: ScopeProject, format: format}}
	}
	var l location
	switch id {
	case ClaudeCode:
		cd := ClaudeDir(*o)
		l.dirs = []string{cd}
		l.bins = []string{"claude"}
		l.files = []fileSpec{
			user(filepath.Join(cd, "settings.json"), KindSettings, "json"),
			user(filepath.Join(o.Home, ".claude.json"), KindMCP, "json"),
			user(filepath.Join(cd, "CLAUDE.md"), KindRules, "text"),
		}
		l.files = append(l.files, proj(".mcp.json", KindMCP, "json")...)
		l.files = append(l.files, proj(filepath.Join(".claude", "settings.json"), KindSettings, "json")...)
		l.files = append(l.files, proj(filepath.Join(".claude", "settings.local.json"), KindSettings, "json")...)
		l.files = append(l.files, proj("CLAUDE.md", KindRules, "text")...)
		l.files = append(l.files, proj("CLAUDE.local.md", KindRules, "text")...)
	case ClaudeDesktop:
		dir := filepath.Join(d.AppData, "Claude")
		l.dirs = []string{dir}
		l.files = []fileSpec{user(filepath.Join(dir, "claude_desktop_config.json"), KindMCP, "json")}
	case Cursor:
		cd := CursorDir(*o)
		l.dirs = []string{cd}
		l.bins = []string{"cursor-agent", "cursor"}
		l.files = []fileSpec{
			user(filepath.Join(cd, "mcp.json"), KindMCP, "jsonc"),
			user(filepath.Join(cd, "hooks.json"), KindHooks, "json"),
			user(filepath.Join(cd, "cli-config.json"), KindSettings, "json"),
		}
		l.files = append(l.files, proj(filepath.Join(".cursor", "mcp.json"), KindMCP, "jsonc")...)
		l.files = append(l.files, proj(filepath.Join(".cursor", "hooks.json"), KindHooks, "json")...)
		l.files = append(l.files, proj(filepath.Join(".cursor", "cli.json"), KindSettings, "json")...)
		l.files = append(l.files, proj(".cursorrules", KindRules, "text")...)
		l.files = append(l.files, proj(filepath.Join(".cursor", "rules", "*.mdc"), KindRules, "text")...)
		l.files = append(l.files, proj("AGENTS.md", KindRules, "text")...)
	case Codex:
		cd := CodexDir(*o)
		l.dirs = []string{cd}
		l.bins = []string{"codex"}
		l.files = []fileSpec{
			user(filepath.Join(cd, "config.toml"), KindSettings, "toml"),
			user(filepath.Join(cd, "AGENTS.md"), KindRules, "text"),
		}
		l.files = append(l.files, proj(filepath.Join(".codex", "config.toml"), KindSettings, "toml")...)
		l.files = append(l.files, proj("AGENTS.md", KindRules, "text")...)
	case OpenCode:
		od := OpenCodeDir(*o)
		l.dirs = []string{od}
		l.bins = []string{"opencode"}
		l.files = []fileSpec{
			user(filepath.Join(od, "opencode.json"), KindSettings, "jsonc"),
			user(filepath.Join(od, "opencode.jsonc"), KindSettings, "jsonc"),
			user(filepath.Join(od, "config.json"), KindSettings, "jsonc"),
			{path: filepath.Join(od, "plugin", "*.js"), kind: KindPlugin, scope: ScopeUser, format: "js"},
			{path: filepath.Join(od, "plugin", "*.ts"), kind: KindPlugin, scope: ScopeUser, format: "js"},
			user(filepath.Join(od, "AGENTS.md"), KindRules, "text"),
		}
		l.files = append(l.files, proj("opencode.json", KindSettings, "jsonc")...)
		l.files = append(l.files, proj("opencode.jsonc", KindSettings, "jsonc")...)
		l.files = append(l.files, proj(filepath.Join(".opencode", "plugin", "*.js"), KindPlugin, "js")...)
		l.files = append(l.files, proj(filepath.Join(".opencode", "plugin", "*.ts"), KindPlugin, "js")...)
		l.files = append(l.files, proj("AGENTS.md", KindRules, "text")...)
	case CopilotCLI:
		cd := CopilotDir(*o)
		l.dirs = []string{cd}
		l.bins = []string{"copilot"}
		l.files = []fileSpec{
			user(filepath.Join(cd, "mcp-config.json"), KindMCP, "json"),
			user(filepath.Join(cd, "config.json"), KindSettings, "json"),
		}
		l.files = append(l.files, proj(filepath.Join(".github", "hooks", "*.json"), KindHooks, "json")...)
		l.files = append(l.files, proj(filepath.Join(".github", "copilot-instructions.md"), KindRules, "text")...)
		l.files = append(l.files, proj(filepath.Join(".github", "instructions", "*.md"), KindRules, "text")...)
		l.files = append(l.files, proj("AGENTS.md", KindRules, "text")...)
	case GeminiCLI:
		gd := GeminiDir(*o)
		l.dirs = []string{gd}
		l.bins = []string{"gemini"}
		l.files = []fileSpec{
			user(filepath.Join(gd, "settings.json"), KindSettings, "jsonc"),
			user(filepath.Join(gd, "GEMINI.md"), KindRules, "text"),
		}
		l.files = append(l.files, proj(filepath.Join(".gemini", "settings.json"), KindSettings, "jsonc")...)
		l.files = append(l.files, proj("GEMINI.md", KindRules, "text")...)
	case VSCode:
		var dirs []string
		for _, product := range []string{"Code", "Code - Insiders", "VSCodium"} {
			dirs = append(dirs, filepath.Join(d.AppData, product, "User"))
		}
		l.dirs = dirs
		l.bins = []string{"code"}
		for _, u := range dirs {
			l.files = append(l.files, user(filepath.Join(u, "mcp.json"), KindMCP, "jsonc"),
				user(filepath.Join(u, "settings.json"), KindSettings, "jsonc"))
		}
		l.files = append(l.files, proj(filepath.Join(".vscode", "mcp.json"), KindMCP, "jsonc")...)
		l.files = append(l.files, proj(filepath.Join(".vscode", "settings.json"), KindSettings, "jsonc")...)
	case Windsurf:
		wd := WindsurfDir(*o)
		l.dirs = []string{wd}
		l.bins = []string{"windsurf"}
		l.files = []fileSpec{
			user(filepath.Join(wd, "mcp_config.json"), KindMCP, "jsonc"),
			user(filepath.Join(wd, "hooks.json"), KindHooks, "json"),
		}
		l.files = append(l.files, proj(filepath.Join(".windsurf", "hooks.json"), KindHooks, "json")...)
		l.files = append(l.files, proj(".windsurfrules", KindRules, "text")...)
		l.files = append(l.files, proj(filepath.Join(".windsurf", "rules", "*.md"), KindRules, "text")...)
	}
	return l
}
