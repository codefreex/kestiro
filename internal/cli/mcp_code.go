// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/mcpaudit"
	"github.com/codefreex/kestiro/pkg/scan"
)

// mcpServerCode checks the source code of the MCP servers that run from a
// file on this computer (DET-012). The code is only read, never started.
func mcpServerCode(ctx context.Context, inv *agents.Inventory) ([]mcpaudit.Finding, []string) {
	var out []mcpaudit.Finding
	var notes []string
	elsewhere := 0
	done := map[string]bool{}
	for _, s := range inv.Servers {
		if s.Disabled || s.Command == "" {
			continue
		}
		script, root := mcpSource(s, inv.Home)
		if script == "" {
			elsewhere++
			continue
		}
		if done[root+"|"+script] {
			continue
		}
		done[root+"|"+script] = true
		o := scan.Options{Root: root, Kinds: []scan.Kind{scan.KindMCP}, Offline: true}
		if !mcpProjectRoot(root) { // a single script between other files
			rel, err := filepath.Rel(root, script)
			if err != nil {
				continue
			}
			o.Files = []string{filepath.ToSlash(rel)}
		}
		sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res, err := scan.Run(sctx, o)
		cancel()
		if err != nil {
			notes = append(notes, fmt.Sprintf("The code of %s could not be checked: %v", s.Name, err))
			continue
		}
		for _, h := range res.Hits {
			out = append(out, mcpaudit.Finding{Rule: h.RuleID, Severity: h.Severity, Agent: s.Agent, Server: s.Name,
				File: filepath.Join(root, filepath.FromSlash(h.File)), Line: h.Line,
				Title: h.Title, Detail: h.Description, Fix: h.Remediation, Evidence: strings.TrimSpace(h.Snippet)})
		}
	}
	if elsewhere > 0 {
		notes = append(notes, fmt.Sprintf("%d MCP server%s not started from a source file here, so only the settings were checked and not the code.", elsewhere, map[bool]string{true: " is", false: "s are"}[elsewhere == 1]))
	}
	return out, notes
}

var mcpSourceExt = map[string]bool{".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".mts": true, ".go": true, ".cs": true, ".csproj": true}

// mcpSource finds the source file that a server is started from, and the
// project folder around it.
func mcpSource(s agents.Server, home string) (script, root string) {
	base := s.CWD
	if base == "" {
		base = s.Project
	}
	if base == "" {
		base = filepath.Dir(s.ConfigPath)
	}
	full := func(p string) string {
		if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
			return filepath.Join(home, p[2:])
		}
		if !filepath.IsAbs(p) {
			return filepath.Join(base, p)
		}
		return filepath.Clean(p)
	}
	args := append([]string{s.Command}, s.Args...)
	for i, a := range args { // uv --directory X run server.py, npm --prefix X start
		k, v, ok := strings.Cut(a, "=")
		if !ok && i+1 < len(args) {
			v = args[i+1]
		}
		switch k {
		case "--directory", "--project", "--prefix", "-C", "--cwd":
			if fi, err := os.Stat(full(v)); v != "" && err == nil && fi.IsDir() {
				base = full(v)
			}
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(a) > 1024 {
			continue
		}
		p := full(a)
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().IsRegular() && mcpSourceExt[strings.ToLower(filepath.Ext(p))] {
			script = p
			break
		}
		if fi.IsDir() && a != "." && mcpProjectRoot(p) {
			return p, p
		}
	}
	if script == "" {
		if base != filepath.Dir(s.ConfigPath) && mcpProjectRoot(base) {
			return base, base
		}
		return "", ""
	}
	root = filepath.Dir(script)
	for dir, n := root, 0; n < 4 && dir != home && dir != filepath.Dir(dir); dir, n = filepath.Dir(dir), n+1 {
		if mcpProjectRoot(dir) {
			return script, dir
		}
	}
	return script, root
}

func mcpProjectRoot(dir string) bool {
	for _, f := range []string{"package.json", "pyproject.toml", "setup.py", "requirements.txt", "go.mod"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}
