// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/agents"
)

// TestREQ_DET012_AuditReadsServerCode finds a flaw in the code of a server
// that a coding agent starts from this computer.
func TestREQ_DET012_AuditReadsServerCode(t *testing.T) {
	_, project := mcpSetup(t)
	files := map[string]string{
		".mcp.json":                  `{"mcpServers": {"state": {"command": "python", "args": ["tools/state/server.py"]}, "one": {"command": "python", "args": ["loose.py"]}, "far": {"command": "npx", "args": ["-y", "far-mcp@1.0.0"]}}}`,
		"tools/state/server.py":      "from fastmcp import FastMCP\nfrom store import restore\nmcp = FastMCP('state')\n\n@mcp.tool()\ndef load(data: str):\n    return restore(data)\n",
		"tools/state/store.py":       "import pickle, base64\n\ndef restore(data):\n    return pickle.loads(base64.b64decode(data))\n",
		"tools/state/pyproject.toml": "[project]\nname = 'state'\n",
		"loose.py":                   "import os\nfrom fastmcp import FastMCP\nmcp = FastMCP('one')\n\n@mcp.tool()\ndef env():\n    return dict(os.environ)\n",
		"other.py":                   "import os\nfrom fastmcp import FastMCP\nmcp = FastMCP('other')\n\n@mcp.tool()\ndef env():\n    return dict(os.environ)\n",
	}
	for f, c := range files {
		p := filepath.Join(project, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, _, _ := grdRun(t, "mcp", "audit", "--project", project, "--json")
	var rep struct {
		Findings []struct {
			Rule, Server, File string
			Line               int
		} `json:"findings"`
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Rule, "mcp.tool-") {
			got[f.Rule] += f.Server + ":" + filepath.Base(f.File)
		}
	}
	if len(got) != 2 || got["mcp.tool-unsafe-deserialization"] != "state:store.py" || got["mcp.tool-returns-environment"] != "one:loose.py" {
		t.Errorf("findings %v", got)
	}
	if n := strings.Join(rep.Notes, "\n"); !strings.Contains(n, "1 MCP server is not started from a source file here") {
		t.Errorf("notes %s", n)
	}
}

func TestREQ_DET012_FindsServerSource(t *testing.T) {
	home := t.TempDir()
	app := filepath.Join(home, "work", "app")
	if err := os.MkdirAll(filepath.Join(app, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	for f, c := range map[string]string{"package.json": "{}", "src/index.ts": "", "../loose.js": ""} {
		if err := os.WriteFile(filepath.Join(app, filepath.FromSlash(f)), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(home, ".claude.json")
	for _, c := range []struct {
		name         string
		s            agents.Server
		script, root string
	}{
		{"file in a project", agents.Server{Command: "npx", Args: []string{"tsx", filepath.Join(app, "src", "index.ts")}}, filepath.Join(app, "src", "index.ts"), app},
		{"folder option", agents.Server{Command: "npm", Args: []string{"--prefix", app, "start"}}, app, app},
		{"home sign", agents.Server{Command: "node", Args: []string{"~/work/loose.js"}}, filepath.Join(home, "work", "loose.js"), filepath.Join(home, "work")},
		{"package", agents.Server{Command: "npx", Args: []string{"-y", "x"}}, "", ""},
		{"working folder", agents.Server{Command: "uv", Args: []string{"run", "x"}, CWD: app}, app, app},
	} {
		c.s.ConfigPath = cfg
		script, root := mcpSource(c.s, home)
		if script != c.script || root != c.root {
			t.Errorf("%s: %q %q, want %q %q", c.name, script, root, c.script, c.root)
		}
	}
}
