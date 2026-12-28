// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/scan"
)

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func kinds(p *Plan) string {
	var s []string
	for _, k := range p.Kinds() {
		s = append(s, string(k))
	}
	return strings.Join(s, ",")
}

func TestREQ_WP3_ModulePlanPicksModulesWithReasons(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"go service", map[string]string{"go.mod": "module x\n", "main.go": "package main\n", "Dockerfile": "FROM golang\n", ".github/workflows/ci.yml": "on: push\n"},
			"code,secrets,deps,config,ci"},
		{"ai agent", map[string]string{"requirements.txt": "anthropic==0.40\nfastmcp\n", "agent.py": "import anthropic\n", ".mcp.json": "{}"},
			"code,secrets,deps,ai,mcp"},
		{"web app", map[string]string{"package.json": `{"dependencies":{"react":"19"}}`, "src/App.tsx": "export {}", "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n"},
			"code,secrets,deps,config,frontend"},
		{"shop theme", map[string]string{"layout/theme.liquid": "{{ content_for_layout }}", "config/settings_schema.json": "[]"},
			"secrets,cms"},
		{"empty", map[string]string{"README.md": "hello"}, "secrets"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := Make(project(t, c.files))
			if err != nil {
				t.Fatal(err)
			}
			if got := kinds(p); got != c.want {
				t.Errorf("kinds %s, want %s\n%s", got, c.want, p.Text())
			}
			if len(p.Modules) != len(scan.AllKinds) {
				t.Errorf("%d modules, want one per kind", len(p.Modules))
			}
			for _, m := range p.Modules {
				if m.Reason == "" || m.Name == "" {
					t.Errorf("module without a reason: %+v", m)
				}
			}
		})
	}
}

func TestPlan_TextAndSkips(t *testing.T) {
	p, _ := Make(project(t, map[string]string{"go.mod": "module x\n", "a.go": "package a\n", "node_modules/x/index.js": "openai"}))
	txt := p.Text()
	if !strings.Contains(txt, "Module plan") || !strings.Contains(txt, "Skipped:") || !strings.Contains(txt, "1 Go source files") {
		t.Fatalf("text:\n%s", txt)
	}
	for _, m := range p.Modules {
		if m.Kind == scan.KindAI && m.Run {
			t.Error("node_modules must not count as the project's own AI code")
		}
	}
}

// TestREQ_WP3_PlanNamesTheFilesThatAreRead: what the plan names is what the
// scan reads packages from, and nothing else.
func TestREQ_WP3_PlanNamesTheFilesThatAreRead(t *testing.T) {
	for _, c := range []struct {
		file string
		read bool
	}{
		{"build.gradle.kts", true}, {"gradle/libs.versions.toml", true}, {"composer.json", true}, {"Gemfile", true}, {"Pipfile", true}, {"Directory.Packages.props", true},
		{"app.fsproj", true}, {"bun.lock", true}, {"gradle.lockfile", true}, {"requirements-dev.txt", true},
		{"mix.lock", false}, {"pubspec.lock", false}, {"requirements.md", false}, {"test/package.json", false}, {"settings.gradle", false},
	} {
		p, err := Make(project(t, map[string]string{c.file: "x\n"}))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range p.Modules {
			if m.Kind == scan.KindDeps && (m.Run != c.read || c.read && m.Reason != "found "+c.file) {
				t.Errorf("%s: %+v", c.file, m)
			}
		}
	}
}

// TestREQ_WP3_PlanKnowsListsByTheirFolder: requirements/base.txt is a package
// list because of its folder, and notes/base.txt is not one.
func TestREQ_WP3_PlanKnowsListsByTheirFolder(t *testing.T) {
	for file, want := range map[string]string{"requirements/base.txt": "secrets,deps", "api/requirements/base.in": "secrets,deps", "notes/base.txt": "secrets"} {
		p, err := Make(project(t, map[string]string{file: "django==3.2.0\n"}))
		if err != nil {
			t.Fatal(err)
		}
		if got := kinds(p); got != want {
			t.Errorf("%s: kinds %s, want %s", file, got, want)
		}
	}
}
