// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// TestREQ_FIX007_TheTestsOfTheRightProject: a repository can hold several
// projects. A fix is checked with the tests of the one it changes.
func TestREQ_FIX007_TheTestsOfTheRightProject(t *testing.T) {
	js := `{"name":"x","version":"1.0.0","scripts":{"test":"node --test","build":"node build.js"}}`
	for _, c := range []struct {
		name        string
		files       map[string]string
		file        string
		pc          config.Project
		test, build string // "" leaves it to the engine
	}{
		{"a package in a folder of a Python project", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "web/package.json": js, "web/package-lock.json": "{}"}, "web/package-lock.json", config.Project{}, "", "cd web && exec npm run build"},
		{"with the settings that kestiro init wrote", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "web/package.json": js}, "web/package.json", config.Project{TestCommand: "python -m unittest"}, "", "cd web && exec npm run build"},
		{"two languages in one folder", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "package.json": js, "app.py": ""}, "app.py", config.Project{}, "", ""},
		{"the other one of them", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "package.json": js, "app.js": ""}, "app.js", config.Project{}, "", "npm run build"},
		{"one project", map[string]string{"package.json": js, "src/app.js": ""}, "src/app.js", config.Project{}, "", "npm run build"},
		{"a person chose the tests", map[string]string{"package.json": js, "src/app.js": ""}, "src/app.js", config.Project{TestCommand: "npm run test:unit"}, "npm run test:unit", "npm run build"},
		{"a person chose them for a folder", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "web/package.json": js}, "web/package.json", config.Project{TestCommand: "make check"}, "make check", "cd web && exec npm run build"},
		{"a person chose them for another language", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n", "web/package.json": js}, "web/package.json", config.Project{TestCommand: "pytest -x"}, "", "cd web && exec npm run build"},
		{"a workspace", map[string]string{"package.json": `{"name":"x","private":true,"workspaces":["packages/*"],"scripts":{"test":"npm test --workspaces"}}`, "package-lock.json": "{}",
			"packages/a/package.json": js, "packages/a/index.js": ""}, "packages/a/index.js", config.Project{}, "npm test", ""},
	} {
		root := t.TempDir()
		for name, text := range c.files {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		test, build := fixCommands(root, c.file, "", "", &c.pc)
		if test != c.test || build != c.build {
			t.Errorf("%s: %q and %q, want %q and %q", c.name, test, build, c.test, c.build)
		}
		if test, build := fixCommands(root, c.file, "make check", "make", &c.pc); test != "make check" || build != "make" {
			t.Errorf("%s: the command line does not win: %q and %q", c.name, test, build)
		}
	}
}
