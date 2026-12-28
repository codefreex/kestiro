// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/safeyaml"
	"go.yaml.in/yaml/v3"
)

// Project is a project's settings (04-cli-spec section 6). Kestiro reads the
// user's own copy under ~/.kestiro/projects/. The copy inside a repository
// (.kestiro/project.yaml) is read only when the user passes --repo-config,
// because nothing in the code under review may steer Kestiro.
type Project struct {
	Name              string   `yaml:"name" json:"name"`
	Root              string   `yaml:"root,omitempty" json:"root,omitempty"`
	Languages         []string `yaml:"languages,omitempty" json:"languages,omitempty"`
	PackageManagers   []string `yaml:"package_managers,omitempty" json:"package_managers,omitempty"`
	TestCommand       string   `yaml:"test_command,omitempty" json:"test_command,omitempty"`
	BuildCommand      string   `yaml:"build_command,omitempty" json:"build_command,omitempty"`
	EntryPoints       []string `yaml:"entry_points,omitempty" json:"entry_points,omitempty"`
	ProtectedBranches []string `yaml:"protected_branches,omitempty" json:"protected_branches,omitempty"`
}

// RepoProjectFile is the shared copy inside a repository.
const RepoProjectFile = ".kestiro/project.yaml"

// UserProjectPath is where the user's copy of a project's settings lives:
// <home>/projects/<folder-name>-<hash of absolute path>/project.yaml.
func UserProjectPath(home, dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve project folder: %w", err)
	}
	key := filepath.ToSlash(filepath.Clean(abs))
	if isWindows() {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	slug := slugRe.ReplaceAllString(strings.ToLower(filepath.Base(abs)), "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "project"
	}
	if len(slug) > 40 {
		slug = slug[:40]
	}
	return filepath.Join(home, "projects", slug+"-"+hex.EncodeToString(sum[:])[:12], "project.yaml"), nil
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// LoadProject reads the user's copy for dir. When allowRepo is true and the
// user has no copy, the repository's .kestiro/project.yaml is used. The bool
// result reports whether any file was found.
func LoadProject(home, dir string, allowRepo bool) (*Project, string, error) {
	p, err := UserProjectPath(home, dir)
	if err != nil {
		return nil, "", err
	}
	paths := []string{p}
	if allowRepo {
		paths = append(paths, filepath.Join(dir, filepath.FromSlash(RepoProjectFile)))
	}
	for i, path := range paths {
		read := os.ReadFile
		if i > 0 {
			// The repository's copy is untrusted: small regular files only.
			read = readSmall
		}
		b, err := read(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("read %s: %w", path, err)
		}
		if err := safeyaml.Check(b); err != nil {
			return nil, "", fmt.Errorf("project settings %s: %w", path, err)
		}
		var proj Project
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&proj); err != nil {
			return nil, "", fmt.Errorf("project settings %s: %w", path, friendlyYAML(err))
		}
		return &proj, path, nil
	}
	return nil, "", nil
}

// SaveProject writes p to path (0600).
func SaveProject(path string, p *Project) error {
	var buf bytes.Buffer
	buf.WriteString("# Kestiro project settings. Written by kestiro init; edit freely.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(p); err != nil {
		return fmt.Errorf("encode project settings: %w", err)
	}
	return writeFile(path, buf.Bytes())
}

// Detection limits keep init fast on large repositories.
const (
	maxDetectFiles = 50000
	maxDetectDepth = 8
)

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, "target": true, ".venv": true, "venv": true, "env": true, "__pycache__": true,
	".next": true, ".nuxt": true, ".idea": true, ".vscode": true, "bin": true, "obj": true,
	".kestiro": true, ".tox": true, ".gradle": true, "coverage": true, ".terraform": true,
	"Pods": true, ".dart_tool": true, "_build": true, "deps": true,
}

var extLang = map[string]string{
	".go": "go", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".py": "python", ".rb": "ruby", ".php": "php", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
	".cs": "csharp", ".rs": "rust", ".swift": "swift", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp",
	".hpp": "cpp", ".cxx": "cpp", ".scala": "scala", ".ex": "elixir", ".exs": "elixir", ".dart": "dart",
	".sol": "solidity", ".tf": "terraform", ".vue": "vue", ".svelte": "svelte", ".lua": "lua",
	".m": "objective-c", ".sh": "shell", ".bash": "shell", ".ps1": "powershell", ".r": "r", ".R": "r",
	".clj": "clojure", ".hs": "haskell", ".erl": "erlang", ".fs": "fsharp", ".zig": "zig",
}

// manifests maps a file name to the package manager it signals.
var manifests = map[string]string{
	"pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn", "bun.lockb": "bun", "bun.lock": "bun",
	"package-lock.json": "npm", "package.json": "node",
	"go.mod":      "go",
	"Cargo.toml":  "cargo",
	"poetry.lock": "poetry", "uv.lock": "uv", "Pipfile": "pipenv", "requirements.txt": "pip",
	"pyproject.toml": "pip", "setup.py": "pip",
	"Gemfile":       "bundler",
	"composer.json": "composer",
	"pom.xml":       "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
	"mix.exs":       "mix",
	"pubspec.yaml":  "pub",
	"Package.swift": "swiftpm",
}

// Detect inspects file names and package manifests in dir to suggest project
// settings. It reads manifests only as data (which scripts exist), never runs
// anything, and never reads files meant as instructions (README, agent notes,
// .kestiro/ inside the repository).
func Detect(dir string) (*Project, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve project folder: %w", err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("project folder: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", abs)
	}
	langCount := map[string]int{}
	// rootPM are package managers found at the top level; subPM deeper.
	rootPM := map[string]bool{}
	subPM := map[string]bool{}
	files := 0
	err = filepath.WalkDir(abs, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(abs, path)
		depth := 0
		if rel != "." {
			depth = strings.Count(filepath.ToSlash(rel), "/") + 1
		}
		if d.IsDir() {
			if rel != "." && (skipDirs[d.Name()] || depth > maxDetectDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		files++
		if files > maxDetectFiles {
			return fs.SkipAll
		}
		name := d.Name()
		if pm, ok := manifests[name]; ok {
			if depth == 1 {
				rootPM[pm] = true
			} else if depth <= 3 {
				subPM[pm] = true
			}
		}
		if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".sln") || strings.HasSuffix(name, ".fsproj") {
			if depth <= 3 {
				if depth == 1 {
					rootPM["dotnet"] = true
				} else {
					subPM["dotnet"] = true
				}
			}
		}
		if lang, ok := extLang[filepath.Ext(name)]; ok {
			langCount[lang]++
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look through %s: %w", abs, err)
	}

	p := &Project{
		Name:              filepath.Base(abs),
		Root:              abs,
		ProtectedBranches: []string{"main", "master", "release/*"},
	}
	type lc struct {
		lang string
		n    int
	}
	var langs []lc
	for l, n := range langCount {
		langs = append(langs, lc{l, n})
	}
	sort.Slice(langs, func(i, j int) bool {
		if langs[i].n != langs[j].n {
			return langs[i].n > langs[j].n
		}
		return langs[i].lang < langs[j].lang
	})
	for _, l := range langs {
		p.Languages = append(p.Languages, l.lang)
	}
	p.PackageManagers = normalisePMs(rootPM, subPM)
	p.TestCommand, p.BuildCommand = commandsFor(abs, rootPM, subPM)
	return p, nil
}

func normalisePMs(root, sub map[string]bool) []string {
	all := map[string]bool{}
	for k := range root {
		all[k] = true
	}
	for k := range sub {
		all[k] = true
	}
	// package.json alone means npm; a lockfile names the tool more precisely.
	if all["node"] {
		delete(all, "node")
		if !all["pnpm"] && !all["yarn"] && !all["bun"] {
			all["npm"] = true
		}
	}
	// pip is implied by poetry, uv and pipenv.
	if all["poetry"] || all["uv"] || all["pipenv"] {
		delete(all, "pip")
	}
	out := make([]string, 0, len(all))
	for k := range all {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// commandsFor suggests test and build commands from a fixed table. Script
// contents are never copied: only which standard scripts exist is checked.
func commandsFor(root string, rootPM, subPM map[string]bool) (test, build string) {
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		return err == nil
	}
	type eco struct {
		has   bool
		test  func() string
		build func() string
	}
	jsTool := func() string {
		switch {
		case rootPM["pnpm"]:
			return "pnpm"
		case rootPM["yarn"]:
			return "yarn"
		case rootPM["bun"]:
			return "bun"
		}
		return "npm"
	}
	scripts := packageScripts(filepath.Join(root, "package.json"))
	pyRunner := func() string {
		switch {
		case rootPM["poetry"]:
			return "poetry run "
		case rootPM["uv"]:
			return "uv run "
		case rootPM["pipenv"]:
			return "pipenv run "
		}
		return ""
	}
	usesPytest := func() bool {
		if exists("pytest.ini") || exists("conftest.py") || exists("tests/conftest.py") {
			return true
		}
		for _, f := range []string{"pyproject.toml", "requirements.txt", "requirements-dev.txt", "setup.cfg", "tox.ini"} {
			if b, err := readSmall(filepath.Join(root, f)); err == nil && bytes.Contains(bytes.ToLower(b), []byte("pytest")) {
				return true
			}
		}
		return false
	}
	ecos := []eco{
		{rootPM["node"] || rootPM["npm"] || rootPM["pnpm"] || rootPM["yarn"] || rootPM["bun"], func() string {
			if scripts["test"] {
				if jsTool() == "npm" {
					return "npm test"
				}
				return jsTool() + " test"
			}
			return ""
		}, func() string {
			if scripts["build"] {
				return jsTool() + " run build"
			}
			return ""
		}},
		{rootPM["go"], func() string { return "go test ./..." }, func() string { return "go build ./..." }},
		{rootPM["cargo"], func() string { return "cargo test" }, func() string { return "cargo build" }},
		{rootPM["pip"] || rootPM["poetry"] || rootPM["uv"] || rootPM["pipenv"], func() string {
			if usesPytest() {
				return pyRunner() + "pytest"
			}
			return pyRunner() + "python -m unittest"
		}, func() string { return "" }},
		{rootPM["maven"], func() string { return "mvn test" }, func() string { return "mvn package" }},
		{rootPM["gradle"], func() string {
			return gradleCmd(exists, "test")
		}, func() string {
			return gradleCmd(exists, "build")
		}},
		{rootPM["dotnet"], func() string { return "dotnet test" }, func() string { return "dotnet build" }},
		{rootPM["bundler"], func() string {
			if exists("spec") {
				return "bundle exec rspec"
			}
			return "bundle exec rake test"
		}, func() string { return "" }},
		{rootPM["composer"], func() string {
			if exists("phpunit.xml") || exists("phpunit.xml.dist") {
				return "vendor/bin/phpunit"
			}
			return ""
		}, func() string { return "" }},
		{rootPM["mix"], func() string { return "mix test" }, func() string { return "mix compile" }},
		{rootPM["pub"], func() string { return "dart test" }, func() string { return "" }},
		{rootPM["swiftpm"], func() string { return "swift test" }, func() string { return "swift build" }},
	}
	for _, e := range ecos {
		if !e.has {
			continue
		}
		if test == "" {
			test = e.test()
		}
		if build == "" {
			build = e.build()
		}
		if test != "" && build != "" {
			break
		}
	}
	return test, build
}

// packageScripts returns which script names exist in package.json. The
// script bodies are ignored on purpose.
func packageScripts(path string) map[string]bool {
	out := map[string]bool{}
	b, err := readSmall(path)
	if err != nil {
		return out
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(b, &pkg) != nil {
		return out
	}
	for name, body := range pkg.Scripts {
		// npm's placeholder script fails on purpose; treat it as missing.
		if name == "test" && strings.Contains(body, "no test specified") {
			continue
		}
		out[name] = true
	}
	return out
}

// readSmall reads a small regular file from the repository. Links, pipes
// and devices are refused: a repository under review could otherwise point
// package.json at a FIFO or /dev/zero and hang kestiro init, or at a file
// outside the project.
func readSmall(path string) ([]byte, error) {
	const limit = 1 << 20
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if lst.Size() > limit {
		return nil, fmt.Errorf("%s is too large to inspect", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if buf.Len() > limit {
		return nil, fmt.Errorf("%s is too large to inspect", path)
	}
	return buf.Bytes(), nil
}

// gradleCmd is the wrapper on this computer: gradlew.bat on Windows, ./gradlew elsewhere.
func gradleCmd(exists func(string) bool, goal string) string {
	if runtime.GOOS == "windows" && exists("gradlew.bat") {
		return "gradlew.bat " + goal
	}
	if exists("gradlew") {
		return "./gradlew " + goal
	}
	return "gradle " + goal
}
