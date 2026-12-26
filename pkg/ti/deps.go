// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Component is one resolved dependency found in a lockfile.
type Component struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file"` // relative to the project root, slash-separated
	Line      int    `json:"line,omitempty"`
	Direct    bool   `json:"direct"`
	Dev       bool   `json:"dev,omitempty"`
}

// lockfileParsers maps a file name to its parser.
var lockfileParsers = map[string]func(data []byte) ([]Component, error){
	"package-lock.json":      parseNPMLock,
	"npm-shrinkwrap.json":    parseNPMLock,
	"yarn.lock":              parseYarnLock,
	"pnpm-lock.yaml":         parsePNPMLock,
	"go.mod":                 parseGoMod,
	"Pipfile.lock":           parsePipfileLock,
	"poetry.lock":            parseTOMLPackages(EcoPyPI),
	"uv.lock":                parseTOMLPackages(EcoPyPI),
	"Cargo.lock":             parseTOMLPackages(EcoCrates),
	"composer.lock":          parseComposerLock,
	"Gemfile.lock":           parseGemfileLock,
	"packages.lock.json":     parseNuGetLock,
	"gradle.lockfile":        parseGradleLock,
	"requirements.txt":       parseRequirements,
	"requirements-dev.txt":   parseRequirements,
	"requirements-prod.txt":  parseRequirements,
	"requirements_dev.txt":   parseRequirements,
	"requirements-lock.txt":  parseRequirements,
	"requirements.lock":      parseRequirements,
	"requirements-test.txt":  parseRequirements,
	"constraints.txt":        parseRequirements,
	"requirements/base.txt":  parseRequirements,
	"requirements/prod.txt":  parseRequirements,
	"requirements/local.txt": parseRequirements,
}

// LockfileNames lists the file names Kestiro reads.
func LockfileNames() []string {
	out := []string{"bun.lock", "pdm.lock", "pom.xml"} // see readByScan
	for k := range lockfileParsers {
		if !strings.Contains(k, "/") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var skipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, ".venv": true, "venv": true,
	"dist": true, "build": true, "target": true, ".next": true, "__pycache__": true, ".tox": true, ".kestiro": true}

// maxLockfileBytes caps one lockfile.
const maxLockfileBytes = 64 << 20

// FindComponents walks the project folder (skipping vendored and build
// folders) and parses every known lockfile.
func FindComponents(root string) ([]Component, []string, error) {
	var comps []Component
	var warnings, more []string
	err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			if p != root && (skipDirs[de.Name()] || strings.HasPrefix(de.Name(), ".") && de.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		parse, ok := lockfileParsers[de.Name()]
		if !ok {
			// requirements/base.txt style keys
			if i := strings.LastIndex(rel, "/"); i >= 0 {
				parent := rel[:i]
				if j := strings.LastIndex(parent, "/"); j >= 0 {
					parent = parent[j+1:]
				}
				parse, ok = lockfileParsers[parent+"/"+de.Name()]
			}
			if !ok {
				if readByScan(de.Name()) {
					more = append(more, rel)
				}
				return nil
			}
		}
		info, err := de.Info()
		if err != nil || info.Size() > maxLockfileBytes {
			warnings = append(warnings, fmt.Sprintf("skipped %s: too large or unreadable", rel))
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped %s: %v", rel, err))
			return nil
		}
		cs, err := parse(data)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("could not read %s: %v", rel, err))
			return nil
		}
		for i := range cs {
			cs[i].File = rel
			if cs[i].Line == 0 {
				cs[i].Line = lineOf(data, cs[i].Name, cs[i].Version)
			}
		}
		comps = append(comps, cs...)
		return nil
	})
	if err != nil {
		return nil, warnings, fmt.Errorf("read project folder: %w", err)
	}
	cs, notes := componentsOfScan(root, more)
	comps, warnings = append(comps, cs...), append(warnings, notes...)
	return dedupeComponents(comps), warnings, nil
}

func dedupeComponents(in []Component) []Component {
	seen := map[string]int{}
	var out []Component
	for _, c := range in {
		if c.Name == "" || c.Version == "" {
			continue
		}
		k := c.Ecosystem + "\x00" + NormalizePackage(c.Ecosystem, c.Name) + "\x00" + c.Version + "\x00" + c.File
		if i, ok := seen[k]; ok {
			out[i].Direct = out[i].Direct || c.Direct
			out[i].Dev = out[i].Dev && c.Dev
			continue
		}
		seen[k] = len(out)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// lineOf finds the first line naming the package (and version when it is on
// the same line), so findings point at the right place.
func lineOf(data []byte, name, version string) int {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n, first := 0, 0
	for sc.Scan() {
		n++
		l := sc.Text()
		if strings.Contains(l, name) {
			if strings.Contains(l, version) {
				return n
			}
			if first == 0 {
				first = n
			}
		}
	}
	return first
}

func parseNPMLock(data []byte) ([]Component, error) {
	var d struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version         string            `json:"version"`
			Dev             bool              `json:"dev"`
			Link            bool              `json:"link"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []Component
	if len(d.Packages) > 0 {
		root := d.Packages[""]
		direct := map[string]bool{}
		for n := range root.Dependencies {
			direct[n] = true
		}
		for n := range root.DevDependencies {
			direct[n] = true
		}
		for p, pkg := range d.Packages {
			if p == "" || pkg.Link || pkg.Version == "" {
				continue
			}
			i := strings.LastIndex(p, "node_modules/")
			if i < 0 {
				continue
			}
			name := p[i+len("node_modules/"):]
			top := strings.Count(p, "node_modules/") == 1
			out = append(out, Component{Ecosystem: EcoNPM, Name: name, Version: pkg.Version, Direct: top && direct[name], Dev: pkg.Dev})
		}
		return out, nil
	}
	// lockfileVersion 1: nested "dependencies".
	type v1 struct {
		Version      string                     `json:"version"`
		Dev          bool                       `json:"dev"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	var walk func(m map[string]json.RawMessage, depth int)
	walk = func(m map[string]json.RawMessage, depth int) {
		if depth > 64 {
			return
		}
		for name, raw := range m {
			var x v1
			if json.Unmarshal(raw, &x) != nil {
				continue
			}
			if x.Version != "" && !strings.HasPrefix(x.Version, "file:") {
				out = append(out, Component{Ecosystem: EcoNPM, Name: name, Version: x.Version, Direct: depth == 0, Dev: x.Dev})
			}
			walk(x.Dependencies, depth+1)
		}
	}
	walk(d.Dependencies, 0)
	return out, nil
}

// splitSpec splits "name@range" or "@scope/name@range".
func splitSpec(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i]
	}
	return s
}

func parseYarnLock(data []byte) ([]Component, error) {
	var out []Component
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var names []string
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' && strings.HasSuffix(line, ":") {
			names = nil
			head := strings.TrimSuffix(line, ":")
			for _, spec := range strings.Split(head, ",") {
				n := splitSpec(spec)
				if strings.HasPrefix(n, "__metadata") || n == "" {
					continue
				}
				names = append(names, n)
			}
			continue
		}
		t := strings.TrimSpace(line)
		if len(names) > 0 && strings.HasPrefix(t, "version") {
			v := strings.TrimSpace(strings.TrimPrefix(t, "version"))
			v = strings.Trim(strings.TrimSpace(strings.TrimPrefix(v, ":")), `"`)
			seen := map[string]bool{}
			for _, n := range names {
				n = strings.TrimSuffix(n, "@npm")
				if i := strings.Index(n, "@npm:"); i > 0 {
					n = n[:i]
				}
				if !seen[n] {
					seen[n] = true
					out = append(out, Component{Ecosystem: EcoNPM, Name: n, Version: v})
				}
			}
			names = nil
		}
	}
	return out, sc.Err()
}

func parsePNPMLock(data []byte) ([]Component, error) {
	var d struct {
		Importers map[string]struct {
			Dependencies    map[string]any `yaml:"dependencies"`
			DevDependencies map[string]any `yaml:"devDependencies"`
		} `yaml:"importers"`
		Dependencies    map[string]any            `yaml:"dependencies"`
		DevDependencies map[string]any            `yaml:"devDependencies"`
		Packages        map[string]map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	direct := map[string]bool{}
	for n := range d.Dependencies {
		direct[n] = true
	}
	for n := range d.DevDependencies {
		direct[n] = true
	}
	for _, imp := range d.Importers {
		for n := range imp.Dependencies {
			direct[n] = true
		}
		for n := range imp.DevDependencies {
			direct[n] = true
		}
	}
	var out []Component
	for key, meta := range d.Packages {
		k := strings.TrimPrefix(key, "/")
		if i := strings.Index(k, "("); i > 0 {
			k = k[:i]
		}
		var name, ver string
		if i := strings.LastIndex(k, "@"); i > 0 {
			name, ver = k[:i], k[i+1:]
		} else if i := strings.LastIndex(k, "/"); i > 0 { // lockfile v5: /name/1.2.3
			name, ver = k[:i], k[i+1:]
		}
		if v, ok := meta["version"].(string); ok && v != "" {
			ver = v
		}
		if name == "" || ver == "" {
			continue
		}
		dev, _ := meta["dev"].(bool)
		out = append(out, Component{Ecosystem: EcoNPM, Name: name, Version: ver, Direct: direct[name], Dev: dev})
	}
	return out, nil
}

func parseGoMod(data []byte) ([]Component, error) {
	var out []Component
	sc := bufio.NewScanner(bytes.NewReader(data))
	inBlock := false
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		indirect := strings.Contains(line, "// indirect")
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "require (":
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		case !inBlock:
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			out = append(out, Component{Ecosystem: EcoGo, Name: f[0], Version: f[1], Line: n, Direct: !indirect})
		}
	}
	return out, sc.Err()
}

var reqLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!-]+)`)

func parseRequirements(data []byte) ([]Component, error) {
	var out []Component
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if i := strings.Index(line, ";"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		m := reqLine.FindStringSubmatch(line)
		if m == nil {
			continue // unpinned requirement: no exact version to check
		}
		out = append(out, Component{Ecosystem: EcoPyPI, Name: m[1], Version: m[3], Line: n, Direct: true})
	}
	return out, sc.Err()
}

func parsePipfileLock(data []byte) ([]Component, error) {
	var d map[string]json.RawMessage
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []Component
	for _, sect := range []string{"default", "develop"} {
		var m map[string]struct {
			Version string `json:"version"`
		}
		if raw, ok := d[sect]; ok && json.Unmarshal(raw, &m) == nil {
			for name, p := range m {
				v := strings.TrimPrefix(strings.TrimPrefix(p.Version, "=="), "=")
				if v != "" {
					out = append(out, Component{Ecosystem: EcoPyPI, Name: name, Version: v, Dev: sect == "develop"})
				}
			}
		}
	}
	return out, nil
}

// parseTOMLPackages reads the [[package]] tables of poetry.lock, uv.lock and
// Cargo.lock without a full TOML parser: only name and version are needed.
func parseTOMLPackages(eco string) func([]byte) ([]Component, error) {
	return func(data []byte) ([]Component, error) {
		var out []Component
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		in := false
		var name, ver string
		start := 0
		n := 0
		flush := func() {
			if in && name != "" && ver != "" {
				out = append(out, Component{Ecosystem: eco, Name: name, Version: ver, Line: start})
			}
			name, ver = "", ""
		}
		for sc.Scan() {
			n++
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "[") {
				flush()
				in = line == "[[package]]"
				start = n
				continue
			}
			if !in {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
		flush()
		return out, sc.Err()
	}
}

func parseComposerLock(data []byte) ([]Component, error) {
	var d struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []Component
	for _, p := range d.Packages {
		out = append(out, Component{Ecosystem: EcoPackagist, Name: p.Name, Version: strings.TrimPrefix(p.Version, "v")})
	}
	for _, p := range d.PackagesDev {
		out = append(out, Component{Ecosystem: EcoPackagist, Name: p.Name, Version: strings.TrimPrefix(p.Version, "v"), Dev: true})
	}
	return out, nil
}

var gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9._-]+) \(([^)\s]+)\)$`)

func parseGemfileLock(data []byte) ([]Component, error) {
	var out []Component
	sc := bufio.NewScanner(bytes.NewReader(data))
	inSpecs := false
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "specs:" {
			inSpecs = true
			continue
		}
		if line != "" && line[0] != ' ' {
			inSpecs = false
		}
		if !inSpecs {
			continue
		}
		if m := gemSpec.FindStringSubmatch(line); m != nil {
			v := m[2]
			if i := strings.Index(v, "-"); i > 0 { // platform suffix, e.g. 1.15.4-x86_64-linux
				v = v[:i]
			}
			out = append(out, Component{Ecosystem: EcoRubyGems, Name: m[1], Version: v, Line: n})
		}
	}
	return out, sc.Err()
}

func parseNuGetLock(data []byte) ([]Component, error) {
	var d struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	var out []Component
	for _, fw := range d.Dependencies {
		for name, p := range fw {
			if p.Resolved == "" || p.Type == "Project" {
				continue
			}
			out = append(out, Component{Ecosystem: EcoNuGet, Name: name, Version: p.Resolved, Direct: p.Type == "Direct"})
		}
	}
	return out, nil
}

func parseGradleLock(data []byte) ([]Component, error) {
	var out []Component
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, _, _ := strings.Cut(line, "=")
		f := strings.Split(coord, ":")
		if len(f) != 3 {
			continue
		}
		out = append(out, Component{Ecosystem: EcoMaven, Name: f[0] + ":" + f[1], Version: f[2], Line: n})
	}
	return out, sc.Err()
}
