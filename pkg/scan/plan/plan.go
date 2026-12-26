// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package plan chooses which scan modules to run for a project, with a
// short reason for each, from the files it finds (languages, manifests,
// infrastructure, pipelines, AI libraries, MCP settings, front-end and CMS
// code). It only looks at file names and a few kilobytes of manifests and
// source: nothing is run and nothing in the repository is followed as an
// instruction. `kestiro scan` uses it when --only is not given.
package plan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// Module is one scan module and whether the plan runs it.
type Module struct {
	Kind   scan.Kind `json:"kind"`
	Name   string    `json:"name"`
	Run    bool      `json:"run"`
	Reason string    `json:"reason"`
}

// Plan is the module choice for a project.
type Plan struct {
	Modules   []Module `json:"modules"`
	Languages []string `json:"languages,omitempty"`
	Files     int      `json:"files_looked_at"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Kinds returns the modules the plan runs, in display order.
func (p *Plan) Kinds() []scan.Kind {
	var out []scan.Kind
	for _, m := range p.Modules {
		if m.Run {
			out = append(out, m.Kind)
		}
	}
	return out
}

// Text renders the plan in a few lines.
func (p *Plan) Text() string {
	var run, skip []string
	for _, m := range p.Modules {
		if m.Run {
			run = append(run, fmt.Sprintf("  %s: %s", m.Name, m.Reason))
		} else {
			skip = append(skip, fmt.Sprintf("  %s: %s", m.Name, m.Reason))
		}
	}
	var b strings.Builder
	b.WriteString("Module plan (pass --only to choose yourself):\n")
	b.WriteString(strings.Join(run, "\n"))
	if len(skip) > 0 {
		b.WriteString("\nSkipped:\n")
		b.WriteString(strings.Join(skip, "\n"))
	}
	return b.String()
}

const (
	maxFiles   = 20000
	maxDepth   = 8
	sniffBytes = 8 << 10
	maxSniffed = 400
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	"dist": true, "build": true, "target": true, ".next": true, ".idea": true, ".terraform": true, ".kestiro": true}

var sourceLangs = map[string]string{".go": "Go", ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
	".ts": "TypeScript", ".tsx": "TypeScript", ".jsx": "JavaScript", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".php": "PHP",
	".cs": "C#", ".rs": "Rust", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++", ".swift": "Swift", ".scala": "Scala"}

var manifests = map[string]bool{"go.mod": true, "go.sum": true, "package.json": true, "package-lock.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "requirements.txt": true, "Pipfile.lock": true, "poetry.lock": true, "pyproject.toml": true, "uv.lock": true,
	"Cargo.toml": true, "Cargo.lock": true, "Gemfile.lock": true, "composer.lock": true, "pom.xml": true, "build.gradle": true,
	"build.gradle.kts": true, "packages.lock.json": true, "mix.lock": true, "pubspec.lock": true}

var ciFiles = map[string]bool{".gitlab-ci.yml": true, "bitbucket-pipelines.yml": true, "Jenkinsfile": true, "azure-pipelines.yml": true,
	"azure-pipelines.yaml": true, ".gitlab-ci.yaml": true, "bitbucket-pipelines.yaml": true, ".travis.yml": true, "cloudbuild.yaml": true}

var mcpFiles = map[string]bool{".mcp.json": true, "mcp.json": true, "claude_desktop_config.json": true, "mcp_config.json": true}

var modelExts = map[string]bool{".pt": true, ".pth": true, ".pkl": true, ".pickle": true, ".safetensors": true, ".onnx": true,
	".h5": true, ".keras": true, ".gguf": true, ".ckpt": true, ".joblib": true}

var aiWords = [][]byte{[]byte("openai"), []byte("anthropic"), []byte("langchain"), []byte("llama_index"), []byte("llamaindex"),
	[]byte("transformers"), []byte("@ai-sdk/"), []byte("google.generativeai"), []byte("google-genai"), []byte("@google/genai"),
	[]byte("mistralai"), []byte("cohere"), []byte("ollama"), []byte("crewai"), []byte("autogen"), []byte("litellm"), []byte("bedrock-runtime")}

var mcpWords = [][]byte{[]byte("@modelcontextprotocol/"), []byte("modelcontextprotocol"), []byte("fastmcp"), []byte("mcp.server"), []byte("\"mcpServers\"")}

var feWords = [][]byte{[]byte("\"react\""), []byte("\"vue\""), []byte("\"svelte\""), []byte("\"@angular/core\""), []byte("\"next\""),
	[]byte("\"nuxt\""), []byte("\"vite\""), []byte("\"solid-js\""), []byte("\"preact\"")}

var (
	webServerRe = regexp.MustCompile(`(?m)^\s*(?:<VirtualHost|<Directory|server\s*\{|upstream\s+\S+\s*\{)`)
	// CloudFormation, and Ansible plays and tasks.
	otherConfigRe = regexp.MustCompile(`(?m)^(?:AWSTemplateFormatVersion:|\s+Type:\s*["']?AWS::|- hosts:|-\s+(?:name: .*\r?\n\s+)?(?:ansible\.builtin\.\w+|hosts|become|get_url|shell|apt|yum|lineinfile|template|copy):)`)
)

var siteRe = regexp.MustCompile(`(?:^|/)(?:wp-includes/version\.php|wp-content/(?:mu-)?plugins/[^/]+/[^/]+\.php|wp-content/themes/[^/]+/style\.css|core/lib/Drupal\.php|modules/[a-z0-9_/]+\.info(?:\.yml)?|administrator/manifests/files/joomla\.xml|components/com_[^/]+/[^/]+\.xml)$`)

type signals struct {
	langs     map[string]int
	manifests []string
	config    []string
	ci        []string
	ai        []string
	mcp       []string
	frontend  []string
	cms       []string
	files     int
	sniffed   int
	truncated bool
	system    bool
}

func (s *signals) add(list *[]string, v string) {
	for _, x := range *list {
		if x == v {
			return
		}
	}
	if len(*list) < 20 {
		*list = append(*list, v)
	}
}

func containsAny(b []byte, words [][]byte) string {
	lb := bytes.ToLower(b)
	for _, w := range words {
		if bytes.Contains(lb, bytes.ToLower(w)) {
			return string(bytes.Trim(w, "\"/"))
		}
	}
	return ""
}

func sniff(p string) []byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, sniffBytes)
	n, _ := f.Read(b)
	return b[:n]
}

// Make looks at root and returns its module plan.
func Make(root string) (*Plan, error) {
	s := &signals{langs: map[string]int{}, system: deps.HasSystemPackages(os.DirFS(root))}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (skipDirs[d.Name()] || strings.Count(rel, "/") >= maxDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		s.files++
		if s.files > maxFiles {
			s.truncated = true
			return fs.SkipAll
		}
		s.look(p, rel, d.Name())
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look through %s: %w", root, err)
	}
	return s.plan(), nil
}

func (s *signals) look(p, rel, name string) {
	ext := strings.ToLower(filepath.Ext(name))
	lower := strings.ToLower(name)
	if lang, ok := sourceLangs[ext]; ok {
		s.langs[lang]++
		if s.sniffed < maxSniffed && ext != ".h" {
			s.sniffed++
			b := sniff(p)
			if w := containsAny(b, aiWords); w != "" {
				s.add(&s.ai, w+" in "+rel)
			}
			if w := containsAny(b, mcpWords); w != "" {
				s.add(&s.mcp, w+" in "+rel)
			}
			if ext == ".php" && bytes.Contains(b, []byte("add_action(")) {
				s.add(&s.cms, "WordPress hooks in "+rel)
			}
		}
	}
	if siteRe.MatchString(rel) { // the versions of plugins and modules are checked like packages
		s.add(&s.manifests, rel)
	}
	switch {
	case manifests[name] || strings.HasSuffix(lower, ".csproj") || (strings.HasPrefix(lower, "requirements") && ext == ".txt"):
		s.add(&s.manifests, rel)
		if name == "package.json" || name == "pyproject.toml" || strings.HasPrefix(lower, "requirements") {
			b := sniff(p)
			if w := containsAny(b, aiWords); w != "" {
				s.add(&s.ai, w+" in "+rel)
			}
			if w := containsAny(b, mcpWords); w != "" {
				s.add(&s.mcp, w+" in "+rel)
			}
			if name == "package.json" {
				if w := containsAny(b, feWords); w != "" {
					s.add(&s.frontend, w+" in "+rel)
				}
			}
		}
	case strings.HasPrefix(lower, "dockerfile") || strings.HasSuffix(lower, ".dockerfile") || lower == "containerfile":
		s.add(&s.config, rel)
	case strings.HasPrefix(lower, "docker-compose") || strings.HasPrefix(lower, "compose."):
		s.add(&s.config, rel)
	case ext == ".tf" || ext == ".tfvars" || ext == ".bicep" || name == "Chart.yaml" || name == "kustomization.yaml" || name == "kustomization.yml" || name == "Kustomization" ||
		lower == "nginx.conf" || lower == ".htaccess" || lower == "httpd.conf" || lower == "apache2.conf" || lower == "ansible.cfg" || strings.HasPrefix(name, "Pulumi.") ||
		strings.HasSuffix(lower, ".template.json") || ext == ".conf" && webServerRe.Match(sniff(p)):
		s.add(&s.config, rel)
	case (ext == ".yaml" || ext == ".yml") && strings.HasPrefix(rel, ".github/workflows/"):
		s.add(&s.ci, rel)
	case ciFiles[name] || rel == ".circleci/config.yml":
		s.add(&s.ci, rel)
	case mcpFiles[name] || rel == ".cursor/mcp.json" || rel == ".vscode/mcp.json":
		s.add(&s.mcp, rel)
	case modelExts[ext]:
		s.add(&s.ai, "model file "+rel)
	case ext == ".vue" || ext == ".svelte" || ext == ".html" || ext == ".jsx" || ext == ".tsx":
		s.add(&s.frontend, rel)
	case ext == ".liquid" || name == "wp-config.php" || name == "settings_schema.json" || strings.HasPrefix(rel, "wp-content/"):
		s.add(&s.cms, rel)
	case (ext == ".yaml" || ext == ".yml") && s.sniffed < maxSniffed:
		s.sniffed++
		b := sniff(p)
		if bytes.Contains(b, []byte("apiVersion:")) && bytes.Contains(b, []byte("kind:")) || otherConfigRe.Match(b) {
			s.add(&s.config, rel)
		}
	case ext == ".json" && s.sniffed < maxSniffed:
		s.sniffed++
		if b := sniff(p); bytes.Contains(b, []byte("AWSTemplateFormatVersion")) || bytes.Contains(b, []byte("deploymentTemplate.json#")) || bytes.Contains(b, []byte(`"Type": "AWS::`)) {
			s.add(&s.config, rel)
		}
	}
	if ext == ".tsx" || ext == ".jsx" {
		s.add(&s.frontend, rel)
	}
}

func examples(list []string) string {
	if len(list) > 3 {
		return strings.Join(list[:3], ", ") + fmt.Sprintf(" and %d more", len(list)-3)
	}
	return strings.Join(list, ", ")
}

func (s *signals) plan() *Plan {
	p := &Plan{Files: s.files, Truncated: s.truncated}
	type lc struct {
		lang string
		n    int
	}
	var ls []lc
	total := 0
	for l, n := range s.langs {
		ls = append(ls, lc{l, n})
		total += n
	}
	sort.Slice(ls, func(i, j int) bool {
		if ls[i].n != ls[j].n {
			return ls[i].n > ls[j].n
		}
		return ls[i].lang < ls[j].lang
	})
	var langText []string
	for _, l := range ls {
		p.Languages = append(p.Languages, l.lang)
		if len(langText) < 4 {
			langText = append(langText, fmt.Sprintf("%d %s", l.n, l.lang))
		}
	}
	mod := func(k scan.Kind, run bool, yes, no string) {
		r := yes
		if !run {
			r = no
		}
		name := scan.KindText(k)
		if name != "" {
			name = strings.ToUpper(name[:1]) + name[1:]
		}
		p.Modules = append(p.Modules, Module{Kind: k, Name: name, Run: run, Reason: r})
	}
	mod(scan.KindCode, total > 0, "found "+strings.Join(langText, ", ")+" source files", "no source files in a language Kestiro reads")
	mod(scan.KindSecrets, true, "keys and passwords can sit in any file", "")
	if s.system {
		s.manifests = append([]string{"the packages of a Linux system"}, s.manifests...)
	}
	mod(scan.KindDeps, len(s.manifests) > 0, "found "+examples(s.manifests), "no package manifests or lock files")
	mod(scan.KindConfig, len(s.config) > 0, "found "+examples(s.config), "no container, Kubernetes, cloud, Ansible or web server files")
	mod(scan.KindCI, len(s.ci) > 0, "found "+examples(s.ci), "no CI pipeline files")
	mod(scan.KindAI, len(s.ai) > 0, "found "+examples(s.ai), "no AI libraries or model files")
	mod(scan.KindMCP, len(s.mcp) > 0, "found "+examples(s.mcp), "no MCP servers or settings")
	mod(scan.KindFrontend, len(s.frontend) > 0, "found "+examples(s.frontend), "no front-end code")
	mod(scan.KindCMS, len(s.cms) > 0, "found "+examples(s.cms), "no WordPress or Shopify files")
	if s.truncated {
		for i := range p.Modules {
			if !p.Modules[i].Run && p.Modules[i].Kind != scan.KindCMS {
				p.Modules[i].Run = true
				p.Modules[i].Reason = "the project is large, so this runs to be safe"
			}
		}
	}
	return p
}
