// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package sbom builds software bills of materials (DET-006): CycloneDX 1.6
// and SPDX 2.3 JSON from the project's lockfiles and manifests, including AI components
// (model files, models used through an API, datasets and MCP servers), and
// checks dependency licences against the project's own licence.
package sbom

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// AIKind classifies an AI component.
type AIKind string

const (
	AIModelFile AIKind = "model-file" // weights stored in the repository
	AIModelRef  AIKind = "model"      // a hosted or hub model named in code
	AIDataset   AIKind = "dataset"
	AIMCPServer AIKind = "mcp-server"
)

// AIComponent is a model, dataset or MCP server the project uses.
type AIComponent struct {
	Kind     AIKind `json:"kind"`
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	Where    string `json:"where"`
	// Command or URL for MCP servers.
	Endpoint string `json:"endpoint,omitempty"`
	Format   string `json:"format,omitempty"`
}

// Doc is the bill of materials before it is written in a format.
type Doc struct {
	Project        string         `json:"project"`
	ProjectVersion string         `json:"project_version,omitempty"`
	ProjectLicense string         `json:"project_license,omitempty"`
	Packages       []deps.Package `json:"packages"`
	AI             []AIComponent  `json:"ai_components"`
	// Open lists the files with packages that are not in the bill, because no
	// exact version of them is written down.
	Open        []deps.Open `json:"dependencies_not_checked,omitempty"`
	Created     time.Time   `json:"created"`
	ToolVersion string      `json:"tool_version"`
	serial      string
}

// New assembles a document. Duplicate package versions found in several
// lockfiles are merged.
func New(project, version string, pkgs []deps.Package, ai []AIComponent, toolVersion string, now time.Time) *Doc {
	seen := map[string]int{}
	var uniq []deps.Package
	for _, p := range pkgs {
		if p.Version == "" {
			continue
		}
		k := p.Key()
		if i, ok := seen[k]; ok {
			if uniq[i].License == "" {
				uniq[i].License = p.License
			}
			if p.Direct {
				uniq[i].Direct = true
			}
			if !p.Dev {
				uniq[i].Dev = false
			}
			continue
		}
		seen[k] = len(uniq)
		uniq = append(uniq, p)
	}
	sort.SliceStable(uniq, func(i, j int) bool { return uniq[i].PURL() < uniq[j].PURL() })
	return &Doc{Project: project, ProjectVersion: version, Packages: uniq, AI: ai, Created: now.UTC().Truncate(time.Second), ToolVersion: toolVersion, serial: newUUID()}
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

var (
	hfModelRe   = regexp.MustCompile(`from_pretrained\(\s*["']([\w.\-]+/[\w.\-]+)["']|hf_hub_download\(\s*(?:repo_id\s*=\s*)?["']([\w.\-]+/[\w.\-]+)["']|pipeline\([^)]*model\s*=\s*["']([\w.\-]+/[\w.\-]+)["']`)
	apiModelRe  = regexp.MustCompile(`\bmodel["']?\s*[:=]\s*["']((?:gpt-|o[134]-|o[134]["']|chatgpt-|claude-|gemini-|mistral-|codestral|llama|command-r|grok-|deepseek-|qwen)[\w.:\-]*)["']`)
	datasetRe   = regexp.MustCompile(`load_dataset\(\s*["']([\w.\-]+(?:/[\w.\-]+)?)["']`)
	modelFileEx = map[string]string{".gguf": "GGUF", ".safetensors": "safetensors", ".onnx": "ONNX", ".pt": "PyTorch", ".pth": "PyTorch",
		".ckpt": "checkpoint", ".h5": "Keras HDF5", ".keras": "Keras", ".tflite": "TensorFlow Lite", ".pkl": "pickle", ".joblib": "joblib", ".mlmodel": "Core ML"}
	mcpConfigNames = map[string]bool{".mcp.json": true, "mcp.json": true, "claude_desktop_config.json": true, "mcp_config.json": true}
)

func providerOf(model string) string {
	m := strings.ToLower(model)
	switch {
	case strings.HasPrefix(m, "gpt-") || strings.HasPrefix(m, "chatgpt") || (len(m) >= 2 && m[0] == 'o' && m[1] >= '1' && m[1] <= '9'):
		return "OpenAI"
	case strings.HasPrefix(m, "claude"):
		return "Anthropic"
	case strings.HasPrefix(m, "gemini"):
		return "Google"
	case strings.HasPrefix(m, "mistral") || strings.HasPrefix(m, "codestral"):
		return "Mistral"
	case strings.HasPrefix(m, "grok"):
		return "xAI"
	case strings.HasPrefix(m, "command"):
		return "Cohere"
	case strings.HasPrefix(m, "deepseek"):
		return "DeepSeek"
	}
	return ""
}

// FindAI lists AI components in the project files.
func FindAI(fsys fs.FS, files []string) []AIComponent {
	var out []AIComponent
	seen := map[string]bool{}
	add := func(c AIComponent) {
		k := string(c.Kind) + "|" + c.Name
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, c)
	}
	for _, f := range files {
		ext := strings.ToLower(path.Ext(f))
		base := path.Base(f)
		if format, ok := modelFileEx[ext]; ok {
			add(AIComponent{Kind: AIModelFile, Name: f, Where: f, Format: format})
			continue
		}
		if mcpConfigNames[base] || strings.HasSuffix(f, ".cursor/mcp.json") || strings.HasSuffix(f, ".vscode/mcp.json") {
			b, err := fs.ReadFile(fsys, f)
			if err != nil {
				continue
			}
			var cfg struct {
				MCPServers map[string]struct {
					Command string   `json:"command"`
					Args    []string `json:"args"`
					URL     string   `json:"url"`
				} `json:"mcpServers"`
				Servers map[string]struct {
					Command string   `json:"command"`
					Args    []string `json:"args"`
					URL     string   `json:"url"`
				} `json:"servers"`
			}
			if json.Unmarshal(b, &cfg) != nil {
				continue
			}
			for name, s := range cfg.MCPServers {
				add(AIComponent{Kind: AIMCPServer, Name: name, Where: f, Endpoint: mcpEndpoint(s.Command, s.Args, s.URL)})
			}
			for name, s := range cfg.Servers {
				add(AIComponent{Kind: AIMCPServer, Name: name, Where: f, Endpoint: mcpEndpoint(s.Command, s.Args, s.URL)})
			}
			continue
		}
		switch ext {
		case ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".go", ".rb", ".php", ".java", ".ipynb":
		default:
			continue
		}
		b, err := fs.ReadFile(fsys, f)
		if err != nil || len(b) > 4<<20 {
			continue
		}
		text := string(b)
		for _, m := range hfModelRe.FindAllStringSubmatch(text, -1) {
			for _, g := range m[1:] {
				if g != "" {
					add(AIComponent{Kind: AIModelRef, Name: g, Provider: "Hugging Face Hub", Where: f})
				}
			}
		}
		for _, m := range apiModelRe.FindAllStringSubmatch(text, -1) {
			add(AIComponent{Kind: AIModelRef, Name: m[1], Provider: providerOf(m[1]), Where: f})
		}
		for _, m := range datasetRe.FindAllStringSubmatch(text, -1) {
			add(AIComponent{Kind: AIDataset, Name: m[1], Provider: "Hugging Face Hub", Where: f})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// secretFlagRe names command-line options whose value is a credential.
var secretFlagRe = regexp.MustCompile(`(?i)^--?[\w.\-]*(?:key|token|secret|password|passwd|pwd|auth|credential|cookie|dsn)[\w.\-]*$`)

// mcpEndpoint describes how an MCP server is reached, for the SBOM. An SBOM
// is shared, so credentials are removed: URL user info and query strings,
// values of options such as --api-key, and anything pkg/redact recognises
// (keys, tokens, connection-string passwords).
func mcpEndpoint(cmd string, args []string, rawURL string) string {
	if rawURL != "" {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Host != "" {
			u.User = nil
			if u.RawQuery != "" {
				u.RawQuery = "[hidden]"
			}
			u.Fragment = ""
			return redact.String(u.String())
		}
		return redact.String(rawURL)
	}
	parts := []string{cmd}
	hideNext := false
	for _, a := range args {
		switch {
		case hideNext:
			a, hideNext = "[hidden]", false
		case secretFlagRe.MatchString(a):
			hideNext = true
		default:
			if k, _, ok := strings.Cut(a, "="); ok && secretFlagRe.MatchString(k) {
				a = k + "=[hidden]"
			}
		}
		parts = append(parts, a)
	}
	s := redact.String(strings.TrimSpace(strings.Join(parts, " ")))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

// Format names an output format.
type Format string

const (
	CycloneDX Format = "cyclonedx"
	SPDX      Format = "spdx"
)

// ParseFormat reads --format.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "cyclonedx", "cdx", "cyclonedx-json":
		return CycloneDX, nil
	case "spdx", "spdx-json":
		return SPDX, nil
	}
	return "", fmt.Errorf("unknown SBOM format %q (use cyclonedx or spdx)", s)
}

// Write renders the document.
func (d *Doc) Write(f Format) ([]byte, error) {
	var v any
	switch f {
	case CycloneDX:
		v = d.CycloneDX()
	case SPDX:
		v = d.SPDX()
	default:
		return nil, fmt.Errorf("unknown SBOM format %q", f)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
