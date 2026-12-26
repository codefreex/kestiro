// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Key is what a fix experience is found by (GAP-109): the weakness (CWE),
// the language and framework, the kinds of the taint source and sink, the
// rule and a short summary of the finding. Most findings have no CVE, so
// the key never depends on one.
type Key struct {
	CWE        string `json:"cwe,omitempty"`
	Language   string `json:"language,omitempty"`
	Framework  string `json:"framework,omitempty"`
	SourceKind string `json:"source_kind,omitempty"`
	SinkKind   string `json:"sink_kind,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Summary    string `json:"summary,omitempty"`
}

var cweRe = regexp.MustCompile(`(?i)^\s*(?:cwe)?[-_ ]?(\d+)\s*$`)

// NormalizeCWE writes a CWE as "CWE-79" ("" when it is not one).
func NormalizeCWE(s string) string {
	if m := cweRe.FindStringSubmatch(s); m != nil {
		return "CWE-" + strings.TrimLeft(m[1], "0")
	}
	return ""
}

func (k Key) normalized() Key {
	k.CWE = NormalizeCWE(k.CWE)
	k.Language = strings.ToLower(strings.TrimSpace(k.Language))
	k.Framework = strings.ToLower(strings.TrimSpace(k.Framework))
	k.SourceKind = strings.ToLower(strings.TrimSpace(k.SourceKind))
	k.SinkKind = strings.ToLower(strings.TrimSpace(k.SinkKind))
	k.RuleID = strings.TrimSpace(k.RuleID)
	k.Kind = strings.ToLower(strings.TrimSpace(k.Kind))
	k.Summary = clip(oneLine(redact.String(k.Summary)), 300)
	return k
}

// KeyFor derives the retrieval key of a finding. root is the project folder
// (used to read the file's imports for the framework); lang overrides the
// language guessed from the file name when the caller knows it better.
func KeyFor(f *core.Finding, root, lang string) Key {
	k := Key{CWE: f.CWE, RuleID: f.RuleID, Kind: f.Kind, Summary: f.Title}
	if lang == "" {
		lang = LanguageOf(f.Location.File)
	}
	k.Language = lang
	text := strings.ToLower(f.Title + "\n" + f.Description + "\n" + f.Location.Snippet + "\n" + f.RuleID)
	k.SinkKind = SinkKind(k.CWE, f.Kind, text)
	k.SourceKind = SourceKind(f.Kind, text)
	k.Framework = FrameworkOf(root, f.Location.File, f.Location.Snippet)
	return k.normalized()
}

var extLang = map[string]string{
	".go": "go", ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".cs": "csharp",
	".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".swift": "swift", ".scala": "scala",
	".ex": "elixir", ".exs": "elixir", ".sh": "shell", ".tf": "terraform", ".yml": "yaml", ".yaml": "yaml", ".json": "json",
	".sql": "sql", ".dockerfile": "docker",
}

var manifestLang = map[string]string{
	"go.mod": "go", "package.json": "javascript", "requirements.txt": "python", "pyproject.toml": "python", "pipfile": "python",
	"gemfile": "ruby", "pom.xml": "java", "build.gradle": "java", "cargo.toml": "rust", "composer.json": "php", "dockerfile": "docker",
}

// LanguageOf guesses the language from a file name.
func LanguageOf(file string) string {
	base := strings.ToLower(filepath.Base(file))
	if l, ok := manifestLang[base]; ok {
		return l
	}
	return extLang[strings.ToLower(filepath.Ext(file))]
}

var cweSink = map[string]string{
	"CWE-89": "sql", "CWE-564": "sql", "CWE-943": "nosql", "CWE-78": "command", "CWE-77": "command", "CWE-88": "command",
	"CWE-79": "html", "CWE-80": "html", "CWE-22": "file-path", "CWE-23": "file-path", "CWE-73": "file-path", "CWE-434": "file-upload",
	"CWE-918": "outbound-request", "CWE-502": "deserialize", "CWE-94": "code-eval", "CWE-95": "code-eval", "CWE-611": "xml-parser",
	"CWE-601": "redirect", "CWE-90": "ldap", "CWE-643": "xpath", "CWE-798": "hardcoded-secret", "CWE-259": "hardcoded-secret",
	"CWE-321": "hardcoded-secret", "CWE-327": "crypto", "CWE-328": "crypto", "CWE-326": "crypto", "CWE-330": "random", "CWE-338": "random",
	"CWE-352": "csrf", "CWE-1321": "object-prototype", "CWE-117": "log", "CWE-532": "log", "CWE-209": "error-message",
	"CWE-287": "auth-check", "CWE-306": "auth-check", "CWE-862": "access-check", "CWE-863": "access-check", "CWE-639": "access-check",
	"CWE-1104": "dependency", "CWE-937": "dependency", "CWE-1035": "dependency", "CWE-1395": "dependency",
	"CWE-16": "config", "CWE-1188": "config", "CWE-693": "config",
}

var kindSink = map[string]string{"deps": "dependency", "secrets": "hardcoded-secret", "config": "config", "ci": "ci-workflow", "mcp": "agent-tool", "ai": "model-prompt"}

var sinkWords = []struct{ word, sink string }{
	{"nosql", "nosql"}, {"sql", "sql"}, {"command", "command"}, {"shell", "command"}, {"exec(", "command"}, {"subprocess", "command"},
	{"xss", "html"}, {"html", "html"}, {"innerhtml", "html"}, {"traversal", "file-path"}, {"path", "file-path"}, {"ssrf", "outbound-request"},
	{"deserial", "deserialize"}, {"pickle", "deserialize"}, {"yaml.load", "deserialize"}, {"eval", "code-eval"}, {"xxe", "xml-parser"},
	{"redirect", "redirect"}, {"ldap", "ldap"}, {"prototype", "object-prototype"}, {"prompt", "model-prompt"},
}

// SinkKind names where untrusted data does harm, from the CWE, the finding
// kind, then words in the finding.
func SinkKind(cwe, kind, text string) string {
	if s, ok := cweSink[NormalizeCWE(cwe)]; ok {
		return s
	}
	if s, ok := kindSink[strings.ToLower(kind)]; ok {
		return s
	}
	text = strings.ToLower(text)
	for _, w := range sinkWords {
		if strings.Contains(text, w.word) {
			return w.sink
		}
	}
	return ""
}

var sourceWords = []struct{ word, source string }{
	{"header", "http-header"}, {"cookie", "cookie"}, {"query param", "http-param"}, {"request.args", "http-param"}, {"req.query", "http-param"},
	{"url.query", "http-param"}, {"$_get", "http-param"}, {"getparameter", "http-param"}, {"parameter", "http-param"}, {"req.params", "http-param"},
	{"request.form", "http-body"}, {"req.body", "http-body"}, {"request body", "http-body"}, {"$_post", "http-body"}, {"request.json", "http-body"},
	{"upload", "file"}, {"os.getenv", "environment"}, {"process.env", "environment"}, {"environment variable", "environment"},
	{"argv", "cli-args"}, {"command line", "cli-args"}, {"tool result", "agent-tool"}, {"model output", "model-output"},
	{"user input", "user-input"}, {"untrusted", "user-input"}, {"request", "http-request"},
}

// SourceKind names where untrusted data comes from, from words in the
// finding ("" when nothing says).
func SourceKind(kind, text string) string {
	switch strings.ToLower(kind) {
	case "secrets", "deps", "config", "ci":
		return ""
	}
	text = strings.ToLower(text)
	for _, w := range sourceWords {
		if strings.Contains(text, w.word) {
			return w.source
		}
	}
	return ""
}

var frameworkWords = []struct{ word, fw string }{
	{"django", "django"}, {"fastapi", "fastapi"}, {"flask", "flask"}, {"express", "express"}, {"@nestjs", "nestjs"}, {"koa", "koa"},
	{"next/", "nextjs"}, {"react", "react"}, {"vue", "vue"}, {"github.com/gin-gonic/gin", "gin"}, {"github.com/labstack/echo", "echo"},
	{"github.com/gofiber/fiber", "fiber"}, {"net/http", "net/http"}, {"org.springframework", "spring"}, {"rails", "rails"},
	{"sinatra", "sinatra"}, {"laravel", "laravel"}, {"symfony", "symfony"}, {"microsoft.aspnetcore", "aspnet"}, {"actix", "actix"},
	{"axum", "axum"}, {"sqlalchemy", "sqlalchemy"}, {"database/sql", "database/sql"}, {"sequelize", "sequelize"}, {"prisma", "prisma"},
}

// FrameworkOf guesses the framework from the imports at the top of the file
// (and the snippet). It reads at most 64 KB of the file.
func FrameworkOf(root, file, snippet string) string {
	text := strings.ToLower(snippet)
	if root != "" && file != "" && !filepath.IsAbs(file) && !strings.Contains(filepath.ToSlash(file), "../") {
		if fh, err := os.Open(filepath.Join(root, filepath.FromSlash(file))); err == nil {
			buf := make([]byte, 64<<10)
			n, _ := fh.Read(buf)
			fh.Close()
			text += "\n" + strings.ToLower(string(buf[:n]))
		}
	}
	for _, w := range frameworkWords {
		if strings.Contains(text, w.word) {
			return w.fw
		}
	}
	return ""
}

// RepoKey identifies a repository without credentials: the remote address
// without scheme, user, password or ".git", or, with no remote, a hash of
// the folder path.
func RepoKey(remote, root string) string {
	r := strings.TrimSpace(remote)
	if r != "" {
		if i := strings.Index(r, "://"); i >= 0 {
			if u, err := url.Parse(r); err == nil && u.Host != "" {
				r = strings.ToLower(u.Hostname()) + u.Path
			} else {
				r = r[i+3:]
			}
		} else if at := strings.Index(r, "@"); at >= 0 && strings.Contains(r[at:], ":") {
			// scp form: git@github.com:acme/shop.git
			rest := r[at+1:]
			c := strings.Index(rest, ":")
			r = strings.ToLower(rest[:c]) + "/" + rest[c+1:]
		}
		if i := strings.LastIndex(r, "@"); i >= 0 && !strings.Contains(r[:i], "/") {
			r = r[i+1:]
		}
		r = strings.TrimSuffix(strings.TrimRight(r, "/"), ".git")
		if r != "" {
			return r
		}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	h := sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(filepath.Clean(abs)))))
	return "local:" + hex.EncodeToString(h[:8])
}

// ---------------------------------------------------------------------------
// Tokens

var (
	tokenSplit = regexp.MustCompile(`[^a-z0-9]+`)
	cweToken   = regexp.MustCompile(`cwe[-_ ]?(\d+)`)
)

var stopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "into": true, "that": true, "this": true, "are": true, "was": true,
	"not": true, "without": true, "its": true, "has": true, "have": true, "can": true, "use": true, "used": true, "uses": true, "of": true,
	"to": true, "in": true, "on": true, "an": true, "a": true, "is": true, "it": true, "be": true, "by": true, "or": true, "as": true,
	"at": true, "line": true, "file": true, "code": true,
}

// Tokens normalizes text into search terms: lower case, CWE numbers kept
// as one term ("cwe79"), stop words dropped, simple plurals folded.
func Tokens(text string) []string {
	t := cweToken.ReplaceAllString(strings.ToLower(text), " cwe$1 ")
	var out []string
	for _, w := range tokenSplit.Split(t, -1) {
		if len(w) < 2 || stopwords[w] {
			continue
		}
		if len(w) > 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = w[:len(w)-1]
		}
		out = append(out, w)
	}
	return out
}

func (k Key) text() string {
	return strings.Join([]string{k.CWE, k.Language, k.Framework, k.SourceKind, k.SinkKind, k.RuleID, k.Kind, k.Summary}, " ")
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
