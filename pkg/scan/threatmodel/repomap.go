// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package threatmodel drafts a STRIDE threat model for a repository
// (DET-032): it maps routes, data stores, third-party services, entry points
// and AI features from the code, then writes a deterministic outline or asks
// a model to write the draft. Either way the inventory found in the code is
// appended so every route and data store is listed.
package threatmodel

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Route is an HTTP route found in code.
type Route struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Framework string `json:"framework"`
	// AuthSeen is true when an authentication check appears on the route line.
	AuthSeen bool `json:"auth_seen"`
}

// Evidence ties a fact to a place in the code.
type Evidence struct {
	Name  string `json:"name"`
	Where string `json:"where"` // file:line
}

// Map is what the code says about the system.
type Map struct {
	Project     string         `json:"project"`
	Languages   []string       `json:"languages"`
	Frameworks  []string       `json:"frameworks"`
	Routes      []Route        `json:"routes"`
	DataStores  []Evidence     `json:"data_stores"`
	Services    []Evidence     `json:"third_party_services"`
	Entries     []Evidence     `json:"other_entry_points"`
	Auth        []Evidence     `json:"authentication"`
	AI          []Evidence     `json:"ai_features"`
	Uploads     []Evidence     `json:"file_uploads"`
	SecretsEnv  []string       `json:"secret_settings"`
	CI          []string       `json:"ci_pipelines"`
	Files       int            `json:"files"`
	Truncated   bool           `json:"truncated,omitempty"`
	RouteFrames map[string]int `json:"-"`
}

type routePat struct {
	framework string
	re        *regexp.Regexp
	method    int // submatch index of the method (0 = from fixed)
	path      int
	fixed     string
	langs     []string
}

var routePats = []routePat{
	{framework: "Express/Fastify/Koa", re: regexp.MustCompile("\\b(?:app|router|server|api|fastify|route|r)\\.(get|post|put|patch|delete|all|options)\\s*\\(\\s*[\"'`]([^\"'`]+)[\"'`]"), method: 1, path: 2, langs: []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}},
	{framework: "Flask", re: regexp.MustCompile(`@\w+\.route\(\s*["']([^"']+)["'](?:[^)]*methods\s*=\s*\[([^\]]+)\])?`), method: 2, path: 1, langs: []string{".py"}},
	{framework: "FastAPI", re: regexp.MustCompile(`@\w+\.(get|post|put|patch|delete|api_route|websocket)\(\s*["']([^"']+)`), method: 1, path: 2, langs: []string{".py"}},
	{framework: "Django", re: regexp.MustCompile(`\b(?:re_)?path\(\s*r?["']([^"']*)["']`), path: 1, fixed: "ANY", langs: []string{"urls.py"}},
	{framework: "Go net/http", re: regexp.MustCompile(`\b(?:http|mux|router|r|s)\.(?:HandleFunc|Handle)\(\s*"(?:(GET|POST|PUT|PATCH|DELETE) )?([^"]+)"`), method: 1, path: 2, langs: []string{".go"}},
	{framework: "Gin/Echo/Chi", re: regexp.MustCompile(`\b\w+\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any)\(\s*"([^"]+)"`), method: 1, path: 2, langs: []string{".go"}},
	{framework: "Spring", re: regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*"([^"]*)"`), method: 1, path: 2, langs: []string{".java", ".kt"}},
	{framework: "Laravel", re: regexp.MustCompile(`Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*['"]([^'"]+)`), method: 1, path: 2, langs: []string{".php"}},
	{framework: "WordPress REST", re: regexp.MustCompile(`register_rest_route\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)`), path: 2, fixed: "REST", langs: []string{".php"}},
	{framework: "Rails/Sinatra", re: regexp.MustCompile(`(?m)^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)`), method: 1, path: 2, langs: []string{".rb"}},
	{framework: "Rails", re: regexp.MustCompile(`(?m)^\s*resources?\s+:(\w+)`), path: 1, fixed: "RESOURCE", langs: []string{"routes.rb"}},
}

var authRe = regexp.MustCompile(`(?i)auth|login_required|isAuthenticated|requireUser|requireLogin|@PreAuthorize|@Secured|permission|current_user|jwt|session|passport|Depends\(\s*get_current|before_action|middleware\(\s*['"]auth|verify_token|guard`)

type sig struct {
	name string
	re   *regexp.Regexp
}

var storeSigs = []sig{
	{"PostgreSQL", regexp.MustCompile(`postgres(?:ql)?://|\bpsycopg2?\b|\basyncpg\b|github\.com/lib/pq|jackc/pgx|"pg"|from ['"]pg['"]|require\(['"]pg['"]\)|provider\s*=\s*"postgresql"|org\.postgresql`)},
	{"MySQL or MariaDB", regexp.MustCompile(`mysql://|\bmysql2\b|\bpymysql\b|go-sql-driver/mysql|provider\s*=\s*"mysql"|com\.mysql|\bmysqli_|PDO\(\s*['"]mysql:`)},
	{"SQLite", regexp.MustCompile(`\bsqlite3\b|better-sqlite3|modernc\.org/sqlite|driver/sqlite|provider\s*=\s*"sqlite"|\.sqlite3?["']`)},
	{"MongoDB", regexp.MustCompile(`mongodb(?:\+srv)?://|\bmongoose\b|\bpymongo\b|mongo-driver|provider\s*=\s*"mongodb"`)},
	{"Redis", regexp.MustCompile(`redis://|\bioredis\b|go-redis|\bredis\.Redis\(|createClient\(.*redis|\bRedis::|require\(['"]redis['"]\)|from ['"]redis['"]`)},
	{"Amazon S3", regexp.MustCompile(`@aws-sdk/client-s3|boto3\.client\(\s*['"]s3['"]|s3\.amazonaws\.com|service/s3|S3Client\(`)},
	{"DynamoDB", regexp.MustCompile(`(?i)dynamodb`)},
	{"Firestore or Firebase", regexp.MustCompile(`firebase-admin|firestore|firebase/firestore`)},
	{"Supabase", regexp.MustCompile(`@supabase/supabase-js|supabase\.co|create_client\(.*supabase`)},
	{"Elasticsearch or OpenSearch", regexp.MustCompile(`(?i)elasticsearch|opensearch`)},
	{"Vector database", regexp.MustCompile(`(?i)pinecone|chromadb|qdrant|weaviate|pgvector|milvus|lancedb`)},
}

var serviceSigs = []sig{
	{"Stripe (payments)", regexp.MustCompile(`(?i)\bstripe\b`)},
	{"PayPal (payments)", regexp.MustCompile(`(?i)paypal`)},
	{"OpenAI", regexp.MustCompile(`(?i)\bopenai\b`)},
	{"Anthropic", regexp.MustCompile(`(?i)\banthropic\b`)},
	{"Google Gemini", regexp.MustCompile(`(?i)google\.generativeai|@google/genai|generativelanguage`)},
	{"SendGrid (email)", regexp.MustCompile(`(?i)sendgrid`)},
	{"Resend or Postmark or Mailgun (email)", regexp.MustCompile(`(?i)\bresend\b|postmark|mailgun`)},
	{"Twilio (SMS)", regexp.MustCompile(`(?i)twilio`)},
	{"Slack", regexp.MustCompile(`(?i)hooks\.slack\.com|@slack/|slack_sdk`)},
	{"GitHub API", regexp.MustCompile(`(?i)api\.github\.com|@octokit|PyGithub`)},
	{"Shopify", regexp.MustCompile(`(?i)shopify`)},
	{"Auth0 / Clerk / Okta (identity)", regexp.MustCompile(`(?i)auth0|@clerk/|okta`)},
	{"AWS", regexp.MustCompile(`@aws-sdk/|\bboto3\b|aws-sdk-go`)},
	{"Sentry (error tracking)", regexp.MustCompile(`(?i)@sentry/|sentry_sdk|sentry-go`)},
}

var entrySigs = []sig{
	{"Scheduled job", regexp.MustCompile(`@(?:celery\.task|shared_task|app\.task)|node-cron|cron\.schedule|schedule\.every|@Scheduled|\bwhenever\b|sidekiq|BullMQ|new Worker\(|robfig/cron`)},
	{"Command-line entry", regexp.MustCompile(`if __name__\s*==\s*["']__main__["']|cobra\.Command\{|argparse\.ArgumentParser|@click\.command|commander|yargs\(`)},
	{"Message queue consumer", regexp.MustCompile(`(?i)\.consume\(|kafka|rabbitmq|amqp|sqs\.receive|pubsub`)},
	{"MCP server tool", regexp.MustCompile(`server\.(?:tool|registerTool)\(|@mcp\.tool|FastMCP\(|McpServer\(`)},
	{"AI agent tool", regexp.MustCompile(`@tool\b|\btool\(\{|new DynamicTool|StructuredTool|function_declarations|"type":\s*"function"`)},
}

var aiSigs = []sig{
	{"Calls a language model", regexp.MustCompile(`chat\.completions\.create|messages\.create|responses\.create|generateText\(|streamText\(|generate_content\(|ChatOpenAI|ChatAnthropic|litellm`)},
	{"Retrieval (RAG) over documents", regexp.MustCompile(`(?i)vectorstore|similarity_search|embeddings?\.create|createEmbedding|retriever`)},
	{"Agent with tools", regexp.MustCompile(`AgentExecutor|create_react_agent|tools\s*=\s*\[|maxSteps|tool_choice`)},
	{"Loads model files", regexp.MustCompile(`from_pretrained\(|torch\.load\(|joblib\.load\(|onnxruntime|llama_cpp`)},
}

var authSigs = []sig{
	{"JSON Web Tokens", regexp.MustCompile(`(?i)jsonwebtoken|\bpyjwt\b|jwt\.(?:sign|verify|encode|decode)|golang-jwt|Jwts\.|firebase/php-jwt`)},
	{"Server sessions", regexp.MustCompile(`express-session|flask_login|SessionMiddleware|django\.contrib\.sessions|gorilla/sessions|session_start\(`)},
	{"OAuth or single sign-on", regexp.MustCompile(`(?i)passport-|oauth2|openid|next-auth|authlib|omniauth`)},
	{"API keys", regexp.MustCompile(`(?i)x-api-key|api_key_header|APIKeyHeader`)},
	{"Password hashing", regexp.MustCompile(`(?i)bcrypt|argon2|scrypt|password_hash\(|passlib`)},
}

var uploadSigs = []sig{
	{"File uploads", regexp.MustCompile(`\bmulter\b|request\.files|FileUpload|UploadFile|\$_FILES|MultipartFile|formidable|busboy|r\.FormFile\(`)},
}

var envRe = regexp.MustCompile(`process\.env\.([A-Z][A-Z0-9_]+)|process\.env\[["']([A-Z][A-Z0-9_]+)|os\.environ(?:\.get)?\(?\[?["']([A-Z][A-Z0-9_]+)|os\.getenv\(["']([A-Z][A-Z0-9_]+)|os\.Getenv\("([A-Z][A-Z0-9_]+)|ENV\[["']([A-Z][A-Z0-9_]+)|getenv\(['"]([A-Z][A-Z0-9_]+)|System\.getenv\("([A-Z][A-Z0-9_]+)`)
var secretEnvRe = regexp.MustCompile(`(?i)secret|token|key|password|passwd|credential|dsn|database_url|private`)

var langByExt = map[string]string{".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
	".py": "Python", ".go": "Go", ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".rs": "Rust", ".cs": "C#", ".liquid": "Liquid"}

var skip = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, ".venv": true, "venv": true,
	"__pycache__": true, ".next": true, "target": true, "coverage": true, ".kestiro": true, "third_party": true}

// MaxRoutes bounds the routes kept in the map.
const MaxRoutes = 2000

// Build maps the repository.
func Build(ctx context.Context, fsys fs.FS, project string) (*Map, error) {
	m := &Map{Project: project, RouteFrames: map[string]int{}}
	langs := map[string]int{}
	seen := map[string]map[string]bool{}
	addEv := func(list *[]Evidence, kind, name, where string) {
		if seen[kind] == nil {
			seen[kind] = map[string]bool{}
		}
		if seen[kind][name] {
			return
		}
		seen[kind][name] = true
		*list = append(*list, Evidence{Name: name, Where: where})
	}
	envs := map[string]bool{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && p != "." {
				return fs.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != "." && skip[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		ext := strings.ToLower(path.Ext(name))
		if strings.HasPrefix(p, ".github/workflows/") {
			m.CI = append(m.CI, p)
		}
		if name == ".gitlab-ci.yml" {
			m.CI = append(m.CI, p)
		}
		lang, isCode := langByExt[ext]
		isConf := name == "schema.prisma" || name == "package.json" || name == "requirements.txt" || name == "go.mod" || name == "composer.json" || name == "Gemfile" || name == "pyproject.toml" || strings.HasPrefix(name, "docker-compose")
		if !isCode && !isConf {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		text := string(b)
		m.Files++
		if isCode {
			langs[lang]++
		}
		at := func(off int) string { return p + ":" + itoa(strings.Count(text[:off], "\n")+1) }
		lowerTest := strings.Contains(strings.ToLower(p), "test")
		if isCode && !lowerTest {
			for _, rp := range routePats {
				okLang := false
				for _, l := range rp.langs {
					if strings.HasSuffix(name, l) {
						okLang = true
					}
				}
				if !okLang {
					continue
				}
				for _, loc := range rp.re.FindAllStringSubmatchIndex(text, -1) {
					if len(m.Routes) >= MaxRoutes {
						m.Truncated = true
						break
					}
					method := rp.fixed
					if rp.method > 0 && loc[2*rp.method] >= 0 {
						method = strings.ToUpper(strings.Trim(text[loc[2*rp.method]:loc[2*rp.method+1]], `"' `))
						method = strings.ReplaceAll(method, `"`, "")
						method = strings.ReplaceAll(method, "'", "")
					}
					if method == "" {
						method = "ANY"
					}
					rpath := text[loc[2*rp.path]:loc[2*rp.path+1]]
					lineStart := strings.LastIndexByte(text[:loc[0]], '\n') + 1
					lineEnd := strings.IndexByte(text[loc[1]:], '\n')
					if lineEnd < 0 {
						lineEnd = len(text) - loc[1]
					}
					line := text[lineStart : loc[1]+lineEnd]
					ln := strings.Count(text[:loc[0]], "\n") + 1
					m.Routes = append(m.Routes, Route{Method: method, Path: rpath, File: p, Line: ln, Framework: rp.framework, AuthSeen: authRe.MatchString(line)})
					m.RouteFrames[rp.framework]++
				}
			}
			// Next.js route handlers and API routes.
			if strings.Contains(p, "app/") && (strings.HasSuffix(name, "route.ts") || strings.HasSuffix(name, "route.js")) {
				for _, mm := range regexp.MustCompile(`export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b`).FindAllStringSubmatchIndex(text, -1) {
					m.Routes = append(m.Routes, Route{Method: text[mm[2]:mm[3]], Path: nextPath(p), File: p, Line: strings.Count(text[:mm[0]], "\n") + 1, Framework: "Next.js", AuthSeen: authRe.MatchString(text)})
					m.RouteFrames["Next.js"]++
				}
			}
			if strings.Contains(p, "pages/api/") && (ext == ".ts" || ext == ".js") {
				m.Routes = append(m.Routes, Route{Method: "ANY", Path: "/api/" + strings.TrimSuffix(strings.TrimSuffix(strings.SplitN(p, "pages/api/", 2)[1], ext), "/index"), File: p, Line: 1, Framework: "Next.js", AuthSeen: authRe.MatchString(text)})
				m.RouteFrames["Next.js"]++
			}
		}
		for _, s := range storeSigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.DataStores, "store", s.name, at(loc[0]))
			}
		}
		if !isCode {
			return nil
		}
		for _, s := range serviceSigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.Services, "svc", s.name, at(loc[0]))
			}
		}
		if lowerTest {
			return nil
		}
		for _, s := range entrySigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.Entries, "entry", s.name, at(loc[0]))
			}
		}
		for _, s := range aiSigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.AI, "ai", s.name, at(loc[0]))
			}
		}
		for _, s := range authSigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.Auth, "auth", s.name, at(loc[0]))
			}
		}
		for _, s := range uploadSigs {
			if loc := s.re.FindStringIndex(text); loc != nil {
				addEv(&m.Uploads, "upload", s.name, at(loc[0]))
			}
		}
		for _, mm := range envRe.FindAllStringSubmatch(text, -1) {
			for _, g := range mm[1:] {
				if g != "" && secretEnvRe.MatchString(g) {
					envs[g] = true
				}
			}
		}
		return nil
	})
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	for l := range langs {
		m.Languages = append(m.Languages, l)
	}
	sort.Slice(m.Languages, func(i, j int) bool { return langs[m.Languages[i]] > langs[m.Languages[j]] })
	for f := range m.RouteFrames {
		m.Frameworks = append(m.Frameworks, f)
	}
	sort.Strings(m.Frameworks)
	for e := range envs {
		m.SecretsEnv = append(m.SecretsEnv, e)
	}
	sort.Strings(m.SecretsEnv)
	sort.SliceStable(m.Routes, func(i, j int) bool {
		if m.Routes[i].Path != m.Routes[j].Path {
			return m.Routes[i].Path < m.Routes[j].Path
		}
		return m.Routes[i].Method < m.Routes[j].Method
	})
	return m, nil
}

// nextPath turns app/api/users/[id]/route.ts into /api/users/[id].
func nextPath(p string) string {
	i := strings.Index(p, "app/")
	rest := p[i+len("app/"):]
	rest = strings.TrimSuffix(path.Dir(rest), ".")
	var parts []string
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || (strings.HasPrefix(seg, "(") && strings.HasSuffix(seg, ")")) {
			continue
		}
		parts = append(parts, seg)
	}
	return "/" + strings.Join(parts, "/")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
