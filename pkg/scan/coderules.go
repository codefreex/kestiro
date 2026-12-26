// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"

	"github.com/codefreex/kestiro/pkg/core"
)

// cat is a weakness category shared by its per-language rules.
type cat struct {
	slug, cwe, title, desc, fix, cvss string
	sev                               core.Severity
	kind                              Kind
	taint                             taintMode
	weak                              core.Severity
	src                               srcSet
}

func fixturePath(lang Lang) string {
	switch lang {
	case LangJS:
		return "src/routes/items.js"
	case LangPython:
		return "app/views.py"
	case LangGo:
		return "internal/api/handler.go"
	case LangPHP:
		return "src/controller.php"
	case LangJava:
		return "src/main/java/com/acme/ItemController.java"
	case LangRuby:
		return "app/controllers/items_controller.rb"
	case LangCSharp:
		return "Controllers/ItemsController.cs"
	case LangKotlin:
		return "src/main/kotlin/com/acme/ItemRoutes.kt"
	case LangRust:
		return "src/handlers.rs"
	case LangC:
		return "src/server.c"
	case LangCPP:
		return "src/server.cpp"
	case LangLiquid:
		return "sections/search.liquid"
	}
	return "src/file.txt"
}

// on builds the rule for one language with its fixture.
func (c cat) on(lang Lang, pos, neg string, sinks ...sinkPat) *codeRule {
	r := &Rule{
		ID: string(c.kind) + "." + c.slug + "." + string(lang), Kind: c.kind, CWE: c.cwe, Severity: c.sev,
		Title: c.title, Description: c.desc, Remediation: c.fix, CVSS: c.cvss, Languages: []Lang{lang},
		Fixture: &Fixture{Path: fixturePath(lang), Positive: pos, Negative: neg},
	}
	return &codeRule{rule: r, lang: lang, sinks: sinks, taint: c.taint, weak: c.weak, src: c.src}
}

func (c *codeRule) withNot(re string) *codeRule {
	c.not = regexp.MustCompile(re)
	return c
}

func (c *codeRule) at(path string) *codeRule {
	c.rule.Fixture.Path = path
	return c
}

func (c *codeRule) inWindow(n int, missing, present string) *codeRule {
	c.window = n
	if missing != "" {
		c.missing = regexp.MustCompile(missing)
	}
	if present != "" {
		c.present = regexp.MustCompile(present)
	}
	return c
}

func (c *codeRule) skipFileIf(re string) *codeRule {
	c.fileNot = regexp.MustCompile(re)
	return c
}

func (c *codeRule) browser() *codeRule {
	c.allowBuilt = true
	return c
}

func (c *codeRule) quoted() *codeRule {
	c.inString = true
	return c
}

func (c *codeRule) after() *codeRule {
	c.afterMatch = true
	return c
}

func (c *codeRule) cutting(re string) *codeRule {
	c.cut = regexp.MustCompile(re)
	return c
}

// s is a sink pattern; sa adds patterns that must also match.
func s(re string) sinkPat { return sinkPat{re: regexp.MustCompile(re)} }

func sa(re string, also ...string) sinkPat {
	p := sinkPat{re: regexp.MustCompile(re)}
	for _, a := range also {
		p.also = append(p.also, regexp.MustCompile(a))
	}
	return p
}

func (p sinkPat) needs(re string) sinkPat {
	p.fileNeeds = regexp.MustCompile(re)
	return p
}

func (p sinkPat) onLine() sinkPat {
	p.wholeLine = true
	return p
}

func (p sinkPat) stripping(re string) sinkPat {
	p.strip = regexp.MustCompile(re)
	return p
}

const (
	sqlStart  = "(?:[\"'`]|\\bf[\"'])\\s*(?i:select\\s+[\\w*]|insert\\s+into\\s|update\\s+[\\w\"`\\[\\].]+\\s+set\\s|delete\\s+from\\s|replace\\s+into\\s|merge\\s+into\\s)|[\"'`]\\s*(?:WHERE|AND|OR|ORDER BY|GROUP BY|LIMIT|VALUES|SET)\\s"
	sqlInterp = "[\"'`]\\s*(?:\\+|\\.(?:\\s|\\$)|\\|\\||<<)\\s*[\\w$(@]|\\$\\{|#\\{|\\bf\"[^\"]*\\{[^}]+\\}|\\bf'[^']*\\{[^}]+\\}|[\"']\\s*%\\s*[\\w(]|\\.format\\(|\\bSprintf\\(|String\\.format\\(|\\$[A-Za-z_]\\w*|\\{\\$"
	// Values handed over next to the query are bound, not joined into it.
	sqlBound = "[\"'`]\\s*\\)?\\s*,\\s*(?:\\[[^\\[\\]]*\\]|\\([^()]*\\)|\\{[^{}]*\\})\\s*,?\\s*\\)"
	// $pdo->prepare("...")->execute([$id]): what execute gets is bound as well.
	phpExecute = `(?:\$\w+\s*)?->execute\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)`
	// A part of the address is always text, never an object.
	pathText = `\b(?:req|request)\.params(?:\.\w+|\[["']\w+["']\])|\bc\.req\.param\(["']\w+["']\)`
	// The answer of a model only picks one of the values the code knows:
	// run(PRESETS[answer]).
	modelPicks = `\(\s*[A-Za-z_$][\w$.]*\s*\[\s*[A-Za-z_$][\w$.]*\s*\]\s*[,)]`
	sqlContext = `(?i)\b(?:from|into|where|set|values|join)\b`
	fixedURL   = "\\(\\s*(?:URI\\(\\s*|URI\\.create\\(\\s*)?f?[\"'`]https?://[\\w.\\-]+(?::\\d+)?/"
	escapes    = `(?i)escape|sanitize|htmlspecialchars|htmlentities|esc_html|esc_attr|esc_url|encode|purify|bleach|json_encode|JSON\.stringify|jsonify`
	constArg   = "(?:eval|exec)\\s*\\(\\s*(?:\"[^\"$%{]*\"|'[^'$%{]*')\\s*\\)"
)

var (
	catSQLi = cat{slug: "sql-injection", cwe: "CWE-89", sev: core.SevCritical, kind: KindCode, taint: taintRaises, weak: core.SevMedium, cvss: cvssNetCritical,
		title: "SQL query built from untrusted input",
		desc:  "A database query is assembled by joining strings or formatting values into the SQL text. If any part comes from a request, an attacker can change the query to read, change or delete data.",
		fix:   "Use parameterised queries or the ORM's query builder and pass values as parameters, never by string joining or formatting."}
	catCmd = cat{slug: "command-injection", cwe: "CWE-78", sev: core.SevCritical, kind: KindCode, taint: taintRequired, cvss: cvssNetCritical,
		title: "Shell command built from untrusted input",
		desc:  "Request data reaches a function that runs an operating-system command. An attacker can add their own commands and take over the server.",
		fix:   "Avoid the shell: call the program directly with an argument list, validate the input against an allowlist, and never pass request data to a shell."}
	catEval = cat{slug: "code-eval", cwe: "CWE-95", sev: core.SevHigh, kind: KindCode, taint: taintRaises, weak: core.SevMedium, cvss: cvssNetCritical,
		title: "Dynamic code execution",
		desc:  "The code runs a string as code (eval, Function, exec or similar). If that string can be influenced by a user, they can run any code on the server or in the browser.",
		fix:   "Remove the dynamic evaluation. Parse data with a safe parser (JSON, a literal evaluator) or map inputs to a fixed set of allowed operations."}
	catSSRF = cat{slug: "ssrf", cwe: "CWE-918", sev: core.SevHigh, kind: KindCode, taint: taintRequired, cvss: cvssNetHigh,
		title: "Server fetches a URL chosen by the user",
		desc:  "The server makes an HTTP request to an address taken from the request. Attackers use this to reach internal services and cloud metadata endpoints.",
		fix:   "Only fetch from a fixed list of hosts, resolve and block private, loopback and link-local addresses, and do not follow redirects to other hosts."}
	catPath = cat{slug: "path-traversal", cwe: "CWE-22", sev: core.SevHigh, kind: KindCode, taint: taintRequired, cvss: cvssNetHigh,
		title: "File path built from untrusted input",
		desc:  "A file is opened, served, written or included using a path that contains request data. With ../ sequences an attacker can read or overwrite files outside the intended folder.",
		fix:   "Use only the base name of user-supplied file names, resolve the final path and check it stays inside the allowed folder, or look files up by ID."}
	catDeser = cat{slug: "unsafe-deserialization", cwe: "CWE-502", sev: core.SevCritical, kind: KindCode, taint: taintRaises, weak: core.SevMedium, cvss: cvssNetCritical,
		title: "Unsafe deserialization",
		desc:  "Data is turned back into objects with a format that can create arbitrary objects (pickle, PHP unserialize, Java serialization, Ruby Marshal, unsafe YAML). Untrusted input here usually means remote code execution.",
		fix:   "Use a data-only format such as JSON, or a safe loader (yaml.safe_load, allowed_classes => false), and never deserialize data a user can change."}
	catCrypto = cat{slug: "weak-crypto", cwe: "CWE-327", sev: core.SevMedium, kind: KindCode, cvss: cvssInfoLeak,
		title: "Weak hash or cipher",
		desc:  "MD5, SHA-1, DES, RC4 or ECB mode is used. These are broken for security purposes: hashes can be collided or cracked quickly and ECB leaks patterns.",
		fix:   "Use SHA-256 or better for integrity, a password hashing function (bcrypt, scrypt, Argon2) for passwords, and AES-GCM or ChaCha20-Poly1305 for encryption."}
	catTLS = cat{slug: "tls-verification-disabled", cwe: "CWE-295", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "TLS certificate checks turned off",
		desc:  "The code accepts any TLS certificate. Anyone on the network path can impersonate the server and read or change the traffic, including credentials.",
		fix:   "Keep certificate and host name verification on. For private certificate authorities, add the CA certificate to the trust store instead of disabling checks."}
	catJWT = cat{slug: "jwt-not-verified", cwe: "CWE-347", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "JWT accepted without a valid signature",
		desc:  "A JSON Web Token is decoded without checking its signature, or the 'none' algorithm is allowed. Anyone can forge a token and act as another user.",
		fix:   "Verify every token with the expected key and a fixed list of algorithms (for example HS256 or RS256), and never allow 'none'."}
	catCORS = cat{slug: "cors-any-origin", cwe: "CWE-942", sev: core.SevMedium, kind: KindCode, cvss: cvssNetMedium,
		title: "CORS allows any website",
		desc:  "Cross-origin requests are allowed from every origin, or the request's Origin is echoed back. Other websites can then call this API from a visitor's browser.",
		fix:   "Allow only the exact origins that need access, and never combine a wildcard or echoed origin with credentials."}
	catRedirect = cat{slug: "open-redirect", cwe: "CWE-601", sev: core.SevMedium, kind: KindCode, taint: taintRequired, cvss: cvssXSS,
		title: "Redirect to an address chosen by the user",
		desc:  "The response redirects to a URL taken from the request. Attackers use trusted-looking links on your domain to send people to phishing pages.",
		fix:   "Redirect only to relative paths on your own site or to a fixed allowlist of hosts; reject absolute URLs and // prefixes."}
	catXSS = cat{slug: "reflected-xss", cwe: "CWE-79", sev: core.SevHigh, kind: KindCode, taint: taintRequired, cvss: cvssXSS,
		title: "User input written into HTML without escaping",
		desc:  "Request data is written straight into an HTML response. An attacker can inject script that runs in other users' browsers and steals their sessions.",
		fix:   "Render through a template engine with auto-escaping, or escape the value for HTML before writing it."}
	catSSTI = cat{slug: "template-injection", cwe: "CWE-1336", sev: core.SevCritical, kind: KindCode, taint: taintRequired, cvss: cvssNetCritical,
		title: "Template built from user input",
		desc:  "A template is compiled from text that comes from the request. Template languages can reach the runtime, so this usually allows running code on the server.",
		fix:   "Load templates only from files you control and pass user input as data to the template, never as template source."}
	catRandom = cat{slug: "insecure-random", cwe: "CWE-338", sev: core.SevMedium, kind: KindCode, cvss: cvssInfoLeak,
		title: "Predictable random value used for a secret",
		desc:  "A token, password, reset code or similar secret is made with a non-cryptographic random number generator, which can be predicted.",
		fix:   "Use the platform's cryptographic generator: crypto.randomBytes / crypto.getRandomValues, secrets, crypto/rand, random_int, SecureRandom."}
	catXXE = cat{slug: "xml-external-entities", cwe: "CWE-611", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "XML parser allows external entities",
		desc:  "The XML parser resolves external entities. A crafted document can read local files or make the server send requests to internal systems.",
		fix:   "Disable DTDs and external entity resolution in the parser (for example disallow-doctype-decl, resolve_entities=False, no LIBXML_NOENT)."}
	catDebug = cat{slug: "debug-mode", cwe: "CWE-489", sev: core.SevMedium, kind: KindCode, cvss: cvssNetHigh,
		title: "Debug mode enabled",
		desc:  "The web framework runs in debug mode, which shows stack traces and, in Flask and Werkzeug, an interactive console that can run code.",
		fix:   "Turn debug mode off outside local development, for example by reading it from an environment variable that defaults to off."}
	catNoSQL = cat{slug: "nosql-injection", cwe: "CWE-943", sev: core.SevHigh, kind: KindCode, taint: taintRequired, cvss: cvssNetHigh,
		title: "Database query object taken from the request",
		desc:  "Request data is passed straight into a MongoDB-style query. An attacker can send operators such as {\"$ne\": null} to bypass checks or read other records.",
		fix:   "Cast each field to the expected type (String(), Number()) or validate it with a schema before using it in a query, and strip keys starting with $."}
	catProto = cat{slug: "prototype-pollution", cwe: "CWE-1321", sev: core.SevMedium, kind: KindCode, taint: taintRequired, cvss: cvssNetMedium,
		title: "Request data deep-merged into an object",
		desc:  "A deep merge copies request data into an object. Keys such as __proto__ can change every object in the process and lead to privilege bypass or code execution.",
		fix:   "Pick only the expected fields from the request, or use a merge that rejects __proto__, constructor and prototype keys."}
	catCookie = cat{slug: "insecure-cookie", cwe: "CWE-614", sev: core.SevLow, kind: KindCode, cvss: cvssInfoLeak,
		title: "Session cookie without Secure or HttpOnly",
		desc:  "A session cookie is set without the Secure or HttpOnly flag, so it can travel over plain HTTP or be read by injected script.",
		fix:   "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies."}
	catLLMExec = cat{slug: "model-output-executed", cwe: "CWE-94", sev: core.SevHigh, kind: KindAI, taint: taintRequired, src: srcLLM, cvss: cvssNetCritical,
		title: "Model output run as code, shell command or SQL",
		desc:  "Text returned by a language model reaches eval, exec, a shell or a database query. A prompt injection in any input the model reads can then run code or queries on your system.",
		fix:   "Treat model output as untrusted: parse it into a strict schema, map it to a fixed set of allowed actions, and run any generated code only in an isolated process without access to files, network or secrets."}
	catPrompt = cat{slug: "prompt-injection", cwe: "CWE-1427", sev: core.SevHigh, kind: KindAI, taint: taintRequired, cvss: cvssNetHigh,
		title: "User input placed in the system prompt",
		desc:  "Request data is joined into the system prompt. Users can then override the model's instructions (prompt injection) and make it ignore safety rules or leak data.",
		fix:   "Keep the system prompt fixed. Pass user input in a separate user message, clearly delimited, and enforce permissions in code, not in the prompt."}
	catAgentTool = cat{slug: "agent-tool-unrestricted", cwe: "CWE-250", sev: core.SevHigh, kind: KindAI, cvss: cvssNetCritical,
		title: "Agent tool can run shell commands or change files without an allowlist",
		desc:  "A tool given to an AI agent can run any shell command or write and delete files, and the code has no allowlist. A prompt injection can make the agent do anything the process can do.",
		fix:   "Limit the tool to an allowlist of commands and a fixed working folder, require approval for destructive actions, and run it in an isolated process with least privilege."}
	catRemoteCode = cat{slug: "trust-remote-code", cwe: "CWE-494", sev: core.SevMedium, kind: KindAI, cvss: cvssSupplyChain,
		title: "Model loading runs code from the model repository",
		desc:  "trust_remote_code=True downloads and runs Python code shipped with the model. Whoever controls that repository can run code on this machine.",
		fix:   "Keep trust_remote_code off, or pin the exact model revision after reviewing its code."}
	catReactHTML = cat{slug: "react-dangerous-html", cwe: "CWE-79", sev: core.SevMedium, kind: KindFrontend, cvss: cvssXSS,
		title: "HTML injected with dangerouslySetInnerHTML",
		desc:  "React's dangerouslySetInnerHTML inserts raw HTML. If any of it comes from users or an API, script can run in visitors' browsers.",
		fix:   "Render text as React children, or sanitise the HTML with DOMPurify (or a similar allowlist sanitiser) right before inserting it."}
	catDOMXSS = cat{slug: "dom-xss", cwe: "CWE-79", sev: core.SevHigh, kind: KindFrontend, taint: taintRequired, src: srcDOM, cvss: cvssXSS,
		title: "URL or message data written into the page as HTML",
		desc:  "Data from the address bar, referrer, window name or a postMessage event is written into the page with innerHTML, document.write or similar. A crafted link runs script in the victim's browser.",
		fix:   "Use textContent or safe DOM APIs, or sanitise with DOMPurify before inserting HTML."}
	catDOMRedirect = cat{slug: "dom-open-redirect", cwe: "CWE-601", sev: core.SevMedium, kind: KindFrontend, taint: taintRequired, src: srcDOM, cvss: cvssXSS,
		title: "Browser navigates to an address taken from the URL",
		desc:  "The page sends the browser to a location read from the URL or a message. Attackers use this for phishing, and javascript: URLs can run script.",
		fix:   "Only navigate to relative paths or an allowlist of hosts, and reject javascript: and data: URLs."}
	catPostMessage = cat{slug: "postmessage-no-origin-check", cwe: "CWE-346", sev: core.SevMedium, kind: KindFrontend, cvss: cvssNetMedium,
		title: "postMessage handler does not check the sender",
		desc:  "A message event handler acts on messages without checking event.origin, so any website that can open or frame this page can send it commands.",
		fix:   "Compare event.origin with the exact origins you expect before using event.data."}
	catTokenStorage = cat{slug: "token-in-local-storage", cwe: "CWE-922", sev: core.SevLow, kind: KindFrontend, cvss: cvssInfoLeak,
		title: "Auth token kept in localStorage",
		desc:  "A session or access token is saved in localStorage or sessionStorage, where any injected script can read it.",
		fix:   "Keep session tokens in HttpOnly, Secure, SameSite cookies, or in memory for short-lived access tokens."}
	catVueHTML = cat{slug: "vue-v-html", cwe: "CWE-79", sev: core.SevMedium, kind: KindFrontend, cvss: cvssXSS,
		title: "HTML injected with v-html",
		desc:  "Vue's v-html renders raw HTML. If the value can contain user content, script can run in visitors' browsers.",
		fix:   "Use text interpolation ({{ }}), or sanitise the HTML with DOMPurify before binding it with v-html."}
	catWPDB = cat{slug: "wordpress-unprepared-query", cwe: "CWE-89", sev: core.SevHigh, kind: KindCMS, taint: taintRaises, weak: core.SevHigh, cvss: cvssNetCritical,
		title: "WordPress database query without $wpdb->prepare",
		desc:  "A $wpdb query includes variables in the SQL text without $wpdb->prepare(). If any value comes from a request, the query can be changed by an attacker.",
		fix:   "Wrap the SQL in $wpdb->prepare() with %d, %s or %i placeholders and pass the values as arguments."}
	catWPRest = cat{slug: "wordpress-rest-no-permission", cwe: "CWE-862", sev: core.SevMedium, kind: KindCMS, cvss: cvssNetHigh,
		title: "WordPress REST route open to everyone",
		desc:  "register_rest_route() has no permission_callback, or uses __return_true, so anyone can call the route without logging in.",
		fix:   "Add a permission_callback that checks current_user_can() for the capability the route needs."}
	catWPNonce = cat{slug: "wordpress-ajax-no-nonce", cwe: "CWE-352", sev: core.SevMedium, kind: KindCMS, cvss: cvssNetMedium,
		title: "WordPress AJAX action without a nonce check",
		desc:  "An AJAX action is registered but the file never checks a nonce. Another website can make a logged-in visitor's browser run the action (cross-site request forgery).",
		fix:   "Call check_ajax_referer() (or wp_verify_nonce()) at the start of the handler and send the nonce from the page."}
	catWPCap = cat{slug: "wordpress-no-capability-check", cwe: "CWE-862", sev: core.SevMedium, kind: KindCMS, cvss: cvssNetHigh,
		title: "WordPress admin action without a capability check",
		desc:  "An admin or AJAX action is registered but the file never calls current_user_can(), so any logged-in user, including subscribers, can run it.",
		fix:   "Check current_user_can() for the right capability at the start of the handler and stop with wp_die() otherwise."}
	catLiquid = cat{slug: "liquid-unescaped-output", cwe: "CWE-79", sev: core.SevMedium, kind: KindCMS, cvss: cvssXSS,
		title: "Shopify Liquid prints customer or search input without escaping",
		desc:  "Liquid does not escape output by default. Search terms, form fields, customer names and cart notes printed without the escape filter can inject script into the storefront.",
		fix:   "Add | escape to the output (or | json inside script tags)."}
	catShopifyHMAC = cat{slug: "shopify-webhook-no-hmac", cwe: "CWE-345", sev: core.SevHigh, kind: KindCMS, cvss: cvssNetHigh,
		title: "Shopify webhook handled without checking its signature",
		desc:  "A Shopify webhook route is handled, but the code never checks the X-Shopify-Hmac-Sha256 header. Anyone can send fake orders or app events to this endpoint.",
		fix:   "Compute the HMAC-SHA256 of the raw body with the app secret and compare it to X-Shopify-Hmac-Sha256 with a constant-time comparison before processing."}
)

// cut truncates the statement at the first match (one message object).
func init() {
	jsCmd := "(?:^|[^.\\w])exec(?:Sync)?\\s*\\(|child_process\\.exec(?:Sync)?\\s*\\("
	addCode(
		// SQL injection
		catSQLi.on(LangJS,
			"app.get('/items', (req, res) => {\n  const id = req.query.id;\n  db.query(\"SELECT * FROM items WHERE id = \" + id);\n});\n",
			"app.get('/items', (req, res) => {\n  const id = req.query.id;\n  db.query(\"SELECT * FROM items WHERE id = ?\", [id]);\n});\n",
			sa(sqlStart, sqlInterp, sqlContext).stripping(sqlBound)),
		catSQLi.on(LangPython,
			"@app.route(\"/items\")\ndef items():\n    item_id = request.args.get(\"id\")\n    cursor.execute(f\"SELECT * FROM items WHERE id = {item_id}\")\n",
			"@app.route(\"/items\")\ndef items():\n    item_id = request.args.get(\"id\")\n    cursor.execute(\"SELECT * FROM items WHERE id = %s\", (item_id,))\n",
			sa(sqlStart, sqlInterp, sqlContext).stripping(sqlBound)),
		catSQLi.on(LangGo,
			"func handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\trows, _ := db.Query(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n\t_ = rows\n}\n",
			"func handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\trows, _ := db.Query(\"SELECT * FROM users WHERE name = $1\", name)\n\t_ = rows\n}\n",
			sa(sqlStart, sqlInterp, sqlContext)),
		catSQLi.on(LangPHP,
			"<?php\n$id = $_GET['id'];\n$result = mysqli_query($conn, \"SELECT * FROM users WHERE id = \" . $id);\n",
			"<?php\n$id = $_GET['id'];\n$stmt = $pdo->prepare(\"SELECT * FROM users WHERE id = ?\");\n$stmt->execute([$id]);\n",
			sa(sqlStart, sqlInterp, sqlContext).stripping(sqlBound+"|"+phpExecute)).withNot(`\$wpdb->`),
		catSQLi.on(LangJava,
			"String id = request.getParameter(\"id\");\nResultSet rs = stmt.executeQuery(\"SELECT * FROM users WHERE id = '\" + id + \"'\");\n",
			"String id = request.getParameter(\"id\");\nPreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\nps.setString(1, id);\n",
			sa(sqlStart, sqlInterp, sqlContext)),
		catSQLi.on(LangRuby,
			"users = User.find_by_sql(\"SELECT * FROM users WHERE name = '#{params[:name]}'\")\n",
			"users = User.find_by_sql([\"SELECT * FROM users WHERE name = ?\", params[:name]])\n",
			sa(sqlStart, sqlInterp, sqlContext), s(`\.(?:where|order|group|having|joins|pluck|find_by|exists\?)\s*\(\s*["'][^"']*#\{`)),

		// Command injection
		catCmd.on(LangJS,
			"const { exec } = require('child_process');\napp.get('/ping', (req, res) => {\n  exec(\"ping -c 1 \" + req.query.host);\n});\n",
			"const { execFile } = require('child_process');\napp.get('/ping', (req, res) => {\n  execFile(\"ping\", [\"-c\", \"1\", req.query.host]);\n});\n",
			s(jsCmd).needs(`child_process`), sa(`\bspawn(?:Sync)?\s*\(`, `shell\s*:\s*true`), s(`\bexeca(?:Command)?\s*\(|\bshell\.exec\s*\(`)),
		catCmd.on(LangPython,
			"@app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\")\n    os.system(\"ping -c 1 \" + host)\n",
			"@app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\")\n    subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)\n",
			s(`\bos\.(?:system|popen|exec[lv]p?e?)\s*\(|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(|\bcommands\.getoutput\s*\(|\bpty\.spawn\s*\(`),
			sa(`\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\(`, `shell\s*=\s*True`)).withNot(`shlex\.quote\(`),
		catCmd.on(LangGo,
			"func ping(w http.ResponseWriter, r *http.Request) {\n\thost := r.URL.Query().Get(\"host\")\n\tout, _ := exec.Command(\"sh\", \"-c\", \"ping -c 1 \"+host).Output()\n\t_ = out\n}\n",
			"func ping(w http.ResponseWriter, r *http.Request) {\n\tout, _ := exec.Command(\"ping\", \"-c\", \"1\", \"example.org\").Output()\n\t_ = out\n}\n",
			s(`\bexec\.Command(?:Context)?\s*\(`)),
		catCmd.on(LangPHP,
			"<?php\n$host = $_GET['host'];\nsystem(\"ping -c 1 \" . $host);\n",
			"<?php\n$host = $_GET['host'];\nsystem(\"ping -c 1 \" . escapeshellarg($host));\n",
			s("\\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\\s*\\(|`[^`]*\\$")).withNot(`escapeshellarg|escapeshellcmd`),
		catCmd.on(LangJava,
			"String host = request.getParameter(\"host\");\nRuntime.getRuntime().exec(\"ping -c 1 \" + host);\n",
			"String host = request.getParameter(\"host\");\nnew ProcessBuilder(\"ping\", \"-c\", \"1\", \"example.org\").start();\n",
			s(`Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(`)),
		catCmd.on(LangRuby,
			"system(\"ping -c 1 #{params[:host]}\")\n",
			"system(\"ping\", \"-c\", \"1\", params[:host])\n",
			s("\\b(?:system|exec|spawn)(?:\\s*\\(|\\s+[\"'`%])|`[^`]*#\\{|%x[({\\[]|\\bIO\\.popen\\s*\\(|\\bOpen3\\.\\w+\\s*\\(")).withNot(`(?:system|exec|spawn)\s*\(?\s*["'][^"'#]*["']\s*,`),

		// Dynamic code execution
		catEval.on(LangJS,
			"const expr = req.body.expr;\nconst result = eval(expr);\n",
			"const expr = req.body.expr;\nconst result = JSON.parse(expr);\n",
			s("(?:^|[^.\\w])eval\\s*\\(|\\bnew\\s+Function\\s*\\(|\\bsetTimeout\\s*\\(\\s*[\"'`]|\\bsetInterval\\s*\\(\\s*[\"'`]|\\bvm\\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\\s*\\(|\\bnew\\s+vm\\.Script\\s*\\(")).withNot(constArg),
		catEval.on(LangPython,
			"expr = request.form[\"expr\"]\nvalue = eval(expr)\n",
			"expr = request.form[\"expr\"]\nvalue = ast.literal_eval(expr)\n",
			s(`(?:^|[^.\w])(?:eval|exec)\s*\(`), sa(`\bcompile\s*\(`, `["']exec["']`)).withNot(constArg),
		catEval.on(LangPHP,
			"<?php\n$code = $_POST['code'];\neval($code);\n",
			"<?php\n$data = json_decode($_POST['code'], true);\n",
			s(`\beval\s*\(|\bassert\s*\(\s*\$|\bcreate_function\s*\(|\bpreg_replace\s*\(\s*['"]/[^'"]*/[a-zA-Z]*e[a-zA-Z]*['"]`)).withNot(constArg),
		catEval.on(LangJava,
			"ScriptEngine engine = new ScriptEngineManager().getEngineByName(\"js\");\nObject r = engine.eval(request.getParameter(\"expr\"));\n",
			"ScriptEngine engine = new ScriptEngineManager().getEngineByName(\"js\");\nObject r = engine.eval(\"1 + 1\");\n",
			s(`\.eval\s*\(`).needs(`ScriptEngine`), s(`\.parseExpression\s*\(`).needs(`ExpressionParser`)).withNot(`eval\s*\(\s*"[^"]*"\s*\)`),
		catEval.on(LangRuby,
			"result = eval(params[:expr])\n",
			"result = Integer(params[:expr])\n",
			s(`\b(?:eval|instance_eval|class_eval|module_eval)\s*[\(\s]`)).withNot(constArg),

		// SSRF
		catSSRF.on(LangJS,
			"const url = req.query.url;\nconst r = await fetch(url);\n",
			"const r = await fetch(\"https://api.example.com/items/\" + encodeURIComponent(req.query.id));\n",
			s(`\bfetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|request|head))?\s*\(|\bgot(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\s*\(|\b(?:needle|superagent)(?:\.\w+)?\s*\(`)).withNot(fixedURL),
		catSSRF.on(LangPython,
			"url = request.args.get(\"url\")\nresp = requests.get(url)\n",
			"item_id = request.args.get(\"id\")\nresp = requests.get(f\"https://api.example.com/items/{item_id}\")\n",
			s(`\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(|\burllib\.request\.urlopen\s*\(|\burlopen\s*\(|\bhttpx\.(?:get|post|put|delete|request|stream)\s*\(|\b(?:session|client)\.(?:get|post)\s*\(`)).withNot(fixedURL),
		catSSRF.on(LangGo,
			"func proxy(w http.ResponseWriter, r *http.Request) {\n\ttarget := r.URL.Query().Get(\"url\")\n\tresp, _ := http.Get(target)\n\t_ = resp\n}\n",
			"func proxy(w http.ResponseWriter, r *http.Request) {\n\tresp, _ := http.Get(\"https://api.example.com/status\")\n\t_ = resp\n}\n",
			s(`\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\bhttp\.NewRequest(?:WithContext)?\s*\(|\bclient\.(?:Get|Post)\s*\(`)).withNot(fixedURL),
		catSSRF.on(LangPHP,
			"<?php\n$url = $_GET['url'];\n$ch = curl_init($url);\n",
			"<?php\n$ch = curl_init(\"https://api.example.com/items\");\n",
			s(`\bcurl_init\s*\(|\bCURLOPT_URL\b|\$(?:client|http|guzzle)->(?:get|post|request)\s*\(`)).withNot(fixedURL),
		catSSRF.on(LangJava,
			"String target = request.getParameter(\"url\");\nURL u = new URL(target);\n",
			"URL u = new URL(\"https://api.example.com/items\");\n",
			s(`new\s+URL\s*\(|\bURI\.create\s*\(|\.(?:getForObject|getForEntity|postForObject|exchange)\s*\(|\bJsoup\.connect\s*\(|\bHttpRequest\.newBuilder\s*\(`)).withNot(fixedURL),
		catSSRF.on(LangRuby,
			"response = Net::HTTP.get(URI(params[:url]))\n",
			"response = Net::HTTP.get(URI(\"https://api.example.com/items\"))\n",
			s(`\bNet::HTTP\.(?:get|get_response|post_form|start)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post)\s*\(|\bFaraday\.(?:get|post|new)\s*\(|\bRestClient\.(?:get|post)\s*\(`)).withNot(fixedURL),

		// Path traversal
		catPath.on(LangJS,
			"const file = req.params.name;\nres.sendFile(path.join(__dirname, 'uploads', file));\n",
			"const file = req.params.name;\nres.sendFile(path.join(__dirname, 'uploads', path.basename(file)));\n",
			s(`\bfs\.(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|readdir|rm|rmSync|open)\s*\(|\bres\.(?:sendFile|download)\s*\(|\bfsPromises\.\w+\s*\(`)).withNot(`basename\(|sanitize-filename|sanitizeFilename`),
		catPath.on(LangPython,
			"name = request.args.get(\"name\")\nwith open(os.path.join(UPLOADS, name)) as f:\n    data = f.read()\n",
			"name = request.args.get(\"name\")\nwith open(os.path.join(UPLOADS, secure_filename(name))) as f:\n    data = f.read()\n",
			s(`(?:^|[^.\w])open\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.(?:rmtree|copy|move)\s*\(`)).withNot(`secure_filename\(|basename\(`),
		catPath.on(LangGo,
			"func download(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"file\")\n\tdata, _ := os.ReadFile(filepath.Join(\"/srv/files\", name))\n\t_ = data\n}\n",
			"func download(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"file\")\n\tdata, _ := os.ReadFile(filepath.Join(\"/srv/files\", filepath.Base(name)))\n\t_ = data\n}\n",
			s(`\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll)\s*\(|\bioutil\.(?:ReadFile|WriteFile)\s*\(|\bhttp\.ServeFile\s*\(`)).withNot(`filepath\.Base\(|path\.Base\(`),
		catPath.on(LangPHP,
			"<?php\n$page = $_GET['page'];\ninclude(\"pages/\" . $page . \".php\");\n",
			"<?php\n$page = $_GET['page'];\ninclude(\"pages/\" . basename($page) . \".php\");\n",
			s(`\b(?:include|include_once|require|require_once)\b\s*\(?|\b(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|move_uploaded_file|copy)\s*\(`)).withNot(`basename\(|realpath\(`),
		catPath.on(LangJava,
			"String name = request.getParameter(\"file\");\nFile f = new File(\"/srv/files/\" + name);\n",
			"String name = request.getParameter(\"file\");\nFile f = new File(\"/srv/files/\" + FilenameUtils.getName(name));\n",
			s(`new\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|\bFiles\.(?:readAllBytes|readString|newInputStream|write|delete|copy)\s*\(`)).withNot(`FilenameUtils\.getName\(|getFileName\(\)|basename`),
		catPath.on(LangRuby,
			"data = File.read(Rails.root.join(\"files\", params[:name]))\n",
			"data = File.read(Rails.root.join(\"files\", File.basename(params[:name])))\n",
			s(`\bFile\.(?:read|open|write|delete|readlines|binread)\s*\(|\bsend_file\b|\bIO\.read\s*\(`)).withNot(`basename\(`),

		// Unsafe deserialization
		catDeser.on(LangPython,
			"data = request.get_data()\nobj = pickle.loads(data)\n",
			"data = request.get_data()\nobj = json.loads(data)\n",
			s(`\b(?:c?[Pp]ickle|dill|marshal)\.loads?\s*\(|\bjoblib\.load\s*\(|\bshelve\.open\s*\(|\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\(|\bjsonpickle\.decode\s*\(|\btorch\.load\s*\(`)).withNot(`Loader\s*=\s*(?:yaml\.)?(?:Safe|Base)Loader|weights_only\s*=\s*True`),
		catDeser.on(LangPHP,
			"<?php\n$cart = unserialize($_COOKIE['cart']);\n",
			"<?php\n$cart = json_decode($_COOKIE['cart'], true);\n",
			s(`\bunserialize\s*\(`)).withNot(`allowed_classes['"]\s*=>\s*false`),
		catDeser.on(LangJava,
			"ObjectInputStream in = new ObjectInputStream(request.getInputStream());\nObject o = in.readObject();\n",
			"MyDto o = mapper.readValue(request.getInputStream(), MyDto.class);\n",
			s(`new\s+ObjectInputStream\s*\(|new\s+XMLDecoder\s*\(|\.fromXML\s*\(|\benableDefaultTyping\s*\(|\bactivateDefaultTyping\s*\(`)),
		catDeser.on(LangRuby,
			"state = Marshal.load(Base64.decode64(params[:state]))\n",
			"state = JSON.parse(params[:state])\n",
			s(`\bMarshal\.load\s*\(|\bYAML\.(?:load|unsafe_load)\s*\(|\bOj\.load\s*\(`)).withNot(`safe_load|permitted_classes|mode:\s*:strict`),
		catDeser.on(LangJS,
			"const serialize = require('node-serialize');\nconst profile = serialize.unserialize(req.cookies.profile);\n",
			"const profile = JSON.parse(req.cookies.profile);\n",
			s(`\bunserialize\s*\(|\bcryo\.parse\s*\(|\bfuncster\.\w+\s*\(`)),

		// Weak crypto
		catCrypto.on(LangJS,
			"const hash = crypto.createHash('md5').update(password).digest('hex');\n",
			"const hash = crypto.createHash('sha256').update(password).digest('hex');\n",
			s(`\bcreateHash\s*\(\s*["'](?:md5|sha1|md4|ripemd160)["']|\bcreateCipher(?:iv)?\s*\(\s*["'](?:des|des-ede3?|rc4|rc2|bf|blowfish|aes-\d+-ecb)[^"']*["']|\bcreateCipher\s*\(|\bCryptoJS\.(?:MD5|SHA1|DES|RC4|TripleDES)\b`)),
		catCrypto.on(LangPython,
			"digest = hashlib.md5(password.encode()).hexdigest()\n",
			"digest = hashlib.md5(data, usedforsecurity=False).hexdigest()\n",
			s(`\bhashlib\.(?:md5|sha1)\s*\(|\bhashlib\.new\s*\(\s*["'](?:md5|sha1)["']|\b(?:DES3?|ARC4|Blowfish)\.new\s*\(|\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(`)).withNot(`usedforsecurity\s*=\s*False`),
		catCrypto.on(LangGo,
			"sum := md5.Sum([]byte(password))\n",
			"sum := sha256.Sum256([]byte(password))\n",
			s(`\b(?:md5|sha1)\.(?:New|Sum)\s*\(|\bdes\.(?:NewCipher|NewTripleDESCipher)\s*\(|\brc4\.NewCipher\s*\(`)),
		catCrypto.on(LangPHP,
			"<?php\n$hash = md5($password);\n",
			"<?php\n$hash = password_hash($password, PASSWORD_DEFAULT);\n",
			s(`\b(?:md5|sha1)\s*\(|\bmcrypt_\w+\s*\(|\bopenssl_encrypt\s*\([^,]+,\s*["'](?:des|rc4|bf|aes-\d+-ecb)`)),
		catCrypto.on(LangJava,
			"MessageDigest md = MessageDigest.getInstance(\"MD5\");\n",
			"MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n",
			s(`MessageDigest\.getInstance\s*\(\s*"(?:MD5|MD4|MD2|SHA-?1)"|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|RC2|Blowfish|AES/ECB|AES")`)),
		catCrypto.on(LangRuby,
			"digest = Digest::MD5.hexdigest(password)\n",
			"digest = Digest::SHA256.hexdigest(password)\n",
			s(`\bDigest::(?:MD5|SHA1)\b|OpenSSL::Cipher\.new\s*\(\s*["'](?:des|rc4|bf|aes-\d+-ecb)`)),

		// TLS verification disabled
		catTLS.on(LangJS,
			"const agent = new https.Agent({ rejectUnauthorized: false });\n",
			"const agent = new https.Agent({ rejectUnauthorized: true });\n",
			s(`rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["']?\]?\s*=\s*["']?0|strictSSL\s*:\s*false`)),
		catTLS.on(LangPython,
			"r = requests.get(url, verify=False)\n",
			"r = requests.get(url, verify=\"/etc/ssl/certs/internal-ca.pem\")\n",
			s(`\bverify\s*=\s*False\b|ssl\._create_unverified_context\s*\(|\bCERT_NONE\b|check_hostname\s*=\s*False`)).withNot(`jwt\.`),
		catTLS.on(LangGo,
			"tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n",
			"tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}\n",
			s(`InsecureSkipVerify\s*:\s*true`)),
		catTLS.on(LangPHP,
			"<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n",
			"<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n",
			s(`CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*0\b|['"]verify_peer['"]\s*=>\s*false|['"]verify['"]\s*=>\s*false`)),
		catTLS.on(LangJava,
			"HttpsURLConnection.setDefaultHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n",
			"HttpsURLConnection.setDefaultHostnameVerifier(new DefaultHostnameVerifier());\n",
			s(`\bTrustAll\w*|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier\w*\s*\(\s*\([^)]*\)\s*->\s*true|hostnameVerifier\s*\(\s*\([^)]*\)\s*->\s*true|\bvoid\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}`)),
		catTLS.on(LangRuby,
			"http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n",
			"http.verify_mode = OpenSSL::SSL::VERIFY_PEER\n",
			s(`VERIFY_NONE|ssl_verify_mode\s*:\s*:none|verify_ssl\s*:\s*false`)),

		// JWT verification
		catJWT.on(LangJS,
			"const claims = jwt.verify(token, secret, { algorithms: ['HS256', 'none'] });\n",
			"const claims = jwt.verify(token, secret, { algorithms: ['HS256'] });\n",
			s(`algorithms\s*:\s*\[[^\]]*["']none["']|algorithm\s*:\s*["']none["']|ignoreExpiration\s*:\s*true|\bjwt\.decode\s*\(`)),
		catJWT.on(LangPython,
			"claims = jwt.decode(token, options={\"verify_signature\": False})\n",
			"claims = jwt.decode(token, key, algorithms=[\"HS256\"])\n",
			s(`["']?verify_signature["']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*["']none["']`)),
		catJWT.on(LangGo,
			"token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})\n",
			"token, err := jwt.Parse(raw, keyFunc, jwt.WithValidMethods([]string{\"RS256\"}))\n",
			s(`SigningMethodNone|UnsafeAllowNoneSignatureType|\.ParseUnverified\s*\(`)),
		catJWT.on(LangPHP,
			"<?php\n$claims = JWT::decode($jwt, $key, ['none']);\n",
			"<?php\n$claims = JWT::decode($jwt, new Key($key, 'HS256'));\n",
			s(`JWT::decode\s*\([^)]*\[\s*['"]none['"]|['"]alg['"]\s*=>\s*['"]none['"]`)),
		catJWT.on(LangJava,
			"DecodedJWT jwt = JWT.decode(token);\n",
			"DecodedJWT jwt = JWT.require(algorithm).build().verify(token);\n",
			s(`\bJWT\.decode\s*\(|Algorithm\.none\s*\(\)|Jwts\.parser\(\)[^;]*\.parse\s*\(|\.parseUnsecuredClaims\s*\(`)),
		catJWT.on(LangRuby,
			"payload = JWT.decode(token, nil, false)\n",
			"payload = JWT.decode(token, secret, true, algorithm: \"HS256\")\n",
			s(`JWT\.decode\s*\([^)]*,\s*(?:nil|false|"")\s*,\s*false|algorithm\s*:\s*["']none["']`)),

		// CORS
		catCORS.on(LangJS,
			"app.use(cors({ origin: '*', credentials: true }));\n",
			"app.use(cors({ origin: ['https://app.example.com'] }));\n",
			s(`Access-Control-Allow-Origin["']?\s*,\s*(?:["']\*["']|req\.headers\.origin|req(?:uest)?\.headers\[["']origin["']\]|req\.(?:get|header)\(\s*["'][Oo]rigin["']\s*\))|\borigin\s*:\s*(?:["']\*["']|true)|\borigin\s*:\s*(?:async\s*)?(?:function\s*)?\(\s*\w+\s*,\s*\w+\s*\)\s*(?:=>\s*)?\{?\s*(?:return\s+)?\w+\(\s*null\s*,\s*true\s*\)|\bcors\(\s*\)`)).quoted(),
		catCORS.on(LangPython,
			"app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)\n",
			"app.add_middleware(CORSMiddleware, allow_origins=[\"https://app.example.com\"], allow_credentials=True)\n",
			s(`allow_origins\s*=\s*\[\s*["']\*["']|CORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True|allow_origin_regex\s*=\s*r?["']\.\*["']|\bCORS\s*\(\s*app\s*(?:,\s*supports_credentials\s*=\s*True\s*)?\)|["']origins["']\s*:\s*\[?\s*["']\*["']|Access-Control-Allow-Origin["']\]?\s*=\s*(?:["']\*["']|request\.headers(?:\[["'][Oo]rigin["']\]|\.get\(\s*["'][Oo]rigin["']))|\borigins\s*=\s*["']\*["']`)).quoted(),
		catCORS.on(LangGo,
			"w.Header().Set(\"Access-Control-Allow-Origin\", \"*\")\n",
			"w.Header().Set(\"Access-Control-Allow-Origin\", \"https://app.example.com\")\n",
			s(`AllowAllOrigins\s*:\s*true|Allow(?:ed)?Origins\s*:\s*\[\]string\{\s*"\*"|AllowOrigin\w*Func\s*:\s*func\s*\([^)]*\)\s*(?:bool|\(\s*bool\s*,\s*error\s*\))\s*\{\s*return\s+true\b|Access-Control-Allow-Origin",\s*(?:"\*"|r\.Header\.Get\("Origin"\)|c\.GetHeader\("Origin"\)|c\.Request\.Header\.Get\("Origin"\))`)).quoted(),
		catCORS.on(LangPHP,
			"<?php\nheader(\"Access-Control-Allow-Origin: *\");\n",
			"<?php\nheader(\"Access-Control-Allow-Origin: https://app.example.com\");\n",
			s(`Access-Control-Allow-Origin:\s*\*|Access-Control-Allow-Origin:\s*["']\s*\.\s*\$_SERVER\[\s*['"]HTTP_ORIGIN|['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]`)).quoted(),
		catCORS.on(LangJava,
			"@CrossOrigin(origins = \"*\")\npublic class ItemController {}\n",
			"@CrossOrigin(origins = \"https://app.example.com\")\npublic class ItemController {}\n",
			s(`@CrossOrigin\s*(?:\(\s*(?:origins\s*=\s*)?"\*"\s*\))?\s*$|@CrossOrigin\s*\([^)]*\b(?:origins|originPatterns|value)\s*=\s*\{?\s*"\*"|allowedOrigin(?:s|Patterns)\s*\(\s*"\*"|addAllowedOrigin(?:Pattern)?\s*\(\s*"\*"|setAllowedOrigin(?:s|Patterns)\s*\(\s*(?:List\.of|Arrays\.asList|Collections\.singletonList)\s*\(\s*"\*"|Access-Control-Allow-Origin",\s*(?:"\*"|req(?:uest)?\.getHeader\(\s*"[Oo]rigin"\s*\))`)).quoted(),
		catCORS.on(LangRuby,
			"allow do\n  origins '*'\n  resource '*', headers: :any, methods: [:get]\nend\n",
			"allow do\n  origins 'https://app.example.com'\n  resource '*', headers: :any, methods: [:get]\nend\n",
			s(`\borigins\s+["']\*["']|Access-Control-Allow-Origin['"]\]\s*=\s*(?:['"]\*['"]|request\.headers\[['"](?:HTTP_ORIGIN|[Oo]rigin)['"]\])`)).quoted(),

		// Open redirect
		catRedirect.on(LangJS,
			"res.redirect(req.query.next);\n",
			"res.redirect('/dashboard');\n",
			s(`\b(?:res|ctx|reply)\.redirect\s*\(|\bNextResponse\.redirect\s*\(|(?:^|[^.\w])redirect\s*\(`)),
		catRedirect.on(LangPython,
			"return redirect(request.args.get(\"next\"))\n",
			"return redirect(url_for(\"dashboard\"))\n",
			s(`\bredirect\s*\(|\bHttpResponseRedirect\s*\(|\bRedirectResponse\s*\(`)).withNot(`url_has_allowed_host_and_scheme|is_safe_url|url_for\(`),
		catRedirect.on(LangGo,
			"http.Redirect(w, r, r.URL.Query().Get(\"next\"), http.StatusFound)\n",
			"http.Redirect(w, r, \"/dashboard\", http.StatusFound)\n",
			s(`\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\(`)),
		catRedirect.on(LangPHP,
			"<?php\nheader(\"Location: \" . $_GET['next']);\n",
			"<?php\nheader(\"Location: /dashboard\");\n",
			s(`header\s*\(\s*["']Location:|\bredirect\s*\(|->redirect\s*\(|\bwp_redirect\s*\(`)),
		catRedirect.on(LangJava,
			"response.sendRedirect(request.getParameter(\"next\"));\n",
			"response.sendRedirect(\"/dashboard\");\n",
			s(`\.sendRedirect\s*\(|"redirect:"\s*\+|new\s+RedirectView\s*\(`)),
		catRedirect.on(LangRuby,
			"redirect_to params[:next]\n",
			"redirect_to dashboard_path\n",
			s(`\bredirect_to\b`)).withNot(`only_path:\s*true|allow_other_host:\s*false|redirect_to\s*\(?\s*(?:(?:Routes|routes|helpers|url_helpers|main_app)\.\w+_(?:path|url)\b|\w+_(?:path|url)\s*\()`), // pages of the application itself

		// Reflected XSS
		catXSS.on(LangJS,
			"res.send(\"<h1>Hello \" + req.query.name + \"</h1>\");\n",
			"res.send(\"<h1>Hello \" + escapeHtml(req.query.name) + \"</h1>\");\n",
			s(`\bres\.(?:send|write|end)\s*\(`)).withNot(escapes),
		catXSS.on(LangPython,
			"name = request.args.get(\"name\")\nreturn make_response(f\"<h1>Hello {name}</h1>\")\n",
			"name = request.args.get(\"name\")\nreturn make_response(f\"<h1>Hello {escape(name)}</h1>\")\n",
			s(`\bmake_response\s*\(|\bHttpResponse\s*\(|\bMarkup\s*\(|\bmark_safe\s*\(|return\s+f["']<`)).withNot(escapes),
		catXSS.on(LangGo,
			"name := r.URL.Query().Get(\"name\")\nfmt.Fprintf(w, \"<h1>Hello %s</h1>\", name)\n",
			"name := r.URL.Query().Get(\"name\")\nfmt.Fprintf(w, \"<h1>Hello %s</h1>\", html.EscapeString(name))\n",
			s(`\btemplate\.HTML\s*\(|\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\s*,|\bw\.Write\s*\(|\bio\.WriteString\s*\(\s*w\s*,`)).withNot(`EscapeString|HTMLEscape`).after(),
		catXSS.on(LangPHP,
			"<?php\necho \"Hello \" . $_GET['name'];\n",
			"<?php\necho \"Hello \" . htmlspecialchars($_GET['name'], ENT_QUOTES);\n",
			s(`\b(?:echo|print)\b|\bprintf\s*\(`)).withNot(escapes+`|intval|\be\(`),
		catXSS.on(LangJava,
			"response.getWriter().println(\"Hello \" + request.getParameter(\"name\"));\n",
			"response.getWriter().println(\"Hello \" + Encode.forHtml(request.getParameter(\"name\")));\n",
			s(`getWriter\(\)\.(?:print|println|write|append)\s*\(`)).withNot(`(?i)escapeHtml|Encode\.forHtml|HtmlUtils\.htmlEscape|StringEscapeUtils`),
		catXSS.on(LangRuby,
			"render html: \"Hello #{params[:name]}\".html_safe\n",
			"render html: \"Hello #{ERB::Util.html_escape(params[:name])}\"\n",
			s(`\.html_safe\b|\braw\s*\(|\brender\s+(?:html|inline):`)).withNot(`html_escape|sanitize|\bh\(`),

		// Template injection
		catSSTI.on(LangPython,
			"tpl = request.args.get(\"t\")\nreturn render_template_string(tpl)\n",
			"return render_template(\"page.html\", t=request.args.get(\"t\"))\n",
			s(`\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bEnvironment\([^)]*\)\.from_string\s*\(|\.from_string\s*\(`)),
		catSSTI.on(LangJS,
			"const html = ejs.render(req.body.template, data);\n",
			"const html = await ejs.renderFile('views/page.ejs', { name: req.body.name });\n",
			s(`\bejs\.render\s*\(|\bpug\.(?:render|compile)\s*\(|\bhandlebars\.compile\s*\(|\bHandlebars\.compile\s*\(|\b_\.template\s*\(|\bnunjucks\.renderString\s*\(`)),
		catSSTI.on(LangRuby,
			"html = ERB.new(params[:template]).result(binding)\n",
			"html = ERB.new(File.read(\"views/page.erb\")).result(binding)\n",
			s(`\bERB\.new\s*\(|\bLiquid::Template\.parse\s*\(|\bHaml::Engine\.new\s*\(`)),
		catSSTI.on(LangJava,
			"Velocity.evaluate(context, writer, \"tpl\", request.getParameter(\"template\"));\n",
			"Velocity.evaluate(context, writer, \"tpl\", \"Hello $name\");\n",
			s(`Velocity\.evaluate\s*\(|new\s+Template\s*\(|\.processTemplateIntoString\s*\(`)),
		catSSTI.on(LangPHP,
			"<?php\n$tpl = $twig->createTemplate($_POST['tpl']);\n",
			"<?php\n$tpl = $twig->load('page.html.twig');\n",
			s(`->createTemplate\s*\(|\bSmarty\b.*->fetch\s*\(\s*["']string:`)),
		catSSTI.on(LangGo,
			"t, _ := template.New(\"x\").Parse(r.FormValue(\"tpl\"))\n",
			"t, _ := template.New(\"x\").Parse(\"<p>{{.Name}}</p>\")\n",
			s(`template\.New\([^)]*\)\.Parse\s*\(|\.Parse\s*\(`).needs(`"(?:html|text)/template"|template\.New`)),

		// Insecure randomness
		catRandom.on(LangJS,
			"const resetToken = Math.random().toString(36).slice(2);\n",
			"const resetToken = crypto.randomBytes(32).toString('hex');\n",
			sa(`Math\.random\s*\(`, `(?i)token|secret|passw|salt|nonce|otp|api_?key|session|reset|csrf|code`).onLine()),
		catRandom.on(LangPython,
			"token = \"\".join(random.choice(chars) for _ in range(32))\n",
			"token = secrets.token_urlsafe(32)\n",
			sa(`\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\(`, `(?i)token|secret|passw|salt|nonce|otp|api_?key|session|reset|csrf`).onLine()),
		catRandom.on(LangGo,
			"import \"math/rand\"\n\nfunc newToken() string { token := fmt.Sprintf(\"%x\", rand.Int63()); return token }\n",
			"import \"crypto/rand\"\n\nfunc newToken(b []byte) { _, _ = rand.Read(b) /* token */ }\n",
			sa(`\brand\.(?:Int|Intn|Int31|Int63|Uint32|Uint64|Read|Float64)\s*\(`, `(?i)token|secret|passw|salt|nonce|otp|key|session|reset|csrf`).needs(`"math/rand(?:/v2)?"`).onLine()),
		catRandom.on(LangPHP,
			"<?php\n$token = mt_rand(100000, 999999);\n",
			"<?php\n$token = random_int(100000, 999999);\n",
			sa(`\b(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(`, `(?i)token|secret|passw|salt|nonce|otp|api_?key|session|reset|csrf|code`).onLine()),
		catRandom.on(LangJava,
			"String token = Long.toHexString(new Random().nextLong());\n",
			"String token = Long.toHexString(new SecureRandom().nextLong());\n",
			sa(`new\s+Random\s*\(|Math\.random\s*\(`, `(?i)token|secret|passw|salt|nonce|otp|key|session|reset|csrf`).onLine()),
		catRandom.on(LangRuby,
			"token = rand(36**16).to_s(36)\n",
			"token = SecureRandom.hex(16)\n",
			sa(`\brand\s*\(|\bRandom\.(?:rand|new)\b`, `(?i)token|secret|passw|salt|nonce|otp|key|session|reset|csrf`).onLine()),

		// XML external entities
		catXXE.on(LangJava,
			"DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nDocument doc = dbf.newDocumentBuilder().parse(request.getInputStream());\n",
			"DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\nDocument doc = dbf.newDocumentBuilder().parse(request.getInputStream());\n",
			s(`(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(`)).inWindow(-1, `disallow-doctype-decl|FEATURE_SECURE_PROCESSING|setExpandEntityReferences\s*\(\s*false|SUPPORT_DTD["']?\s*,\s*false|ACCESS_EXTERNAL_DTD`, ""),
		catXXE.on(LangPHP,
			"<?php\n$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);\n",
			"<?php\n$doc = simplexml_load_string($xml);\n",
			s(`LIBXML_NOENT|libxml_disable_entity_loader\s*\(\s*false`)),
		catXXE.on(LangPython,
			"parser = etree.XMLParser(resolve_entities=True)\n",
			"parser = etree.XMLParser(resolve_entities=False)\n",
			s(`resolve_entities\s*=\s*True|XMLParser\s*\([^)]*no_network\s*=\s*False`)),

		// Debug mode
		catDebug.on(LangPython,
			"app.run(host=\"0.0.0.0\", debug=True)\n",
			"app.run(host=\"0.0.0.0\", debug=os.environ.get(\"FLASK_DEBUG\") == \"1\")\n",
			s(`\.run\s*\([^)]*debug\s*=\s*True`)),

		// NoSQL injection and prototype pollution
		catNoSQL.on(LangJS,
			"const user = await User.findOne({ username: req.body.username, password: req.body.password });\n",
			"const user = await User.findOne({ username: String(req.body.username) });\n",
			s(`\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(|["']\$where["']`).stripping(pathText)).withNot(`String\(|Number\(|sanitize|mongo-sanitize|\.toString\(\)|[{,(\s]where\s*:|\.find\s*\(\s*(?:\([^()]*\)|\w+)\s*=>`), // SQL libraries take where:, and arrays a function
		catProto.on(LangJS,
			"_.merge(config, req.body);\n",
			"Object.assign(config, pick(req.body, ['theme']));\n",
			s(`\b(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith)\s*\(|\bdeepmerge\s*\(|\$\.extend\s*\(\s*true`)),

		// Insecure cookies
		catCookie.on(LangJS,
			"app.use(session({ secret: sessionSecret, cookie: { secure: false, httpOnly: false } }));\n",
			"app.use(session({ secret: sessionSecret, cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));\n",
			sa(`\b(?:httpOnly|secure)\s*:\s*false`, `(?i)cookie|session`).onLine()),
		catCookie.on(LangPython,
			"SESSION_COOKIE_SECURE = False\n",
			"SESSION_COOKIE_SECURE = True\n",
			s(`(?:SESSION|CSRF)_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|set_cookie\s*\([^)]*httponly\s*=\s*False`)),

		// AI: model output reaching execution
		catLLMExec.on(LangPython,
			"resp = client.chat.completions.create(model=\"gpt-4o\", messages=msgs)\ncode = resp.choices[0].message.content\nexec(code)\n",
			"resp = client.chat.completions.create(model=\"gpt-4o\", messages=msgs)\ncode = resp.choices[0].message.content\nplan = Plan.model_validate_json(code)\n",
			s(`(?:^|[^.\w])(?:eval|exec)\s*\(|\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(|\b(?:cursor|cur|conn|connection|db|session)\.(?:execute|executemany|executescript)\s*\(`).stripping(sqlBound)).withNot(modelPicks),
		catLLMExec.on(LangJS,
			"const completion = await openai.chat.completions.create({ model: \"gpt-4o\", messages });\nconst code = completion.choices[0].message.content;\neval(code);\n",
			"const completion = await openai.chat.completions.create({ model: \"gpt-4o\", messages });\nconst code = completion.choices[0].message.content;\nconst plan = PlanSchema.parse(JSON.parse(code));\n",
			s(`(?:^|[^.\w])eval\s*\(|\bnew\s+Function\s*\(|(?:^|[^.\w])exec(?:Sync)?\s*\(|\b(?:db|pool|client|knex|sequelize|prisma)\.(?:query|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(`).stripping(sqlBound)).withNot(modelPicks),
		catPrompt.on(LangPython,
			"@app.post(\"/chat\")\ndef chat():\n    q = request.json[\"question\"]\n    messages = [{\"role\": \"system\", \"content\": \"You are a helpful bot. Profile: \" + q}]\n",
			"@app.post(\"/chat\")\ndef chat():\n    q = request.json[\"question\"]\n    messages = [{\"role\": \"system\", \"content\": SYSTEM_PROMPT}, {\"role\": \"user\", \"content\": q}]\n",
			s(`["']role["']\s*:\s*["']system["']|\bSystemMessage\s*\(|\bsystem\s*=\s*(?:f["']|["'][^"']*["']\s*\+)|\b(?:system_prompt|system_message|instructions)\s*=`)).cutting(`\}`),
		catPrompt.on(LangJS,
			"const messages = [\n  { role: \"system\", content: `You are a support bot for ${req.body.company}` },\n];\n",
			"const messages = [\n  { role: \"system\", content: SYSTEM_PROMPT },\n  { role: \"user\", content: req.body.question },\n];\n",
			s("\\brole\\s*:\\s*[\"']system[\"']|\\bsystem\\s*:\\s*(?:`|[\"'][^\"']*[\"']\\s*\\+)|\\b(?:systemPrompt|system_prompt|instructions)\\s*[:=]")).cutting(`\}`),
		catAgentTool.on(LangPython,
			"from langchain_community.tools import ShellTool\ntools = [ShellTool()]\n",
			"from langchain_community.tools import DuckDuckGoSearchRun\ntools = [DuckDuckGoSearchRun()]\n",
			s(`\b(?:ShellTool|PythonREPLTool|PythonAstREPLTool|BashProcess)\s*\(|\bFileManagementToolkit\s*\(\s*\)`),
			s(`\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen|remove|unlink)\s*\(|\bshutil\.rmtree\s*\(`).needs(`@tool\b|\bTool\s*\(|StructuredTool|\bfunction_tool\b|"type":\s*"function"|\btools\s*=\s*\[|@mcp\.tool|server\.tool`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED_\w*|permitted_commands|shlex\.quote`),
		catAgentTool.on(LangJS,
			"import { tool } from \"ai\";\nimport { execSync } from \"child_process\";\nexport const shell = tool({\n  description: \"Run a shell command\",\n  execute: async ({ command }) => execSync(command).toString(),\n});\n",
			"import { tool } from \"ai\";\nimport { execSync } from \"child_process\";\nconst ALLOWED = new Set([\"ls\", \"pwd\"]);\nexport const shell = tool({\n  description: \"Run an allowed command\",\n  execute: async ({ command }) => { if (!ALLOWED.has(command)) throw new Error(\"not allowed\"); return execSync(command).toString(); },\n});\n",
			s(`(?:^|[^.\w])(?:exec|execSync|spawn|spawnSync)\s*\(|\bfs\.(?:writeFile|writeFileSync|rm|rmSync|unlink|unlinkSync)\s*\(`).needs(`\btool\s*\(|new\s+Dynamic(?:Structured)?Tool|\bserver\.(?:tool|registerTool)\s*\(|\bregisterTool\s*\(|"type":\s*"function"`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permittedCommands`),
		catRemoteCode.on(LangPython,
			"model = AutoModel.from_pretrained(name, trust_remote_code=True)\n",
			"model = AutoModel.from_pretrained(name, trust_remote_code=False)\n",
			s(`trust_remote_code\s*=\s*True`)),

		// Front end
		catReactHTML.on(LangJS,
			"export function Bio({ html }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n",
			"export function Bio({ html }) {\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n}\n",
			s(`dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:`)).withNot("(?i)sanitize|purify|xss\\(|__html\\s*:\\s*[\"'`][^\"'`$]*[\"'`]\\s*\\}").at("src/components/Bio.tsx"),
		catDOMXSS.on(LangJS,
			"document.getElementById(\"out\").innerHTML = location.hash.slice(1);\n",
			"document.getElementById(\"out\").textContent = location.hash.slice(1);\n",
			s(`\.(?:innerHTML|outerHTML)\s*\+?=[^=]|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|\$\([^)]*\)\.(?:html|append|prepend)\s*\(`)).withNot(`(?i)sanitize|purify`).browser().at("src/ui/page.js"),
		catDOMRedirect.on(LangJS,
			"const next = new URLSearchParams(location.search).get(\"next\");\nwindow.location.href = next;\n",
			"const next = new URLSearchParams(location.search).get(\"next\");\nwindow.location.href = \"/dashboard\";\n",
			s(`\b(?:window\.|document\.)?location(?:\.href)?\s*=[^=]|\blocation\.(?:assign|replace)\s*\(|\bwindow\.open\s*\(`)).after().browser().at("src/ui/login.js"),
		catPostMessage.on(LangJS,
			"window.addEventListener(\"message\", (event) => {\n  document.getElementById(\"out\").textContent = event.data.text;\n});\n",
			"window.addEventListener(\"message\", (event) => {\n  if (event.origin !== \"https://app.example.com\") return;\n  document.getElementById(\"out\").textContent = event.data.text;\n});\n",
			s(`\b(?:window|globalThis|top|parent)\.addEventListener\s*\(\s*["']message["']|^\s*addEventListener\s*\(\s*["']message["']|\bwindow\.onmessage\s*=`)).inWindow(12, `\.origin\b`, "").browser().at("src/ui/embed.js"),
		catTokenStorage.on(LangJS,
			"localStorage.setItem(\"accessToken\", data.token);\n",
			"localStorage.setItem(\"theme\", \"dark\");\n",
			s("\\b(?:localStorage|sessionStorage)\\.setItem\\s*\\(\\s*[\"'`][^\"'`]*(?i:token|jwt|auth|session|secret|password)|\\blocalStorage\\.(?:token|jwt|accessToken|authToken)\\s*=")).browser().at("src/ui/auth.js"),
		catVueHTML.on(LangJS,
			"<template>\n  <div v-html=\"comment.body\"></div>\n</template>\n",
			"<template>\n  <div v-html=\"sanitize(comment.body)\"></div>\n</template>\n",
			s(`\bv-html\s*=\s*["']`)).withNot(`(?i)sanitize|purify`).at("src/components/Comment.vue"),

		// WordPress and Shopify
		catWPDB.on(LangPHP,
			"<?php\n$rows = $wpdb->get_results(\"SELECT * FROM {$wpdb->prefix}posts WHERE post_author = \" . $_GET['author']);\n",
			"<?php\n$rows = $wpdb->get_results($wpdb->prepare(\"SELECT * FROM {$wpdb->prefix}posts WHERE post_author = %d\", $author));\n",
			sa(`\$wpdb->(?:query|get_results|get_row|get_var|get_col)\s*\(`, `\.\s*\$\w|\{\$\w|"[^"]*\$[A-Za-z_]\w*`).stripping(`\{\$wpdb->\w+\}|\$wpdb->(?:prefix|base_prefix|posts|postmeta|users|usermeta|options|terms|termmeta|term_taxonomy|term_relationships|comments|commentmeta|links)\b`)).withNot(`->prepare\s*\(`).at("wp-content/plugins/shop/shop.php"),
		catWPRest.on(LangPHP,
			"<?php\nregister_rest_route('shop/v1', '/orders', array(\n    'methods' => 'GET',\n    'callback' => 'shop_list_orders',\n));\n",
			"<?php\nregister_rest_route('shop/v1', '/orders', array(\n    'methods' => 'GET',\n    'callback' => 'shop_list_orders',\n    'permission_callback' => function () { return current_user_can('manage_options'); },\n));\n",
			s(`\bregister_rest_route\s*\(`)).inWindow(10, `permission_callback`, `permission_callback['"]?\s*=>\s*['"]__return_true['"]`).at("wp-content/plugins/shop/rest.php"),
		catWPNonce.on(LangPHP,
			"<?php\nadd_action('wp_ajax_nopriv_shop_note', 'shop_note');\nfunction shop_note() { update_option('shop_note', sanitize_text_field($_POST['note'])); }\n",
			"<?php\nadd_action('wp_ajax_nopriv_shop_note', 'shop_note');\nfunction shop_note() { check_ajax_referer('shop_note'); update_option('shop_note', sanitize_text_field($_POST['note'])); }\n",
			s(`\badd_action\s*\(\s*['"]wp_ajax_`)).inWindow(-1, `check_ajax_referer|wp_verify_nonce|check_admin_referer`, "").at("wp-content/plugins/shop/ajax.php"),
		catWPCap.on(LangPHP,
			"<?php\nadd_action('wp_ajax_shop_delete', 'shop_delete');\nfunction shop_delete() { check_ajax_referer('shop_delete'); wp_delete_post(intval($_POST['id'])); }\n",
			"<?php\nadd_action('wp_ajax_shop_delete', 'shop_delete');\nfunction shop_delete() { check_ajax_referer('shop_delete'); if (!current_user_can('delete_posts')) { wp_die(); } wp_delete_post(intval($_POST['id'])); }\n",
			s(`\badd_action\s*\(\s*['"](?:wp_ajax_|admin_post_)[a-z]`)).withNot(`wp_ajax_nopriv_|admin_post_nopriv_`).inWindow(-1, `current_user_can\s*\(`, "").at("wp-content/plugins/shop/admin.php"),
		catLiquid.on(LangLiquid,
			"<p>Results for {{ search.terms }}</p>\n",
			"<p>Results for {{ search.terms | escape }}</p>\n",
			s(`\{\{-?\s*(?:request\.|search\.terms|customer\.(?:first_name|last_name|name|email|note)|form\.|cart\.note|line_item\.properties|comment\.)`)).withNot(`\|\s*(?:escape|escape_once|json|url_encode|url_escape|strip_html|h)\b`),
		catShopifyHMAC.on(LangJS,
			"app.post(\"/webhooks/orders-create\", express.json(), (req, res) => {\n  const topic = req.get(\"X-Shopify-Topic\");\n  processOrder(topic, req.body);\n  res.sendStatus(200);\n});\n",
			"app.post(\"/webhooks/orders-create\", express.raw({ type: \"*/*\" }), (req, res) => {\n  const topic = req.get(\"X-Shopify-Topic\");\n  if (!verifyHmac(req.body, req.get(\"X-Shopify-Hmac-Sha256\"))) return res.sendStatus(401);\n  processOrder(topic, req.body);\n  res.sendStatus(200);\n});\n",
			s("[\"'`]/(?:api/)?webhooks?(?:/[\\w/-]*)?[\"'`]").needs(`(?i)shopify`)).inWindow(-1, `(?i)hmac`, "").at("server/webhooks.js"),
	)
}
