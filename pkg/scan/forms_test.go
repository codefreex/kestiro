// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import "testing"

// The same mistake is written in many ways. Each line here is one of them, or
// one that looks like it and is fine.
type codeForm struct {
	path, code, rule string
	want             bool
}

func checkForms(t *testing.T, forms []codeForm) {
	t.Helper()
	for _, f := range forms {
		hits := scanFiles(t, map[string]string{f.path: f.code})
		if hasRule(hits, f.rule) != f.want {
			t.Errorf("%s in %s: found %v, want %v\n%s\ngot %v", f.rule, f.path, !f.want, f.want, f.code, ruleIDs(hits))
		}
	}
}

func TestREQ_DET010_WaysToOpenCORS(t *testing.T) {
	const js, py, golang, java, rb = "code.cors-any-origin.javascript", "code.cors-any-origin.python", "code.cors-any-origin.go", "code.cors-any-origin.java", "code.cors-any-origin.ruby"
	checkForms(t, []codeForm{
		{"app.js", "app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }))\n", js, true},
		{"app.js", "app.use(cors({ origin: function (origin, callback) { callback(null, true) } }))\n", js, true},
		{"app.js", "app.use(cors({ origin: (origin, cb) => cb(null, allowed.includes(origin)) }))\n", js, false},
		{"app.js", "res.setHeader('Access-Control-Allow-Origin', req.get('Origin'))\n", js, true},
		{"app.js", "res.setHeader('Access-Control-Allow-Origin', req.headers['origin'])\n", js, true},
		{"app.js", "res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com')\n", js, false},
		{"app.py", "CORS(app, supports_credentials=True)\n", py, true},
		{"app.py", "CORS(app, resources={r\"/api/*\": {\"origins\": \"*\"}})\n", py, true},
		{"app.py", "CORS(app, resources={r\"/api/*\": {\"origins\": \"https://app.example.com\"}})\n", py, false},
		{"app.py", "app.add_middleware(CORSMiddleware, allow_origin_regex=\".*\", allow_credentials=True)\n", py, true},
		{"app.py", "response.headers[\"Access-Control-Allow-Origin\"] = request.headers.get(\"Origin\")\n", py, true},
		{"main.go", "package main\n\nvar c = cors.Config{AllowOriginFunc: func(o string) bool { return true }, AllowCredentials: true}\n", golang, true},
		{"main.go", "package main\n\nvar c = cors.Config{AllowOriginFunc: func(o string) bool { return allowed[o] }, AllowCredentials: true}\n", golang, false},
		{"main.go", "package main\n\nfunc h(c *gin.Context) { c.Header(\"Access-Control-Allow-Origin\", c.GetHeader(\"Origin\")) }\n", golang, true},
		{"Api.java", "@CrossOrigin(originPatterns = \"*\", allowCredentials = \"true\")\nclass Api {}\n", java, true},
		{"Api.java", "@CrossOrigin(origins = \"https://app.example.com\", allowCredentials = \"true\")\nclass Api {}\n", java, false},
		{"Cors.java", "class Cors { void a(CorsConfiguration c) { c.setAllowedOriginPatterns(List.of(\"*\")); } }\n", java, true},
		{"Cors.java", "class Cors { void a(CorsConfiguration c) { c.setAllowedOriginPatterns(List.of(\"https://*.example.com\")); } }\n", java, false},
		{"Cors.java", "class Cors { void a() { response.setHeader(\"Access-Control-Allow-Origin\", request.getHeader(\"Origin\")); } }\n", java, true},
		{"app.rb", "headers['Access-Control-Allow-Origin'] = request.headers['Origin']\n", rb, true},
	})
}

func TestREQ_DET010_WaysToTrustAnyCertificate(t *testing.T) {
	const java = "code.tls-verification-disabled.java"
	checkForms(t, []codeForm{
		{"Client.java", "class T implements X509TrustManager {\n    public void checkServerTrusted(X509Certificate[] c, String a) {}\n}\n", java, true},
		{"Client.java", "class T implements X509TrustManager {\n    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { }\n}\n", java, true},
		{"Client.java", "class T implements X509TrustManager {\n    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { own.checkServerTrusted(c, a); }\n}\n", java, false},
	})
}

// Scripts written into a page are read like any other script, with the line
// numbers of the page.
func TestREQ_DET015_ScriptsInPages(t *testing.T) {
	const page = `<!doctype html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src * 'unsafe-inline'">
<script type="application/json">{"innerHTML": "location.hash"}</script>
</head>
<body>
<!-- <script>document.write(location.hash)</script> -->
<p>localStorage.setItem('token', t)</p>
<script>
  document.getElementById('x').innerHTML = location.hash.slice(1)
  localStorage.setItem('access_token', token)
</script>
</body>
</html>
`
	got := map[string]int{}
	for _, h := range scanFiles(t, map[string]string{"public/index.html": page}) {
		got[h.Rule.ID] = h.Line
	}
	for id, line := range map[string]int{"frontend.content-policy-weak.html": 4, "frontend.dom-xss.javascript": 11, "frontend.token-in-local-storage.javascript": 12} {
		if got[id] != line {
			t.Errorf("%s on line %d, want %d (%v)", id, got[id], line, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("found %v, want three", got)
	}
	safe := "<!doctype html>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self' https://cdn.example.com\">\n<script src=\"/app.js\"></script>\n<script>document.getElementById('x').textContent = location.hash</script>\n"
	if hits := scanFiles(t, map[string]string{"public/index.html": safe}); len(hits) != 0 {
		t.Errorf("found in a safe page: %v", ruleIDs(hits))
	}
}

// Values given to execute() are bound. A query that is built from them is not
// made safe by it.
func TestREQ_DET010_PHPQueries(t *testing.T) {
	const rule = "code.sql-injection.php"
	const id = "<?php\n$id = $_POST['id'];\n"
	checkForms(t, []codeForm{
		{"a.php", id + "$pdo->prepare('DELETE FROM orders WHERE id = ?')->execute([$_POST['id']]);\n", rule, false},
		{"a.php", id + "$pdo->prepare('DELETE FROM orders WHERE id = :id')->execute(['id' => (int) $id]);\n", rule, false},
		{"a.php", id + "$s = $pdo->prepare('SELECT * FROM orders WHERE id = ?'); $s->execute([trim($id)]);\n", rule, false},
		{"a.php", id + "$rows = $db->execute_query('SELECT * FROM orders WHERE id = ?', [$id]);\n", rule, false},
		{"a.php", id + "$pdo->prepare(\"DELETE FROM orders WHERE id = $id\")->execute();\n", rule, true},
		{"a.php", id + "$pdo->prepare('DELETE FROM orders WHERE id = ' . $id)->execute([]);\n", rule, true},
		{"a.php", id + "$pdo->query('SELECT * FROM orders WHERE id = ' . $_POST['id']);\n", rule, true},
		{"a.php", id + "$pdo->query(\"SELECT * FROM orders WHERE id = {$_POST['id']}\");\n", rule, true},
	})
}
