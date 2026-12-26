// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"
	"testing/fstest"
)

// TestDET002StringLiterals is a regression test for string handling in the
// languages added for DET-002: C# verbatim and raw strings, Rust raw strings,
// character literals and multi-line strings, C++ raw strings, Kotlin
// templates after an escaped backslash, and braces inside C strings. Code
// quoted inside a string must not be reported, and code after a string must
// still be seen with its taint and on the right line.
func TestDET002StringLiterals(t *testing.T) {
	cases := []struct {
		name, path, src, rule string
		want                  bool
		line                  int    // expected line of the hit (0: any)
		sev                   string // expected severity ("" : any)
	}{
		{"csharp verbatim string with backslash before code", "Controllers/A.cs",
			"public IActionResult Find()\n{\n    string host = Request.Query[\"host\"];\n    var dir = @\"C:\\tools\\\"; Process.Start(\"cmd.exe\", \"/c ping \" + host);\n    return Ok();\n}\n",
			"code.command-injection.csharp", true, 4, ""},
		{"csharp multi-line verbatim string", "Controllers/A.cs",
			"public IActionResult Find()\n{\n    string name = Request.Query[\"name\"];\n    var sql = @\"SELECT *\n        FROM users\";\n    Process.Start(\"sh\", \"-c ping \" + name);\n    return Ok();\n}\n",
			"code.command-injection.csharp", true, 6, ""},
		{"csharp code inside verbatim string is text", "Controllers/A.cs",
			"var doc = @\"Example:\n    using var md5 = MD5.Create();\n\";\n",
			"code.weak-crypto.csharp", false, 0, ""},
		{"csharp code inside raw string literal is text", "Controllers/A.cs",
			"var doc = \"\"\"\n    using var md5 = MD5.Create();\n    \"\"\";\n",
			"code.weak-crypto.csharp", false, 0, ""},
		{"csharp verbatim doubled quotes end correctly", "Controllers/A.cs",
			"var q = @\"say \"\"hi\"\"\";\nusing var md5 = MD5.Create();\n",
			"code.weak-crypto.csharp", true, 2, ""},
		{"rust multi-line string keeps the format arguments as code", "src/a.rs",
			"async fn find(Query(params): Query<Search>) -> String {\n    let sql = format!(\"SELECT * FROM users\n        WHERE name = '{}'\", params.name);\n    String::new()\n}\n",
			"code.sql-injection.rust", true, 2, "critical"},
		{"rust character literals hold quotes", "src/a.rs",
			"async fn ping(Query(q): Query<Host>) -> String {\n    let quote = '\"';\n    let esc = '\\'';\n    let out = Command::new(\"sh\").arg(\"-c\").arg(format!(\"ping -c 1 {}\", q.host)).output().unwrap();\n    String::new()\n}\n",
			"code.command-injection.rust", true, 4, ""},
		{"rust multi-line raw string", "src/a.rs",
			"async fn ping(Query(q): Query<Host>) -> String {\n    let help = r#\"usage:\n  \"ping\" host\n\"#;\n    let out = Command::new(\"sh\").arg(\"-c\").arg(format!(\"ping -c 1 {}\", q.host)).output().unwrap();\n    String::new()\n}\n",
			"code.command-injection.rust", true, 5, ""},
		{"rust code inside raw string is text", "src/a.rs",
			"fn help() -> &'static str {\n    r#\"example:\n  let digest = md5::compute(data);\n\"#\n}\n",
			"code.weak-crypto.rust", false, 0, ""},
		{"cpp multi-line raw string keeps taint and lines", "src/a.cpp",
			"int main() {\n    std::string host;\n    std::getline(std::cin, host);\n    const char *help = R\"x(usage:\n  \"tool\" host\n)x\";\n    std::system((\"ping -c 1 \" + host).c_str());\n}\n",
			"code.command-injection.cpp", true, 7, ""},
		{"cpp code inside raw string is text", "src/a.cpp",
			"const char *doc = R\"(\nMD5(data, n, out);\n)\";\n",
			"code.weak-crypto.cpp", false, 0, ""},
		{"kotlin template after an escaped backslash", "src/R.kt",
			"fun Route.files() {\n    get(\"/f\") {\n        val name = call.parameters[\"name\"]\n        val f = File(\"C:\\\\srv\\\\$name\")\n    }\n}\n",
			"code.path-traversal.kotlin", true, 4, ""},
		{"braces in a C string are not code", "src/a.c",
			"void serve(int sock) {\n    char buf[128];\n    recv(sock, buf, sizeof buf, 0);\n    char cmd[64] = \"{buf}\";\n    system(cmd);\n}\n",
			"code.command-injection.c", false, 0, ""},
		{"GNU style C functions are separate scopes", "src/a.c",
			"static void\nserve(int sock)\n{\n    char buf[128];\n    recv(sock, buf, sizeof buf, 0);\n}\n\nstatic void\nrun(void)\n{\n    char buf[128] = \"uptime\";\n    system(buf);\n}\n",
			"code.command-injection.c", false, 0, ""},
		{"GNU style C function still tracks its own taint", "src/a.c",
			"static void\nserve(int sock)\n{\n    char buf[128];\n    recv(sock, buf, sizeof buf, 0);\n    system(buf);\n}\n",
			"code.command-injection.c", true, 6, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := scanFiles(t, map[string]string{c.path: c.src}, KindCode)
			if got := hasRule(hs, c.rule); got != c.want {
				t.Fatalf("%s: got %v, want %v; hits %v", c.rule, got, c.want, ruleIDs(hs))
			}
			for _, h := range hs {
				if h.Rule.ID != c.rule {
					continue
				}
				if c.line != 0 && h.Line != c.line {
					t.Errorf("line %d, want %d", h.Line, c.line)
				}
				if c.sev != "" && string(h.Severity) != c.sev {
					t.Errorf("severity %s, want %s", h.Severity, c.sev)
				}
			}
		})
	}
}

// TestDET002TestFileNames: test classes are skipped, but ordinary files
// whose names merely end in "test" (Latest.cs, Contest.kt) are scanned.
func TestDET002TestFileNames(t *testing.T) {
	cases := []struct {
		path string
		test bool
	}{
		{"src/Latest.cs", false},
		{"src/Contest.kt", false},
		{"src/main/java/Greatest.java", false},
		{"app/Attest.php", false},
		{"src/Audit.java", false},
		{"src/EXIT.java", false},
		{"src/UserTest.java", true},
		{"src/UserTests.cs", true},
		{"src/UserIT.java", true},
		{"src/user_test.php", true},
		{"src/Test.kt", true},
		{"src/OrderServiceTest.kt", true},
		{"src/V2Test.cs", true},
		{"src/net_test.c", true},
	}
	for _, c := range cases {
		if got := isTestFile(c.path); got != c.test {
			t.Errorf("isTestFile(%q) = %v, want %v", c.path, got, c.test)
		}
	}
	// End to end: a finding in Latest.cs is reported.
	hs := scanFiles(t, map[string]string{"src/Latest.cs": "using var md5 = MD5.Create();\n"}, KindCode)
	if !hasRule(hs, "code.weak-crypto.csharp") {
		t.Fatalf("Latest.cs was not scanned: %v", ruleIDs(hs))
	}
}

// TestDET024RelatedFilesNewLanguages: --diff adds headers found on the
// include path and Rust modules declared with "mod".
func TestDET024RelatedFilesNewLanguages(t *testing.T) {
	fsys := fstest.MapFS{
		"src/server.c":          {Data: []byte("#include \"net/sock.h\"\n#include \"util.h\"\n#include <stdio.h>\n")},
		"include/net/sock.h":    {Data: []byte("int open_sock(void);\n")},
		"util.h":                {Data: []byte("void log_msg(const char *m);\n")},
		"src/main.rs":           {Data: []byte("mod handlers;\npub mod db;\n")},
		"src/handlers.rs":       {Data: []byte("pub mod auth;\n")},
		"src/handlers/auth.rs":  {Data: []byte("pub fn login() {}\n")},
		"src/db/mod.rs":         {Data: []byte("pub fn open() {}\n")},
		"src/unrelated.rs":      {Data: []byte("pub fn other() {}\n")},
		"include/unrelated.h":   {Data: []byte("\n")},
		"src/handlers/other.rs": {Data: []byte("\n")},
	}
	var all []File
	for p := range fsys {
		all = append(all, File{Rel: p, Lang: LangOf(p)})
	}
	cases := []struct {
		changed []string
		want    []string
		notWant []string
	}{
		{[]string{"src/server.c"}, []string{"include/net/sock.h", "util.h"}, []string{"include/unrelated.h"}},
		{[]string{"src/main.rs"}, []string{"src/handlers.rs", "src/db/mod.rs"}, []string{"src/unrelated.rs", "src/handlers/auth.rs"}},
		{[]string{"src/handlers.rs"}, []string{"src/handlers/auth.rs"}, []string{"src/handlers/other.rs"}},
	}
	for _, c := range cases {
		got := strings.Join(WithRelated(fsys, all, c.changed), " ")
		for _, w := range c.want {
			if !strings.Contains(" "+got+" ", " "+w+" ") {
				t.Errorf("changed %v: %s missing from %s", c.changed, w, got)
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(" "+got+" ", " "+w+" ") {
				t.Errorf("changed %v: %s should not be added (%s)", c.changed, w, got)
			}
		}
	}
}
