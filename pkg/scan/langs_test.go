// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"
)

// TestREQ_DET002_MoreLanguages: C#, Kotlin, Rust, C and C++ each have at
// least ten code rules, and every one of them passes its true positive and
// near-miss negative ("same test per language" as DET-001).
func TestREQ_DET002_MoreLanguages(t *testing.T) {
	langs := []Lang{LangCSharp, LangKotlin, LangRust, LangC, LangCPP}
	perLang := map[Lang]int{}
	for _, r := range Rules() {
		if r.Kind != KindCode {
			continue
		}
		for _, l := range r.Languages {
			perLang[l]++
		}
	}
	for _, l := range langs {
		if perLang[l] < 10 {
			t.Errorf("%s has only %d code rules", l, perLang[l])
		}
		l := l
		t.Run(string(l), func(t *testing.T) {
			if n := checkFixtures(t, func(r *Rule) bool { return strings.HasSuffix(r.ID, "."+string(l)) }); n < 10 {
				t.Fatalf("only %d fixtures for %s", n, l)
			}
		})
	}
}

// TestREQ_DET002_LanguageDetection maps file extensions to the new
// language families.
func TestREQ_DET002_LanguageDetection(t *testing.T) {
	cases := []struct {
		name string
		want Lang
	}{
		{"Controllers/HomeController.cs", LangCSharp},
		{"Views/Home/Index.cshtml", LangCSharp},
		{"app/src/main/kotlin/Main.kt", LangKotlin},
		{"build.gradle.kts", LangKotlin},
		{"src/main.rs", LangRust},
		{"src/server.c", LangC},
		{"include/server.h", LangC},
		{"src/server.cpp", LangCPP},
		{"src/server.cc", LangCPP},
		{"include/server.hpp", LangCPP},
		{"README.md", LangNone},
	}
	for _, c := range cases {
		if got := LangOf(c.name); got != c.want {
			t.Errorf("LangOf(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestDET002TaintFlows checks the language-specific taint plumbing: data
// flows are reported, sanitizers stop taint, and taint does not leak
// between functions.
func TestDET002TaintFlows(t *testing.T) {
	cases := []struct {
		name, path, src, rule string
		want                  bool
	}{
		{"csharp FromQuery parameter", "Controllers/PingController.cs",
			"public class PingController : Controller\n{\n    public IActionResult Ping([FromQuery] string host)\n    {\n        Process.Start(\"sh\", \"-c ping \" + host);\n        return Ok();\n    }\n}\n",
			"code.command-injection.csharp", true},
		{"csharp parameter of another action", "Controllers/PingController.cs",
			"public class PingController : Controller\n{\n    public IActionResult Echo([FromQuery] string host)\n    {\n        return Ok(host);\n    }\n    public IActionResult Ping(string fixedHost)\n    {\n        Process.Start(\"ping\", host);\n        return Ok();\n    }\n}\n",
			"code.command-injection.csharp", false},
		{"kotlin string template", "src/Routes.kt",
			"fun Route.files() {\n    get(\"/f\") {\n        val name = call.parameters[\"name\"]\n        val f = File(\"/srv/$name\")\n    }\n}\n",
			"code.path-traversal.kotlin", true},
		{"kotlin escaped dollar is plain text", "src/Routes.kt",
			"fun Route.files() {\n    get(\"/f\") {\n        val price = call.parameters[\"price\"]\n        val f = File(\"/srv/\\$price.txt\")\n    }\n}\n",
			"code.path-traversal.kotlin", false},
		{"rust lifetime does not hide code", "src/lib.rs",
			"fn run<'a>(cmd: &'a str, Query(q): Query<P>) {\n    Command::new(\"sh\").arg(\"-c\").arg(&q.cmd).spawn().unwrap();\n}\n",
			"code.command-injection.rust", true},
		{"c recv buffer reaches system", "src/net.c",
			"void serve(int sock) {\n    char buf[128];\n    recv(sock, buf, sizeof buf, 0);\n    system(buf);\n}\n",
			"code.command-injection.c", true},
		{"c taint stays in its function", "src/net.c",
			"void serve(int sock) {\n    char buf[128];\n    recv(sock, buf, sizeof buf, 0);\n}\n\nvoid run(void) {\n    char buf[128] = \"uptime\";\n    system(buf);\n}\n",
			"code.command-injection.c", false},
		{"cpp cin reaches popen", "src/tool.cpp",
			"int main() {\n    std::string target;\n    std::cin >> target;\n    FILE *p = popen((\"dig \" + target).c_str(), \"r\");\n}\n",
			"code.command-injection.cpp", true},
		{"c header is scanned as C", "include/log.h",
			"static inline void log_msg(const char *m) { char b[32]; strcpy(b, m); }\n",
			"code.buffer-overflow.c", true},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			hs := scanFiles(t, map[string]string{c.path: c.src}, KindCode)
			if got := hasRule(hs, c.rule); got != c.want {
				t.Fatalf("%s: got %v, want %v; hits %v", c.rule, got, c.want, ruleIDs(hs))
			}
		})
	}
}

// TestDET002DataFlowRecorded: a tainted C finding carries its source line.
func TestDET002DataFlowRecorded(t *testing.T) {
	src := "int main(void) {\n    const char *q = getenv(\"QUERY_STRING\");\n    char cmd[64];\n    snprintf(cmd, sizeof cmd, \"grep %s log\", q);\n    system(cmd);\n    return 0;\n}\n"
	hs := scanFiles(t, map[string]string{"cgi/search.c": src}, KindCode)
	for _, h := range hs {
		if h.Rule.ID == "code.command-injection.c" {
			if len(h.DataFlow) < 2 || !strings.Contains(h.DataFlow[0], "getenv") || !strings.HasPrefix(h.DataFlow[len(h.DataFlow)-1], "cgi/search.c:5") {
				t.Fatalf("data flow = %v", h.DataFlow)
			}
			// The description says untrusted data reaches the line; the context agrees.
			if !h.Context.Reachable || !strings.Contains(h.Description, "Untrusted data reaches this line") {
				t.Fatalf("reachable = %v, description %q", h.Context.Reachable, h.Description)
			}
			return
		}
	}
	t.Fatalf("no command injection finding; got %v", ruleIDs(hs))
}

// TestFlowHitReachableAgreesWithDescription: when the data-flow engine says
// request data reaches a SQL call, the finding is reachable too, so the
// finding never says both "no route from an entry point" and "untrusted data
// reaches this line".
func TestFlowHitReachableAgreesWithDescription(t *testing.T) {
	src := "from flask import Flask, request\nimport sqlite3\n\napp = Flask(__name__)\n\n@app.route(\"/user\")\ndef user():\n    name = request.args.get(\"name\")\n    db = sqlite3.connect(\"app.db\")\n    return str(db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\").fetchall())\n"
	hs := scanFiles(t, map[string]string{"app.py": src}, KindCode)
	seen := false
	for _, h := range hs {
		if !strings.Contains(h.Description, "Untrusted data reaches this line") {
			continue
		}
		seen = true
		if !h.Context.Reachable {
			t.Fatalf("%s at line %d says untrusted data reaches it but is not reachable", h.Rule.ID, h.Line)
		}
	}
	if !seen {
		t.Fatalf("no finding traced request data; got %v", ruleIDs(hs))
	}
}
