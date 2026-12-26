// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestScopeAndSuppressions covers --scope and --suppressions parsing and
// matching, including the 90-day limit on accepted risks.
func TestScopeAndSuppressions(t *testing.T) {
	dir := t.TempDir()
	scopeFile := filepath.Join(dir, "scope.yaml")
	os.WriteFile(scopeFile, []byte("exclude:\n  paths: [\"legacy/**\"]\n  rules: [\"config.docker-*\"]\ncwes: [\"CWE-601\"]\n"), 0o600)
	sc, err := LoadScope(scopeFile)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		h    Hit
		want bool
	}{
		{Hit{File: "legacy/a/b.py", RuleID: "code.x"}, true},
		{Hit{File: "src/a.py", RuleID: "config.docker-runs-as-root"}, true},
		{Hit{File: "src/a.py", RuleID: "code.open-redirect.python", CWE: "CWE-601"}, true},
		{Hit{File: "src/a.py", RuleID: "code.sql-injection.python", CWE: "CWE-89"}, false},
	}
	for _, c := range cases {
		if got := sc.Excludes(&c.h); got != c.want {
			t.Errorf("%+v: got %v", c.h, got)
		}
	}
	os.WriteFile(scopeFile, []byte("unknown_key: 1\n"), 0o600)
	if _, err := LoadScope(scopeFile); err == nil {
		t.Fatal("unknown keys must be rejected")
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	supFile := filepath.Join(dir, "sup.yaml")
	os.WriteFile(supFile, []byte(`suppressions:
  - rule: "code.sql-injection.*"
    path: "app/legacy/**"
    reason: "Admin-only; replaced next quarter"
    approver: "sam@example.org"
    expires: 2027-02-01
  - id: KST-9
    reason: "x"
    approver: "y"
    expires: 2027-12-01
  - rule: CWE-79
    reason: "expired"
    approver: "y"
    expires: 2026-01-01
  - rule: code.eval
    expires: 2027-01-05
`), 0o600)
	sup, err := LoadSuppressions(supFile, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(sup.Items) != 1 || len(sup.Warnings) != 3 {
		t.Fatalf("items %d, warnings %v", len(sup.Items), sup.Warnings)
	}
	f := &findings.Finding{Finding: core.Finding{ID: "KST-3", RuleID: "code.sql-injection.python", CWE: "CWE-89", Location: core.Location{File: "app/legacy/report.py"}}}
	if sup.Match(f) == nil {
		t.Fatal("suppression did not match")
	}
	f.Location.File = "app/views.py"
	if sup.Match(f) != nil {
		t.Fatal("suppression matched another path")
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*.py", "a/b/c.py", true},
		{"legacy/**", "legacy/x/y.js", true},
		{"legacy/**", "src/legacy.js", false},
		{"**/test_*.py", "a/b/test_x.py", true},
		{"src/*.js", "src/a/b.js", false},
		{"vendor/", "vendor/a.go", true},
		{"code.sql-*", "code.sql-injection.go", true},
		{"docs", "docs/readme.md", true},
	}
	for _, c := range cases {
		if got := GlobMatch(c.pat, c.s); got != c.want {
			t.Errorf("GlobMatch(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}

func TestParseKinds(t *testing.T) {
	ks, err := ParseKinds("code, secrets,deps")
	if err != nil || len(ks) != 3 {
		t.Fatalf("%v %v", ks, err)
	}
	if _, err := ParseKinds("code,bogus"); err == nil {
		t.Fatal("bogus kind accepted")
	}
	all, _ := ParseKinds("")
	if len(all) != len(AllKinds) {
		t.Fatal("empty should mean all")
	}
}

func TestVendoredAndMinifiedSkipped(t *testing.T) {
	key := "npm_" + al(36, 909)
	php := "<?php\n$x = $_GET['x'];\nsystem(\"ls \" . $x);\n"
	hs := scanFiles(t, map[string]string{
		"node_modules/lib/index.js": "exec('ls ' + req.query.x); const t = '" + key + "';",
		"vendor/x/y.php":            php,
		"static/app.min.js":         strings.Repeat("var a=1;", 400) + "document.write(location.hash)",
	})
	for _, h := range hs {
		if h.Rule != nil && h.Rule.Kind != KindFrontend {
			t.Fatalf("vendored or minified file reported: %s %s", h.Rule.ID, h.File)
		}
	}
	// The same PHP outside vendor/ is reported.
	if !hasRule(scanFiles(t, map[string]string{"src/y.php": php}), "code.command-injection.php") {
		t.Fatal("control case not reported")
	}
}

func TestIsMinified(t *testing.T) {
	long := strings.Repeat("# a normal comment line\n", 400)
	if isMinified("app/x.py", []byte(long)) {
		t.Fatal("a long ordinary file counted as minified")
	}
	if !isMinified("dist/app.js", []byte(strings.Repeat("a=1;", 1000))) {
		t.Fatal("a one-line bundle was not recognised")
	}
}

func TestStripComments(t *testing.T) {
	src := "a = 1 // ev" + "al(x)\nb = \"http://x/y\" /* ev" + "al(y)\n ev" + "al(z) */ c\n"
	got := stripComments(LangJS, src)
	if strings.Contains(got, "al(") || !strings.Contains(got, "http://x/y") || strings.Count(got, "\n") != 3 {
		t.Fatalf("got %q", got)
	}
	py := "x = '#not a comment'  # ev" + "al(y)\n"
	if got := stripComments(LangPython, py); strings.Contains(got, "al(") || !strings.Contains(got, "#not a comment") {
		t.Fatalf("python: %q", got)
	}
}

func TestEntropy(t *testing.T) {
	if e := entropy("aaaaaaaa"); e != 0 {
		t.Fatalf("entropy = %v", e)
	}
	if e := entropy(al(40, 3)); e < 4 {
		t.Fatalf("random string entropy = %v", e)
	}
}

// TestCodeInsideStringsIgnored: code that only appears inside a string
// literal (an example, an error message, a test fixture) is not reported,
// while the same code outside a string is.
func TestCodeInsideStringsIgnored(t *testing.T) {
	quoted := "package docs\n\nconst example = \"name := r.URL.Query().Get(\\\"n\\\"); exec.Command(\\\"sh\\\", \\\"-c\\\", name)\"\n"
	if hs := scanFiles(t, map[string]string{"docs/example.go": quoted}, KindCode); len(hs) != 0 {
		t.Fatalf("quoted code reported: %v", ruleIDs(hs))
	}
	real := "package api\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"n\")\n\texec.Command(\"sh\", \"-c\", name)\n}\n"
	if !hasRule(scanFiles(t, map[string]string{"api/h.go": real}, KindCode), "code.command-injection.go") {
		t.Fatal("real code not reported")
	}
}

func TestGenericSecretIgnoresCode(t *testing.T) {
	for _, v := range []string{"secret = strings.TrimSpace(secretValue)", "api_key = config.Settings.apiKeyFromVault", "token = «KST_PASSWORD_1»", "secret = SomeVeryLongIdentifierName"} {
		if hs := scanFiles(t, map[string]string{"src/a.go": v + "\n"}, KindSecrets); len(hs) != 0 {
			t.Errorf("%q reported: %v", v, ruleIDs(hs))
		}
	}
	// A key in a test file is kept but unconfirmed and less severe.
	hs := scanFiles(t, map[string]string{"src/a_test.go": "const k = \"npm_" + al(36, 5) + "\"\n"}, KindSecrets)
	if len(hs) != 1 {
		t.Fatalf("test file hits = %v", ruleIDs(hs))
	}
	hs[0].finish()
	if hs[0].Label != core.LabelLead || hs[0].Severity != core.SevHigh {
		t.Fatalf("test file secret = %s %s", hs[0].Label, hs[0].Severity)
	}
}
