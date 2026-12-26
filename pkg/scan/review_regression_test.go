// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestSecretsSurviveNonASCIICaseChanges: some letters change byte length
// when lower-cased (the Kelvin sign becomes "k"). The secret checks used
// offsets from the original text on the lower-cased copy, panicked, and the
// whole secrets analyzer was dropped for the scan.
func TestSecretsSurviveNonASCIICaseChanges(t *testing.T) {
	for _, prefix := range []string{"\u212A\u212A\u212A\u212A\n", "\u0130stanbul \u212A\n", "\u023A\u023A\u023A\n"} {
		text := prefix + "password = \"Xk9vQ2mZr7Lp4WtB8s\"\nnpm = \"" + "npm_" + al(36, 4242) + "\"\n"
		ms := findSecrets(text, true)
		if len(ms) != 2 {
			t.Errorf("%q: %d matches, want 2", prefix, len(ms))
		}
		res, err := Run(context.Background(), Options{FS: mapFS(map[string]string{"src/conf.py": text}), Kinds: []Kind{KindSecrets}, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range res.Notes {
			if strings.Contains(n, "stopped early") {
				t.Fatalf("analyzer crashed: %s", n)
			}
		}
		if len(res.Hits) != 2 {
			t.Errorf("%q: %d hits, want 2", prefix, len(res.Hits))
		}
	}
	if got := asciiLower("AbC\u212AdÉ"); got != "abc\u212AdÉ" {
		t.Fatalf("asciiLower = %q", got)
	}
	if s := "Mixed \u212A Case"; len(asciiLower(s)) != len(s) {
		t.Fatal("asciiLower changed the length")
	}
}

// TestSnippetHidesEverySecretOnLine: a line with two keys produced two hits
// whose snippets each showed the other key in full, so it was stored.
func TestSnippetHidesEverySecretOnLine(t *testing.T) {
	gl := "glpat-" + al(20, 811)
	npm := "npm_" + al(36, 812)
	line := `{"gitlab": "` + gl + `", "npm": "` + npm + `"}`
	hs := scanFiles(t, map[string]string{"config/tokens.json": line + "\n"}, KindSecrets)
	if len(hs) != 2 {
		t.Fatalf("hits = %v", ruleIDs(hs))
	}
	for _, h := range hs {
		in := h.Input()
		for _, secret := range []string{gl, npm} {
			if strings.Contains(in.Location.Snippet, secret) {
				t.Fatalf("%s snippet leaks a key: %q", h.RuleID, in.Location.Snippet)
			}
		}
	}
	// Code rules quote lines too: a key that pkg/redact knows is hidden
	// whatever rule reported the line, while code stays readable.
	ghp := "ghp_" + al(36, 813)
	h := Hit{Rule: RuleByID("code.hardcoded-password"), File: "a.js", Line: 3, Snippet: `fetch(url, {headers: {Authorization: "token ` + ghp + `"}})`}
	h.finish()
	if strings.Contains(h.Snippet, ghp) || !strings.Contains(h.Snippet, "fetch(url") {
		t.Fatalf("code snippet = %q", h.Snippet)
	}
	h = Hit{File: "a.py", Snippet: `password = request.form["password"]`}
	h.finish()
	if h.Snippet != `password = request.form["password"]` {
		t.Fatalf("code was masked: %q", h.Snippet)
	}
}

// TestSecretHistoryHidesEverySecretOnLine covers the same leak in git
// history results, and an added line whose text starts with "++ ", which
// was read as a new file header.
func TestSecretHistoryHidesEverySecretOnLine(t *testing.T) {
	gl := "glpat-" + al(20, 821)
	npm := "npm_" + al(36, 822)
	diff := "\x00commit 0123456789abcdef0123\n" +
		"diff --git a/deploy.sh b/deploy.sh\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/deploy.sh\n" +
		"@@ -0,0 +1,3 @@\n" +
		"+++ not a header\n" +
		"+export A=" + gl + " B=" + npm + "\n" +
		"+echo done\n"
	rc := &runCtx{secretSeen: map[string]bool{}}
	hs := parseHistory(rc, strings.NewReader(diff))
	if len(hs) != 2 {
		t.Fatalf("hits = %d", len(hs))
	}
	for _, h := range hs {
		if h.File != "deploy.sh" || h.Line != 2 {
			t.Fatalf("location = %s:%d, want deploy.sh:2", h.File, h.Line)
		}
		if strings.Contains(h.Snippet, gl) || strings.Contains(h.Snippet, npm) {
			t.Fatalf("history snippet leaks a key: %q", h.Snippet)
		}
	}
}

// TestSuppressionRuleNeedsMatchingRuleOrCWE: a suppression naming a rule
// that is not a CWE matched every finding without a CWE (both sides
// normalised to "").
func TestSuppressionRuleNeedsMatchingRuleOrCWE(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour)
	sup := &Suppressions{Items: []Suppression{{Rule: "config.docker-latest-tag", Reason: "r", Approver: "a", Expires: exp}}}
	cases := []struct {
		rule, cwe string
		want      bool
	}{
		{"config.docker-latest-tag", "", true},
		{"deps.look-alike-name", "", false},
		{"GHSA-aaaa-bbbb-cccc", "", false},
		{"code.sql-injection.python", "CWE-89", false},
	}
	for _, c := range cases {
		f := &findings.Finding{Finding: core.Finding{ID: "KST-1", RuleID: c.rule, CWE: c.cwe}}
		if got := sup.Match(f) != nil; got != c.want {
			t.Errorf("rule %s cwe %q: matched %v, want %v", c.rule, c.cwe, got, c.want)
		}
	}
	byCWE := &Suppressions{Items: []Suppression{{Rule: "CWE-89", Reason: "r", Approver: "a", Expires: exp}}}
	if byCWE.Match(&findings.Finding{Finding: core.Finding{RuleID: "code.sql-injection.go", CWE: "CWE-89"}}) == nil {
		t.Fatal("a CWE suppression must still match by weakness")
	}
}

// TestChangedFilesKeepsUnusualNames: git quoted non-ASCII names in its
// default output, so they matched no file and --diff skipped them; and
// untracked names in a sub-folder project were trimmed a second time.
func TestChangedFilesKeepsUnusualNames(t *testing.T) {
	gitAvailable(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, "app/base.py", "x = 1\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "base")
	write(t, dir, "app/café.py", "y = 2\n")           // untracked, non-ASCII
	write(t, dir, "app/app/inner.js", "let z = 3;\n") // untracked, folder named like the project folder
	write(t, dir, "app/base.py", "x = 2\n")           // modified
	write(t, dir, "app/with space.rb", "puts 1\n")    // untracked, space
	got, err := ChangedFiles(context.Background(), filepath.Join(dir, "app"), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"app/inner.js", "base.py", "café.py", "with space.rb"}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed = %q, want %q", got, want)
	}
	// Every name exists in the folder, so a --diff scan reads them.
	for _, rel := range got {
		if _, err := os.Stat(filepath.Join(dir, "app", filepath.FromSlash(rel))); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
	}
}

// TestGGUFDeepNestingIsAnError: nested metadata arrays recursed without a
// limit; a crafted file could overflow the stack and kill the process.
func TestGGUFDeepNestingIsAnError(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("GGUF")
	binary.Write(&b, binary.LittleEndian, uint32(3))
	binary.Write(&b, binary.LittleEndian, uint64(0)) // tensors
	binary.Write(&b, binary.LittleEndian, uint64(1)) // metadata entries
	binary.Write(&b, binary.LittleEndian, uint64(1))
	b.WriteString("a")
	binary.Write(&b, binary.LittleEndian, uint32(9)) // array
	for i := 0; i < 1000; i++ {
		binary.Write(&b, binary.LittleEndian, uint32(9)) // of arrays
		binary.Write(&b, binary.LittleEndian, uint64(1))
	}
	_, err := ggufChatTemplate(bufio.NewReader(bytes.NewReader(b.Bytes())))
	if err == nil || !strings.Contains(err.Error(), "nested") {
		t.Fatalf("err = %v", err)
	}
	// A normal file still parses.
	tpl, err := ggufChatTemplate(bufio.NewReader(strings.NewReader(ggufWithTemplate("{{ messages }}"))))
	if err != nil || tpl != "{{ messages }}" {
		t.Fatalf("template = %q, %v", tpl, err)
	}
}

func mapFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for p, c := range files {
		m[p] = &fstest.MapFile{Data: []byte(c)}
	}
	return m
}

// TestTaintStaysInsideItsFunction: taint was tracked per file by variable
// name, so a name holding request data in one handler (or Go's err from
// reading the body) made every same-named variable in the file "untrusted",
// raising unrelated queries to critical with a made-up data flow.
func TestTaintStaysInsideItsFunction(t *testing.T) {
	goSrc := "package web\n\n" +
		"func search(w http.ResponseWriter, r *http.Request) {\n" +
		"\tq := r.URL.Query().Get(\"q\")\n" +
		"\tbody, err := io.ReadAll(r.Body)\n" +
		"\trows, _ := db.Query(\"SELECT * FROM items WHERE name = '\" + q + \"'\")\n" +
		"\t_, _ = rows, body\n" +
		"\t_ = err\n" +
		"}\n\n" +
		"func list(db *sql.DB, where []string) {\n" +
		"\tq := \"SELECT id FROM items\"\n" +
		"\tq += \" WHERE \" + strings.Join(where, \" AND \")\n" +
		"\trows, err := db.Query(q)\n" +
		"\tif err != nil {\n" +
		"\t\tfmt.Fprintf(w, \"failed: %v\", err)\n" +
		"\t}\n" +
		"\t_ = rows\n" +
		"}\n"
	pySrc := "@app.route('/a')\ndef a():\n    name = request.args.get('n')\n    cursor.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n\n" +
		"def report(name):\n    cursor.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n"
	hs := scanFiles(t, map[string]string{"web/search.go": goSrc, "app/views.py": pySrc}, KindCode)
	sev := map[string]core.Severity{}
	for _, h := range hs {
		h.finish()
		sev[h.RuleID+"@"+h.File+":"+itoa(h.Line)] = h.Severity
		if strings.HasPrefix(h.RuleID, "code.reflected-xss") {
			t.Errorf("err reported as user input: %s:%d", h.File, h.Line)
		}
	}
	want := map[string]core.Severity{
		"code.sql-injection.go@web/search.go:6":    core.SevCritical, // q from the request, same function
		"code.sql-injection.go@web/search.go:13":   core.SevMedium,   // a different q in another function
		"code.sql-injection.python@app/views.py:4": core.SevCritical,
		"code.sql-injection.python@app/views.py:7": core.SevMedium,
	}
	for k, w := range want {
		if sev[k] != w {
			t.Errorf("%s: severity %q, want %q (all: %v)", k, sev[k], w, sev)
		}
	}
}
