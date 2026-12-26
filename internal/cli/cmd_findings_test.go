// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// fndRun executes one kestiro command line against a fresh App.
func fndRun(t *testing.T, project string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs(append([]string{"--project", project}, args...))
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetIn(strings.NewReader(""))
	err := root.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		errb.WriteString(err.Error())
	}
	return out.String(), errb.String(), core.CodeOf(err)
}

func fndSetup(t *testing.T) (project string) {
	t.Helper()
	t.Setenv("KESTIRO_HOME", t.TempDir())
	project = t.TempDir()
	src := filepath.Join(project, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "db.go"), []byte("package db\n\nfunc Find(q string) {\n\tdb.Query(\"SELECT \" + q)\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return project
}

const fndSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[
 {"id":"sqli","shortDescription":{"text":"SQL built from user input"},"properties":{"tags":["CWE-89"],"security-severity":"9.1"}},
 {"id":"weak-hash","shortDescription":{"text":"Weak hash function"},"properties":{"tags":["CWE-328"]}}]}},
 "results":[
  {"ruleId":"sqli","level":"error","message":{"text":"User input reaches a query"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.go"},"region":{"startLine":4}}}]},
  {"ruleId":"weak-hash","level":"warning","message":{"text":"md5 used"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.go"},"region":{"startLine":3}}}]}
 ]}]}`

func TestFindingsCommandsEndToEnd(t *testing.T) {
	project := fndSetup(t)

	// Empty project.
	out, _, code := fndRun(t, project, "findings", "list")
	if code != 0 || !strings.Contains(out, "No findings recorded") {
		t.Fatalf("empty list: %d %q", code, out)
	}

	// Import.
	in := filepath.Join(t.TempDir(), "semgrep.sarif")
	_ = os.WriteFile(in, []byte(fndSARIF), 0o600)
	out, errOut, code := fndRun(t, project, "findings", "import", in)
	if code != 0 || !strings.Contains(out, "Imported 2 findings from Semgrep: 2 new") {
		t.Fatalf("import: %d %q %q", code, out, errOut)
	}
	out, _, _ = fndRun(t, project, "findings", "import", in)
	if !strings.Contains(out, "0 new, 2 already known") {
		t.Fatalf("re-import: %q", out)
	}

	// List, human and JSON.
	out, _, code = fndRun(t, project, "findings", "list")
	if code != 0 || !strings.Contains(out, "KST-1") || !strings.Contains(out, "▲ Critical") || !strings.Contains(out, "Unconfirmed") {
		t.Fatalf("list: %q", out)
	}
	out, _, _ = fndRun(t, project, "--json", "findings", "list", "--severity", "critical")
	var list []map[string]any
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) != 1 || list[0]["id"] != "KST-1" {
		t.Fatalf("list --json: %v %q", err, out)
	}

	// Update rules and exit codes.
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"accept without approver", []string{"findings", "update", "KST-2", "--status", "accepted", "--reason", "internal", "--expires", "30d"}, 2, "approver"},
		{"accept too long", []string{"findings", "update", "KST-2", "--status", "accepted", "--reason", "internal", "--approver", "ana", "--expires", "120d"}, 2, "90 days"},
		{"confirm by label", []string{"findings", "update", "KST-1", "--label", "confirmed"}, 3, "signed proof"},
		{"unknown id", []string{"findings", "show", "KST-42"}, 2, "no finding KST-42"},
		{"bad status", []string{"findings", "update", "KST-1", "--status", "done"}, 2, "unknown status"},
		{"accept", []string{"findings", "update", "KST-2", "--status", "accepted", "--reason", "Only internal callers", "--approver", "Ana Ruiz", "--expires", "30d"}, 0, "Risk accepted"},
		{"fixing", []string{"findings", "update", "KST-1", "--status", "fixing"}, 0, "KST-1 is now Being fixed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, errOut, code := fndRun(t, project, c.args...)
			if code != c.code || !strings.Contains(out+errOut, c.want) {
				t.Fatalf("exit %d (want %d), out %q err %q", code, c.code, out, errOut)
			}
		})
	}

	// Show includes history in plain words.
	out, _, _ = fndRun(t, project, "findings", "show", "KST-2")
	for _, want := range []string{"Risk accepted", "approved by Ana Ruiz", "History", "Imported from Semgrep", "Open → Risk accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("show missing %q in %q", want, out)
		}
	}

	// Confirm KST-1 with a signed proof made by `evidence bundle`.
	proof := t.TempDir()
	_ = os.WriteFile(filepath.Join(proof, "request.txt"), []byte("GET /search?q=' OR 1=1"), 0o600)
	if _, e, code := fndRun(t, project, "evidence", "bundle", proof, "--kind", "finding-proof"); code != 0 {
		t.Fatalf("bundle: %s", e)
	}
	tampered := t.TempDir()
	for _, n := range []string{"request.txt", evidence.EnvelopeFile} {
		b, _ := os.ReadFile(filepath.Join(proof, n))
		_ = os.WriteFile(filepath.Join(tampered, n), b, 0o600)
	}
	_ = os.WriteFile(filepath.Join(tampered, "request.txt"), []byte("changed"), 0o600)
	if _, _, code := fndRun(t, project, "findings", "verify", "KST-1", "--evidence", tampered); code != core.ExitRefused {
		t.Fatalf("tampered proof accepted: exit %d", code)
	}
	out, errOut, code = fndRun(t, project, "findings", "verify", "KST-1", "--evidence", proof)
	if code != 0 || !strings.Contains(out, "Confirmed (proof attached)") {
		t.Fatalf("verify: %d %q %q", code, out, errOut)
	}

	// Reports.
	dir := t.TempDir()
	for _, f := range []string{"md", "html", "json", "sarif", "csv", "pdf", "docx"} {
		p := filepath.Join(dir, "report."+f)
		out, errOut, code := fndRun(t, project, "report", "--format", f, "-o", p)
		if code != 0 || !strings.Contains(out, "(2 findings)") {
			t.Fatalf("report %s: %d %q %q", f, code, out, errOut)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		switch f {
		case "sarif":
			if err := sarif.Validate(b); err != nil {
				t.Fatal(err)
			}
		case "csv":
			if _, err := csv.NewReader(bytes.NewReader(b)).ReadAll(); err != nil {
				t.Fatal(err)
			}
		case "json":
			if !json.Valid(b) {
				t.Fatal("json report not valid JSON")
			}
		case "pdf":
			if !strings.HasPrefix(string(b), "%PDF-") || !strings.Contains(string(b), "KST-1") {
				t.Fatal("pdf report")
			}
		case "docx":
			if !strings.HasPrefix(string(b), "PK") {
				t.Fatal("docx report")
			}
		default:
			if !strings.Contains(string(b), "Generated by Kestiro v"+core.Version+" · ") {
				t.Fatalf("%s report has no footer", f)
			}
		}
	}
	out, _, _ = fndRun(t, project, "report", "--label", "confirmed")
	if !strings.Contains(out, "KST-1") || strings.Contains(out, "KST-2 ·") {
		t.Fatalf("filtered report: %q", out)
	}

	// Export and burndown.
	out, _, code = fndRun(t, project, "findings", "export", "--format", "sarif")
	if code != 0 || sarif.Validate([]byte(out)) != nil {
		t.Fatalf("export sarif: %d", code)
	}
	exp := filepath.Join(dir, "export.json")
	if _, e, code := fndRun(t, project, "findings", "export", "-o", exp); code != 0 {
		t.Fatalf("export: %s", e)
	}
	if st, err := os.Stat(exp); err != nil || st.Size() == 0 {
		t.Fatalf("export file: %v", err)
	}
	out, _, code = fndRun(t, project, "findings", "burndown", "--days", "3")
	if code != 0 || !strings.Contains(out, "Open findings at the end of each day") {
		t.Fatalf("burndown: %d %q", code, out)
	}
	out, _, _ = fndRun(t, project, "--json", "findings", "burndown", "--days", "2")
	var pts []map[string]any
	if err := json.Unmarshal([]byte(out), &pts); err != nil || len(pts) != 2 {
		t.Fatalf("burndown json: %v %q", err, out)
	}

	// Nothing customer-facing uses internal words.
	out, _, _ = fndRun(t, project, "findings", "list", "--status", "all")
	show, _, _ := fndRun(t, project, "findings", "show", "KST-1")
	for _, bad := range []string{"EP-", "false positive", "DSSE", "in-toto", "tenant"} {
		if strings.Contains(out+show, bad) {
			t.Errorf("internal word %q in output", bad)
		}
	}
}

func TestREQ_ENT016_EvidenceBundleAndVerifyExitCodes(t *testing.T) {
	project := fndSetup(t)
	proof := t.TempDir()
	_ = os.WriteFile(filepath.Join(proof, "log.txt"), []byte("scan log"), 0o600)
	_ = os.WriteFile(filepath.Join(proof, "report.md"), []byte("# report"), 0o600)
	out, errOut, code := fndRun(t, project, "evidence", "bundle", proof, "--kind", "report", "--commit", "abc123")
	if code != 0 || !strings.Contains(out, "Signed 2 files") {
		t.Fatalf("bundle: %d %q %q", code, out, errOut)
	}
	keyOut, _, _ := fndRun(t, project, "--json", "evidence", "key")
	var key struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(keyOut), &key); err != nil || key.PublicKey == "" {
		t.Fatalf("key: %v %q", err, keyOut)
	}
	other, _ := evidence.NewSigner()
	otherKey := filepath.Join(t.TempDir(), "other.pub")
	_ = os.WriteFile(otherKey, []byte(base64.StdEncoding.EncodeToString(other.Pub)), 0o600)

	copyDir := func(mutate func(dir string)) string {
		d := t.TempDir()
		ents, _ := os.ReadDir(proof)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(proof, e.Name()))
			_ = os.WriteFile(filepath.Join(d, e.Name()), b, 0o600)
		}
		if mutate != nil {
			mutate(d)
		}
		return d
	}
	tests := []struct {
		name string
		dir  string
		args []string
		code int
		want string
	}{
		{"valid with local key", proof, nil, 0, "Valid"},
		{"valid with published key only", proof, []string{"--no-local-key", "--key", key.PublicKey}, 0, "Valid"},
		{"changed file", copyDir(func(d string) { _ = os.WriteFile(filepath.Join(d, "log.txt"), []byte("edited"), 0o600) }), nil, 1, "changed after signing"},
		{"added file", copyDir(func(d string) { _ = os.WriteFile(filepath.Join(d, "extra.txt"), []byte("x"), 0o600) }), nil, 1, "added after signing"},
		{"removed file", copyDir(func(d string) { _ = os.Remove(filepath.Join(d, "report.md")) }), nil, 1, "missing file"},
		{"wrong key", proof, []string{"--no-local-key", "--key", otherKey}, 1, "does not match"},
		{"no trusted key", proof, []string{"--no-local-key"}, 2, "Cannot decide"},
		{"no signed evidence file", t.TempDir(), nil, 2, "no signed evidence file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"evidence", "verify", tt.dir}, tt.args...)
			out, errOut, code := fndRun(t, project, args...)
			if code != tt.code || !strings.Contains(out, tt.want) {
				t.Fatalf("exit %d want %d; out %q err %q", code, tt.code, out, errOut)
			}
		})
	}
	out, _, code = fndRun(t, project, "--json", "evidence", "verify", proof)
	var v map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v["result"] != "valid" || v["commit"] != "abc123" {
		t.Fatalf("verify --json: %d %q", code, out)
	}
	if strings.Contains(strings.ToLower(out), "dsse") && !strings.Contains(out, evidence.EnvelopeFile) {
		t.Fatal("internal word in output")
	}
}

func TestBadgeCommand(t *testing.T) {
	project := fndSetup(t)
	tests := []struct {
		args []string
		want string
	}{
		{nil, "[![Secured by Kestiro](https://img.shields.io/badge/secured%20by-Kestiro-1A22E0)](https://kestiro.io)"},
		{[]string{"--format", "html"}, `<a href="https://kestiro.io"><img src="https://img.shields.io/badge/secured%20by-Kestiro-1A22E0" alt="Secured by Kestiro"></a>`},
		{[]string{"--format", "rst"}, ".. image:: https://img.shields.io/badge/"},
		{[]string{"--format", "url"}, "https://img.shields.io/badge/secured%20by-Kestiro-1A22E0"},
	}
	for _, tt := range tests {
		out, errOut, code := fndRun(t, project, append([]string{"badge"}, tt.args...)...)
		if code != 0 || !strings.Contains(out, tt.want) {
			t.Fatalf("badge %v: %d %q %q", tt.args, code, out, errOut)
		}
	}
	svg := filepath.Join(t.TempDir(), "badge.svg")
	out, _, code := fndRun(t, project, "badge", "--svg", svg)
	b, err := os.ReadFile(svg)
	if code != 0 || err != nil || !strings.HasPrefix(string(b), "<svg") || !strings.Contains(string(b), "Kestiro") || !strings.Contains(out, "badge.svg") {
		t.Fatalf("svg badge: %d %v %q", code, err, out)
	}
	if _, _, code := fndRun(t, project, "badge", "--link", "javascript:alert(1)"); code != 2 {
		t.Fatalf("bad link accepted: %d", code)
	}
}

// Regression: `findings update --label likely --status accepted` without a
// reason changed the label, then failed on the status, leaving half a change.
func TestFindingsUpdateIsAllOrNothing(t *testing.T) {
	project := fndSetup(t)
	in := filepath.Join(t.TempDir(), "in.sarif")
	if err := os.WriteFile(in, []byte(fndSARIF), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, code := fndRun(t, project, "findings", "import", in); code != 0 {
		t.Fatalf("import: %d %s", code, e)
	}
	_, errOut, code := fndRun(t, project, "findings", "update", "KST-1", "--label", "likely", "--status", "accepted")
	if code != core.ExitUsage || !strings.Contains(errOut, "reason") {
		t.Fatalf("update: %d %q", code, errOut)
	}
	out, _, _ := fndRun(t, project, "--json", "findings", "show", "KST-1")
	var got struct{ Label, Status string }
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Label != "lead" || got.Status != "open" {
		t.Fatalf("partial change applied: %+v", got)
	}
	if _, _, code := fndRun(t, project, "findings", "update", "KST-1", "--expires", "30d"); code != core.ExitUsage {
		t.Fatalf("--expires without --status accepted: %d", code)
	}
}

// Regression: importing with a mistyped --project made a project for a
// folder that does not exist.
func TestFindingsImportNeedsExistingProjectFolder(t *testing.T) {
	project := fndSetup(t)
	in := filepath.Join(t.TempDir(), "in.sarif")
	if err := os.WriteFile(in, []byte(fndSARIF), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut, code := fndRun(t, filepath.Join(project, "no-such-folder"), "findings", "import", in)
	if code != core.ExitUsage || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("import into missing folder: %d %q", code, errOut)
	}
}

// Regression: escape sequences in an imported file reached the terminal,
// and `findings show` kept calling a finding confirmed after its proof
// folder was changed.
func TestFindingsOutputIsSafeAndProofIsRechecked(t *testing.T) {
	project := fndSetup(t)
	evil := strings.Replace(fndSARIF, `"User input reaches a query"`, `"User input\u001b]8;;https://evil.example\u0007 reaches a query\u001b[2J"`, 1)
	evil = strings.Replace(evil, `"SQL built from user input"`, `"SQL built from user input\u001b[31m"`, 1)
	in := filepath.Join(t.TempDir(), "in.sarif")
	if err := os.WriteFile(in, []byte(evil), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, code := fndRun(t, project, "findings", "import", in); code != 0 {
		t.Fatalf("import: %d %s", code, e)
	}
	for _, args := range [][]string{{"findings", "list"}, {"findings", "show", "KST-1"}, {"report"}, {"report", "--format", "csv"}} {
		out, _, code := fndRun(t, project, args...)
		if code != 0 || strings.ContainsAny(out, "\x1b\x07") {
			t.Fatalf("%v: %d, escape sequence in output: %q", args, code, out)
		}
	}

	proof := filepath.Join(t.TempDir(), "proof")
	if err := os.MkdirAll(proof, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proof, "request.txt"), []byte("GET /?q=' OR 1=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, code := fndRun(t, project, "evidence", "bundle", proof); code != 0 {
		t.Fatal(e)
	}
	if _, e, code := fndRun(t, project, "findings", "verify", "KST-1", "--evidence", proof); code != 0 {
		t.Fatal(e)
	}
	out, _, _ := fndRun(t, project, "findings", "show", "KST-1")
	if strings.Contains(out, "no longer checks out") {
		t.Fatalf("valid proof flagged: %s", out)
	}
	if err := os.WriteFile(filepath.Join(proof, "request.txt"), []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _ = fndRun(t, project, "findings", "show", "KST-1")
	if !strings.Contains(out, "no longer checks out") || !strings.Contains(out, "file changed after signing: request.txt") {
		t.Fatalf("changed proof not flagged: %s", out)
	}
	js, _, _ := fndRun(t, project, "--json", "findings", "show", "KST-1")
	var got struct {
		ProofCheck string `json:"proof_check"`
	}
	if err := json.Unmarshal([]byte(js), &got); err != nil || got.ProofCheck != "invalid" {
		t.Fatalf("json proof_check = %q (%v)", got.ProofCheck, err)
	}
}

// Regression: a badge image path with a space, or a link with parentheses,
// broke the Markdown link.
func TestBadgeEscapesPathsWithSpaces(t *testing.T) {
	project := fndSetup(t)
	svg := filepath.Join(t.TempDir(), "my badge.svg")
	out, e, code := fndRun(t, project, "badge", "--svg", svg, "--link", "https://example.com/a (b)")
	if code != 0 {
		t.Fatalf("badge: %d %s", code, e)
	}
	if _, err := os.Stat(svg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "/my%20badge.svg)") || strings.Contains(out, "my badge.svg") ||
		!strings.Contains(out, "(https://example.com/a%20%28b%29)") {
		t.Fatalf("badge markdown: %q", out)
	}
}

// Regression: a stale ~/.kestiro/keys/evidence_ed25519.pub (left from an
// older key) replaced the real local key in the trusted list, so proofs
// signed with the current key were refused; `evidence key` also kept
// printing the stale file as the key to share.
func TestStalePublicKeyFileDoesNotBreakLocalProofs(t *testing.T) {
	project := fndSetup(t)
	in := filepath.Join(t.TempDir(), "in.sarif")
	if err := os.WriteFile(in, []byte(fndSARIF), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, code := fndRun(t, project, "findings", "import", in); code != 0 {
		t.Fatalf("import: %d %s", code, e)
	}
	proof := t.TempDir()
	if err := os.WriteFile(filepath.Join(proof, "request.txt"), []byte("GET /?q=' OR 1=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e, code := fndRun(t, project, "evidence", "bundle", proof, "--kind", "finding-proof"); code != 0 {
		t.Fatal(e)
	}
	old, _ := evidence.NewSigner()
	pubPath := filepath.Join(os.Getenv("KESTIRO_HOME"), "keys", "evidence_ed25519.pub")
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(old.Pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, e, code := fndRun(t, project, "findings", "verify", "KST-1", "--evidence", proof); code != 0 {
		t.Fatalf("proof signed with the local key refused: %d %q %q", code, out, e)
	}
	if out, _, code := fndRun(t, project, "evidence", "verify", proof); code != 0 || !strings.Contains(out, "Valid") {
		t.Fatalf("evidence verify: %d %q", code, out)
	}
	keyOut, _, _ := fndRun(t, project, "--json", "evidence", "key")
	var key struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(keyOut), &key); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(pubPath)
	if strings.TrimSpace(string(b)) != key.PublicKey || key.PublicKey == base64.StdEncoding.EncodeToString(old.Pub) {
		t.Fatalf("stale public key file kept: file %q, key %q", b, key.PublicKey)
	}
}

// Regression: `kestiro report` with a mistyped --project recorded a project
// for a folder that does not exist.
func TestReportNeedsExistingProjectFolder(t *testing.T) {
	project := fndSetup(t)
	_, errOut, code := fndRun(t, filepath.Join(project, "no-such-folder"), "report")
	if code != core.ExitUsage || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("report for missing folder: %d %q", code, errOut)
	}
	// A real folder with no findings still gets an empty report.
	out, _, code := fndRun(t, project, "report")
	if code != 0 || !strings.Contains(out, "No findings match this report.") {
		t.Fatalf("empty report: %d %q", code, out)
	}
}
