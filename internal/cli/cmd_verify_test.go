// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const vfyVulnerable = `package shop

// Greeting renders a greeting as HTML.
func Greeting(name string) string {
	return "<p>Hello " + name + "</p>"
}
`

const vfyExistingTest = `package shop

import (
	"strings"
	"testing"
)

func TestGreetingHasName(t *testing.T) {
	if !strings.Contains(Greeting("Bob"), "Bob") {
		t.Fatal("name missing")
	}
}
`

func vfyShopFiles() map[string]string {
	return map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": vfyVulnerable, "greet_test.go": vfyExistingTest}
}

// vfyUsersProof shows the SQL flaw of svFiles: it records the query that the
// page sends to the database.
const vfyUsersProof = `package shop

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

var sent string

type recorder struct{}

func (recorder) Open(string) (driver.Conn, error) { return recorder{}, nil }
func (recorder) Close() error                     { return nil }
func (recorder) Begin() (driver.Tx, error)        { return nil, errors.New("not used") }
func (recorder) Prepare(q string) (driver.Stmt, error) {
	sent = q
	return nil, errors.New("recorded")
}

func TestKestiroUsers(t *testing.T) {
	sql.Register("recorder", recorder{})
	db, err := sql.Open("recorder", "")
	if err != nil {
		t.Skip(err)
	}
	_, _ = user(db, httptest.NewRequest("GET", "/?id=1+OR+1=1", nil))
	if strings.Contains(sent, "OR 1=1") {
		t.Fatal("KESTIRO_PROOF:" + "NONCE")
	}
}
`

// vfyProofReply answers like a model writing proof tests, root causes,
// fixes and reviews for the greeting XSS.
func vfyProofReply(c verifytest.ModelCall) string {
	switch {
	case strings.Contains(c.System, "verification engineer") && strings.Contains(c.User, "Location: users.go"):
		return verifytest.JSON(map[string]any{"path": "users_proof_test.go", "language": "go",
			"command": []string{"go", "test", "-count=1", "-run", "TestKestiroUsers", "./"},
			"content": strings.ReplaceAll(vfyUsersProof, "NONCE", verifytest.Nonce(c.User))})
	case strings.Contains(c.System, "verification engineer"):
		n := verifytest.Nonce(c.User)
		return verifytest.JSON(map[string]any{"path": "greet_proof_test.go", "language": "go",
			"command": []string{"go", "test", "-count=1", "-run", "TestKestiroProof", "./"},
			"content": "package shop\n\nimport (\n\t\"strings\"\n\t\"testing\"\n)\n\nfunc TestKestiroProof(t *testing.T) {\n" +
				"\tif strings.Contains(Greeting(\"<script>\"), \"<script>\") {\n\t\tt.Fatal(\"KESTIRO_PROOF:\" + \"" + n + "\")\n\t}\n}\n"})
	case strings.Contains(c.System, "Explain the root cause"):
		return verifytest.JSON(map[string]any{"root_cause": "The name is not escaped.", "exploit": "Script injection.", "approach": "Escape it."})
	case strings.Contains(c.System, "fix engineer"):
		return verifytest.JSON(map[string]any{"summary": "Escape the name.", "edits": []map[string]string{
			{"path": "greet.go", "search": "package shop\n", "replace": "package shop\n\nimport \"html\"\n"},
			{"path": "greet.go", "search": `"<p>Hello " + name + "</p>"`, "replace": `"<p>Hello " + html.EscapeString(name) + "</p>"`},
		}})
	case strings.Contains(c.System, "Kestiro's security reviewer"): // the model review of a scan
		return verifytest.JSON(map[string]any{"confirmed": []string{}, "rejected": []string{}, "findings": []any{}})
	case strings.Contains(c.System, "independent reviewer"):
		return verifytest.JSON(map[string]any{"score": 0.88, "verdict": "approve"})
	}
	return "?"
}

type vfyCLI struct {
	project string
	cfg     string
	runner  *verifytest.LocalRunner
	fixer   *verifytest.Model
	checker *verifytest.Model
}

// vfyCLISetup makes a Kestiro home, a Git project, a config pointing at
// fake model servers and the local test sandbox.
func vfyCLISetup(t *testing.T, files map[string]string) *vfyCLI {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		t.Setenv(k, "")
	}
	c := &vfyCLI{project: verifytest.Repo(t, files)}
	c.runner = verifytest.NewLocalRunner(t)
	old := vfySandboxRunners
	vfySandboxRunners = func() []sandbox.Runner { return []sandbox.Runner{c.runner} }
	t.Cleanup(func() { vfySandboxRunners = old })
	c.fixer = verifytest.NewModel(t, vfyProofReply)
	c.checker = verifytest.NewModel(t, vfyProofReply)
	c.cfg = filepath.Join(home, "config.yaml")
	cfg := "model:\n  default: fixlab:claude-test\n  verifier: checklab:gpt-test\n  max_attempts: 1\n" +
		"keys:\n  backend: file\n" +
		"providers:\n  fixlab:\n    kind: openai-compatible\n    base_url: " + c.fixer.URL + "/v1\n    no_key: true\n    local: true\n" +
		"  checklab:\n    kind: openai-compatible\n    base_url: " + c.checker.URL + "/v1\n    no_key: true\n    local: true\n"
	if err := os.WriteFile(c.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// seed stores findings in the Kestiro database for the project.
func (c *vfyCLI) seed(t *testing.T, ins ...findings.Input) []string {
	t.Helper()
	db, err := store.OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := findings.New(db, findings.Options{})
	p, err := st.EnsureProject(context.Background(), c.project, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.Ingest(context.Background(), p.ID, "", ins, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.IDs
}

func (c *vfyCLI) run(t *testing.T, args ...string) (string, string, int) {
	return fndRun(t, c.project, append([]string{"--config", c.cfg}, args...)...)
}

func vfyXSS() findings.Input {
	in := findings.Input{}
	in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/xss-concat", "CWE-79", "User input placed in HTML without escaping"
	in.Severity, in.Label = core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "greet.go", StartLine: 5}
	return in
}

// TestREQ_DET020_VerifyCommandConfirms: kestiro verify reproduces the flaw
// in the sandbox, signs the proof, and only then shows it as Confirmed.
func TestREQ_DET020_VerifyCommandConfirms(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	ids := c.seed(t, vfyXSS())
	out, errOut, code := c.run(t, "verify", ids[0])
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	t.Log("\n" + out)
	for _, want := range []string{ids[0] + "  Confirmed (proof attached)", "generated test in a container (run ", "Proof:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	show, _, _ := fndRun(t, c.project, "findings", "show", ids[0])
	if !strings.Contains(show, "Confirmed") {
		t.Errorf("findings show:\n%s", show)
	}
	// JSON output.
	ids2 := c.seed(t, func() findings.Input { in := vfyXSS(); in.Location.StartLine = 4; in.Title = "Second"; return in }())
	out, _, code = c.run(t, "--json", "verify", ids2[0])
	var res []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 || res[0]["outcome"] != "reproduced" {
		t.Fatalf("json: %d %s", code, out)
	}
}

func TestVerifyCommandSecretsAndExitCodes(t *testing.T) {
	c := vfyCLISetup(t, map[string]string{"app.env": "TOKEN=ghp_" + strings.Repeat("A", 32) + "1234\n"})
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "secrets", "secrets/github-token", "GitHub token", core.SevCritical, core.LabelLikely
	in.Location = core.Location{File: "app.env", StartLine: 1}
	ids := c.seed(t, in)
	out, _, code := c.run(t, "verify", ids[0])
	if code != core.ExitPartial || !strings.Contains(out, "Could not check") || !strings.Contains(out, "--live") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if strings.Contains(out, strings.Repeat("A", 32)) {
		t.Fatal("token printed")
	}
	if _, _, code := c.run(t, "verify", "KST-99"); code != core.ExitUsage {
		t.Fatalf("unknown finding: exit %d", code)
	}
	if _, _, code := c.run(t, "verify", ids[0], "--sandbox", "basic"); code != core.ExitRefused {
		t.Fatalf("basic sandbox: exit %d", code)
	}
}
