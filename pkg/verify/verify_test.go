// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const vulnerable = `package shop

// Greeting renders a greeting as HTML.
func Greeting(name string) string {
	return "<p>Hello " + name + "</p>"
}
`

const safe = `package shop

import "html"

// Greeting renders a greeting as HTML.
func Greeting(name string) string {
	return "<p>Hello " + html.EscapeString(name) + "</p>"
}
`

// proofTest is what a well-behaved model writes for the XSS finding.
func proofTest(nonce, name string, broken bool) string {
	body := `package shop

import (
	"strings"
	"testing"
)

func ` + name + `(t *testing.T) {
	out := Greeting("<script>alert(1)</script>")
	if strings.Contains(out, "<script>") {
		t.Fatalf("unescaped input in HTML: %s", "KESTIRO_PROOF:"+"` + nonce + `")
	}
}
`
	if broken {
		body = strings.Replace(body, "out := Greeting", "out := Greting", 1)
	}
	return verifytest.JSON(map[string]any{"path": "greet_proof_test.go", "language": "go",
		"command": []string{"go", "test", "-count=1", "-run", name, "./"}, "content": body})
}

type env struct {
	st      *findings.Store
	db      *store.DB
	project *findings.Project
	signer  *evidence.Signer
	runner  *verifytest.LocalRunner
	root    string
}

func setup(t *testing.T, files map[string]string) *env {
	t.Helper()
	root := verifytest.Repo(t, files)
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	signer, _ := evidence.NewSigner()
	st := findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
	p, err := st.EnsureProject(context.Background(), root, "shop")
	if err != nil {
		t.Fatal(err)
	}
	return &env{st: st, db: db, project: p, signer: signer, runner: verifytest.NewLocalRunner(t), root: root}
}

func (e *env) add(t *testing.T, in findings.Input) string {
	t.Helper()
	res, err := e.st.Ingest(context.Background(), e.project.ID, "", []findings.Input{in}, findings.IngestOptions{})
	if err != nil || len(res.IDs) != 1 || res.IDs[0] == "" {
		t.Fatalf("ingest: %v %+v", err, res)
	}
	return res.IDs[0]
}

func (e *env) opts(t *testing.T, model verify.Completer) verify.Options {
	return verify.Options{Store: e.st, ProjectID: e.project.ID, Root: e.root, Model: model,
		Sandbox: &verify.Sandbox{Runners: []sandbox.Runner{e.runner}, DB: e.db}, Signer: e.signer,
		EvidenceDir: t.TempDir(), TempDir: t.TempDir(), Offline: true}
}

func xss() findings.Input {
	in := findings.Input{}
	in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/xss-concat", "CWE-79", "User input placed in HTML without escaping"
	in.Severity, in.Label = core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "greet.go", StartLine: 5}
	return in
}

func codeModel(t *testing.T, broken bool) (*verifytest.Model, verify.Completer) {
	m := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		n := verifytest.Nonce(c.User)
		if n == "" {
			return "no nonce in prompt"
		}
		return "Here is the test:\n```json\n" + proofTest(n, "TestKestiroProofXSS", broken) + "\n```"
	})
	r := verifytest.Router(t, m, "claude-test", m, "gpt-test")
	return m, r
}

// TestREQ_DET020_ConfirmedOnlyWithStoredProof: a finding becomes Confirmed
// only through a reproduced test whose signed proof the store accepts; a
// check that runs clean marks it not reproduced; a check that cannot run
// changes nothing.
func TestREQ_DET020_ConfirmedOnlyWithStoredProof(t *testing.T) {
	cases := []struct {
		name       string
		code       string
		broken     bool
		noSandbox  bool
		want       verify.Outcome
		wantLabel  core.ProofLabel
		wantStatus core.FindingStatus
	}{
		{"reproduced", vulnerable, false, false, verify.Reproduced, core.LabelVerified, core.StatusOpen},
		{"safe code is not reproduced", safe, false, false, verify.NotReproduced, core.LabelLikely, core.StatusNotReproduced},
		{"broken test changes nothing", vulnerable, true, false, verify.Inconclusive, core.LabelLikely, core.StatusOpen},
		{"no sandbox changes nothing", vulnerable, false, true, verify.Inconclusive, core.LabelLikely, core.StatusOpen},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": tc.code})
			id := e.add(t, xss())
			_, model := codeModel(t, tc.broken)
			o := e.opts(t, model)
			if tc.noSandbox {
				o.Sandbox.Runners = []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})}
			}
			res, err := verify.Run(context.Background(), o, id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != tc.want {
				t.Fatalf("outcome %s (%s), want %s", res.Outcome, res.Reason, tc.want)
			}
			f, _ := e.st.Get(context.Background(), e.project.ID, id)
			if f.Label != tc.wantLabel || f.Status != tc.wantStatus {
				t.Fatalf("label %s status %s, want %s %s", f.Label, f.Status, tc.wantLabel, tc.wantStatus)
			}
			if tc.want != verify.Reproduced {
				if f.EvidenceRef != "" {
					t.Fatal("evidence recorded without a reproduction")
				}
				return
			}
			// The stored proof verifies, names the sandbox and holds the test.
			rep := evidence.Verify(f.EvidenceRef, []ed25519.PublicKey{e.signer.Pub})
			if rep.Result != evidence.Valid {
				t.Fatalf("proof does not verify: %v", rep.Reasons)
			}
			b, _ := os.ReadFile(filepath.Join(f.EvidenceRef, "result.json"))
			for _, want := range []string{`"runner": "test-local"`, `"isolation": "container"`, `"method": "generated test"`, "KESTIRO_PROOF:"} {
				if !strings.Contains(string(b), want) {
					t.Errorf("result.json lacks %s:\n%s", want, b)
				}
			}
			if _, err := os.Stat(filepath.Join(f.EvidenceRef, "proof-greet_proof_test.go")); err != nil {
				t.Error("proof test not in bundle")
			}
			if res.Sandbox == nil || res.Sandbox.RunID == "" {
				t.Error("sandbox run id missing")
			}
			// The user's folder was never touched.
			if _, err := os.Stat(filepath.Join(e.root, "greet_proof_test.go")); err == nil {
				t.Error("proof test written into the project folder")
			}
		})
	}
}

// TestREQ_DET020_TamperedProofIsRefused: a proof folder that was changed
// after signing never confirms a finding.
func TestREQ_DET020_TamperedProofIsRefused(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": vulnerable})
	id := e.add(t, xss())
	_, model := codeModel(t, false)
	res, err := verify.Run(context.Background(), e.opts(t, model), id)
	if err != nil || res.Outcome != verify.Reproduced {
		t.Fatalf("%v %+v", err, res)
	}
	// Tamper and try to confirm another finding with the same folder.
	_ = os.WriteFile(filepath.Join(res.Proof, "output.txt"), []byte("edited"), 0o600)
	in := xss()
	in.Location.StartLine = 3
	in.Title = "Another"
	id2 := e.add(t, in)
	if _, _, err := e.st.Verify(context.Background(), e.project.ID, id2, res.Proof, "x"); err == nil {
		t.Fatal("tampered proof accepted")
	}
}

func TestCompileErrorNeverCountsAsReproduced(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": vulnerable})
	id := e.add(t, xss())
	m, model := codeModel(t, true)
	o := e.opts(t, model)
	o.Attempts = 2
	res, err := verify.Run(context.Background(), o, id)
	if err != nil || res.Outcome != verify.Inconclusive {
		t.Fatalf("%v %+v", err, res)
	}
	calls := m.Calls()
	if len(calls) != 2 || !strings.Contains(calls[1].User, "did not run cleanly") {
		t.Fatalf("expected one repair round, got %d calls", len(calls))
	}
}

// TestREQ_DET020_AnUnusableAnswerIsAskedForOnceMore: a model that names no file
// for its test is told so, and its second answer counts.
func TestREQ_DET020_AnUnusableAnswerIsAskedForOnceMore(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "greet.go": vulnerable})
	id := e.add(t, xss())
	m := verifytest.NewModel(t, nil)
	m.Reply = func(c verifytest.ModelCall) string {
		if !strings.Contains(c.User, "Your answer cannot be used: the model's test path was refused: empty path.") {
			return verifytest.JSON(map[string]any{"path": "", "language": "go", "command": []string{"go", "test"}, "content": verifytest.Nonce(c.User)})
		}
		return proofTest(verifytest.Nonce(c.User), "TestKestiroProofXSS", false)
	}
	o := e.opts(t, verifytest.Router(t, m, "claude-test", m, "gpt-test"))
	o.Attempts = 1
	res, err := verify.Run(context.Background(), o, id)
	if err != nil || res.Outcome != verify.Reproduced || len(m.Calls()) != 2 {
		t.Fatalf("%v, %d calls, %+v", err, len(m.Calls()), res)
	}

	// Twice of no use: the check gives up and says why.
	m.Reply = func(verifytest.ModelCall) string { return "I cannot do that." }
	id = e.add(t, func() findings.Input { in := xss(); in.Title = "Another"; in.Location.StartLine = 4; return in }())
	res, err = verify.Run(context.Background(), o, id)
	if err != nil || res.Outcome != verify.Inconclusive || !strings.Contains(res.Reason, "held no JSON object") || len(m.Calls()) != 4 {
		t.Fatalf("%v, %d calls, %+v", err, len(m.Calls()), res)
	}
}

func TestMarkerAsOneLiteralIsRejected(t *testing.T) {
	_, err := verify.ParseProofTest(verifytest.JSON(map[string]any{"path": "a_test.go", "command": []string{"go", "test"},
		"content": `t.Fatal("KESTIRO_PROOF:abc123")`}), "abc123", "")
	if err == nil {
		t.Fatal("literal marker accepted")
	}
	for _, bad := range []map[string]any{
		{"path": "../x_test.go", "command": []string{"go", "test"}, "content": "abc123"},
		{"path": ".git/hooks/pre-commit", "command": []string{"go", "test"}, "content": "abc123"},
		{"path": "x_test.go", "command": []string{"rm", "-rf", "/"}, "content": "abc123"},
	} {
		if _, err := verify.ParseProofTest(verifytest.JSON(bad), "abc123", ""); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// Secrets

func ghLab(t *testing.T, live string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" && r.Header.Get("Authorization") == "Bearer "+live {
			io.WriteString(w, `{"login":"octo"}`)
			return
		}
		w.WriteHeader(401)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestVerifySecrets(t *testing.T) {
	token := "ghp_" + strings.Repeat("Q", 32) + "9z9z"
	cases := []struct {
		name    string
		live    bool
		labTok  string
		want    verify.Outcome
		message string
	}{
		{"live check off by default", false, token, verify.Inconclusive, "--live"},
		{"live and working", true, token, verify.Reproduced, "accepted"},
		{"live and revoked", true, "other", verify.NotReproduced, "rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, map[string]string{"config.yml": "github:\n  token: " + token + "\n"})
			in := findings.Input{}
			in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "secrets", "secrets/github-token", "GitHub token in code", core.SevCritical, core.LabelLikely
			in.Location = core.Location{File: "config.yml", StartLine: 2}
			id := e.add(t, in)
			lab := ghLab(t, tc.labTok)
			o := e.opts(t, nil)
			o.Live = tc.live
			o.Rotate = rotate.Options{Endpoints: rotate.Endpoints{GitHub: lab.URL}}
			res, err := verify.Run(context.Background(), o, id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != tc.want || !strings.Contains(res.Reason, tc.message) {
				t.Fatalf("got %s %q", res.Outcome, res.Reason)
			}
			if strings.Contains(res.Reason, token) {
				t.Fatal("token in reason")
			}
			if res.Outcome == verify.Reproduced {
				b, _ := os.ReadFile(filepath.Join(res.Proof, "result.json"))
				if strings.Contains(string(b), token) || strings.Contains(string(b), "9z9z") || !strings.Contains(string(b), "ghp_...") {
					t.Fatalf("proof must hold only the masked token: %s", b)
				}
			}
		})
	}
}

func TestSecretAtPairsAWSKeys(t *testing.T) {
	root := t.TempDir()
	id := "AKIA" + strings.Repeat("B", 16)
	sec := strings.Repeat("s", 40)
	_ = os.WriteFile(filepath.Join(root, ".env"), []byte(fmt.Sprintf("AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n", id, sec)), 0o600)
	f := &findings.Finding{}
	f.Location = core.Location{File: ".env", StartLine: 1}
	c, ok := verify.SecretAt(root, f)
	if !ok || c.Provider != "aws" || c.ID != id || c.Value != sec {
		t.Fatalf("%+v %v", c, ok)
	}
	f.Location.StartLine = 2
	c, ok = verify.SecretAt(root, f)
	if !ok || c.ID != id || c.Value != sec {
		t.Fatalf("secret line: %+v %v", c, ok)
	}
}

func TestSecretAtUsesNamedRule(t *testing.T) {
	root := t.TempDir()
	token := "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("LINODE_TOKEN="+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &findings.Finding{}
	f.RuleID = "secrets.linode-token"
	f.Location = core.Location{File: ".env", StartLine: 1}
	c, ok := verify.SecretAt(root, f)
	if !ok || c.Provider != "linode" || c.Value != token {
		t.Fatalf("%+v %v", c, ok)
	}
	f.RuleID = "secrets.generic-secret"
	if _, ok := verify.SecretAt(root, f); ok {
		t.Fatal("a hex value with no named rule was treated as a live-checkable token")
	}
	mistral := "k7Qm2pLx" + "9nRw4tYv" + "8sHd3cJb" + "6fGa1uZe"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("MISTRAL_API_KEY="+mistral+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.RuleID = "secrets.mistral-key"
	c, ok = verify.SecretAt(root, f)
	if !ok || c.Provider != "mistral" || c.Value != mistral {
		t.Fatalf("%+v %v", c, ok)
	}
}

// ---------------------------------------------------------------------------
// Dependencies and settings

func TestVerifyDependencyUpgraded(t *testing.T) {
	e := setup(t, map[string]string{
		"package.json": `{"name":"shop","dependencies":{"lodash":"4.17.21"}}`,
		"package-lock.json": `{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop","dependencies":{"lodash":"4.17.21"}},
"node_modules/lodash":{"version":"4.17.21"}}}`,
		"index.js": "const _ = require('lodash');\n",
	})
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-35jh-r3h4-6jhm", "lodash 4.17.15: command injection", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "package-lock.json", StartLine: 2, Snippet: "lodash@4.17.15"}
	in.Remediation = "Upgrade lodash to 4.17.21 or later, then regenerate package-lock.json."
	id := e.add(t, in)
	res, err := verify.Run(context.Background(), e.opts(t, nil), id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != verify.NotReproduced || !strings.Contains(res.Reason, "4.17.21") {
		t.Fatalf("got %s %q", res.Outcome, res.Reason)
	}
}

// TestVerifyDependencyNeedsAReadableFile: a lock file with a merge conflict, or
// one that still holds a second, old copy, does not close a finding.
func TestVerifyDependencyNeedsAReadableFile(t *testing.T) {
	lock := func(v ...string) string {
		s := `{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop"}`
		for i, x := range v {
			s += `,"node_modules/` + strings.Repeat("a/node_modules/", i) + `lodash":{"version":"` + x + `"}`
		}
		return s + "}}"
	}
	for name, c := range map[string]struct {
		lock, reason string
		outcome      verify.Outcome
	}{
		"conflict":          {"<<<<<<< HEAD\n" + lock("4.17.15"), "is not known: Could not parse package-lock.json", verify.Inconclusive},
		"an old copy stays": {lock("4.17.21", "4.17.15"), "no model is connected to write the test", verify.Inconclusive},
		"a much older one":  {lock("3.10.1"), "another major version only (4.17.21)", verify.Inconclusive},
		"all upgraded":      {lock("4.17.21", "4.17.22"), "lodash is now at 4.17.21, 4.17.22", verify.NotReproduced},
		"not used any more": {lock(), "lodash is no longer declared in package-lock.json", verify.NotReproduced},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, map[string]string{"package-lock.json": c.lock})
			in := findings.Input{}
			in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-35jh-r3h4-6jhm", "lodash 4.17.15: command injection", core.SevHigh, core.LabelLikely
			in.Location = core.Location{File: "package-lock.json", StartLine: 1, Snippet: "lodash@4.17.15"}
			in.Remediation = "Upgrade lodash to 4.17.21 or later, then regenerate package-lock.json."
			id := e.add(t, in)
			res, err := verify.Run(context.Background(), e.opts(t, nil), id)
			if err != nil {
				t.Fatal(err)
			}
			f, err := e.st.Get(context.Background(), e.project.ID, id)
			if err != nil {
				t.Fatal(err)
			}
			closed := f.Status == core.StatusFixed
			if res.Outcome != c.outcome || !strings.Contains(res.Reason, c.reason) || closed != (c.outcome == verify.NotReproduced) {
				t.Fatalf("got %s %q, status %s", res.Outcome, res.Reason, f.Status)
			}
		})
	}
}

func TestVerifySettingsFileGone(t *testing.T) {
	e := setup(t, map[string]string{"README.md": "x\n"})
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "config", "config/dockerfile-root", "Container runs as root", core.SevMedium, core.LabelLikely
	in.Location = core.Location{File: "Dockerfile", StartLine: 1}
	id := e.add(t, in)
	res, err := verify.Run(context.Background(), e.opts(t, nil), id)
	if err != nil || res.Outcome != verify.NotReproduced {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"v1.2.10", "1.2.9", 1}, {"1.2", "1.2.1", -1}, {"2.0.0-rc1", "2.0.0", -1}, {"^4.17.21", "4.17.21", 0},
	}
	for _, c := range cases {
		if got := verify.CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSplitCommand(t *testing.T) {
	if got := verify.SplitCommand("go test ./..."); strings.Join(got, "|") != "go|test|./..." {
		t.Fatalf("%v", got)
	}
	if got := verify.SplitCommand("npm ci && npm test"); got[0] != "sh" {
		t.Fatalf("%v", got)
	}
}
