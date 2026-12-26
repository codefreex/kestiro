// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// These tests run whole commands in processes of their own against real
// Docker and the real package registries, and kill them the hard way. They
// run only when KESTIRO_REAL_DOCKER=1. The model is a scripted local server.

const realChildArgs = "KST_CLI_CHILD_ARGS"

// TestRealChild is not a test: it is the kestiro command for the tests below.
func TestRealChild(t *testing.T) {
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv(realChildArgs)), &args); err != nil {
		t.Skip("only runs as a child of the real Docker tests")
	}
	app := &App{Out: os.Stdout, Err: os.Stderr}
	cmd := Root(app)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(core.CodeOf(err))
}

// realCLI starts the command; out and errOut may be read after Wait.
func realCLI(t *testing.T, args ...string) (cmd *exec.Cmd, out, errOut *bytes.Buffer) {
	t.Helper()
	if os.Getenv("KESTIRO_REAL_DOCKER") != "1" {
		t.Skip("set KESTIRO_REAL_DOCKER=1 to run this against real Docker and the internet")
	}
	doc, _ := json.Marshal(args)
	cmd = exec.Command(os.Args[0], "-test.run=^TestRealChild$")
	cmd.Env = append(os.Environ(), realChildArgs+"="+string(doc))
	out, errOut = &bytes.Buffer{}, &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, out, errOut
}

func realPyFiles() map[string]string {
	return map[string]string{
		"requirements.txt": "flask==3.0.3\npytest==8.3.4\n",
		"app.py": "import sqlite3\nimport subprocess\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n" +
			"def db():\n    con = sqlite3.connect(\":memory:\")\n    con.execute(\"CREATE TABLE users (id INTEGER, name TEXT)\")\n" +
			"    con.execute(\"INSERT INTO users VALUES (1, 'ada'), (2, 'ben')\")\n    return con\n\n\n" +
			"@app.route(\"/users\")\ndef users():\n    name = request.args.get(\"name\", \"\")\n" +
			"    rows = db().execute(\"SELECT id, name FROM users WHERE name = '\" + name + \"'\").fetchall()\n    return {\"rows\": rows}\n\n\n" +
			"@app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\", \"\")\n    return subprocess.check_output(\"echo \" + host, shell=True)\n",
		"test_app.py": "from app import app\n\n\ndef test_users():\n    assert app.test_client().get(\"/users?name=ada\").json == {\"rows\": [[1, \"ada\"]]}\n",
	}
}

// realPyReply writes the proof tests a model would write for realPyFiles.
func realPyReply(c verifytest.ModelCall) string {
	if !strings.Contains(c.System, "verification engineer") {
		return vfyProofReply(c)
	}
	body, name := "    r = app.test_client().get(\"/users\", query_string={\"name\": \"' OR '1'='1\"})\n    assert len(r.json[\"rows\"]) == 0", "sql"
	if strings.Contains(c.User, "CWE-78") {
		body, name = "    r = app.test_client().get(\"/ping\", query_string={\"host\": \"x; echo injected\"})\n    assert b\"\\ninjected\" not in r.data", "cmd"
	} else if strings.Contains(c.User, "CWE-79") {
		body, name = "    r = app.test_client().get(\"/ping\", query_string={\"host\": \"'<script>'\"})\n    assert b\"<script>\" not in r.data", "html"
	}
	return verifytest.JSON(map[string]any{"path": "test_kestiro_" + name + ".py", "language": "python",
		"command": []string{"python", "-m", "pytest", "-q", "test_kestiro_" + name + ".py"},
		"content": "from app import app\n\n\ndef test_proof():\n" + body + ", \"KESTIRO_PROOF:\" + \"" + verifytest.Nonce(c.User) + "\"\n"})
}

// TestREQ_INT009_RealScanKilledAndResumed: a real Flask project. The scan is
// killed (no clean-up at all) while it reproduces; --resume finishes, all three
// findings are Confirmed from signed proofs, and no test is paid for twice.
func TestREQ_INT009_RealScanKilledAndResumed(t *testing.T) {
	c := vfyCLISetup(t, realPyFiles())
	c.fixer, c.checker = verifytest.NewModel(t, realPyReply), verifytest.NewModel(t, realPyReply)
	cfg := "model:\n  default: fixlab:claude-test\n  verifier: checklab:gpt-test\nkeys:\n  backend: file\nproviders:\n" +
		"  fixlab:\n    kind: openai-compatible\n    base_url: " + c.fixer.URL + "/v1\n    no_key: true\n    local: true\n" +
		"  checklab:\n    kind: openai-compatible\n    base_url: " + c.checker.URL + "/v1\n    no_key: true\n    local: true\n"
	if err := os.WriteFile(c.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(t.TempDir(), "r.md")
	base := []string{"--project", c.project, "--config", c.cfg, "scan", "--only", "code", "--format", "md", "-o", rep}
	paid := func() int { return svProofs(c.fixer) + svProofs(c.checker) }

	start := time.Now()
	cmd, _, _ := realCLI(t, base...)
	for deadline := time.Now().Add(10 * time.Minute); paid() < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("the second finding was never reached (%d tests written)", paid())
		}
	}
	time.Sleep(300 * time.Millisecond) // the second test is about to run
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	m := regexp.MustCompile(`kestiro scan --resume (scn_\w+)`).FindStringSubmatch(cmd.Stderr.(*bytes.Buffer).String())
	if m == nil {
		t.Fatalf("the scan's ID was not shown before the work started:\n%s", cmd.Stderr)
	}
	t.Logf("killed after %s with %d tests written; continuing %s", time.Since(start).Round(time.Second), paid(), m[1])

	start = time.Now()
	cmd, out, errOut := realCLI(t, append(base, "--json", "--resume", m[1])...)
	err := cmd.Wait()
	t.Logf("resumed in %s\n%s", time.Since(start).Round(time.Second), errOut)
	s := svSummary(t, out.String())
	if err != nil || s.Verify == nil || s.Verify.Confirmed != 3 || s.Summary.Confirmed != 3 || s.Verify.Stopped != "" {
		t.Fatalf("%v: %+v\n%s", err, s.Verify, out)
	}
	if paid() != 3 {
		t.Fatalf("the model was paid %d times for 3 findings", paid())
	}
	for _, it := range s.Verify.Items {
		if it.Label != core.LabelVerified || it.Proof == "" {
			t.Fatalf("%+v", it)
		}
		b, err := os.ReadFile(filepath.Join(it.Proof, "result.json"))
		if err != nil {
			t.Fatal(err)
		}
		var res verify.Result
		if err := json.Unmarshal(b, &res); err != nil || res.Sandbox == nil || res.Sandbox.Network != string(sandbox.NetworkNone) || res.Sandbox.Packages == nil {
			t.Fatalf("%v: %s", err, b)
		}
		if !strings.Contains(string(b), `"still_shown": false`) || !strings.Contains(string(b), `"reached": true`) {
			t.Errorf("%s: the proof does not say that the test runs the reported line: %s", it.ID, b)
		}
		t.Logf("%s %s: %s", it.ID, it.Title, it.Reason)
		t.Logf("%s Confirmed in a %s (%s), network %s, packages from %v", it.ID, res.Sandbox.Isolation, res.Sandbox.Runner, res.Sandbox.Network, res.Sandbox.Packages.Hosts)
	}
}

const realFuzzTarget = `package deep

import "testing"

func depth(b []byte) int {
	n := 0
	for i, want := range []byte("kestiro!") {
		if i >= len(b) || b[i] != want {
			return n
		}
		n++
	}
	return n
}

func FuzzDepth(f *testing.F) {
	f.Add([]byte("k"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if depth(b) > 8 {
			t.Fatal("cannot happen")
		}
	})
}
`

// TestREQ_INT009_RealFuzzKilledAndResumed: a real Go fuzz run in Docker,
// killed after its first slice, goes on with the inputs built up so far.
func TestREQ_INT009_RealFuzzKilledAndResumed(t *testing.T) {
	root := verifytest.Repo(t, map[string]string{"go.mod": "module example.com/deep\n\ngo 1.22\n", "deep_test.go": realFuzzTarget})
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	read := func() (id, doc string, corpus int) {
		db, err := (&App{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, ProjectDir: root}).DB(context.Background())
		if err != nil {
			return
		}
		defer db.Close()
		_ = db.QueryRowContext(context.Background(), `SELECT run_id, doc, COALESCE(LENGTH(corpus),0) FROM fuzz_progress`).Scan(&id, &doc, &corpus)
		return
	}
	cmd, _, _ := realCLI(t, "--project", root, "fuzz", "run", "FuzzDepth", "--time", "3m")
	var id, doc string
	var corpus int
	for deadline := time.Now().Add(8 * time.Minute); ; time.Sleep(2 * time.Second) {
		if id, doc, corpus = read(); corpus > 0 {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatal("no slice was saved")
		}
	}
	time.Sleep(5 * time.Second) // into the second slice
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Logf("killed: %s, %d bytes of inputs kept, %s", id, corpus, doc)

	cmd, out, errOut := realCLI(t, "--project", root, "fuzz", "run", "--resume", id)
	if err := cmd.Wait(); err == nil || !strings.Contains(errOut.String(), "try again in a minute") {
		t.Fatalf("a run that may still be going was continued: %v\n%s", err, errOut)
	}
	time.Sleep(65 * time.Second)
	start := time.Now()
	cmd, out, errOut = realCLI(t, "--project", root, "fuzz", "run", "--resume", id)
	err := cmd.Wait()
	t.Logf("continued for %s\n%s%s", time.Since(start).Round(time.Second), errOut, out)
	if err != nil || !strings.Contains(errOut.String()+out.String(), "2m0s of 3m0s are left") {
		t.Fatal(err)
	}
}
