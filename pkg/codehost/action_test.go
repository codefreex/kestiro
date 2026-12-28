// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost/githubapi/githubapitest"
	"github.com/codefreex/kestiro/pkg/codehost/review"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
	"github.com/codefreex/kestiro/pkg/update"
)

// The Action's tests: they build kestiro, serve it as a local release, and
// run integrations/github-action/scripts through test/run-local.sh with
// GitHub-like environment variables against a local GitHub API stand-in.
// Nothing here talks to the real GitHub.

const (
	actionVersion = "9.9.9"
	actionToken   = "ghs_ActionTestToken0123456789abcdefABCDEF"
)

// demoFile is a small file Kestiro's pattern checks flag without a model:
// a hard-coded cloud secret and SQL built from a parameter.
var demoFile = "import sqlite3\n\n" +
	"AWS_ACCESS_KEY_ID = \"" + "AKIA" + "Q2X7RT5LMN3PZK8W" + "\"\n" +
	"AWS_SECRET_ACCESS_KEY = \"" + "wJ8rTq2LmN5pXv7Z" + "k3Yb9Hc4Df6Gs1Ae" + "0Uo2Ri7K" + "\"\n\n\n" +
	"def find_user(conn, user_id):\n" +
	"    cur = conn.cursor()\n" +
	"    cur.execute(\"SELECT * FROM users WHERE id = '\" + user_id + \"'\")\n" +
	"    return cur.fetchall()\n"

type actionEnv struct {
	sh         string
	moduleDir  string
	actionDir  string
	bin        string
	reviewCmd  bool // the binary has `kestiro findings review-comments`
	openssl3   bool
	pub, other string // base64 public keys: the signing key and another key
	release    *releaseServer
	demo       string
	tmp        string // removed by TestMain
}

var (
	actionOnce sync.Once
	actionSet  *actionEnv
	actionErr  string
)

func setupAction(t *testing.T) *actionEnv {
	t.Helper()
	if testing.Short() {
		t.Skip("builds kestiro and runs the Action's shell scripts; skipped with -short")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH, so the Action's scripts cannot run here")
	}
	for _, tool := range []string{"tar", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH, so the Action's scripts cannot run here", tool)
		}
	}
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("unzip"); err != nil {
			t.Skip("unzip is not on PATH (Windows releases are .zip)")
		}
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("Kestiro releases are amd64 and arm64, not %s", runtime.GOARCH)
	}
	actionOnce.Do(func() { actionSet, actionErr = buildActionEnv(sh) })
	if actionErr != "" {
		t.Fatal(actionErr)
	}
	if !actionSet.openssl3 {
		t.Skip("OpenSSL 3 is needed: the Action installs nothing it cannot check")
	}
	return actionSet
}

func buildActionEnv(sh string) (*actionEnv, string) {
	wd, _ := os.Getwd()
	e := &actionEnv{sh: sh, moduleDir: filepath.Join(wd, "..", "..")}
	e.actionDir = filepath.Join(e.moduleDir, "..", "integrations", "github-action")
	if _, err := os.Stat(filepath.Join(e.actionDir, "action.yml")); err != nil {
		return nil, "integrations/github-action/action.yml not found: " + err.Error()
	}
	tmp, err := os.MkdirTemp("", "kestiro-action-test")
	if err != nil {
		return nil, err.Error()
	}
	e.tmp = tmp
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if p, err := exec.LookPath("go"); err == nil {
		goBin = p
	}
	e.bin = filepath.Join(tmp, "bin", update.BinaryName(runtime.GOOS))
	if given := os.Getenv("KESTIRO_ACTION_TEST_BIN"); given != "" {
		// Test a kestiro binary built elsewhere (for example a release
		// candidate) instead of building this checkout.
		b, err := os.ReadFile(given)
		if err != nil {
			return nil, "KESTIRO_ACTION_TEST_BIN: " + err.Error()
		}
		_ = os.MkdirAll(filepath.Dir(e.bin), 0o755)
		if err := os.WriteFile(e.bin, b, 0o755); err != nil {
			return nil, err.Error()
		}
	} else {
		build := exec.Command(goBin, "build", "-o", e.bin, "./cmd/kestiro")
		build.Dir = e.moduleDir
		if out, err := build.CombinedOutput(); err != nil {
			return nil, "build kestiro: " + err.Error() + "\n" + string(out)
		}
	}
	if out, err := exec.Command(e.bin, "findings", "--help").Output(); err == nil {
		e.reviewCmd = strings.Contains(string(out), "review-comments")
	}
	if out, err := exec.Command("openssl", "version").Output(); err == nil {
		f := strings.Fields(string(out))
		if len(f) > 1 && f[0] == "OpenSSL" {
			major, _, _ := strings.Cut(f[1], ".")
			n, _ := strconv.Atoi(major)
			e.openssl3 = n >= 3
		}
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	e.pub = base64.StdEncoding.EncodeToString(pub)
	e.other = base64.StdEncoding.EncodeToString(other)
	bin, err := os.ReadFile(e.bin)
	if err != nil {
		return nil, err.Error()
	}
	e.release, err = newReleaseServer(bin, priv)
	if err != nil {
		return nil, err.Error()
	}

	e.demo = filepath.Join(tmp, "demo")
	if err := os.MkdirAll(filepath.Join(e.demo, "app"), 0o755); err != nil {
		return nil, err.Error()
	}
	if err := os.WriteFile(filepath.Join(e.demo, "app", "db.py"), []byte(demoFile), 0o644); err != nil {
		return nil, err.Error()
	}
	return e, ""
}

// releaseServer serves one signed release folder. tamper makes it serve an
// archive that does not match checksums.txt.
type releaseServer struct {
	*httptest.Server
	mu     sync.Mutex
	files  map[string][]byte
	tamper bool
	name   string
}

func newReleaseServer(bin []byte, priv ed25519.PrivateKey) (*releaseServer, error) {
	goos := runtime.GOOS
	name := update.ArchiveName(actionVersion, goos, runtime.GOARCH)
	data, err := packBinary(goos, bin)
	if err != nil {
		return nil, err
	}
	sums := update.FormatChecksums(map[string]string{name: update.SHA256Hex(data)})
	r := &releaseServer{name: name, files: map[string][]byte{
		update.ChecksumsFile: sums,
		update.SignatureFile: update.SignChecksums(priv, sums),
		name:                 data,
	}}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		key := strings.TrimPrefix(req.URL.Path, "/")
		b, ok := r.files[key]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if key == r.name && r.tamper {
			b = append(append([]byte{}, b...), 0)
		}
		_, _ = w.Write(b)
	}))
	return r, nil
}

func (r *releaseServer) setTamper(v bool) {
	r.mu.Lock()
	r.tamper = v
	r.mu.Unlock()
}

// packBinary writes the release archive: .zip on Windows, .tar.gz elsewhere.
func packBinary(goos string, bin []byte) ([]byte, error) {
	var buf bytes.Buffer
	name := update.BinaryName(goos)
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Unix(0, 0)}
		h.SetMode(0o755)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(bin); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(bin)), ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(bin); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// baseEnv is the process environment without anything that could carry a
// real token or GitHub setting into the test.
func baseEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		if u == "GH_TOKEN" || strings.HasPrefix(u, "GITHUB_") || strings.HasPrefix(u, "KESTIRO_") || strings.HasPrefix(u, "RUNNER_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

type actionRun struct {
	out     string
	code    int
	outputs map[string]string
	work    string
}

// runScript runs one script with GitHub-like variables plus extra.
func (e *actionEnv) runScript(t *testing.T, script string, extra map[string]string) actionRun {
	t.Helper()
	work := t.TempDir()
	vars := map[string]string{
		"KESTIRO_LOCAL_WORK":       work,
		"GITHUB_OUTPUT":            filepath.Join(work, "github_output"),
		"GITHUB_PATH":              filepath.Join(work, "github_path"),
		"RUNNER_TEMP":              filepath.Join(work, "runner_temp"),
		"KESTIRO_HOME":             filepath.Join(work, "kestiro_home"),
		"KESTIRO_VERSION":          actionVersion,
		"KESTIRO_RELEASE_BASE_URL": e.release.URL,
		"KESTIRO_PUBLIC_KEY":       e.pub,
		"GITHUB_WORKSPACE":         e.demo,
		"GITHUB_REPOSITORY":        "acme/demo",
		"KESTIRO_MODEL_REVIEW":     "false",
	}
	for k, v := range extra {
		vars[k] = v
	}
	env := baseEnv()
	for k, v := range vars {
		if strings.Contains(v, string(filepath.Separator)) || strings.Contains(v, ":/") {
			v = filepath.ToSlash(v)
		}
		env = append(env, k+"="+v)
	}
	_ = os.MkdirAll(vars["RUNNER_TEMP"], 0o755)
	_ = os.WriteFile(vars["GITHUB_OUTPUT"], nil, 0o644)
	cmd := exec.Command(e.sh, filepath.ToSlash(script))
	cmd.Env = env
	cmd.Dir = e.demo
	out, err := cmd.CombinedOutput()
	r := actionRun{out: string(out), work: work, outputs: map[string]string{}}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %s: %v", script, err)
	}
	b, _ := os.ReadFile(vars["GITHUB_OUTPUT"])
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			r.outputs[k] = v
		}
	}
	return r
}

func (e *actionEnv) script(name string) string { return filepath.Join(e.actionDir, "scripts", name) }
func (e *actionEnv) runLocal() string          { return filepath.Join(e.actionDir, "test", "run-local.sh") }

func TestReviewActionInstallFailsClosed(t *testing.T) {
	e := setupAction(t)
	t.Run("tampered archive is not installed", func(t *testing.T) {
		e.release.setTamper(true)
		defer e.release.setTamper(false)
		r := e.runScript(t, e.script("install.sh"), nil)
		if r.code == 0 || !strings.Contains(r.out, "does not match checksums.txt. Nothing was installed.") {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
		if _, err := os.Stat(filepath.Join(r.work, "runner_temp", "kestiro-bin", update.BinaryName(runtime.GOOS))); err == nil {
			t.Fatal("a tampered archive was installed")
		}
		if r.outputs["kestiro"] != "" {
			t.Fatal("install output written for a failed install")
		}
	})
	t.Run("latest is refused", func(t *testing.T) {
		r := e.runScript(t, e.script("install.sh"), map[string]string{"KESTIRO_VERSION": "latest"})
		if r.code == 0 || !strings.Contains(r.out, `"latest" is not accepted`) {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
	})
	t.Run("signature from another key is refused", func(t *testing.T) {
		if !e.openssl3 {
			t.Skip("OpenSSL 3 is needed to check Ed25519 signatures")
		}
		r := e.runScript(t, e.script("install.sh"), map[string]string{"KESTIRO_PUBLIC_KEY": e.other})
		if r.code == 0 || !strings.Contains(r.out, "signature does not match") {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
	})
	t.Run("checked release installs", func(t *testing.T) {
		extra := map[string]string{}
		if e.openssl3 {
			extra["KESTIRO_PUBLIC_KEY"] = e.pub
		}
		r := e.runScript(t, e.script("install.sh"), extra)
		if r.code != 0 || !strings.Contains(r.out, "Checksum checked.") || r.outputs["kestiro"] == "" {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
		if e.openssl3 && !strings.Contains(r.out, "Release signature checked.") {
			t.Fatalf("signature not checked:\n%s", r.out)
		}
	})
}

// fakeGitHub serves pull request 7 of acme/demo, which adds app/db.py.
func fakeGitHub(t *testing.T) *githubapitest.Server {
	t.Helper()
	gh := githubapitest.New("acme", "demo", actionToken)
	t.Cleanup(gh.Close)
	lines := strings.Split(strings.TrimSuffix(demoFile, "\n"), "\n")
	patch := "@@ -0,0 +1," + strconv.Itoa(len(lines)) + " @@\n+" + strings.Join(lines, "\n+")
	gh.AddPull(githubapitest.Pull{Number: 7, HeadSHA: "0123456789abcdef0123456789abcdef01234567",
		Files: []review.PRFile{{Filename: "app/db.py", Status: "added", Patch: patch}}})
	return gh
}

func pullEvent(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "event.json")
	ev := `{"action":"synchronize","number":7,"pull_request":{"number":7,"head":{"sha":"0123456789abcdef0123456789abcdef01234567"}},"repository":{"full_name":"acme/demo"}}`
	if err := os.WriteFile(p, []byte(ev), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func checkSARIF(t *testing.T, r actionRun) {
	t.Helper()
	path := r.outputs["sarif-file"]
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no SARIF file (%q): %v\n%s", path, err, r.out)
	}
	if !json.Valid(b) {
		t.Fatal("SARIF file is not valid JSON")
	}
	if err := sarif.Validate(b); err != nil {
		t.Fatalf("SARIF file is not valid SARIF 2.1.0: %v", err)
	}
	items, err := review.ReadSARIF(b)
	if err != nil || len(items) < 1 {
		t.Fatalf("SARIF has %d results (%v)", len(items), err)
	}
	if n, _ := strconv.Atoi(r.outputs["findings-count"]); n != len(items) {
		t.Fatalf("findings-count %q, SARIF has %d results", r.outputs["findings-count"], len(items))
	}
}

func TestReviewActionScanAndReview(t *testing.T) {
	e := setupAction(t)
	common := func(gh *githubapitest.Server, level string) map[string]string {
		m := map[string]string{
			"GITHUB_EVENT_NAME":        "pull_request",
			"GITHUB_EVENT_PATH":        pullEvent(t),
			"GITHUB_API_URL":           gh.URL,
			"GITHUB_TOKEN":             actionToken,
			"KESTIRO_MODE":             "scan",
			"KESTIRO_FAIL_ON":          "none",
			"KESTIRO_PR_REVIEW":        "true",
			"KESTIRO_PR_REVIEW_MAX":    "1",
			"KESTIRO_AUTOMATION_LEVEL": level,
		}
		if e.openssl3 {
			m["KESTIRO_PUBLIC_KEY"] = e.pub
		}
		if !e.reviewCmd {
			m["KESTIRO_PR_REVIEW"] = "false"
		}
		return m
	}

	t.Run("scan writes SARIF", func(t *testing.T) {
		gh := fakeGitHub(t)
		r := e.runScript(t, e.runLocal(), common(gh, "suggest"))
		if r.code != 0 || r.outputs["exit-code"] != "0" {
			t.Fatalf("exit %d (recorded %q)\n%s", r.code, r.outputs["exit-code"], r.out)
		}
		checkSARIF(t, r)
		if leaksToken(r.out) {
			t.Fatal("the token appears in the log")
		}
	})

	t.Run("fail-on fails the run only at the end", func(t *testing.T) {
		gh := fakeGitHub(t)
		env := common(gh, "suggest")
		env["KESTIRO_FAIL_ON"] = "low"
		r := e.runScript(t, e.runLocal(), env)
		if r.outputs["exit-code"] != "1" || r.code != 1 {
			t.Fatalf("exit %d (recorded %q)\n%s", r.code, r.outputs["exit-code"], r.out)
		}
		checkSARIF(t, r) // the report is still written and counted
	})

	t.Run("an injection fails the run and what did not count is said", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name, text string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Nothing calls the function, so no input is known to reach it.
		write("db.py", "def find(cur, uid):\n    cur.execute(\"SELECT * FROM users WHERE id = '\" + uid + \"'\")\n")
		env := common(fakeGitHub(t), "suggest")
		env["KESTIRO_PR_REVIEW"], env["GITHUB_WORKSPACE"], env["GITHUB_ACTIONS"], env["KESTIRO_FAIL_ON"] = "false", dir, "true", "medium"
		r := e.runScript(t, e.runLocal(), env)
		if r.code != 0 || !strings.Contains(r.out, "::warning title=Kestiro::1 open finding at or above medium did not count") {
			t.Fatalf("a pattern only: exit %d\n%s", r.code, r.out)
		}
		env["KESTIRO_FAIL_ON_UNCONFIRMED"] = "true"
		if r = e.runScript(t, e.runLocal(), env); r.code != 1 {
			t.Fatalf("fail-on-unconfirmed: exit %d\n%s", r.code, r.out)
		}
		env["KESTIRO_FAIL_ON_UNCONFIRMED"], env["KESTIRO_FAIL_ON"] = "false", "critical"
		write("db.py", "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cursor.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n    return 'ok'\n")
		if r = e.runScript(t, e.runLocal(), env); r.code != 1 || r.outputs["exit-code"] != "1" {
			t.Fatalf("an injection: exit %d\n%s", r.code, r.out)
		}
	})

	if !e.reviewCmd {
		t.Skip("this kestiro build has no `findings review-comments` yet (the command is not registered in the command tree), so the pull request review steps were not run")
	}

	t.Run("suggest keeps the review as a payload and posts nothing", func(t *testing.T) {
		gh := fakeGitHub(t)
		r := e.runScript(t, e.runLocal(), common(gh, "suggest"))
		if r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
		p := readPayloadFile(t, r.outputs["review-payload"])
		if len(p.Comments) < 1 || len(p.Comments) > 1 || !strings.HasPrefix(p.Body, review.Marker) {
			t.Fatalf("payload %+v", p)
		}
		if n := gh.Count("POST", `/reviews$`); n != 0 {
			t.Fatalf("%d reviews posted at the suggest level", n)
		}
		if !strings.Contains(r.out, "not posted, because the automation level is") {
			t.Fatalf("the step does not say why nothing was posted:\n%s", r.out)
		}
	})

	t.Run("act and tell me posts one capped review", func(t *testing.T) {
		gh := fakeGitHub(t)
		earlier := gh.AddReview(7, gh.BotLogin, review.Marker+"\nearlier run", 1)
		r := e.runScript(t, e.runLocal(), common(gh, "Act and tell me"))
		if r.code != 0 {
			t.Fatalf("exit %d\n%s", r.code, r.out)
		}
		if n := gh.Count("POST", `/pulls/7/reviews$`); n != 1 || len(gh.Created) != 1 {
			t.Fatalf("%d reviews posted, want exactly 1\n%s", n, r.out)
		}
		c := gh.Created[0]
		if len(c.Comments) < 1 || len(c.Comments) > 1 || c.CommitID == "" {
			t.Fatalf("review %+v", c)
		}
		if gh.Updated[earlier] != review.ReplacedBody {
			t.Fatal("the earlier Kestiro review was not replaced")
		}
		for _, req := range gh.Requests {
			if req.Auth != "Bearer "+actionToken {
				t.Fatalf("request without the token: %+v", req)
			}
		}
		if leaksToken(r.out) {
			t.Fatal("the token appears in the log")
		}
	})
}

func readPayloadFile(t *testing.T, path string) review.Payload {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no review payload (%q): %v", path, err)
	}
	var p review.Payload
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	return p
}

// leaksToken reports whether the token appears in a log other than in the
// ::add-mask:: command, which GitHub consumes and never shows.
func leaksToken(log string) bool {
	return strings.Contains(strings.ReplaceAll(log, "::add-mask::"+actionToken, ""), actionToken)
}

func TestMain(m *testing.M) {
	code := m.Run()
	if actionSet != nil {
		actionSet.release.Close()
		_ = os.RemoveAll(actionSet.tmp)
	}
	os.Exit(code)
}
