// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package verifytest holds test doubles for verify and fix: a local runner
// that stands in for an isolating sandbox, a fake model server and a temp
// Git repository builder. Never use it outside tests: LocalRunner refuses
// to run unless KESTIRO_TEST_LOCAL_SANDBOX=1 is set.
package verifytest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// EnvLocalSandbox must be "1" for LocalRunner to run anything.
const EnvLocalSandbox = "KESTIRO_TEST_LOCAL_SANDBOX"

// LocalRunner claims container isolation but runs commands as local
// processes on a copy of the folder (through the basic runner). It exists
// so verify and fix can be tested end to end on machines without Docker or
// KVM.
type LocalRunner struct {
	basic *sandbox.Basic
	mu    sync.Mutex
	Runs  []sandbox.Spec
	last  string // what the last command printed
	// Env is added to every run (for example GOCACHE).
	Env map[string]string
}

// NewLocalRunner builds the runner. It also enables it for this test.
func NewLocalRunner(t testing.TB) *LocalRunner {
	t.Setenv(EnvLocalSandbox, "1")
	env := map[string]string{"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOPROXY": "off", "GONOSUMDB": "*", "GOSUMDB": "off"}
	if out, err := exec.Command("go", "env", "GOCACHE").Output(); err == nil {
		if c := strings.TrimSpace(string(out)); c != "" {
			env["GOCACHE"] = c
		}
	}
	return &LocalRunner{basic: sandbox.NewBasic(sandbox.BasicConfig{}), Env: env}
}

func (l *LocalRunner) Name() string             { return "test-local" }
func (l *LocalRunner) Isolation() sandbox.Level { return sandbox.LevelContainer }
func (l *LocalRunner) Available(ctx context.Context) error {
	if os.Getenv(EnvLocalSandbox) != "1" {
		return errors.New("test runner disabled")
	}
	return nil
}

// Run implements sandbox.Runner.
func (l *LocalRunner) Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	if err := l.Available(ctx); err != nil {
		return sandbox.Result{}, err
	}
	l.mu.Lock()
	l.Runs = append(l.Runs, spec)
	l.mu.Unlock()
	env := map[string]string{}
	for k, v := range spec.Env {
		env[k] = v
	}
	for k, v := range l.Env {
		env[k] = v
	}
	spec.Env = env
	spec.Purpose = sandbox.PurposeTrustedTest
	spec.Image = ""
	if spec.Network == sandbox.NetworkEgressAllowlist {
		spec.Network, spec.Egress = sandbox.NetworkNone, nil
	}
	res, err := l.basic.Run(ctx, spec)
	res.Runner, res.Isolation = l.Name(), l.Isolation()
	l.mu.Lock()
	l.last = string(res.Stdout) + string(res.Stderr)
	l.mu.Unlock()
	return res, err
}

// LastOutput is what the last command printed, for the message of a test that
// fails on a computer nobody can log in to.
func (l *LocalRunner) LastOutput() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// Commands returns the commands run so far.
func (l *LocalRunner) Commands() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out [][]string
	for _, s := range l.Runs {
		out = append(out, s.Cmd)
	}
	return out
}

// ModelCall is one request seen by the fake model.
type ModelCall struct {
	Model  string
	System string
	User   string
}

// Model is a fake OpenAI-compatible chat server. Reply decides each answer.
type Model struct {
	*httptest.Server
	mu    sync.Mutex
	calls []ModelCall
	Reply func(c ModelCall) string
}

// NewModel starts a fake model server.
func NewModel(t testing.TB, reply func(c ModelCall) string) *Model {
	m := &Model{Reply: reply}
	m.Server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.Close)
	return m
}

func (m *Model) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		io.WriteString(w, `{"data":[{"id":"m"}]}`)
		return
	}
	var in struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &in)
	c := ModelCall{Model: in.Model}
	for _, msg := range in.Messages {
		switch msg.Role {
		case "system":
			c.System = msg.Content
		case "user":
			// When Kestiro asks once more, the first question belongs to it.
			c.User = strings.TrimPrefix(c.User+"\n\n"+msg.Content, "\n\n")
		}
	}
	m.mu.Lock()
	m.calls = append(m.calls, c)
	m.mu.Unlock()
	text := m.Reply(c)
	out, _ := json.Marshal(map[string]any{
		"id": "c1", "model": in.Model,
		"choices": []any{map[string]any{"index": 0, "message": map[string]string{"role": "assistant", "content": text}, "finish_reason": "stop"}},
		"usage":   map[string]int{"prompt_tokens": 100, "completion_tokens": 50},
	})
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// Calls returns the requests seen so far.
func (m *Model) Calls() []ModelCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ModelCall(nil), m.calls...)
}

var nonceRe = regexp.MustCompile(`Proof marker pieces: "KESTIRO_PROOF:" and "([0-9a-f]+)"`)

// Nonce reads the proof marker's random part from a prompt.
func Nonce(prompt string) string {
	if m := nonceRe.FindStringSubmatch(prompt); m != nil {
		return m[1]
	}
	return ""
}

// JSON encodes v for a model answer.
func JSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Router builds a router with two fake providers: "fixlab" serving
// fixerModel and "checklab" serving verifierModel (both keyless).
func Router(t testing.TB, fixer *Model, fixerModel string, verifier *Model, verifierModel string) *router.Router {
	cfg := config.Defaults()
	cfg.Model.Default = "fixlab:" + fixerModel
	cfg.Model.Verifier = "checklab:" + verifierModel
	cfg.Model.MaxAttempts = 1
	cfg.Providers = map[string]config.Provider{
		"fixlab":   {Kind: config.KindCompat, BaseURL: fixer.URL + "/v1", NoKey: true, Local: true},
		"checklab": {Kind: config.KindCompat, BaseURL: verifier.URL + "/v1", NoKey: true, Local: true},
	}
	r, err := router.New(router.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Repo creates a Git repository in a temp folder with files and one commit
// on branch main, and returns its folder.
func Repo(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("config", "core.autocrlf", "false")
	git("add", "-A")
	git("commit", "-q", "-m", "initial")
	return dir
}

// Head returns HEAD of a repository.
func Head(t testing.TB, dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}
