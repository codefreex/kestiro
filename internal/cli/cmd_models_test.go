// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/core"
)

// mdlEnv isolates a test: its own Kestiro home, an in-memory keychain and no
// provider keys from the developer's environment.
func mdlEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	for _, v := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY", "KESTIRO_KEY_PASSPHRASE"} {
		t.Setenv(v, "")
	}
	keyring.MockInit()
	return home
}

// mdlRun runs one kestiro command line and returns stdout, stderr and the error.
func mdlRun(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs(args)
	root.SetIn(strings.NewReader(stdin))
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	app.Close()
	return out.String(), errb.String(), err
}

func mdlJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, s)
	}
	return m
}

func noFileContains(t *testing.T, dir, needle string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte(needle)) {
			t.Errorf("key found in plain text in %s", p)
		}
		return nil
	})
}

// TestREQ_INT002_ModelsConnectKeepsKeyOutOfFiles connects a provider, checks
// the key is in the keychain and in no file, then removes it.
func TestREQ_INT002_ModelsConnectKeepsKeyOutOfFiles(t *testing.T) {
	home := mdlEnv(t)
	const key = "sk-ant-api03-CLITESTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	out, _, err := mdlRun(t, key+"\n", "models", "connect", "anthropic", "--json")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	m := mdlJSON(t, out)
	if m["key_stored"] != true || m["stored_in"] != "system keychain" {
		t.Fatalf("connect output = %v", m)
	}
	if v, err := keyring.Get("kestiro", "model/anthropic"); err != nil || v != key {
		t.Fatalf("keychain holds %q, %v", v, err)
	}
	// Run a few more commands that write files, then look for the key.
	mdlRun(t, "", "models", "set", "default", "anthropic:claude-test")
	mdlRun(t, "", "config", "set", "budget.per_day_usd", "10")
	noFileContains(t, home, key)
	noFileContains(t, home, "CLITEST")

	out, _, err = mdlRun(t, "", "models", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, key) {
		t.Fatal("models list printed the key")
	}
	var list modelsListOutput
	json.Unmarshal([]byte(out), &list)
	found := false
	for _, p := range list.Providers {
		if p.Name == "anthropic" {
			found = p.Connected && strings.Contains(p.Key, "system keychain") && strings.Join(p.UsedFor, ",") == "default"
		}
	}
	if !found || list.Default != "anthropic:claude-test" {
		t.Fatalf("list = %+v", list)
	}

	if _, _, err := mdlRun(t, "", "models", "disconnect", "anthropic"); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get("kestiro", "model/anthropic"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("key still stored: %v", err)
	}
}

func TestREQ_INT002_HeadlessConnectRefusesWithoutPassphrase(t *testing.T) {
	home := mdlEnv(t)
	keyring.MockInitWithError(errors.New("no secret service"))
	_, _, err := mdlRun(t, "sk-proj-abcdefghijklmnopqrstuvwxyz012345\n", "models", "connect", "openai")
	if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "KESTIRO_KEY_PASSPHRASE") {
		t.Fatalf("err = %v (code %d)", err, core.CodeOf(err))
	}
	noFileContains(t, home, "abcdefghijklmnopqrstuvwxyz")

	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	out, _, err := mdlRun(t, "sk-proj-abcdefghijklmnopqrstuvwxyz012345\n", "models", "connect", "openai", "--json")
	if err != nil || mdlJSON(t, out)["stored_in"] != "encrypted key file" {
		t.Fatalf("out=%s err=%v", out, err)
	}
	noFileContains(t, home, "abcdefghijklmnopqrstuvwxyz")
}

func TestModelsSetAndConfigGetSet(t *testing.T) {
	mdlEnv(t)
	steps := [][]string{
		{"models", "set", "default", "anthropic:claude-sonnet-5-5"},
		{"models", "set", "verifier", "openai:gpt-6-luna"},
		{"models", "set", "fix", "mistral:mistral-large"},
		{"models", "set", "fallbacks", "google:gemini-pro, ollama:qwen3-coder:30b"},
		{"config", "set", "budget.per_day_usd", "12.5"},
		{"config", "set", `prices."anthropic:claude-sonnet-5-5".input_per_mtok`, "3"},
	}
	for _, s := range steps {
		if _, _, err := mdlRun(t, "", s...); err != nil {
			t.Fatalf("%v: %v", s, err)
		}
	}
	cases := map[string]string{
		"model.default":      "anthropic:claude-sonnet-5-5",
		"model.verifier":     "openai:gpt-6-luna",
		"model.tasks.fix":    "mistral:mistral-large",
		"budget.per_day_usd": "12.5",
		`prices."anthropic:claude-sonnet-5-5".input_per_mtok`: "3",
	}
	for k, want := range cases {
		out, _, err := mdlRun(t, "", "config", "get", k)
		if err != nil || strings.TrimSpace(out) != want {
			t.Errorf("config get %s = %q, %v; want %q", k, out, err, want)
		}
	}
	out, _, _ := mdlRun(t, "", "config", "get", "model.fallbacks", "--json")
	if !strings.Contains(out, "ollama:qwen3-coder:30b") || !strings.Contains(out, "google:gemini-pro") {
		t.Errorf("fallbacks = %s", out)
	}

	// Usage errors.
	bad := [][]string{
		{"models", "set", "reviw", "anthropic:x"},
		{"models", "set", "default", "claude"},
		{"models", "set", "default", "acme:x"},
		{"config", "set", "budget.alert_at", "2"},
		{"config", "get", "model.nothing"},
	}
	for _, b := range bad {
		if _, _, err := mdlRun(t, "", b...); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("%v: err = %v (code %d), want usage error", b, err, core.CodeOf(err))
		}
	}
	// Keys are refused as settings (safety refusal).
	_, _, err := mdlRun(t, "", "config", "set", "providers.openai.api_key", "sk-proj-abcdefghijklmnopqrstuvwxyz012345")
	if core.CodeOf(err) != core.ExitRefused {
		t.Errorf("secret in config: err = %v (code %d)", err, core.CodeOf(err))
	}
}

// fakeCompat is a minimal OpenAI-compatible server (like Ollama or vLLM).
func fakeCompat(t *testing.T, calls *int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			io.WriteString(w, `{"data":[{"id":"tiny"}]}`)
			return
		}
		atomic.AddInt32(calls, 1)
		io.WriteString(w, `{"model":"tiny","choices":[{"message":{"content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":1}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestREQ_INT001_ModelsTestAgainstLocalServer(t *testing.T) {
	mdlEnv(t)
	var calls int32
	srv := fakeCompat(t, &calls)
	if _, _, err := mdlRun(t, "", "models", "connect", "localbox", "--base-url", srv.URL+"/v1", "--no-key"); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, _, err := mdlRun(t, "", "models", "set", "default", "localbox:tiny"); err != nil {
		t.Fatal(err)
	}
	// Reachability check spends nothing.
	out, _, err := mdlRun(t, "", "models", "test")
	if err != nil || !strings.Contains(out, "[ok  ] localbox") {
		t.Fatalf("models test: %s %v", out, err)
	}
	if calls != 0 {
		t.Fatalf("reachability check sent %d prompts", calls)
	}
	// --plan sends nothing.
	out, _, err = mdlRun(t, "", "models", "test", "localbox:tiny", "--plan")
	if err != nil || !strings.Contains(out, "Nothing was sent") || calls != 0 {
		t.Fatalf("plan: %s %v calls=%d", out, err, calls)
	}
	// A real prompt goes through the router and is recorded.
	out, _, err = mdlRun(t, "", "models", "test", "localbox:tiny", "--json")
	if err != nil || calls != 1 {
		t.Fatalf("send: %s %v calls=%d", out, err, calls)
	}
	res := mdlJSON(t, out)["results"].([]any)[0].(map[string]any)
	if res["ok"] != true || res["input_tokens"].(float64) != 12 {
		t.Errorf("result = %v", res)
	}
	// Offline mode allows the local server.
	if _, _, err := mdlRun(t, "", "--offline", "models", "test", "localbox:tiny"); err != nil {
		t.Errorf("offline local: %v", err)
	}
}

func TestModelsTestReportsUnreachable(t *testing.T) {
	mdlEnv(t)
	mdlRun(t, "", "models", "connect", "deadbox", "--base-url", "http://127.0.0.1:1/v1", "--no-key")
	mdlRun(t, "", "models", "set", "default", "deadbox:m")
	_, _, err := mdlRun(t, "", "models", "test")
	if core.CodeOf(err) != core.ExitInternal {
		t.Fatalf("err = %v (code %d)", err, core.CodeOf(err))
	}
}

func TestModelsConnectNeedsBaseURLForCustomNames(t *testing.T) {
	mdlEnv(t)
	_, _, err := mdlRun(t, "", "models", "connect", "mybox")
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "--base-url") {
		t.Fatalf("err = %v", err)
	}
	_, _, err = mdlRun(t, "", "models", "connect", "anthropic")
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "no key was entered") {
		t.Fatalf("empty key: err = %v", err)
	}
}

// TestModelsConnectGeminiAliasSharesKey: connecting "gemini" stores the key
// where "google" looks for it, so either name works in models list.
func TestModelsConnectGeminiAliasSharesKey(t *testing.T) {
	mdlEnv(t)
	const key = "AIzaTESTONLYxxxxxxxxxxxxxxxxxxxxxxxxxxx1"
	if _, _, err := mdlRun(t, key+"\n", "models", "connect", "gemini"); err != nil {
		t.Fatalf("connect gemini: %v", err)
	}
	out, _, err := mdlRun(t, "", "models", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res modelsListOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	for _, p := range res.Providers {
		if p.Name == "google" && !p.Connected {
			t.Errorf("google row = %+v; the key connected as gemini is not found", p)
		}
	}
	if _, _, err := mdlRun(t, "", "models", "disconnect", "google"); err != nil {
		t.Fatal(err)
	}
	out, _, _ = mdlRun(t, "", "models", "list", "--json")
	json.Unmarshal([]byte(out), &res)
	for _, p := range res.Providers {
		if p.Name == "google" && p.Connected {
			t.Errorf("google still connected after disconnect: %+v", p)
		}
	}
}

func TestModelsConnectRejectsBadNames(t *testing.T) {
	mdlEnv(t)
	for _, name := range []string{"foo.bar", `a"b`, "_x", "a/b"} {
		_, _, err := mdlRun(t, "", "models", "connect", name, "--base-url", "http://127.0.0.1:9/v1", "--no-key")
		if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "may use only") {
			t.Errorf("connect %q: err = %v", name, err)
		}
	}
}

// TestModelsConnectWarnsAboutPlainHTTP: a key stored for a plain http address
// that is not on this machine is never sent; connect says so at once and
// names the setting that allows it, and that setting is accepted.
func TestModelsConnectWarnsAboutPlainHTTP(t *testing.T) {
	home := mdlEnv(t)
	const key = "sk-proj-PLAINHTTPTESTxxxxxxxxxxxxxxxxxxxxxxxx"
	out, _, err := mdlRun(t, key+"\n", "models", "connect", "gpubox", "--base-url", "http://models.example.test/v1", "--kind", "openai")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !strings.Contains(out, "plain http") || !strings.Contains(out, "providers.gpubox.allow_http true") {
		t.Errorf("no plain-http warning:\n%s", out)
	}
	noFileContains(t, home, key)
	if _, _, err := mdlRun(t, "", "config", "set", "providers.gpubox.allow_http", "true"); err != nil {
		t.Fatalf("allow_http should be accepted: %v", err)
	}
	out, _, err = mdlRun(t, "", "--json", "models", "connect", "ollama")
	if err != nil {
		t.Fatal(err)
	}
	if _, warned := mdlJSON(t, out)["warning"]; warned {
		t.Errorf("a local keyless server must not warn: %s", out)
	}
}
