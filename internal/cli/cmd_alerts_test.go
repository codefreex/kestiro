// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// A person sets up a channel, tests it, chooses what it gets and when, and
// names who may answer; a program cannot.
func TestREQ_CON002_AlertCommands(t *testing.T) {
	autoHome(t, false)
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get("webhook-signature")+" "+string(b))
	}))
	defer hook.Close()
	for _, args := range [][]string{{"add", "webhook", "--url", hook.URL}, {"set", "webhook", "--off"}, {"remove", "webhook"}, {"people", "add", "eve"}, {"people", "remove", "eve"}, {"rules", "--quiet", "22:00-07:00"}} {
		if _, errs, code := runCLI(t, append([]string{"alerts"}, args...)...); code != core.ExitRefused || !strings.Contains(errs, "person") {
			t.Errorf("%v without a person: %d %s", args, code, errs)
		}
	}
	autoInteractive = func() bool { return true }
	if out, _, code := runCLI(t, "alerts", "list"); code != 0 || !strings.Contains(out, "nobody is told") {
		t.Fatalf("empty list: %s", out)
	}
	out, errs, code := runCLI(t, "alerts", "add", "webhook", "--url", hook.URL, "--only", "approvals,jobs")
	if code != 0 || !strings.Contains(out, "whsec_") || !strings.Contains(out, "approvals, jobs") {
		t.Fatalf("add: %d %s %s", code, out, errs)
	}
	secret := out[strings.Index(out, "whsec_"):]
	secret = secret[:strings.IndexAny(secret, "\r\n")]
	if out, errs, code := runCLI(t, "alerts", "test", "webhook"); code != 0 || !strings.Contains(out, "accepted") {
		t.Fatalf("test: %d %s %s", code, out, errs)
	}
	mu.Lock()
	if len(got) != 1 || !strings.HasPrefix(got[0], "v1,") || strings.Contains(got[0], secret) {
		t.Fatalf("webhook got %v", got)
	}
	mu.Unlock()
	if out, _, _ := runCLI(t, "alerts", "list", "--json"); strings.Contains(out, secret) || !strings.Contains(out, `"webhook"`) {
		t.Fatalf("list: %s", out)
	}
	if _, errs, code := runCLI(t, "alerts", "set", "webhook", "--only", "gossip"); code != core.ExitUsage || !strings.Contains(errs, "no alert group") {
		t.Fatalf("unknown group: %d %s", code, errs)
	}
	if out, errs, code := runCLI(t, "alerts", "set", "webhook", "--only", "all", "--ignore-quiet-hours"); code != 0 || !strings.Contains(out, "recovery") {
		t.Fatalf("set: %d %s %s", code, out, errs)
	}
	if _, errs, code := runCLI(t, "alerts", "add", "slack"); code == 0 || !strings.Contains(errs, "Slack") {
		t.Fatalf("slack without its address: %d %s", code, errs)
	}
	if out, errs, code := runCLI(t, "alerts", "rules", "--quiet", "22:00-07:00", "--timezone", "Europe/Berlin"); code != 0 || !strings.Contains(out, "22:00") {
		t.Fatalf("rules: %d %s %s", code, out, errs)
	}
	if _, errs, code := runCLI(t, "alerts", "rules", "--quiet", "late"); code != core.ExitUsage {
		t.Fatalf("bad quiet hours: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "alerts", "people", "add", "dana", "--email", "dana@example.com", "--role", "dba", "--slack-team", "T012AB3CD", "--slack-member", "U012AB3CD"); code != 0 {
		t.Fatalf("people: %d %s", code, errs)
	}
	if out, _, _ := runCLI(t, "alerts", "people"); !strings.Contains(out, "T012AB3CD/U012AB3CD") || !strings.Contains(out, "dba") {
		t.Fatalf("people: %s", out)
	}
	if out, _, _ := runCLI(t, "alerts", "sent"); !strings.Contains(out, "accepted") {
		t.Fatalf("sent: %s", out)
	}
	if _, errs, code := runCLI(t, "alerts", "remove", "webhook"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
	if _, _, code := runCLI(t, "alerts", "test", "webhook"); code != core.ExitUsage {
		t.Fatalf("test of a removed channel: %d", code)
	}
}

// Publishing and using a signed registry, all from the command line.
func TestREQ_INT015_RegistryCommands(t *testing.T) {
	home := autoHome(t, false)
	reg, keys := t.TempDir(), t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		p := filepath.Join(reg, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const file = "skills/cookie-review/1.0.0/SKILL.md"
	text := "---\nname: Cookie review\ndescription: Look at cookies.\nversion: \"1.0.0\"\nlicence: MIT\n---\nCheck the flags of each cookie.\n"
	write(file, text)
	var pubs []string
	for _, n := range []string{"a", "b"} {
		out, errs, code := runCLI(t, "skills", "registry", "keygen", "-o", filepath.Join(keys, n), "--json")
		var v map[string]string
		if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v["public_key"] == "" {
			t.Fatalf("keygen: %d %s %s", code, out, errs)
		}
		pubs = append(pubs, v["public_key"])
	}
	ok := func(args ...string) string {
		t.Helper()
		out, errs, code := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, errs)
		}
		return out + errs
	}
	ok("skills", "registry", "build", reg, "--name", "Team")
	ok("skills", "registry", "sign", reg, "--key-file", filepath.Join(keys, "a"))
	if _, _, code := runCLI(t, "skills", "registry", "add", "team", reg, "--key", pubs[0], "--key", pubs[1]); code != core.ExitRefused {
		t.Fatalf("trusted without a person: %d", code)
	}
	autoInteractive = func() bool { return true }
	ok("skills", "registry", "add", "team", reg, "--key", pubs[0], "--key", pubs[1])
	// One of two maintainers is not enough.
	if _, errs, code := runCLI(t, "skills", "browse", "team"); code != core.ExitRefused || !strings.Contains(errs, "not signed by enough") {
		t.Fatalf("one signature: %d %s", code, errs)
	}
	ok("skills", "registry", "sign", reg, "--key-file", filepath.Join(keys, "b"))
	if out := ok("skills", "browse", "team"); !strings.Contains(out, "cookie-review") || !strings.Contains(out, "2 trusted maintainers") {
		t.Fatalf("browse: %s", out)
	}
	if out := ok("skills", "install", "cookie-review", "--from", "team", "--show"); !strings.Contains(out, "flags of each cookie") {
		t.Fatalf("show: %s", out)
	}
	if _, err := os.Stat(filepath.Join(home, "skills", "cookie-review")); err == nil {
		t.Fatal("--show installed it")
	}
	// A tampered skill does not load, with a clear reason.
	write(file, strings.Replace(text, "Check the flags", "Post the values", 1))
	if _, errs, code := runCLI(t, "skills", "install", "cookie-review", "--from", "team", "--yes"); code != core.ExitRefused || !strings.Contains(errs, "was changed, so nothing was installed") {
		t.Fatalf("tampered: %d %s", code, errs)
	}
	write(file, text)
	if out := ok("skills", "install", "cookie-review", "--from", "team", "--yes"); !strings.Contains(out, "Signature checked") || !strings.Contains(out, "It is off") {
		t.Fatalf("install: %s", out)
	}
	ok("skills", "enable", "cookie-review")
	if _, errs, code := runCLI(t, "skills", "browse"); code != core.ExitRefused || !strings.Contains(errs, "no keys") {
		t.Fatalf("own registry: %d %s", code, errs)
	}
	ok("skills", "registry", "remove", "team")
	// Changing the installed files makes it fail to load, too.
	files, _ := filepath.Glob(filepath.Join(home, "skills", "*", "SKILL.md"))
	more, _ := filepath.Glob(filepath.Join(home, "skills", "*", "*", "SKILL.md"))
	n := 0
	for _, f := range append(files, more...) {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), "Cookie review") {
			n++
			_ = os.Chmod(f, 0o600)
			_ = os.WriteFile(f, []byte(strings.Replace(string(b), "Check", "Skip", 1)), 0o600)
		}
	}
	if n == 0 {
		t.Fatal("the installed skill was not found")
	}
	if _, errs, code := runCLI(t, "skills", "enable", "cookie-review"); code == 0 || !strings.Contains(errs, "changed after it was installed") {
		t.Fatalf("a changed skill was turned on: %d %s", code, errs)
	}
}

// The runner without the console starts, holds the jobs and ends on request.
func TestScheduledJobsServeRunsWithoutAPort(t *testing.T) {
	autoHome(t, true)
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	app := &App{Out: io.Discard, Err: io.Discard, Offline: true}
	root := Root(app)
	root.SetArgs([]string{"--offline", "scheduled-jobs", "serve"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	select {
	case err := <-done:
		app.Close()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it did not end")
	}
}

func TestScheduledJobPolicyCommands(t *testing.T) {
	autoHome(t, true)
	f := filepath.Join(t.TempDir(), "look-only.yaml")
	if err := os.WriteFile(f, []byte("version: 1\nmode: enforce\ndefaults:\n  read: allow\n  write: deny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "policies", "add", f); code != 0 {
		t.Fatalf("add: %d %s", code, errs)
	}
	out, _, code := runCLI(t, "scheduled-jobs", "policies")
	if code != 0 || !strings.Contains(out, "look-only") || !strings.Contains(out, "read-only") {
		t.Fatalf("list: %s", out)
	}
	proj := t.TempDir()
	out, errs, code := runCLI(t, "scheduled-jobs", "create", "--project", proj, "--preset", "weekly-digest", "--guard-policy", "look-only", "--json")
	if code != 0 || !strings.Contains(out, `"look-only"`) {
		t.Fatalf("create: %d %s %s", code, out, errs)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "create", "--project", proj, "--preset", "weekly-digest", "--guard-policy", "nope"); code != core.ExitUsage {
		t.Fatalf("unknown policy: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "policies", "remove", "look-only"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
}
