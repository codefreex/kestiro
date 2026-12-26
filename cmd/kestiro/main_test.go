// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestMain lets a test start this test binary as the real program, so that
// everything main does around a command is tested too.
func TestMain(m *testing.M) {
	if os.Getenv("KESTIRO_TEST_RUN_PROGRAM") == "1" {
		main() // exits
	}
	os.Exit(m.Run())
}

// TestREQ_CLI004_TheProgramSendsOnlyAfterOptingIn watches the network of the
// real program: every request goes to the test server, either directly or
// because the server is set as the proxy.
func TestREQ_CLI004_TheProgramSendsOnlyAfterOptingIn(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Method+" "+r.RequestURI+" "+string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), bodies...)
	}

	user, project := t.TempDir(), t.TempDir()
	home := filepath.Join(user, ".kestiro")
	run := func(args ...string) string {
		t.Helper()
		c := exec.Command(os.Args[0], args...)
		c.Dir = project
		for _, kv := range os.Environ() {
			if k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0]); !strings.HasPrefix(k, "KESTIRO_") && k != "DO_NOT_TRACK" && k != "NO_PROXY" {
				c.Env = append(c.Env, kv)
			}
		}
		c.Env = append(c.Env, "KESTIRO_TEST_RUN_PROGRAM=1", "KESTIRO_HOME="+home, "HOME="+user, "USERPROFILE="+user,
			"HTTP_PROXY="+srv.URL, "HTTPS_PROXY="+srv.URL, "KESTIRO_USAGE_DATA_URL="+srv.URL+"/usage")
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("kestiro %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	// makeDue moves the last try into the past, so the next command sends.
	makeDue := func() {
		t.Helper()
		p := filepath.Join(home, "usage-data.json")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var s map[string]any
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		s["last_try"] = "2026-01-01T00:00:00Z"
		if b, err = json.Marshal(s); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run("version")
	run("skills", "list")
	if got := seen(); len(got) != 0 {
		t.Fatalf("a fresh install made requests: %q", got)
	}

	run("config", "set", "telemetry", "on")
	run("skills", "list")
	makeDue()
	run("version")
	got := seen()
	if len(got) != 1 || !strings.HasPrefix(got[0], "POST /usage {") {
		t.Fatalf("after opting in, one report must be sent, got %q", got)
	}
	for _, want := range []string{`"command":"skills list"`, `"command":"version"`} {
		if !strings.Contains(got[0], want) {
			t.Errorf("the report has no %s: %s", want, got[0])
		}
	}
	if out := run("usage-data", "show", "--json"); !strings.Contains(out, `"last_sent"`) {
		t.Errorf("the program does not say when it last sent: %s", out)
	}

	makeDue()
	run("--offline", "skills", "list")
	run("usage-data", "off")
	run("skills", "list")
	if n := len(seen()); n != 1 {
		t.Fatalf("offline mode or turning it off still sent something: %q", seen())
	}
}
