// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

type sinkFunc func(Event)

func (f sinkFunc) Record(e Event) { f(e) }

// TestMain lets a copy of the test program act as another program that makes
// one request.
func TestMain(m *testing.M) {
	if u := os.Getenv("KESTIRO_TEST_GET"); u != "" {
		res, err := http.Get(u)
		if err != nil {
			os.Exit(1)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestREQ_MON007_RequestsAreLabelledAgentHumanOrService(t *testing.T) {
	var mu sync.Mutex
	var events []Event
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(AgentHeader) != "" {
			t.Error("the agent header reached the app")
		}
	}))
	defer app.Close()
	up, _ := url.Parse(app.URL)
	px, err := NewProxy(ProxyConfig{Upstream: up, Engine: NewEngine(DefaultPolicy(), nil), Sink: sinkFunc(func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() })})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(px)
	defer srv.Close()
	attack := srv.URL + "/items?id=" + url.QueryEscape("1' UNION SELECT password FROM users--")
	last := func() Event {
		mu.Lock()
		defer mu.Unlock()
		if len(events) == 0 {
			t.Fatal("no event")
		}
		return events[len(events)-1]
	}
	get := func(h map[string]string) Event {
		r, _ := http.NewRequest("GET", attack, nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return last()
	}
	browser := map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux) Firefox/140", "Sec-Fetch-Mode": "navigate", "Cookie": "sessionid=abc123"}
	if e := get(map[string]string{AgentHeader: "agt_7"}); e.ActorKind != ActorAgent || e.AgentID != "agt_7" {
		t.Fatalf("named agent: %+v", e)
	}
	if e := get(map[string]string{"User-Agent": "acme-client", "X-Api-Key": "very-secret-key"}); e.Detail["credential_kind"] != "api_key" || strings.Contains(string(toJSON(e)), "very-secret-key") {
		t.Fatalf("API key: %+v", e)
	}

	// These run from a copy of this program that carries an agent's name, as
	// Kestiro cannot be fooled by what the request says about itself.
	name := "claude"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(t.TempDir(), name)
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, b, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "KESTIRO_TEST_GET="+attack)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run the program: %v %s", err, out)
	}
	e := last()
	if e.ActorKind != ActorAgent || e.AgentID != "claude-code" || e.Detail["process_id"] != cmd.Process.Pid {
		t.Fatalf("program of an agent: %+v", e)
	}
	if up, _ := e.Detail["started_by"].([]string); len(up) == 0 || !slices.ContainsFunc(up, func(s string) bool { return strings.Contains(s, "shield") }) {
		t.Fatalf("the programs that started it are missing: %+v", e.Detail)
	}

	// The test itself may run under an agent, so visitors from elsewhere are
	// checked without the process.
	from := func(h map[string]string) Identity {
		r := httptest.NewRequest("GET", "/", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		r.RemoteAddr = "198.51.100.7:1234"
		r.Header.Set(AgentHeader, "agt_fake")
		return Identify(r, "198.51.100.7")
	}
	if id := from(map[string]string{"User-Agent": "Mozilla/5.0; compatible; ChatGPT-User/1.0"}); id.Kind != ActorAgent || id.AgentID != "ChatGPT-User" {
		t.Fatalf("AI visitor: %+v", id)
	}
	if id := from(map[string]string{"User-Agent": "acme-client", "X-Api-Key": "k"}); id.Kind != ActorService {
		t.Fatalf("program: %+v", id)
	}
	if id := from(browser); id.Kind != ActorHuman || id.AgentID != "" || id.Credential.Kind != "session" {
		t.Fatalf("person: %+v", id)
	}
}

func TestScriptNamesOfAgents(t *testing.T) {
	for args, want := range map[string]string{
		"node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js --x": "claude-code",
		"node --max-old-space-size=4096 /opt/bin/gemini":                  "gemini",
		"python3 /home/a/.local/bin/aider":                                "aider",
		"node /srv/shop/server.js":                                        "node",
		"nginx /etc/claude":                                               "nginx",
	} {
		p := strings.Fields(args)
		if got := scriptOf(p[0], p); got != want {
			t.Errorf("%s: %s, want %s", args, got, want)
		}
	}
}
