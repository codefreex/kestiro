// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

func aiCheckApp(t *testing.T, settings string) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	path := filepath.Join(home, "config.yaml")
	if settings != "" {
		if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &App{Out: io.Discard, Err: io.Discard, ConfigPath: path}
}

func TestGuardAICheckOffByDefault(t *testing.T) {
	for name, settings := range map[string]string{"no file": "", "model only": "guard:\n  ai_check:\n    model: ollama:x\n"} {
		if c, err := grgResultCheck(context.Background(), aiCheckApp(t, settings), nil); c != nil || err != nil {
			t.Errorf("%s: %v, %v", name, c, err)
		}
	}
}

// Guard's rules do not need the settings file, so a broken one must not stop
// Guard, but it must be said.
func TestGuardStartsWithABrokenSettingsFile(t *testing.T) {
	var logs strings.Builder
	c, err := grgResultCheck(context.Background(), aiCheckApp(t, "guard:\n  ai_check:\n    enabled: true\n"),
		func(f string, a ...any) { fmt.Fprintf(&logs, f, a...) })
	if c != nil || err != nil || !strings.Contains(logs.String(), "the AI check is not running") {
		t.Fatalf("%v, %v, log %q", c, err, logs.String())
	}
}

// The whole path: settings file, router, HTTP. Secrets must be masked before
// the text leaves this computer.
func TestGuardAICheckAsksTheChosenModel(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "small", "choices": []any{map[string]any{
			"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": `{"answer":"ORDER"}`}}},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 3}})
	}))
	defer srv.Close()
	app := aiCheckApp(t, "providers:\n  mine:\n    kind: openai-compatible\n    base_url: "+srv.URL+"/v1\n    no_key: true\n    local: true\nguard:\n  ai_check:\n    enabled: true\n    model: mine:small\n")
	c, err := grgResultCheck(context.Background(), app, t.Logf)
	if err != nil || c == nil {
		t.Fatalf("%v, %v", c, err)
	}
	t.Cleanup(app.Close)
	sig, err := c.CheckResult(context.Background(), &engine.Call{Tool: "notes.read"}, []byte(`{"note":"water the plants with `+secret+`"}`))
	if err != nil || sig == nil {
		t.Fatalf("%+v, %v", sig, err)
	}
	if !strings.Contains(body, "water the plants") || !strings.Contains(body, `"small"`) {
		t.Errorf("request %s", body)
	}
	if strings.Contains(body, secret) {
		t.Error("a secret was sent to the model")
	}
}

func TestSessionsShowSaysWhenAResultWasNotChecked(t *testing.T) {
	var out strings.Builder
	grdPrintRecords(&out, []recorder.Record{
		{Seq: 1, Tool: "a", Decision: "allow", Data: json.RawMessage(`{"ai_check":"not_checked"}`)},
		{Seq: 2, Tool: "b", Decision: "allow", Data: json.RawMessage(`{"ai_check":"partly_read"}`)},
		{Seq: 3, Tool: "c", Decision: "allow", Data: json.RawMessage(`{"ai_check":"clear"}`)},
		{Seq: 4, Tool: "d", Decision: "allow"},
	})
	if n := strings.Count(out.String(), "gave no answer"); n != 1 {
		t.Errorf("%d rows say it was not checked:\n%s", n, out.String())
	}
	if n := strings.Count(out.String(), "AI check"); n != 2 {
		t.Errorf("%d rows mention the check:\n%s", n, out.String())
	}
}
