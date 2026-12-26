// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
)

const creditsSession = "kss_test_credits_session_0123456789"

func creditsCloud(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+creditsSession {
			w.WriteHeader(401)
			io.WriteString(w, `{"code":"unauthorized","detail":"Sign in again."}`)
			return
		}
		if r.URL.Path != "/api/v1/orgs/org-1/ai/routes" {
			w.WriteHeader(404)
			return
		}
		if status != 200 {
			w.WriteHeader(status)
			io.WriteString(w, `{"code":"ai_credits_unavailable","detail":"Kestiro AI credits are not available on this server yet."}`)
			return
		}
		io.WriteString(w, `{"currency":"USD","tasks":[{"task":"review","chain":["anthropic/claude-sonnet-4.5","openai/gpt-5"],"source":"global"},
{"task":"verify","chain":["openai/gpt-5"],"source":"global"}]}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func creditsSetup(t *testing.T, srv *httptest.Server, signedIn bool) string {
	t.Helper()
	home := mdlEnv(t)
	mem := &cloudclient.MemoryStore{}
	if signedIn {
		_ = mem.Set(cloudclient.SecretSession, creditsSession)
	}
	saved := cloudSecrets
	cloudSecrets = func(context.Context, *App) (cloudclient.SecretStore, error) { return mem, nil }
	t.Cleanup(func() { cloudSecrets = saved })
	t.Setenv(cloudclient.EnvServer, srv.URL)
	t.Setenv(cloudclient.EnvToken, "")
	t.Setenv(cloudclient.EnvOrg, "")
	if err := (&cloudclient.Profile{Server: srv.URL, OrgID: "org-1", OrgName: "Acme"}).Save(home); err != nil {
		t.Fatal(err)
	}
	return home
}

// TestREQ_INT002_ConnectKestiroCloudUsesSignInAndRoutes: connecting Kestiro
// AI credits stores no new key, points the kestiro provider at the
// organization's endpoint, turns on Cloud routing and caches the routes.
func TestREQ_INT002_ConnectKestiroCloudUsesSignInAndRoutes(t *testing.T) {
	srv := creditsCloud(t, 200)
	home := creditsSetup(t, srv, true)
	out, errOut, err := mdlRun(t, "", "models", "connect", "kestiro-cloud")
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Connected Kestiro AI credits for Acme") || !strings.Contains(out, "anthropic/claude-sonnet-4.5, openai/gpt-5") ||
		!strings.Contains(out, "No fallback is set") {
		t.Fatalf("output = %s", out)
	}
	cfg := read(t, filepath.Join(home, "config.yaml"))
	for _, want := range []string{"kestiro:", "kind: openai-compatible", srv.URL + "/api/v1/orgs/org-1/ai/v1", "routing: kestiro"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config lacks %q:\n%s", want, cfg)
		}
	}
	noFileContains(t, home, creditsSession)
	if _, err := os.Stat(filepath.Join(home, "cloud-ai-routes.json")); err != nil {
		t.Fatalf("routes not cached: %v", err)
	}
	// JSON output for scripts.
	js, _, err := mdlRun(t, "", "models", "connect", "kestiro-cloud", "--keep-models", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if m := mdlJSON(t, js); m["provider"] != "kestiro" || m["key_stored"] != false {
		t.Fatalf("json = %v", m)
	}
	// Disconnecting returns routing to the user's own models.
	if _, _, err := mdlRun(t, "", "models", "disconnect", "kestiro-cloud"); err != nil {
		t.Fatal(err)
	}
	if cfg := read(t, filepath.Join(home, "config.yaml")); !strings.Contains(cfg, "routing: local") {
		t.Fatalf("config after disconnect:\n%s", cfg)
	}
}

func TestConnectKestiroCloudNeedsSignInAndAvailability(t *testing.T) {
	srv := creditsCloud(t, 200)
	creditsSetup(t, srv, false)
	_, _, err := mdlRun(t, "", "models", "connect", "kestiro-cloud")
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "kestiro cloud login") {
		t.Fatalf("not signed in: %v", err)
	}
	srv2 := creditsCloud(t, 503)
	creditsSetup(t, srv2, true)
	_, _, err = mdlRun(t, "", "models", "connect", "kestiro-cloud")
	var ee *core.ExitError
	if !errors.As(err, &ee) || ee.Code != core.ExitUsage || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("unavailable: %v", err)
	}
}
