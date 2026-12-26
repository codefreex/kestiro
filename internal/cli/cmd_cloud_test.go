// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// fakeCloud is a minimal Kestiro Cloud for command tests.
type fakeCloud struct {
	mu        sync.Mutex
	srv       *httptest.Server
	switched  string
	loggedOut bool
	enrolled  map[string]any
	revoked   bool
	uploads   []cloudclient.UploadRequest
}

func newFakeCloud(t *testing.T) *fakeCloud {
	f := &fakeCloud{}
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	person := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer kss_test_session" {
				js(w, 401, map[string]any{"status": 401, "code": "invalid_token", "detail": "This token is not valid."})
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("POST /api/v1/auth/device/code", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"device_code": "d1", "user_code": "WXYZ-1234", "verification_uri": "https://app.example/device",
			"verification_uri_complete": "https://app.example/device?user_code=WXYZ-1234", "expires_in": 900, "interval": 5})
	})
	polls := 0
	mux.HandleFunc("POST /api/v1/auth/device/token", func(w http.ResponseWriter, r *http.Request) {
		polls++
		if polls == 1 {
			js(w, 400, map[string]string{"error": "authorization_pending", "error_description": "waiting"})
			return
		}
		js(w, 200, map[string]any{"access_token": "kss_test_session", "token_type": "Bearer", "expires_in": 7776000,
			"user": map[string]string{"id": "u1", "email": "dev@example.com"}})
	})
	mux.HandleFunc("GET /api/v1/orgs", person(func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"organizations": []map[string]any{
			{"org_id": "o-acme", "name": "Acme", "slug": "acme", "role": "owner", "role_label": "Owner", "current": false},
			{"org_id": "o-beta", "name": "Beta", "slug": "beta", "role": "developer", "role_label": "Developer", "current": false},
		}})
	}))
	mux.HandleFunc("POST /api/v1/orgs/{id}/switch", person(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.switched = r.PathValue("id")
		f.mu.Unlock()
		js(w, 200, map[string]string{"current_org_id": r.PathValue("id")})
	}))
	mux.HandleFunc("GET /api/v1/auth/session", person(func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"user": map[string]string{"id": "u1", "email": "dev@example.com"}, "kind": "cli", "current_org_id": f.switched})
	}))
	mux.HandleFunc("POST /api/v1/auth/logout", person(func(w http.ResponseWriter, r *http.Request) {
		f.loggedOut = true
		w.WriteHeader(204)
	}))
	mux.HandleFunc("POST /api/v1/orgs/{id}/components/enrollment-tokens", person(func(w http.ResponseWriter, r *http.Request) {
		js(w, 201, map[string]any{"id": "t1", "token": "ket_test_once", "kind": "guard", "expires_at": time.Now().Add(15 * time.Minute)})
	}))
	mux.HandleFunc("POST /api/v1/agent-control/enroll", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.Header.Get("Authorization") != "" || in["token"] != "ket_test_once" {
			js(w, 401, map[string]any{"status": 401, "code": "enrollment_token_used", "detail": "This enrollment token was already used."})
			return
		}
		f.enrolled = in
		js(w, 201, map[string]any{"credential": "kcc_test_machine", "org_id": "o-acme", "org_name": "Acme",
			"component":          map[string]any{"id": "m1", "name": in["name"], "status": "active"},
			"policy_signing_key": map[string]string{"algorithm": "ed25519", "key_id": "abcdef0123456789", "public_key": "AAAA"}})
	})
	mux.HandleFunc("POST /api/v1/agent-control/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if f.revoked {
			js(w, 401, map[string]any{"status": 401, "code": "component_revoked", "detail": "This machine was disconnected."})
			return
		}
		if r.Header.Get(cloudclient.HeaderComponentToken) != "kcc_test_machine" || r.Header.Get("Authorization") != "" {
			js(w, 401, map[string]any{"status": 401, "code": "invalid_component_credential"})
			return
		}
		js(w, 200, map[string]any{"component_id": "m1", "kill": []map[string]any{{"scope": "global", "target": "*", "active": true, "label": "All agents", "reason": "incident", "changed_at": time.Now()}},
			"policies": []map[string]any{{"id": "p1", "scope": "global", "version": 3}}})
	})
	mux.HandleFunc("POST /api/v1/orgs/{id}/findings/upload", person(func(w http.ResponseWriter, r *http.Request) {
		var in cloudclient.UploadRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.uploads = append(f.uploads, in)
		f.mu.Unlock()
		js(w, 200, cloudclient.UploadResult{ProjectID: "p1", Total: len(in.Findings), Created: len(in.Findings), URL: "https://app.example/findings"})
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func cloudTestSetup(t *testing.T) (*fakeCloud, *cloudclient.MemoryStore) {
	t.Helper()
	f := newFakeCloud(t)
	mem := &cloudclient.MemoryStore{}
	savedSecrets, savedSleep, savedHost, savedOpen := cloudSecrets, cloudSleep, cloudHostname, cloudOpenBrowser
	cloudSecrets = func(context.Context, *App) (cloudclient.SecretStore, error) { return mem, nil }
	cloudSleep = func(context.Context, time.Duration) error { return nil }
	cloudHostname = func() (string, error) { return "dev-laptop", nil }
	cloudOpenBrowser = func(string) error { return nil }
	t.Cleanup(func() {
		cloudSecrets, cloudSleep, cloudHostname, cloudOpenBrowser = savedSecrets, savedSleep, savedHost, savedOpen
	})
	t.Setenv("KESTIRO_HOME", t.TempDir())
	t.Setenv(cloudclient.EnvServer, f.srv.URL)
	t.Setenv(cloudclient.EnvToken, "")
	t.Setenv(cloudclient.EnvOrg, "")
	return f, mem
}

// TestREQ_ACC009_CloudLoginWhoamiOrgLinkLogout drives the cloud commands
// against a fake server: device sign-in, choosing an organization, linking
// the machine, status with an active stop, scan upload and sign-out.
func TestREQ_ACC009_CloudLoginWhoamiOrgLinkLogout(t *testing.T) {
	f, mem := cloudTestSetup(t)

	out, errs, code := runCLI(t, "cloud", "whoami")
	if code != core.ExitUsage || !strings.Contains(errs, "kestiro cloud login") {
		t.Fatalf("whoami before login: %d %s %s", code, out, errs)
	}
	out, errs, code = runCLI(t, "cloud", "login", "--org", "acme")
	if code != 0 || !strings.Contains(errs, "WXYZ-1234") || !strings.Contains(out, "Signed in as dev@example.com") || !strings.Contains(out, "Acme (Owner)") {
		t.Fatalf("login: %d\n%s\n%s", code, out, errs)
	}
	if tok, _ := mem.Get(cloudclient.SecretSession); tok != "kss_test_session" || f.switched != "o-acme" {
		t.Fatalf("session %q switched %q", tok, f.switched)
	}
	out, _, code = runCLI(t, "cloud", "whoami")
	if code != 0 || !strings.Contains(out, "dev@example.com") || !strings.Contains(out, "Acme (Owner)") {
		t.Fatalf("whoami: %d %s", code, out)
	}
	out, _, code = runCLI(t, "--json", "cloud", "org", "list")
	if code != 0 || !strings.Contains(out, `"slug": "beta"`) {
		t.Fatalf("org list: %s", out)
	}
	out, _, code = runCLI(t, "cloud", "org", "use", "Beta")
	if code != 0 || !strings.Contains(out, "Now using Beta") || f.switched != "o-beta" {
		t.Fatalf("org use: %s (switched %s)", out, f.switched)
	}
	_, errs, code = runCLI(t, "cloud", "org", "use", "nope")
	if code != core.ExitUsage || !strings.Contains(errs, "acme, beta") {
		t.Fatalf("unknown org: %d %s", code, errs)
	}
	runCLI(t, "cloud", "org", "use", "acme")

	out, _, code = runCLI(t, "cloud", "link", "--team", "payments")
	if code != 0 || !strings.Contains(out, "Linked this machine as dev-laptop to Acme") {
		t.Fatalf("link: %d %s", code, out)
	}
	if cred, _ := mem.Get(cloudclient.SecretMachine); cred != "kcc_test_machine" || f.enrolled["team"] != "payments" || f.enrolled["version"] != core.Version {
		t.Fatalf("link stored %q sent %v", cred, f.enrolled)
	}
	_, errs, code = runCLI(t, "cloud", "link")
	if code != core.ExitUsage || !strings.Contains(errs, "already linked") {
		t.Fatalf("second link: %d %s", code, errs)
	}
	out, _, code = runCLI(t, "cloud", "status")
	if code != 0 || !strings.Contains(out, "connected to Acme") || !strings.Contains(out, "STOPPED All agents") {
		t.Fatalf("status: %d %s", code, out)
	}

	// kestiro scan --upload support.
	app := &App{Out: &strings.Builder{}, Err: &strings.Builder{}}
	res, err := cloudUploadScan(context.Background(), app, &scanOutcome{
		Project:  &findings.Project{Name: "api", RepoURL: "https://github.com/acme/api"},
		Scan:     &findings.Scan{ID: "scn_1", Kinds: []string{"secrets"}},
		Findings: []findings.Finding{{Finding: core.Finding{ID: "KST-1", Fingerprint: "fp1", Title: "Key", Severity: core.SevHigh, Label: core.LabelLikely}}},
	}, true)
	if err != nil || res.Created != 1 || len(f.uploads) != 1 || !f.uploads[0].Scan.Complete || f.uploads[0].Findings[0].LocalID != "KST-1" {
		t.Fatalf("upload %+v %v %+v", res, err, f.uploads)
	}
	var sb strings.Builder
	printCloudUpload(&sb, res)
	if !strings.Contains(sb.String(), "1 new") {
		t.Fatal(sb.String())
	}

	f.revoked = true
	out, _, code = runCLI(t, "cloud", "status")
	if code != core.ExitPartial || !strings.Contains(out, "disconnected") {
		t.Fatalf("status after revoke: %d %s", code, out)
	}

	out, _, code = runCLI(t, "cloud", "logout")
	if code != 0 || !f.loggedOut || !strings.Contains(out, "Signed out") {
		t.Fatalf("logout: %d %s", code, out)
	}
	if _, err := mem.Get(cloudclient.SecretSession); err == nil {
		t.Fatal("session still stored")
	}
	if cred, _ := mem.Get(cloudclient.SecretMachine); cred == "" {
		t.Fatal("logout must keep the machine link")
	}
}

func TestCloudLinkWithEnrollmentTokenNeedsNoSignIn(t *testing.T) {
	f, mem := cloudTestSetup(t)
	out, _, code := runCLI(t, "cloud", "link", "--token", "ket_test_once", "--name", "ci-runner")
	if code != 0 || !strings.Contains(out, "Linked this machine as ci-runner") || f.enrolled["name"] != "ci-runner" {
		t.Fatalf("link: %d %s %v", code, out, f.enrolled)
	}
	if cred, _ := mem.Get(cloudclient.SecretMachine); cred == "" {
		t.Fatal("credential not stored")
	}
	_, errs, code := runCLI(t, "cloud", "link", "--force", "--token", "ket_test_used")
	if code != core.ExitUsage || !strings.Contains(errs, "already used") {
		t.Fatalf("reused token: %d %s", code, errs)
	}
	// --offline means no network at all: every command that would call
	// Kestiro Cloud refuses (whoami used to call the server anyway).
	for _, args := range [][]string{{"cloud", "login"}, {"cloud", "whoami"}, {"cloud", "org", "list"}, {"cloud", "link", "--force", "--token", "ket_test_once"}} {
		_, errs, code = runCLI(t, append([]string{"--offline"}, args...)...)
		if code != core.ExitRefused || !strings.Contains(errs, "offline") {
			t.Fatalf("offline %v: %d %s", args, code, errs)
		}
	}
	t.Setenv(cloudclient.EnvServer, "http://api.example.com")
	_, errs, code = runCLI(t, "cloud", "login")
	if code != core.ExitUsage || !strings.Contains(errs, "https") {
		t.Fatalf("insecure server: %d %s", code, errs)
	}
}
