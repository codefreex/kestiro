// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestWorkerCommand: the worker needs a Cloud address, is hidden from help,
// and with --once enrolls with its token file and exits when no job waits.
func TestWorkerCommand(t *testing.T) {
	t.Setenv("KESTIRO_CLOUD_URL", "")
	if _, errOut, code := runCLI(t, "worker", "--state-dir", t.TempDir()); code != core.ExitUsage || !strings.Contains(errOut, "--cloud-url") {
		t.Fatalf("no url: %d %s", code, errOut)
	}
	if out, _, _ := runCLI(t, "--help"); strings.Contains(out, "worker") {
		t.Fatal("the worker command is listed in help")
	}
	var claims atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/workers/enroll":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"worker_token":"kwt_x","host_id":"h","host_name":"n","heartbeat_seconds":5}`))
		case "/api/v1/workers/heartbeat":
			_, _ = w.Write([]byte(`{"heartbeat_seconds":5,"status":"active","max_jobs":1}`))
		case "/api/v1/workers/claim":
			claims.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	enroll := filepath.Join(t.TempDir(), "enroll")
	_ = os.WriteFile(enroll, []byte("kwe_once\n"), 0o600)
	state := t.TempDir()
	_, errOut, code := runCLI(t, "worker", "--once", "--cloud-url", srv.URL, "--state-dir", state, "--enroll-token-file", enroll)
	if code != 0 || claims.Load() != 1 {
		t.Fatalf("once: %d %s (claims %d)", code, errOut, claims.Load())
	}
	if b, _ := os.ReadFile(filepath.Join(state, "worker-token")); strings.TrimSpace(string(b)) != "kwt_x" {
		t.Fatalf("token not saved: %q", b)
	}
}
