// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/keys"
)

func TestCheckServer(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"https://api.kestiro.io", "https://api.kestiro.io", true},
		{"https://api.kestiro.io/", "https://api.kestiro.io", true},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", true},
		{"http://localhost:8080", "http://localhost:8080", true},
		{"http://api.kestiro.io", "", false},
		{"ftp://x", "", false},
		{"https://user:pw@api.kestiro.io", "", false},
		{"not a url", "", false},
	}
	for _, tc := range tests {
		got, err := CheckServer(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("CheckServer(%q) = %q, %v", tc.in, got, err)
		}
	}
}

// fakeDevice is a device-flow server: it answers pending, then slow_down,
// then the outcome.
type fakeDevice struct {
	mu      sync.Mutex
	script  []string // error codes in order; "" means success
	polls   int
	forms   []map[string]string
	seenCID string
}

func (f *fakeDevice) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/device/code", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.seenCID = r.PostForm.Get("client_id")
		_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "dev-123", "user_code": "ABCD-EFGH", "verification_uri": "https://app/device",
			"verification_uri_complete": "https://app/device?user_code=ABCD-EFGH", "expires_in": 900, "interval": 5})
	})
	mux.HandleFunc("POST /api/v1/auth/device/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.forms = append(f.forms, map[string]string{"grant_type": r.PostForm.Get("grant_type"), "device_code": r.PostForm.Get("device_code"), "client_id": r.PostForm.Get("client_id")})
		code := f.script[f.polls]
		f.polls++
		if code == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "kss_test_abc", "token_type": "Bearer", "expires_in": 3600, "user": map[string]string{"id": "u1", "email": "a@example.com"}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": "x"})
	})
	return mux
}

// TestREQ_ACC009_DeviceFlowLogin: the command-line sign-in follows RFC
// 8628: it polls at the server's interval, backs off on slow_down and
// stops on approval, denial or expiry.
func TestREQ_ACC009_DeviceFlowLogin(t *testing.T) {
	tests := []struct {
		name      string
		script    []string
		wantErr   error
		wantWaits []time.Duration
	}{
		{"approved after waiting", []string{"authorization_pending", "slow_down", "authorization_pending", ""}, nil,
			[]time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}},
		{"denied", []string{"authorization_pending", "access_denied"}, ErrDeviceDenied, []time.Duration{5 * time.Second, 5 * time.Second}},
		{"expired", []string{"expired_token"}, ErrDeviceExpired, []time.Duration{5 * time.Second}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDevice{script: tc.script}
			srv := httptest.NewServer(f.handler(t))
			defer srv.Close()
			c, err := New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			dc, err := c.StartDeviceLogin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if f.seenCID != ClientID || dc.UserCode != "ABCD-EFGH" {
				t.Fatalf("start: %q %+v", f.seenCID, dc)
			}
			var waits []time.Duration
			tok, err := c.PollDeviceToken(context.Background(), dc, func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				return nil
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err %v want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && (tok.AccessToken != "kss_test_abc" || tok.User.Email != "a@example.com") {
				t.Fatalf("token %+v", tok)
			}
			if len(waits) != len(tc.wantWaits) {
				t.Fatalf("waits %v want %v", waits, tc.wantWaits)
			}
			for i := range waits {
				if waits[i] != tc.wantWaits[i] {
					t.Fatalf("waits %v want %v", waits, tc.wantWaits)
				}
			}
			for _, fm := range f.forms {
				if fm["grant_type"] != DeviceGrantType || fm["device_code"] != "dev-123" || fm["client_id"] != ClientID {
					t.Fatalf("poll form %v", fm)
				}
			}
		})
	}
}

func TestProblemsBecomeAPIErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer kss_x" {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(402)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": 402, "code": "plan_limit_reached", "detail": "Your plan allows 1 connected projects.", "upgrade_url": "/settings/billing", "request_id": "req_1"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL)
	c.Token = "kss_x"
	_, err := c.UploadFindings(context.Background(), "org1", UploadRequest{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 402 || ae.Code != "plan_limit_reached" || !strings.Contains(err.Error(), "upgrade") {
		t.Fatalf("error %#v", err)
	}
	if !IsCode(err, "plan_limit_reached") || StatusOf(err) != 402 {
		t.Fatal("helpers")
	}
}

func TestUploadBatchesLargeScans(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	var completes []bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req UploadRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		sizes = append(sizes, len(req.Findings))
		completes = append(completes, req.Scan.Complete)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(UploadResult{ProjectID: "p1", Total: len(req.Findings), Created: len(req.Findings), IDs: []string{"KST-1"}})
	}))
	defer srv.Close()
	c, _ := New(srv.URL)
	tests := []struct {
		n             int
		wantBatches   []int
		wantCompletes []bool
	}{
		{3, []int{3}, []bool{true}},
		{MaxUploadBatch + 2, []int{MaxUploadBatch, 2}, []bool{false, false}},
	}
	for _, tc := range tests {
		sizes, completes = nil, nil
		req := UploadRequest{Scan: UploadScanInfo{Complete: true}, Findings: make([]UploadFinding, tc.n)}
		res, err := c.UploadFindings(context.Background(), "o", req)
		if err != nil {
			t.Fatal(err)
		}
		if res.Total != tc.n || len(sizes) != len(tc.wantBatches) {
			t.Fatalf("n=%d: total %d batches %v", tc.n, res.Total, sizes)
		}
		for i := range sizes {
			if sizes[i] != tc.wantBatches[i] || completes[i] != tc.wantCompletes[i] {
				t.Fatalf("n=%d: batches %v completes %v", tc.n, sizes, completes)
			}
		}
	}
}

func TestBuildUploadKeepsLocalOnlyFieldsLocal(t *testing.T) {
	now := time.Now()
	f := findings.Finding{UID: "local-uid", Finding: core.Finding{ID: "KST-4", Seq: 4, Fingerprint: "fp", Kind: "secrets", Title: "Key", Severity: core.SevHigh,
		Label: core.LabelLikely, Status: core.StatusOpen, Location: core.Location{File: "a.go", StartLine: 3}, FirstSeen: now, LastSeen: now},
		Acceptance: &findings.Acceptance{Reason: "internal", Approver: "boss"}}
	req := BuildUpload(&findings.Project{Name: "p", RepoURL: "https://github.com/a/b"}, &findings.Scan{ID: "scn", Kinds: []string{"secrets"}, StartedAt: now}, []findings.Finding{f}, true)
	b, _ := json.Marshal(req)
	if strings.Contains(string(b), "local-uid") || strings.Contains(string(b), "boss") {
		t.Fatalf("local-only fields sent: %s", b)
	}
	if req.Findings[0].LocalID != "KST-4" || req.Findings[0].Severity != "high" || !req.Scan.Complete || req.Project.RepoURL == "" {
		t.Fatalf("request %+v", req)
	}
}

func TestProfileSavedPrivately(t *testing.T) {
	home := t.TempDir()
	p := &Profile{Server: "https://api.kestiro.io", OrgID: "o1", MachineID: "m1"}
	if err := p.Save(home); err != nil {
		t.Fatal(err)
	}
	got, err := LoadProfile(home)
	if err != nil || got.OrgID != "o1" || got.MachineID != "m1" {
		t.Fatalf("load %+v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(home, ProfileFile))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	got.ClearPerson()
	if got.OrgID != "" || got.MachineID != "m1" {
		t.Fatal("ClearPerson must keep the machine link")
	}
	empty, err := LoadProfile(t.TempDir())
	if err != nil || empty.Server != "" {
		t.Fatal("missing profile")
	}
}

// TestSecretsNeverInPlainText: with the encrypted key file, the session is
// stored and read back but never appears in the file.
func TestSecretsNeverInPlainText(t *testing.T) {
	home := t.TempDir()
	ks, err := keys.Open(context.Background(), keys.Options{Home: home, Mode: keys.BackendFile, Getenv: func(k string) string {
		if k == keys.PassphraseEnv {
			return "a long test passphrase"
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := KeyStore(ks)
	if _, err := s.Get(SecretSession); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("empty store: %v", err)
	}
	if err := s.Set(SecretSession, "kss_test_supersecretvalue"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get(SecretSession)
	if err != nil || v != "kss_test_supersecretvalue" {
		t.Fatalf("get %q %v", v, err)
	}
	raw, _ := os.ReadFile(filepath.Join(home, keys.FileName))
	if strings.Contains(string(raw), "supersecretvalue") {
		t.Fatal("session stored in plain text")
	}
	if err := s.Delete(SecretSession); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(SecretSession); !errors.Is(err, ErrNoSecret) {
		t.Fatal("not deleted")
	}
}

func TestPersonClientAndOrgResolution(t *testing.T) {
	env := map[string]string{}
	get := Env(func(k string) string { return env[k] })
	mem := &MemoryStore{}
	if _, err := PersonClient(context.Background(), "https://api.kestiro.io", mem, get); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("not signed in: %v", err)
	}
	_ = mem.Set(SecretSession, "kss_stored")
	c, err := PersonClient(context.Background(), "https://api.kestiro.io", mem, get)
	if err != nil || c.Token != "kss_stored" {
		t.Fatalf("stored: %v", err)
	}
	env[EnvToken] = "kst_test_env"
	c, _ = PersonClient(context.Background(), "https://api.kestiro.io", mem, get)
	if c.Token != "kst_test_env" {
		t.Fatal("KESTIRO_TOKEN must win")
	}
	p := &Profile{Server: "https://saved.example.com", OrgID: "o-profile"}
	if ServerFor("", p, get) != "https://saved.example.com" || ServerFor("https://flag.example.com", p, get) != "https://flag.example.com" {
		t.Fatal("server order")
	}
	env[EnvServer] = "https://env.example.com"
	if ServerFor("", p, get) != "https://env.example.com" {
		t.Fatal("env server")
	}
	if o, _ := OrgFor(p, get); o != "o-profile" {
		t.Fatal("profile org")
	}
	env[EnvOrg] = "o-env"
	if o, _ := OrgFor(p, get); o != "o-env" {
		t.Fatal("env org")
	}
	if _, err := OrgFor(&Profile{}, Env(func(string) string { return "" })); core.CodeOf(err) != core.ExitUsage {
		t.Fatal("no org must be a usage error")
	}
}
