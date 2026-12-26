// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestBuildUploadMasksSecretsBeforeSending: text that quotes source code is
// masked on this machine, so a secret found by the scan is never sent to
// Kestiro Cloud in the clear.
func TestBuildUploadMasksSecretsBeforeSending(t *testing.T) {
	secret := "sk_" + "live_" + "abcdefghijklmnop1234"
	f := findings.Finding{Finding: core.Finding{ID: "KST-1", Fingerprint: "fp", Kind: "secrets", Severity: core.SevCritical, Label: core.LabelVerified,
		Status: core.StatusOpen, Title: "Stripe key " + secret, Description: "Found " + secret + " in config", Remediation: "Rotate " + secret,
		Location: core.Location{File: "config.go", StartLine: 7, Snippet: `stripeKey := "` + secret + `"`}}}
	req := BuildUpload(&findings.Project{Name: "p"}, &findings.Scan{ID: "s"}, []findings.Finding{f}, false)
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) {
		t.Fatalf("the secret would leave the machine: %s", b)
	}
	if req.Findings[0].Location.File != "config.go" || req.Findings[0].Location.StartLine != 7 {
		t.Fatalf("location changed: %+v", req.Findings[0].Location)
	}
}

// TestDevicePollingSurvivesConnectionErrors: a dropped connection while
// waiting for the browser approval backs off and keeps polling (RFC 8628
// section 3.5); a server that stays unreachable ends the wait with an error.
func TestDevicePollingSurvivesConnectionErrors(t *testing.T) {
	tests := []struct {
		name      string
		failFirst int32
		wantOK    bool
	}{
		{"two dropped connections, then approved", 2, true},
		{"server never answers", 100, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n <= tc.failFirst {
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Error("no hijacker")
						return
					}
					conn, _, _ := hj.Hijack()
					_ = conn.Close()
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "kss_test_ok", "user": map[string]string{"email": "a@example.com"}})
			}))
			defer srv.Close()
			c, err := New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			var waits []time.Duration
			sleep := func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return nil }
			tok, err := c.PollDeviceToken(context.Background(), &DeviceCode{DeviceCode: "d", Interval: 1, ExpiresIn: 900}, sleep)
			if tc.wantOK {
				if err != nil || tok.AccessToken != "kss_test_ok" {
					t.Fatalf("token %+v, err %v", tok, err)
				}
				if len(waits) != 3 || waits[1] <= waits[0] || waits[2] <= waits[1] {
					t.Fatalf("no back-off after connection errors: %v", waits)
				}
				return
			}
			if err == nil {
				t.Fatal("polling an unreachable server never ended")
			}
			if got := calls.Load(); got != maxNetFailures+1 {
				t.Fatalf("%d attempts, want %d", got, maxNetFailures+1)
			}
		})
	}
}

// TestBuildUploadDropsRepositoryCredentials: a git remote that carries an
// access token (common in CI checkouts) must not be sent to Kestiro Cloud.
// The address used to be sent as stored and only cleaned by the server.
func TestBuildUploadDropsRepositoryCredentials(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://x-access-token:" + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789" + "@github.com/acme/api.git", "https://github.com/acme/api.git"},
		{"https://oauth2:glpat-secretsecret@gitlab.example.com/acme/api?private_token=abc#frag", "https://gitlab.example.com/acme/api"},
		{"https://user@github.com/acme/api", "https://github.com/acme/api"},
		{"ssh://git@github.com/acme/api.git", "ssh://github.com/acme/api.git"},
		{"git@github.com:acme/api.git", "git@github.com:acme/api.git"},
		{"https://github.com/acme/api", "https://github.com/acme/api"},
		{"", ""},
	}
	for _, tc := range tests {
		req := BuildUpload(&findings.Project{Name: "api", RepoURL: tc.in}, nil, nil, false)
		if req.Project.RepoURL != tc.want {
			t.Errorf("BuildUpload(%q) sent %q, want %q", tc.in, req.Project.RepoURL, tc.want)
		}
		b, _ := json.Marshal(req)
		for _, secret := range []string{"ghp_", "glpat-", "private_token"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("credential %q would leave the machine: %s", secret, b)
			}
		}
	}
}
