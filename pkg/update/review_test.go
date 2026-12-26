// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// Regression: the downloader followed any redirect, including one from the
// https release server to plain http on another machine.
func TestDownloadRefusesRedirectAwayFromHTTPS(t *testing.T) {
	pub, priv := keypair(t)
	rel := newRelease(t, releaseOpts{version: "1.1.0", goos: "linux", goarch: "amd64", bin: []byte("new"), signWith: priv})
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"to plain http elsewhere", "http://downloads.example.invalid/checksums.txt", true},
		{"to an ftp address", "ftp://downloads.example.invalid/checksums.txt", true},
		{"to the same https server", "/mirror/checksums.txt", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/"+ChecksumsFile {
					http.Redirect(w, r, tc.target, http.StatusFound)
					return
				}
				r.URL.Path = strings.TrimPrefix(r.URL.Path, "/mirror")
				rel.ServeHTTP(w, r)
			}))
			defer srv.Close()
			o := baseOptions(srv.URL, installedBinary(t, "old"), pub)
			o.Client = srv.Client()
			_, err := Check(context.Background(), o)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "redirected to an address that does not use https") {
					t.Fatalf("want a refusal mentioning https, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("same-server https redirect should work: %v", err)
			}
		})
	}
}

// The caller's client is copied, never modified.
func TestReleaseClientDoesNotChangeCallersClient(t *testing.T) {
	c := &http.Client{}
	_ = releaseClient(c)
	if c.CheckRedirect != nil {
		t.Fatal("caller's client was modified")
	}
}

// Regression: from a mirror listing several releases, Check picked the
// highest version even when it was a pre-release, so a stable install moved
// to a release candidate without being asked.
func TestCheckPrefersStableReleasesOnStableInstalls(t *testing.T) {
	pub, priv := keypair(t)
	tests := []struct {
		name     string
		current  string
		listed   []string
		version  string
		want     string
		newerYes bool
	}{
		{"stable install skips newer rc", "1.2.0", []string{"1.2.0", "1.3.0", "1.4.0-rc.1"}, "", "1.3.0", true},
		{"stable install, only rc listed", "1.2.0", []string{"1.4.0-rc.1"}, "", "1.4.0-rc.1", true},
		{"rc install moves to newer rc", "1.4.0-rc.1", []string{"1.3.0", "1.4.0-rc.2"}, "", "1.4.0-rc.2", true},
		{"rc install moves to final", "1.4.0-rc.2", []string{"1.4.0-rc.2", "1.4.0"}, "", "1.4.0", true},
		{"asked rc is installed", "1.2.0", []string{"1.3.0", "1.4.0-rc.1"}, "1.4.0-rc.1", "1.4.0-rc.1", true},
		{"stable install, nothing newer", "1.3.0", []string{"1.3.0", "1.4.0-beta"}, "", "1.3.0", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sums := map[string]string{}
			for _, v := range tc.listed {
				sums[ArchiveName(v, "linux", "amd64")] = SHA256Hex([]byte(v))
			}
			checksums := FormatChecksums(sums)
			rel := &fakeRelease{files: map[string][]byte{
				ChecksumsFile: checksums, SignatureFile: SignChecksums(priv, checksums),
			}}
			srv := httptest.NewServer(rel)
			defer srv.Close()
			o := baseOptions(srv.URL, installedBinary(t, "old"), pub)
			o.CurrentVersion, o.Version = tc.current, tc.version
			got, err := Check(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if got.Version != tc.want || got.Newer != tc.newerYes {
				t.Fatalf("picked %s (newer=%v), want %s (newer=%v)", got.Version, got.Newer, tc.want, tc.newerYes)
			}
		})
	}
}

// Regression: --version was put into the download URL unchecked, so
// "latest" or a path such as "../x" made a request for a file that cannot
// exist and the person was told the release server had no such file.
func TestCheckRejectsVersionsThatAreNotReleases(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	pub, _ := keypair(t)
	for _, v := range []string{"latest", "../../x", "1.2", "1.2.3 ", "1.2.3/../4"} {
		o := baseOptions(srv.URL, installedBinary(t, "old"), pub)
		o.Version = v
		_, err := Check(context.Background(), o)
		var ee *core.ExitError
		if !errors.As(err, &ee) || ee.Code != core.ExitUsage {
			t.Errorf("--version %q: want a usage error, got %v", v, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("server contacted %d times", hits.Load())
	}
}
