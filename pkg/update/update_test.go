// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// fakeRelease is a release folder served over HTTP.
type fakeRelease struct {
	files map[string][]byte
	mu    sync.Mutex
	reqs  []*http.Request
}

func (f *fakeRelease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r.Clone(context.Background()))
	f.mu.Unlock()
	b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func (f *fakeRelease) requested(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.reqs {
		if strings.HasSuffix(r.URL.Path, "/"+name) {
			return true
		}
	}
	return false
}

func makeArchive(t *testing.T, goos string, bin []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		for _, f := range []struct {
			name string
			data []byte
		}{{"LICENSE", []byte("Apache")}, {BinaryName(goos), bin}} {
			w, err := zw.Create(f.name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(f.data)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name string
		data []byte
	}{{"LICENSE", []byte("Apache")}, {BinaryName(goos), bin}} {
		_ = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(f.data)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

type releaseOpts struct {
	version   string
	goos      string
	goarch    string
	bin       []byte
	signWith  ed25519.PrivateKey
	tamperSum bool // change checksums.txt after signing
	badSHA    bool // checksum line does not match archive
}

func newRelease(t *testing.T, o releaseOpts) *fakeRelease {
	t.Helper()
	arch := makeArchive(t, o.goos, o.bin)
	name := ArchiveName(o.version, o.goos, o.goarch)
	sums := map[string]string{name: SHA256Hex(arch)}
	// another platform, to check selection
	other := ArchiveName(o.version, "plan9", "amd64")
	sums[other] = strings.Repeat("0", 64)
	if o.badSHA {
		sums[name] = strings.Repeat("a", 64)
	}
	checksums := FormatChecksums(sums)
	sig := SignChecksums(o.signWith, checksums)
	if o.tamperSum {
		checksums = bytes.Replace(checksums, []byte(sums[name][:8]), []byte("deadbeef"), 1)
	}
	return &fakeRelease{files: map[string][]byte{
		ChecksumsFile: checksums, SignatureFile: sig, name: arch,
	}}
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func installedBinary(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), BinaryName("windows"))
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func noEnv(string) string { return "" }

func baseOptions(srvURL, exe string, pub ed25519.PublicKey) Options {
	return Options{
		BaseURL: srvURL, CurrentVersion: "1.0.0", GOOS: "linux", GOARCH: "amd64",
		Keys: []ed25519.PublicKey{pub}, ExePath: exe, Getenv: noEnv,
		SmokeTest: func(context.Context, string, string) error { return nil },
	}
}

func TestREQ_CLI006_InstallsVerifiedRelease(t *testing.T) {
	pub, priv := keypair(t)
	rel := newRelease(t, releaseOpts{version: "1.2.0", goos: "linux", goarch: "amd64", bin: []byte("NEW BINARY"), signWith: priv})
	srv := httptest.NewServer(rel)
	defer srv.Close()
	exe := installedBinary(t, "OLD BINARY")
	var smoked string
	o := baseOptions(srv.URL, exe, pub)
	o.SmokeTest = func(_ context.Context, p, v string) error {
		b, _ := os.ReadFile(p)
		smoked = string(b) + "@" + v
		return nil
	}
	res, err := Update(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.Release.Version != "1.2.0" {
		t.Fatalf("result: %+v", res)
	}
	if b, _ := os.ReadFile(exe); string(b) != "NEW BINARY" {
		t.Fatalf("binary not replaced: %q", b)
	}
	if smoked != "NEW BINARY@1.2.0" {
		t.Fatalf("smoke test saw %q", smoked)
	}
	entries, _ := os.ReadDir(filepath.Dir(exe))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".kestiro-update-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestREQ_CLI006_RefusesBadSignature(t *testing.T) {
	pub, priv := keypair(t)
	_, otherPriv := keypair(t)
	tests := []struct {
		name string
		opts releaseOpts
		// archiveFetched says whether the archive download may happen.
		archiveFetched bool
	}{
		{"signed by another key", releaseOpts{signWith: otherPriv}, false},
		{"checksums changed after signing", releaseOpts{signWith: priv, tamperSum: true}, false},
		{"archive does not match signed checksum", releaseOpts{signWith: priv, badSHA: true}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.version, tc.opts.goos, tc.opts.goarch, tc.opts.bin = "1.2.0", "linux", "amd64", []byte("EVIL")
			rel := newRelease(t, tc.opts)
			srv := httptest.NewServer(rel)
			defer srv.Close()
			exe := installedBinary(t, "OLD BINARY")
			_, err := Update(context.Background(), baseOptions(srv.URL, exe, pub))
			if err == nil {
				t.Fatal("update accepted a bad release")
			}
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("exit code %d, want %d (%v)", core.CodeOf(err), core.ExitRefused, err)
			}
			if b, _ := os.ReadFile(exe); string(b) != "OLD BINARY" {
				t.Fatalf("binary changed after refusal: %q", b)
			}
			if got := rel.requested(ArchiveName("1.2.0", "linux", "amd64")); got != tc.archiveFetched {
				t.Fatalf("archive fetched = %v, want %v", got, tc.archiveFetched)
			}
		})
	}
}

func TestREQ_CLI006_NoUpdateAndOfflineNeverContactTheServer(t *testing.T) {
	pub, priv := keypair(t)
	tests := []struct {
		name    string
		env     map[string]string
		offline bool
	}{
		{"KESTIRO_NO_UPDATE=1", map[string]string{EnvNoUpdate: "1"}, false},
		{"KESTIRO_NO_UPDATE=true", map[string]string{EnvNoUpdate: "true"}, false},
		{"offline", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rel := newRelease(t, releaseOpts{version: "1.2.0", goos: "linux", goarch: "amd64", bin: []byte("NEW"), signWith: priv})
			srv := httptest.NewServer(rel)
			defer srv.Close()
			exe := installedBinary(t, "OLD")
			o := baseOptions(srv.URL, exe, pub)
			o.Getenv = func(k string) string { return tc.env[k] }
			o.Offline = tc.offline
			if _, err := Check(context.Background(), o); core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("Check: %v", err)
			}
			if _, err := Update(context.Background(), o); core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("Update: %v", err)
			}
			if len(rel.reqs) != 0 {
				t.Fatalf("server was contacted %d times", len(rel.reqs))
			}
		})
	}
}

func TestREQ_CLI004_UpdateRequestsCarryNoIdentifiers(t *testing.T) {
	pub, priv := keypair(t)
	rel := newRelease(t, releaseOpts{version: "1.2.0", goos: "linux", goarch: "amd64", bin: []byte("NEW"), signWith: priv})
	srv := httptest.NewServer(rel)
	defer srv.Close()
	if _, err := Update(context.Background(), baseOptions(srv.URL, installedBinary(t, "OLD"), pub)); err != nil {
		t.Fatal(err)
	}
	if len(rel.reqs) != 3 {
		t.Fatalf("want 3 downloads, got %d", len(rel.reqs))
	}
	for _, r := range rel.reqs {
		if r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Fatalf("request carries identifying data: %s %v", r.URL, r.Header)
		}
		for k := range r.Header {
			switch k {
			case "User-Agent", "Accept-Encoding":
			default:
				t.Fatalf("unexpected header %s", k)
			}
		}
		if r.Header.Get("User-Agent") != "kestiro/1.0.0" {
			t.Fatalf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
	}
}

func TestUpdateRefusals(t *testing.T) {
	pub, priv := keypair(t)
	rel := newRelease(t, releaseOpts{version: "1.2.0", goos: "linux", goarch: "amd64", bin: []byte("NEW"), signWith: priv})
	srv := httptest.NewServer(rel)
	defer srv.Close()
	tests := []struct {
		name    string
		mutate  func(o *Options)
		wantErr string
		updated bool
	}{
		{"downgrade refused", func(o *Options) { o.CurrentVersion = "2.0.0" }, "older than", false},
		{"downgrade allowed", func(o *Options) { o.CurrentVersion = "2.0.0"; o.AllowDowngrade = true }, "", true},
		{"same version is a no-op", func(o *Options) { o.CurrentVersion = "1.2.0" }, "", false},
		{"dev build updates", func(o *Options) { o.CurrentVersion = "0.1.0-dev" }, "", true},
		{"no key built in", func(o *Options) { o.Keys = nil }, "built from source, so it does not update itself. Update it with git pull and build it again, or install a release", false},
		{"no build for platform", func(o *Options) { o.GOARCH = "riscv64" }, "no build for linux/riscv64", false},
		{"plain http refused", func(o *Options) { o.BaseURL = "http://releases.example.com" }, "https", false},
		{"smoke test fails", func(o *Options) {
			o.SmokeTest = func(context.Context, string, string) error { return errors.New("crashed") }
		}, "before replacing anything", false},
		{"homebrew install", func(o *Options) {
			dir := filepath.Join(t.TempDir(), "Cellar", "kestiro", "1.0.0", "bin")
			_ = os.MkdirAll(dir, 0o755)
			o.ExePath = filepath.Join(dir, "kestiro")
			_ = os.WriteFile(o.ExePath, []byte("OLD"), 0o755)
		}, "brew upgrade kestiro", false},
	}
	saved := PublicKey
	defer func() { PublicKey = saved }()
	PublicKey = ""
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exe := installedBinary(t, "OLD")
			o := baseOptions(srv.URL, exe, pub)
			tc.mutate(&o)
			res, err := Update(context.Background(), o)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if res != nil && res.Updated != tc.updated {
				t.Fatalf("updated = %v, want %v", res.Updated, tc.updated)
			}
			want := "OLD"
			if tc.updated {
				want = "NEW"
			}
			if b, _ := os.ReadFile(o.ExePath); string(b) != want {
				t.Fatalf("binary = %q, want %q", b, want)
			}
		})
	}
}

func TestExtractBinaryBothFormats(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		arch := makeArchive(t, goos, []byte("BIN-"+goos))
		got, err := ExtractBinary(arch, goos, 1<<20)
		if err != nil || string(got) != "BIN-"+goos {
			t.Fatalf("%s: %q %v", goos, got, err)
		}
		if _, err := ExtractBinary(arch, goos, 3); err == nil {
			t.Fatalf("%s: size limit not enforced", goos)
		}
	}
	if _, err := ExtractBinary([]byte("garbage"), "linux", 100); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"v1.0.0", "1.0.0", 0},
		{"1.0.1", "1.0.0", 1},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "10.0.0", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.beta", "1.0.0-alpha.1", 1},
		{"0.1.0-dev", "0.1.0", -1},
		{"1.0.0+build.5", "1.0.0", 0},
		{"garbage", "0.0.1", -1},
	}
	for _, tc := range tests {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	tests := []struct {
		in      string
		wantErr bool
		want    int
	}{
		{sum + "  kestiro_1.0.0_linux_amd64.tar.gz\n", false, 1},
		{sum + " *kestiro_1.0.0_windows_amd64.zip\n\n", false, 1},
		{sum + "  a\n" + sum + "  b\n", false, 2},
		{sum + "  a\n" + sum + "  a\n", true, 0},
		{"xyz  a\n", true, 0},
		{sum + "  ../etc/passwd\n", true, 0},
		{sum + "  a b\n", true, 0},
		{"", true, 0},
	}
	for i, tc := range tests {
		got, err := ParseChecksums([]byte(tc.in))
		if (err != nil) != tc.wantErr || len(got) != tc.want {
			t.Errorf("%d: got %v err %v", i, got, err)
		}
	}
}

func TestParseArchiveName(t *testing.T) {
	tests := []struct {
		name              string
		ok                bool
		version, os, arch string
	}{
		{"kestiro_1.2.3_linux_amd64.tar.gz", true, "1.2.3", "linux", "amd64"},
		{"kestiro_1.2.3-rc.1_darwin_arm64.tar.gz", true, "1.2.3-rc.1", "darwin", "arm64"},
		{"kestiro_1.2.3_windows_arm64.zip", true, "1.2.3", "windows", "arm64"},
		{"kestiro_1.2.3_windows_amd64.tar.gz", false, "", "", ""},
		{"kestiro_1.2.3_linux_amd64.zip", false, "", "", ""},
		{"kestiro_1.2.3_linux_amd64.tar.gz.sbom.json", false, "", "", ""},
		{"other_1.2.3_linux_amd64.tar.gz", false, "", "", ""},
	}
	for _, tc := range tests {
		v, o, a, ok := ParseArchiveName(tc.name)
		if ok != tc.ok || v != tc.version || o != tc.os || a != tc.arch {
			t.Errorf("%s: %q %q %q %v", tc.name, v, o, a, ok)
		}
	}
	for _, tg := range Targets {
		n := ArchiveName("v0.4.0", tg.OS, tg.Arch)
		if _, o, a, ok := ParseArchiveName(n); !ok || o != tg.OS || a != tg.Arch {
			t.Errorf("round trip failed for %s", n)
		}
	}
}

func TestBuiltInKeys(t *testing.T) {
	pub, _ := keypair(t)
	saved := PublicKey
	defer func() { PublicKey = saved }()
	PublicKey = ""
	if k, err := BuiltInKeys(); err != nil || len(k) != 0 {
		t.Fatalf("empty key: %v %v", k, err)
	}
	PublicKey = "not-base64!"
	if _, err := BuiltInKeys(); err == nil {
		t.Fatal("bad key accepted")
	}
	b64 := EncodePublicKey(pub)
	PublicKey = b64 + "," + b64
	if k, err := BuiltInKeys(); err != nil || len(k) != 2 {
		t.Fatalf("two keys: %v %v", k, err)
	}
}

type answer func(*http.Request) *http.Response

func (a answer) RoundTrip(r *http.Request) (*http.Response, error) { return a(r), nil }

// Before the first release, and for a version that does not exist, people are
// told that, and not that a file is missing on a server.
func TestCheckSaysThatThereIsNoRelease(t *testing.T) {
	pub, _ := keypair(t)
	nothing := &http.Client{Transport: answer(func(r *http.Request) *http.Response {
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody, Request: r}
	})}
	for name, tc := range map[string]struct{ base, version, want string }{
		"the first release":  {"", "", "no release of Kestiro has been published yet"},
		"an unknown version": {"", "9.9.9", "there is no Kestiro release 9.9.9"},
		"an empty mirror":    {"https://mirror.example.com/kestiro", "", "there is no Kestiro release at https://mirror.example.com/kestiro"},
	} {
		t.Run(name, func(t *testing.T) {
			o := baseOptions(tc.base, installedBinary(t, "OLD"), pub)
			o.Version, o.Client = tc.version, nothing
			if _, err := Check(context.Background(), o); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
