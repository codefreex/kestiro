// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/update"
)

func moduleDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !dirHasModule(d) {
		t.Fatalf("%s is not the cli module", d)
	}
	return d
}

// fakeBuild writes a stand-in binary so packaging can be tested quickly.
func fakeBuild(cfg buildConfig, tg update.Target, out string) error {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	return os.WriteFile(out, []byte("binary for "+tg.String()+" "+cfg.Version), 0o755)
}

func TestBuildPackagesEveryTargetReproducibly(t *testing.T) {
	mod := moduleDir(t)
	date := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	mk := func(out string) map[string]string {
		cfg := buildConfig{Version: "0.3.0", Commit: "abc", Date: date, ModuleDir: mod, OutDir: out,
			Targets: update.Targets, Extra: []string{"LICENSE", "NOTICE", "README.md"}, GoBuild: fakeBuild}
		sums, err := build(cfg, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		return sums
	}
	a, b := mk(t.TempDir()), mk(t.TempDir())
	if len(a) != 6 {
		t.Fatalf("want 6 archives, got %d", len(a))
	}
	for name, sum := range a {
		if b[name] != sum {
			t.Fatalf("%s differs between two builds: not reproducible", name)
		}
		v, goos, _, ok := update.ParseArchiveName(name)
		if !ok || v != "0.3.0" {
			t.Fatalf("bad archive name %s", name)
		}
		if (goos == "windows") != strings.HasSuffix(name, ".zip") {
			t.Fatalf("%s: wrong archive format", name)
		}
	}
}

func TestLdflagsStampVersionAndKey(t *testing.T) {
	cfg := buildConfig{Version: "1.2.3", Commit: "c0ffee", Date: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), PublicKey: "KEY"}
	got := ldflags(cfg)
	for _, want := range []string{
		"-X github.com/codefreex/kestiro/pkg/core.Version=1.2.3",
		"-X github.com/codefreex/kestiro/pkg/core.Commit=c0ffee",
		"-X github.com/codefreex/kestiro/pkg/core.BuildDate=2026-01-02T03:04:05Z",
		"-X github.com/codefreex/kestiro/pkg/update.PublicKey=KEY",
		"-s -w",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ldflags %q lacks %q", got, want)
		}
	}
}

func TestSignVerifyAndStamp(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.b64")
	var out bytes.Buffer
	if err := run([]string{"keygen", "-out", keyFile}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", "-out", keyFile}, &out, &out); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	pub := strings.TrimSpace(out.String()[strings.LastIndex(out.String(), ": ")+2:])
	sums := filepath.Join(dir, "checksums.txt")
	_ = os.WriteFile(sums, []byte(strings.Repeat("a", 64)+"  kestiro_1.0.0_linux_amd64.tar.gz\n"), 0o644)
	if err := run([]string{"sign", "-key-file", keyFile, "-in", sums}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, "-in", sums}, &out, &out); err != nil {
		t.Fatalf("verify: %v", err)
	}
	_ = os.WriteFile(sums, []byte(strings.Repeat("b", 64)+"  kestiro_1.0.0_linux_amd64.tar.gz\n"), 0o644)
	if err := run([]string{"verify", "-pub", pub, "-in", sums}, &out, &out); err == nil {
		t.Fatal("verify accepted changed checksums")
	}
	stamped, err := Stamp([]byte(`KEY="`+KeyPlaceholder+`"`), pub)
	if err != nil || !strings.Contains(string(stamped), pub) {
		t.Fatalf("stamp: %s %v", stamped, err)
	}
	if _, err := Stamp(stamped, pub); err == nil {
		t.Fatal("stamped twice")
	}
	if _, err := Stamp([]byte(KeyPlaceholder), "bad$key"); err == nil {
		t.Fatal("bad key accepted")
	}
}

// ---- installers (CLI-002) ----

type installerCase struct {
	name       string
	tamper     string // "", "signature", "checksum"
	wantInstal bool
}

var installerCases = []installerCase{
	{"verified release installs", "", true},
	{"signature from another key is refused", "signature", false},
	{"archive not matching signed checksum is refused", "checksum", false},
}

// localRelease writes a signed release for one platform and serves it.
func localRelease(t *testing.T, goos, goarch, tamper string) (url string, pub string, bin []byte) {
	t.Helper()
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	bin = []byte("kestiro test binary " + goos + "/" + goarch)
	binPath := filepath.Join(dir, "bin", update.BinaryName(goos))
	_ = os.MkdirAll(filepath.Dir(binPath), 0o755)
	_ = os.WriteFile(binPath, bin, 0o755)
	data, err := packArchive(goos, []archiveFile{{Name: update.BinaryName(goos), Path: binPath, Mode: 0o755}}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	name := update.ArchiveName("9.9.9", goos, goarch)
	served := data
	if tamper == "checksum" {
		served = append(append([]byte{}, data...), 0)
	}
	sums := update.FormatChecksums(map[string]string{name: update.SHA256Hex(data)})
	signer := priv
	if tamper == "signature" {
		signer = other
	}
	files := map[string][]byte{
		update.ChecksumsFile: sums,
		update.SignatureFile: update.SignChecksums(signer, sums),
		name:                 served,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, base64.StdEncoding.EncodeToString(pubKey), bin
}

// openSSL3 reports whether `openssl version` output is OpenSSL 3 or newer
// (LibreSSL, as shipped on macOS, cannot verify raw Ed25519 signatures).
func openSSL3(v string) bool {
	f := strings.Fields(v)
	if len(f) < 2 || f[0] != "OpenSSL" {
		return false
	}
	major, _, _ := strings.Cut(f[1], ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 3
}

func hostArch(t *testing.T) string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	}
	t.Skipf("installers support amd64 and arm64, not %s", runtime.GOARCH)
	return ""
}

func TestREQ_CLI002_InstallShVerifiesSignatureAndChecksum(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not available on this machine")
	}
	if out, err := exec.Command("openssl", "version").Output(); err != nil || !openSSL3(string(out)) {
		t.Skipf("install.sh needs OpenSSL 3 or newer to check Ed25519 signatures; found %q", strings.TrimSpace(string(out)))
	}
	goos := runtime.GOOS
	arch := hostArch(t)
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range installerCases {
		t.Run(tc.name, func(t *testing.T) {
			url, pub, bin := localRelease(t, goos, arch, tc.tamper)
			stamped, err := Stamp(script, pub)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			scriptPath := filepath.Join(work, "install.sh")
			_ = os.WriteFile(scriptPath, stamped, 0o755)
			dest := filepath.Join(work, "bin")
			cmd := exec.Command(sh, filepath.ToSlash(scriptPath))
			cmd.Env = append(os.Environ(),
				"KESTIRO_INSTALL_BASE_URL="+url,
				"KESTIRO_INSTALL_DIR="+filepath.ToSlash(dest),
				"HOME="+filepath.ToSlash(work))
			out, err := cmd.CombinedOutput()
			got, rerr := os.ReadFile(filepath.Join(dest, update.BinaryName(goos)))
			if tc.wantInstal {
				if err != nil || rerr != nil || !bytes.Equal(got, bin) {
					t.Fatalf("install failed: %v %v\n%s", err, rerr, out)
				}
				if !strings.Contains(string(out), "Release signature checked.") || !strings.Contains(string(out), "Checksum checked.") {
					t.Fatalf("checks not reported:\n%s", out)
				}
				return
			}
			if err == nil || rerr == nil {
				t.Fatalf("tampered release was installed (err=%v)\n%s", err, out)
			}
			if !strings.Contains(string(out), "Nothing was installed") {
				t.Fatalf("unexpected message:\n%s", out)
			}
		})
	}
}

// Git Bash differs between computers: some have no unzip, and on an ARM
// computer it can be an x64 program that names the wrong processor.
func TestREQ_CLI002_InstallShOnEveryGitBash(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Git Bash is on Windows")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not available on this machine")
	}
	if out, err := exec.Command("openssl", "version").Output(); err != nil || !openSSL3(string(out)) {
		t.Skip("install.sh needs OpenSSL 3")
	}
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const x64 = `uname() { if [ "$1" = "-m" ]; then echo x86_64; else echo "$system"; fi; }` + "\n"
	registry := func(cpu string) string {
		return "reg() { echo '    PROCESSOR_ARCHITECTURE    REG_SZ    " + cpu + "'; }\n"
	}
	for _, tc := range []struct{ name, arch, before string }{
		{"no unzip", hostArch(t), "unzip() { return 127; }\n"},
		{"emulated on ARM", "arm64", "system=MINGW64_NT-10.0-26100-ARM64\n" + x64 + registry("AMD64")},
		{"emulated on ARM, older Git Bash", "arm64", "system=MINGW64_NT-10.0-26100\n" + x64 + registry("ARM64")},
		{"x64", "amd64", "system=MINGW64_NT-10.0-26100\n" + x64 + registry("AMD64")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url, pub, bin := localRelease(t, "windows", tc.arch, "")
			stamped, err := Stamp(script, pub)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			scriptPath, dest := filepath.Join(work, "install.sh"), filepath.Join(work, "bin")
			if err := os.WriteFile(scriptPath, append([]byte(tc.before), stamped...), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sh, filepath.ToSlash(scriptPath))
			cmd.Env = append(os.Environ(), "KESTIRO_INSTALL_BASE_URL="+url,
				"KESTIRO_INSTALL_DIR="+filepath.ToSlash(dest), "HOME="+filepath.ToSlash(work))
			out, err := cmd.CombinedOutput()
			got, rerr := os.ReadFile(filepath.Join(dest, update.BinaryName("windows")))
			if err != nil || rerr != nil || !bytes.Equal(got, bin) {
				t.Fatalf("install failed: %v %v\n%s", err, rerr, out)
			}
		})
	}
}

// The GitHub Action has its own installer. The parts that find the processor
// and unpack the archive are the same, so the test above covers both.
func TestREQ_CLI002_ActionInstallerUnpacksTheSameWay(t *testing.T) {
	part := func(file, from, to string) string {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), from)
		body, _, end := strings.Cut(rest, to)
		if !ok || !end || strings.TrimSpace(body) == "" {
			t.Fatalf("%s has no part from %q to %q", file, from, to)
		}
		return body
	}
	cli := filepath.Join(moduleDir(t), "install", "install.sh")
	action := filepath.Join(moduleDir(t), "..", "integrations", "github-action", "scripts", "install.sh")
	if _, err := os.Stat(action); os.IsNotExist(err) {
		t.Skip("the Action is not in this copy of the source")
	}
	for _, p := range [][2]string{
		{"# Git Bash on an ARM computer", "\nfi\n"},
		{`mkdir -p "$tmp/x"`, "# ---- install"},
	} {
		if part(cli, p[0], p[1]) != part(action, p[0], p[1]) {
			t.Errorf("the two installers differ after %q", p[0])
		}
	}
}

func TestREQ_CLI002_InstallPs1VerifiesSignatureAndChecksum(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is the Windows installer")
	}
	ps, err := exec.LookPath("powershell")
	if err != nil {
		if ps, err = exec.LookPath("pwsh"); err != nil {
			t.Skip("PowerShell is not available")
		}
	}
	arch := hostArch(t)
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range installerCases {
		t.Run(tc.name, func(t *testing.T) {
			url, pub, bin := localRelease(t, "windows", arch, tc.tamper)
			stamped, err := Stamp(script, pub)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			scriptPath := filepath.Join(work, "install.ps1")
			_ = os.WriteFile(scriptPath, stamped, 0o644)
			dest := filepath.Join(work, "bin")
			cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
			cmd.Env = append(os.Environ(),
				"KESTIRO_INSTALL_BASE_URL="+url,
				"KESTIRO_INSTALL_DIR="+dest,
				"KESTIRO_NO_MODIFY_PATH=1")
			out, err := cmd.CombinedOutput()
			got, rerr := os.ReadFile(filepath.Join(dest, "kestiro.exe"))
			if tc.wantInstal {
				if err != nil || rerr != nil || !bytes.Equal(got, bin) {
					t.Fatalf("install failed: %v %v\n%s", err, rerr, out)
				}
				return
			}
			if err == nil || rerr == nil {
				t.Fatalf("tampered release was installed (err=%v)\n%s", err, out)
			}
			if !strings.Contains(string(out), "Nothing was installed") {
				t.Fatalf("unexpected message:\n%s", out)
			}
		})
	}
}

// TestREQ_CLI001_CrossBuildsEveryTarget compiles the real CLI for Linux,
// macOS and Windows on amd64 and arm64 with CGO disabled, and runs the
// host build's version command. Slow (minutes on a cold cache): skipped
// with -short.
func TestREQ_CLI001_CrossBuildsEveryTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-compiles six targets; run without -short")
	}
	mod := moduleDir(t)
	out := t.TempDir()
	cfg := buildConfig{Version: "0.0.1-test", Commit: "test", Date: time.Unix(1_800_000_000, 0).UTC(),
		ModuleDir: mod, OutDir: out, Targets: update.Targets, Extra: []string{"LICENSE", "NOTICE", "README.md"},
		Smoke: true, GoBuild: goBuild}
	var log bytes.Buffer
	sums, err := build(cfg, &log)
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	if len(sums) != len(update.Targets) {
		t.Fatalf("built %d of %d targets", len(sums), len(update.Targets))
	}
	host := update.Target{OS: runtime.GOOS, Arch: runtime.GOARCH}
	for _, tg := range update.Targets {
		if tg == host && !strings.Contains(log.String(), "smoke test "+tg.String()+" passed") {
			t.Fatalf("host smoke test did not run:\n%s", log.String())
		}
	}
}

func TestOpenSSL3(t *testing.T) {
	for v, want := range map[string]bool{
		"OpenSSL 3.2.4 11 Feb 2025 (Library: OpenSSL 3.2.4 11 Feb 2025)": true,
		"OpenSSL 3.0.13 30 Jan 2024":                                     true,
		"OpenSSL 10.0.0 1 Jan 2040":                                      true,
		"OpenSSL 1.1.1w  11 Sep 2023":                                    false,
		"LibreSSL 3.3.6":                                                 false,
		"":                                                               false,
	} {
		if got := openSSL3(v); got != want {
			t.Errorf("openSSL3(%q) = %v, want %v", v, got, want)
		}
	}
}
