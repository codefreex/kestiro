// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/update"
)

// multiRelease serves one signed checksums.txt listing several versions of
// the same platform, as a mirror that keeps old releases would.
func multiRelease(t *testing.T, goos, goarch string, versions ...string) (url, pub string, bins map[string][]byte) {
	t.Helper()
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	files := map[string][]byte{}
	sums := map[string]string{}
	bins = map[string][]byte{}
	for _, v := range versions {
		bin := []byte("kestiro " + v)
		p := filepath.Join(dir, v, update.BinaryName(goos))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, bin, 0o755)
		data, err := packArchive(goos, []archiveFile{{Name: update.BinaryName(goos), Path: p, Mode: 0o755}}, time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		name := update.ArchiveName(v, goos, goarch)
		files[name] = data
		sums[name] = update.SHA256Hex(data)
		bins[v] = bin
	}
	files[update.ChecksumsFile] = update.FormatChecksums(sums)
	files[update.SignatureFile] = update.SignChecksums(priv, files[update.ChecksumsFile])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, base64.StdEncoding.EncodeToString(pubKey), bins
}

type versionCase struct {
	name    string
	version string
	want    string // version expected to be installed; "" means refused
	wantMsg string
}

var mirrorVersionCases = []versionCase{
	{"asked version from a mirror", "1.2.0", "1.2.0", ""},
	{"asked version with v prefix", "v1.10.0", "1.10.0", ""},
	{"unknown version is refused", "1.3.0", "", "no build"},
	{"several builds and no version", "", "", "more than one build"},
	{"version with shell or regex characters", "1.2.0$(id)", "", "not a valid version"},
}

// Regression: with KESTIRO_INSTALL_BASE_URL set, KESTIRO_VERSION was ignored,
// so a mirror holding several releases could not be used at all.
func TestInstallShHonoursVersionWithMirror(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not available on this machine")
	}
	if out, err := exec.Command("openssl", "version").Output(); err != nil || !openSSL3(string(out)) {
		t.Skip("install.sh needs OpenSSL 3")
	}
	goos, arch := runtime.GOOS, hostArch(t)
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	url, pub, bins := multiRelease(t, goos, arch, "1.2.0", "1.10.0", "1.20.0")
	stamped, err := Stamp(script, pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range mirrorVersionCases {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			scriptPath := filepath.Join(work, "install.sh")
			_ = os.WriteFile(scriptPath, stamped, 0o755)
			dest := filepath.Join(work, "bin")
			cmd := exec.Command(sh, filepath.ToSlash(scriptPath))
			cmd.Env = append(os.Environ(), "KESTIRO_INSTALL_BASE_URL="+url, "KESTIRO_INSTALL_DIR="+filepath.ToSlash(dest),
				"HOME="+filepath.ToSlash(work), "KESTIRO_VERSION="+tc.version)
			out, err := cmd.CombinedOutput()
			checkVersionInstall(t, tc, filepath.Join(dest, update.BinaryName(goos)), bins, err, out)
		})
	}
}

func TestInstallPs1HonoursVersionWithMirror(t *testing.T) {
	ps := powershell(t)
	arch := hostArch(t)
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	url, pub, bins := multiRelease(t, "windows", arch, "1.2.0", "1.10.0", "1.20.0")
	stamped, err := Stamp(script, pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range mirrorVersionCases {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			scriptPath := filepath.Join(work, "install.ps1")
			_ = os.WriteFile(scriptPath, stamped, 0o644)
			dest := filepath.Join(work, "bin")
			cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
			cmd.Env = append(os.Environ(), "KESTIRO_INSTALL_BASE_URL="+url, "KESTIRO_INSTALL_DIR="+dest,
				"KESTIRO_NO_MODIFY_PATH=1", "KESTIRO_VERSION="+tc.version)
			out, err := cmd.CombinedOutput()
			checkVersionInstall(t, tc, filepath.Join(dest, "kestiro.exe"), bins, err, out)
		})
	}
}

func checkVersionInstall(t *testing.T, tc versionCase, path string, bins map[string][]byte, runErr error, out []byte) {
	t.Helper()
	got, rerr := os.ReadFile(path)
	if tc.want != "" {
		if runErr != nil || rerr != nil || !bytes.Equal(got, bins[tc.want]) {
			t.Fatalf("want %s installed, got %q (run: %v, read: %v)\n%s", tc.want, got, runErr, rerr, out)
		}
		return
	}
	if runErr == nil || rerr == nil {
		t.Fatalf("install should have been refused, installed %q\n%s", got, out)
	}
	if !strings.Contains(string(out), tc.wantMsg) {
		t.Fatalf("want message %q:\n%s", tc.wantMsg, out)
	}
}

func powershell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is the Windows installer")
	}
	ps, err := exec.LookPath("powershell")
	if err != nil {
		if ps, err = exec.LookPath("pwsh"); err != nil {
			t.Skip("PowerShell is not available")
		}
	}
	return ps
}

// Regression: install.ps1 rewrote the user PATH with
// [Environment]::SetEnvironmentVariable, which stores it as a plain string
// with every %VARIABLE% expanded. The function is run here against a
// throwaway registry key, never the real user PATH.
func TestInstallPs1KeepsUnexpandedUserPath(t *testing.T) {
	ps := powershell(t)
	script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)# BEGIN Add-UserPath\r?\n(.*?)# END Add-UserPath`).FindSubmatch(script)
	if m == nil {
		t.Fatal("install.ps1 has no Add-UserPath block")
	}
	sub := fmt.Sprintf(`Software\KestiroInstallTest-%d`, time.Now().UnixNano())
	test := string(m[1]) + `
$ErrorActionPreference = 'Stop'
$sub = '` + sub + `'
$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub)
$k.SetValue('Path', '%USERPROFILE%\go\bin;C:\Tools', [Microsoft.Win32.RegistryValueKind]::ExpandString)
$k.Close()
try {
    $first = Add-UserPath 'C:\Kestiro Test\bin' $sub
    $again = Add-UserPath 'C:\Kestiro Test\bin\' $sub
    $viaVar = Add-UserPath "$env:USERPROFILE\go\bin" $sub
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub)
    $raw = $k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $kind = $k.GetValueKind('Path')
    $k.Close()
    "first=$first again=$again viaVar=$viaVar kind=$kind raw=$raw"
} finally {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false)
}
`
	path := filepath.Join(t.TempDir(), "t.ps1")
	if err := os.WriteFile(path, []byte(test), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := `first=True again=False viaVar=False kind=ExpandString raw=%USERPROFILE%\go\bin;C:\Tools;C:\Kestiro Test\bin`
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// Regression: -version was checked with update.CompareVersions, which
// accepts any text in the pre-release part, so a value with a space could
// add linker flags (for example a different update.PublicKey) to -ldflags.
func TestBuildRejectsVersionsAndCommitsThatCouldAddLinkerFlags(t *testing.T) {
	mod := moduleDir(t)
	tests := []struct {
		name string
		args []string
		ok   bool
	}{
		{"space in pre-release", []string{"-version", "1.0.0-x -X github.com/codefreex/kestiro/pkg/update.PublicKey=AAAA"}, false},
		{"quote in version", []string{"-version", `1.0.0-"rc"`}, false},
		{"not a version", []string{"-version", "latest"}, false},
		{"space in commit", []string{"-version", "1.0.0", "-commit", "abc -X main.x=y"}, false},
		{"plain release", []string{"-version", "v1.2.3", "-commit", "abc123"}, true},
		{"pre-release and build", []string{"-version", "1.2.3-rc.1+exp.5", "-commit", "abc123"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := t.TempDir()
			// An unknown target makes a valid configuration stop at the
			// build step without compiling anything.
			args := append([]string{"build", "-module", mod, "-out", out, "-targets", "plan9/none", "-smoke=false"}, tc.args...)
			var stdout, stderr bytes.Buffer
			err := run(args, &stdout, &stderr)
			var ue usageError
			isUsage := errors.As(err, &ue)
			if tc.ok && isUsage {
				t.Fatalf("valid flags refused: %v", err)
			}
			if !tc.ok && !isUsage {
				t.Fatalf("want a usage error, got %v", err)
			}
		})
	}
}
