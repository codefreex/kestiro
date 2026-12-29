// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/update"
)

// A person who runs an install script before the first release is out, asks
// for a release that does not exist, or has no connection is told which of the
// three it is and what to do. Nothing is installed.
func TestInstallersSayWhatToDoWithoutARelease(t *testing.T) {
	const repo = "https://github.com/codefreex/kestiro/releases"
	answer := func(code int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	cases := []struct {
		name, site string // what stands in for the releases page
		env        []string
		want       []string
		not        string
	}{
		{"nothing published yet", answer(404), nil, []string{"No release of Kestiro has been published yet", "Nothing was installed", "run this script again", "#build-from-source"}, "connection"},
		{"unknown version", answer(404), []string{"KESTIRO_VERSION=9.9.9"}, []string{"no Kestiro release 9.9.9", "Nothing was installed", "leave out KESTIRO_VERSION"}, "published yet"},
		{"empty mirror", repo, []string{"KESTIRO_INSTALL_BASE_URL=" + answer(404)}, []string{"no Kestiro release at", "Nothing was installed", "Check KESTIRO_INSTALL_BASE_URL"}, "published yet"},
		{"server trouble", answer(403), nil, []string{"could not download checksums.txt", "Nothing was installed", "Check your internet connection"}, "published yet"},
		{"no connection", gone.URL, nil, []string{"could not download checksums.txt", "Nothing was installed", "Check your internet connection"}, "published yet"},
	}

	check := func(t *testing.T, file, program string, args []string) {
		script, err := os.ReadFile(filepath.Join(moduleDir(t), "install", file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(script), repo) != 1 {
			t.Fatalf("%s names the releases page %d times", file, strings.Count(string(script), repo))
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				work := t.TempDir()
				path, dest := filepath.Join(work, file), filepath.Join(work, "bin")
				if err := os.WriteFile(path, []byte(strings.Replace(string(script), repo, tc.site, 1)), 0o755); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(program, append(append([]string{}, args...), filepath.ToSlash(path))...)
				cmd.Env = append(os.Environ(), "KESTIRO_INSTALL_DIR="+filepath.ToSlash(dest), "KESTIRO_NO_MODIFY_PATH=1", "HOME="+filepath.ToSlash(work))
				cmd.Env = append(cmd.Env, tc.env...)
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("it said that it worked:\n%s", out)
				}
				for _, p := range []string{"kestiro", update.BinaryName("windows")} {
					if _, err := os.Stat(filepath.Join(dest, p)); err == nil {
						t.Errorf("%s was left behind", p)
					}
				}
				// PowerShell breaks long lines of an error where the window ends.
				said := strings.Join(strings.Fields(string(out)), "")
				for _, w := range tc.want {
					if !strings.Contains(said, strings.ReplaceAll(w, " ", "")) {
						t.Errorf("does not say %q:\n%s", w, out)
					}
				}
				if strings.Contains(said, strings.ReplaceAll(tc.not, " ", "")) {
					t.Errorf("says %q:\n%s", tc.not, out)
				}
			})
		}
	}
	t.Run("install.sh", func(t *testing.T) {
		sh, err := exec.LookPath("sh")
		if err != nil {
			t.Skip("sh is not available on this machine")
		}
		check(t, "install.sh", sh, nil)
	})
	t.Run("install.ps1", func(t *testing.T) {
		check(t, "install.ps1", powershell(t), []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"})
	})
}
