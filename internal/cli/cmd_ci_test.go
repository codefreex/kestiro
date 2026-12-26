// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// runCLI executes the real command tree with args.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&errb)
	err := root.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		errb.WriteString(err.Error())
	}
	return out.String(), errb.String(), core.CodeOf(err)
}

func gitRepo(t *testing.T, remote, branch string) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = "+remote+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o644)
	return dir
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCIInitWritesEachProvider(t *testing.T) {
	tests := []struct {
		name     string
		remote   string
		branch   string
		args     []string
		files    []string
		contains map[string][]string
	}{
		{
			name: "github from remote", remote: "git@github.com:acme/app.git", branch: "trunk",
			files: []string{".github/workflows/kestiro.yml"},
			contains: map[string][]string{".github/workflows/kestiro.yml": {
				`branches: ["trunk"]`, "security-events: write", "--fail-on high", "sh install-kestiro.sh",
				"upload-sarif", "KESTIRO_NO_UPDATE", ciMarker,
			}},
		},
		{
			name: "gitlab from remote", remote: "https://gitlab.com/acme/app.git", branch: "main",
			files: []string{".gitlab/kestiro.gitlab-ci.yml", ".gitlab-ci.yml"},
			contains: map[string][]string{
				".gitlab/kestiro.gitlab-ci.yml": {"kestiro-scan:", "stage: test", "    - sh install-kestiro.sh", "merge_request_event", "--fail-on high"},
				".gitlab-ci.yml":                {"local: .gitlab/kestiro.gitlab-ci.yml"},
			},
		},
		{
			name: "bitbucket with options", remote: "git@bitbucket.org:acme/app.git", branch: "main",
			args:  []string{"--fail-on", "critical", "--branch", "release/1.0", "--kestiro-version", "v0.4.1"},
			files: []string{"bitbucket-pipelines.yml"},
			contains: map[string][]string{"bitbucket-pipelines.yml": {
				`"release/1.0":`, "--fail-on critical", `KESTIRO_VERSION="0.4.1"`, "          - sh install-kestiro.sh", "pull-requests:",
			}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := gitRepo(t, tc.remote, tc.branch)
			args := append([]string{"ci", "init", "--project", dir}, tc.args...)
			out, errs, code := runCLI(t, args...)
			if code != 0 {
				t.Fatalf("exit %d: %s %s", code, out, errs)
			}
			for _, f := range tc.files {
				body := read(t, filepath.Join(dir, f))
				for _, want := range tc.contains[f] {
					if !strings.Contains(body, want) {
						t.Errorf("%s lacks %q:\n%s", f, want, body)
					}
				}
				if strings.Contains(body, "\t") {
					t.Errorf("%s contains a tab, which YAML does not allow for indentation", f)
				}
			}
		})
	}
}

func TestCIInitRefusesToOverwriteUserFiles(t *testing.T) {
	dir := gitRepo(t, "git@github.com:acme/app.git", "main")
	wf := filepath.Join(dir, ".github", "workflows", "kestiro.yml")
	_ = os.MkdirAll(filepath.Dir(wf), 0o755)
	_ = os.WriteFile(wf, []byte("name: mine\n"), 0o644)

	_, errs, code := runCLI(t, "ci", "init", "--project", dir)
	if code != core.ExitUsage || !strings.Contains(errs, "--force") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if read(t, wf) != "name: mine\n" {
		t.Fatal("user file was changed")
	}
	if _, errs, code = runCLI(t, "ci", "init", "--project", dir, "--force"); code != 0 {
		t.Fatalf("--force: exit %d %s", code, errs)
	}
	// A file Kestiro wrote is refreshed without --force; same content is "unchanged".
	out, _, code := runCLI(t, "ci", "init", "--project", dir, "--json")
	if code != 0 {
		t.Fatal(out)
	}
	var files []ciFile
	if err := json.Unmarshal([]byte(out), &files); err != nil || len(files) != 1 || files[0].Status != "unchanged" {
		t.Fatalf("second run: %s %v", out, err)
	}
	if _, _, code = runCLI(t, "ci", "init", "--project", dir, "--fail-on", "low"); code != 0 {
		t.Fatal("refreshing our own file failed")
	}
	if !strings.Contains(read(t, wf), "--fail-on low") {
		t.Fatal("our own file was not refreshed")
	}
}

func TestCIInitGitLabKeepsExistingRootFile(t *testing.T) {
	dir := gitRepo(t, "https://gitlab.example.com/acme/app.git", "main")
	root := filepath.Join(dir, ".gitlab-ci.yml")
	_ = os.WriteFile(root, []byte("stages: [build, test]\n"), 0o644)
	out, errs, code := runCLI(t, "ci", "init", "--project", dir)
	if code != 0 {
		t.Fatal(errs)
	}
	if read(t, root) != "stages: [build, test]\n" {
		t.Fatal(".gitlab-ci.yml was changed")
	}
	if !strings.Contains(out, "include:") {
		t.Fatalf("no include advice:\n%s", out)
	}
	if !exists(filepath.Join(dir, ".gitlab", "kestiro.gitlab-ci.yml")) {
		t.Fatal("job file not written")
	}
}

func TestCIInitBitbucketExistingFileExplains(t *testing.T) {
	dir := gitRepo(t, "git@bitbucket.org:acme/app.git", "main")
	_ = os.WriteFile(filepath.Join(dir, "bitbucket-pipelines.yml"), []byte("pipelines: {}\n"), 0o644)
	_, errs, code := runCLI(t, "ci", "init", "--project", dir)
	if code != core.ExitUsage || !strings.Contains(errs, "one pipelines file") {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestCIInitUsageErrors(t *testing.T) {
	plain := t.TempDir()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"cannot detect", []string{"ci", "init", "--project", plain}, "--provider"},
		{"unknown provider", []string{"ci", "init", "--project", plain, "--provider", "jenkins"}, "unknown CI provider"},
		{"bad severity", []string{"ci", "init", "--project", plain, "--provider", "github", "--fail-on", "urgent"}, "--fail-on"},
		{"bad branch", []string{"ci", "init", "--project", plain, "--provider", "github", "--branch", "a b"}, "not a valid branch"},
		{"bad version", []string{"ci", "init", "--project", plain, "--provider", "github", "--kestiro-version", "newest"}, "not a release version"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, errs, code := runCLI(t, tc.args...)
			if code != core.ExitUsage || !strings.Contains(errs, tc.want) {
				t.Fatalf("exit %d: %s", code, errs)
			}
		})
	}
}

func TestCIInitPrintWritesNothing(t *testing.T) {
	dir := t.TempDir()
	out, errs, code := runCLI(t, "ci", "init", "--project", dir, "--provider", "all", "--print")
	if code != 0 {
		t.Fatal(errs)
	}
	for _, want := range []string{".github/workflows/kestiro.yml", ".gitlab/kestiro.gitlab-ci.yml", "bitbucket-pipelines.yml"} {
		if !strings.Contains(out, "# ---- "+want) {
			t.Errorf("print lacks %s", want)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("--print wrote files: %v", entries)
	}
}
