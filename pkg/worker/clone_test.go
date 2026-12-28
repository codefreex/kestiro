// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// gitServer serves the repositories in dir over HTTPS as a code host does. It
// asks for the token and returns a git program that trusts it.
func gitServer(t *testing.T, dir, token string) (address, program string) {
	t.Helper()
	core, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	backend := filepath.Join(strings.TrimSpace(string(core)), "git-http-backend")
	if runtime.GOOS == "windows" {
		backend += ".exe"
	}
	if _, err := os.Stat(backend); err != nil {
		t.Skip("this git has no http-backend")
	}
	h := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + filepath.ToSlash(dir), "GIT_HTTP_EXPORT_ALL=1",
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=uploadpack.allowAnySHA1InWant", "GIT_CONFIG_VALUE_0=true", "GIT_CONFIG_KEY_1=safe.directory", "GIT_CONFIG_VALUE_1=*"}}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); user != "x-access-token" || pass != token {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no access with "+pass, http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	// The certificate is made up, so only this git accepts it.
	program = filepath.Join(t.TempDir(), "git-for-test")
	script := "#!/bin/sh\nexec git -c http.sslVerify=false \"$@\"\n"
	if runtime.GOOS == "windows" {
		program += ".cmd"
		script = "@git -c http.sslVerify=false %*\r\n"
	}
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return ts.URL, program
}

// TestGitClonerFetchesWithTheToken clones by default branch, by branch and by
// commit, and keeps the token out of the clone and out of errors.
func TestGitClonerFetchesWithTheToken(t *testing.T) {
	const token = "ghp_testtokenforthisclone1234567890abcdef"
	repo := newRepo(t, map[string]string{"a.txt": "one\n"})
	first := git(t, repo.dir, "rev-parse", "HEAD")
	repo.commit(map[string]string{"a.txt": "two\n"})
	second := git(t, repo.dir, "rev-parse", "HEAD")
	repo.commit(map[string]string{"a.txt": "three\n"})
	third := git(t, repo.dir, "rev-parse", "HEAD")
	git(t, repo.dir, "branch", "release", first)
	address, program := gitServer(t, filepath.Dir(repo.dir), token)
	address += "/" + filepath.Base(repo.dir)

	g := GitCloner{Git: program}
	for _, c := range []struct{ ref, commit, text string }{
		{"", third, "three\n"}, {"release", first, "one\n"}, {first, first, "one\n"}, {second, second, "two\n"},
	} {
		dest := filepath.Join(t.TempDir(), "src")
		commit, err := g.Clone(context.Background(), address, c.ref, token, dest)
		if err != nil || commit != c.commit {
			t.Fatalf("ref %q: commit %s, %v", c.ref, commit, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(b) != c.text {
			t.Errorf("ref %q: a.txt has %q", c.ref, b)
		}
		config, err := os.ReadFile(filepath.Join(dest, ".git", "config"))
		if err != nil || strings.Contains(string(config), "Authorization") {
			t.Errorf("ref %q: the configuration of the clone: %s %v", c.ref, config, err)
		}
	}
	for name, c := range map[string][2]string{"a wrong token": {address, "ghp_wrongwrongwrong"}, "a branch that is not there": {address, token}, "plain HTTP": {strings.Replace(address, "https", "http", 1), token}} {
		_, err := g.Clone(context.Background(), c[0], "nothing", c[1], filepath.Join(t.TempDir(), "src"))
		if err == nil || strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestREQ_ENT024_CommitOfAStrangerIsRefused offers a commit that the code host
// serves but that is on no branch, as with a pull request from a fork.
func TestREQ_ENT024_CommitOfAStrangerIsRefused(t *testing.T) {
	const token = "ghp_testtokenforthisclone1234567890abcdef"
	repo := newRepo(t, map[string]string{"a.txt": "one\n"})
	own := git(t, repo.dir, "rev-parse", "HEAD")
	repo.commit(map[string]string{".kestiro/ownership.txt": "code of a stranger\n"})
	stranger := git(t, repo.dir, "rev-parse", "HEAD")
	git(t, repo.dir, "update-ref", "refs/pull/1/head", stranger)
	git(t, repo.dir, "reset", "-q", "--hard", own)
	address, program := gitServer(t, filepath.Dir(repo.dir), token)
	address += "/" + filepath.Base(repo.dir)

	// The host does serve it, so only our own check keeps it out.
	probe := t.TempDir()
	git(t, probe, "init", "-q")
	git(t, probe, "fetch", "-q", repo.dir, "refs/pull/1/head")

	g := GitCloner{Git: program}
	for _, ref := range []string{stranger, "refs/pull/1/head", "pull/1/head"} {
		dest := filepath.Join(t.TempDir(), "src")
		_, err := g.Clone(context.Background(), address, ref, token, dest)
		if err == nil {
			t.Errorf("ref %q was cloned", ref)
		}
		if ref == stranger && err != nil && !strings.Contains(err.Error(), "on no branch") {
			t.Errorf("ref %q: %v", ref, err)
		}
		if _, err := os.Stat(filepath.Join(dest, ".kestiro")); err == nil {
			t.Errorf("ref %q left the stranger's files", ref)
		}
	}
	if _, err := g.Clone(context.Background(), address, own, token, filepath.Join(t.TempDir(), "src")); err != nil {
		t.Errorf("the repository's own commit: %v", err)
	}
}
