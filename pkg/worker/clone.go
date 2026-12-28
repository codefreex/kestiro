// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// Cloner fetches a repository into dest (outside the sandbox). token may be
// empty. It returns the commit that was checked out.
type Cloner interface {
	Clone(ctx context.Context, repoURL, ref, token, dest string) (commit string, err error)
}

// GitCloner clones with the git program over HTTPS only. The token goes to
// git in its environment (never on the command line, never in the URL),
// with no user or system configuration, no hooks, no LFS downloads and no
// submodules.
type GitCloner struct {
	// Git is the git program (default "git").
	Git string
	// Timeout bounds one clone (default 10 minutes).
	Timeout time.Duration
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Clone implements Cloner.
func (g GitCloner) Clone(ctx context.Context, repoURL, ref, token, dest string) (string, error) {
	u, err := url.Parse(repoURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return "", errors.New("the repository address must be an https URL without credentials")
	}
	git := g.Git
	if git == "" {
		git = "git"
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	home, err := os.MkdirTemp(filepath.Dir(dest), "git-home-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(home)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"SSH_ASKPASS=",
		"GIT_ALLOW_PROTOCOL=https",
		"GIT_LFS_SKIP_SMUDGE=1",
		"GIT_NO_LAZY_FETCH=1",
	}
	if runtime.GOOS == "windows" {
		env = append(env, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	cfg := [][2]string{{"core.hooksPath", os.DevNull}, {"protocol.allow", "never"}, {"protocol.https.allow", "always"}, {"credential.helper", ""}}
	if token != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		cfg = append(cfg, [2]string{"http.extraHeader", "Authorization: Basic " + basic})
	}
	env = append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(cfg)))
	for i, kv := range cfg {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, git, args...)
		cmd.Dir = dir
		cmd.Env = env
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(errb.String())
			if token != "" {
				msg = strings.ReplaceAll(msg, token, "[token]")
			}
			if len(msg) > 400 {
				msg = msg[:400]
			}
			return "", fmt.Errorf("git %s failed: %s", args[0], redact.String(msg))
		}
		return strings.TrimSpace(out.String()), nil
	}
	if shaRe.MatchString(ref) {
		if err := onBranch(run, repoURL, ref, home); err != nil {
			return "", err
		}
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return "", err
		}
		if _, err := run(dest, "init", "-q"); err != nil {
			return "", err
		}
		if _, err := run(dest, "fetch", "-q", "--depth", "1", "--no-tags", "--", repoURL, ref); err != nil {
			return "", err
		}
		if _, err := run(dest, "checkout", "-q", "--detach", "FETCH_HEAD"); err != nil {
			return "", err
		}
	} else {
		args := []string{"clone", "-q", "--depth", "1", "--no-tags", "--single-branch"}
		if ref != "" {
			args = append(args, "--branch", ref)
		}
		args = append(args, "--", repoURL, dest)
		if _, err := run(filepath.Dir(dest), args...); err != nil {
			return "", err
		}
	}
	return run(dest, "rev-parse", "HEAD")
}

// onBranch refuses a commit that is on no branch of the repository. A code
// host also serves the commits of pull requests from forks, so a stranger
// could put their own ownership file in one and name it here.
func onBranch(run func(dir string, args ...string) (string, error), repoURL, commit, tmp string) error {
	heads, err := run(tmp, "ls-remote", "--heads", "--", repoURL)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(heads, "\n") {
		if strings.HasPrefix(line, commit+"\t") {
			return nil
		}
	}
	// Not the newest commit of a branch: look through the history, without files.
	history := filepath.Join(tmp, "history")
	if _, err := run(tmp, "init", "-q", "--bare", history); err != nil {
		return err
	}
	if _, err := run(history, "fetch", "-q", "--no-tags", "--filter=tree:0", "--", repoURL, "+refs/heads/*:refs/heads/*"); err != nil {
		return err
	}
	if on, err := run(history, "for-each-ref", "--count=1", "--contains", commit, "refs/heads"); err != nil || on == "" {
		return errors.New("this commit is on no branch of the repository. Push it to a branch, or choose another commit")
	}
	return nil
}
