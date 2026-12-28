// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// ParseStore reads a --store value:
//
//	file:<path>                           a .env or config file holding the value
//	github-actions:<owner/repo>:<NAME>    a GitHub Actions secret (needs the gh tool);
//	                                      AWS keys add :<ID_NAME> for the key ID secret
//	gitlab-ci:<group/project>:<NAME>      a GitLab CI/CD variable
//	aws-secrets:<region>:<name>[:<key>]   a secret in AWS Secrets Manager
//	vault:<mount>/<path>:<key>            a value in HashiCorp Vault (KV version 2)
//	kubernetes:<namespace>/<name>:<key>   a Kubernetes secret (needs kubectl)
func ParseStore(spec string) (Store, error) {
	kind, rest, ok := strings.Cut(strings.TrimSpace(spec), ":")
	if !ok || rest == "" {
		return nil, core.Usage("--store %q: use file:<path> or github-actions:<owner/repo>:<SECRET_NAME>", spec)
	}
	if s, err, ok := parseOnlineStore(kind, rest, spec); ok {
		return s, err
	}
	switch kind {
	case "file", "dotenv", "env":
		// A Windows path keeps its drive colon: file:C:\app\.env
		return &FileStore{Path: rest}, nil
	case "github-actions", "gha":
		parts := strings.Split(rest, ":")
		if len(parts) < 2 || len(parts) > 3 || !repoRe.MatchString(parts[0]) || !secretNameRe.MatchString(parts[1]) {
			return nil, core.Usage("--store %q: use github-actions:<owner/repo>:<SECRET_NAME>", spec)
		}
		s := &GitHubActionsStore{Repo: parts[0], Secret: parts[1]}
		if len(parts) == 3 {
			if !secretNameRe.MatchString(parts[2]) {
				return nil, core.Usage("--store %q: %q is not a valid secret name", spec, parts[2])
			}
			s.IDSecret = parts[2]
		}
		return s, nil
	}
	return nil, core.Usage("--store %q: unknown kind %q (use file, github-actions, gitlab-ci, aws-secrets, vault or kubernetes)", spec, kind)
}

var (
	repoRe       = regexp.MustCompile(`^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$`)
	secretNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// FileStore replaces the credential inside a file (.env, YAML, JSON). The
// file is rewritten atomically and keeps its permissions.
type FileStore struct {
	Path string
}

func (f *FileStore) Name() string { return "file " + f.Path }

func (f *FileStore) Ready(context.Context) error {
	st, err := os.Stat(f.Path)
	if err != nil {
		return fmt.Errorf("cannot read %s", f.Path)
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a folder", f.Path)
	}
	return nil
}

func (f *FileStore) Contains(_ context.Context, old Credential) (bool, bool, error) {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return false, false, fmt.Errorf("read %s: %w", f.Path, err)
	}
	return bytes.Contains(b, []byte(old.Value)), true, nil
}

func (f *FileStore) swap(from, to Credential) error {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return fmt.Errorf("read %s: %w", f.Path, err)
	}
	if !bytes.Contains(b, []byte(from.Value)) {
		return errors.New("the file does not hold the credential")
	}
	return writeAtomic(f.Path, []byte(putInPlace(string(b), from, to)))
}

// putInPlace puts to wherever from stands in a text, together with its ID.
// The ID is only replaced around the values, so a new value that holds the old
// ID by chance stays whole.
func putInPlace(text string, from, to Credential) string {
	around := strings.Split(text, from.Value)
	if from.ID != "" && to.ID != "" {
		for i := range around {
			around[i] = strings.ReplaceAll(around[i], from.ID, to.ID)
		}
	}
	return strings.Join(around, to.Value)
}

func (f *FileStore) Replace(_ context.Context, old, nc Credential) error { return f.swap(old, nc) }
func (f *FileStore) Restore(_ context.Context, old, nc Credential) error { return f.swap(nc, old) }

func writeAtomic(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kestiro-rotate-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	_ = os.Chmod(name, mode)
	// Windows cannot rename over a file another process has open; retry
	// briefly.
	var rerr error
	for i := 0; i < 5; i++ {
		if rerr = os.Rename(name, path); rerr == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(name)
	return fmt.Errorf("replace %s: %w", path, rerr)
}

// GitHubActionsStore sets a GitHub Actions repository secret with the gh
// tool (which encrypts the value with the repository's public key). The
// value goes to gh on standard input, never on the command line.
type GitHubActionsStore struct {
	Repo     string
	Secret   string
	IDSecret string
	// Exec runs gh (tests replace it). stdin carries the value.
	Exec func(ctx context.Context, stdin string, args ...string) error
}

func (g *GitHubActionsStore) Name() string {
	return "GitHub Actions secret " + g.Secret + " in " + g.Repo
}

func (g *GitHubActionsStore) run(ctx context.Context, stdin string, args ...string) error {
	if g.Exec != nil {
		return g.Exec(ctx, stdin, args...)
	}
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("gh failed: %s", msg)
	}
	return nil
}

func (g *GitHubActionsStore) Ready(context.Context) error {
	if g.Exec != nil {
		return nil
	}
	if _, err := exec.LookPath("gh"); err != nil {
		return errors.New("the GitHub CLI (gh) is not installed; install it and sign in with gh auth login")
	}
	return nil
}

func (g *GitHubActionsStore) Contains(context.Context, Credential) (bool, bool, error) {
	return false, false, nil // GitHub never returns secret values
}

func (g *GitHubActionsStore) set(ctx context.Context, c Credential) error {
	if err := g.run(ctx, c.Value, "secret", "set", g.Secret, "--repo", g.Repo); err != nil {
		return err
	}
	if g.IDSecret != "" && c.ID != "" {
		return g.run(ctx, c.ID, "secret", "set", g.IDSecret, "--repo", g.Repo)
	}
	return nil
}

func (g *GitHubActionsStore) Replace(ctx context.Context, _, nc Credential) error {
	return g.set(ctx, nc)
}
func (g *GitHubActionsStore) Restore(ctx context.Context, old, _ Credential) error {
	return g.set(ctx, old)
}
