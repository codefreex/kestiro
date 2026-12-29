// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package pinned fetches the files of a skill or an extension from a pinned
// source: a git repository at a full commit, or a local folder. Nothing it
// fetches is run: no hooks, no install scripts, no submodules. A git source
// without a full commit (40 or 64 characters) is refused, so what a person reviewed
// is exactly what gets used.
package pinned

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// Source says where files come from. Exactly one of Git (with Commit) or
// Path is set.
type Source struct {
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	Subdir string `json:"subdir,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Kind is git or path.
func (s Source) Kind() string {
	if s.Git != "" {
		return "git"
	}
	return "path"
}

// Errors wrapped by Validate and Fetch, for errors.Is.
var (
	ErrInvalid  = errors.New("invalid source")
	ErrUnpinned = errors.New("git source is not pinned to a full commit")
	ErrTooLarge = errors.New("source is too large")
)

var commitRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// Limits keep a fetched folder small enough to review.
const (
	MaxFiles = 2000
	MaxBytes = 20 << 20
)

// Options tune Validate and Fetch.
type Options struct {
	// AllowFileURLs accepts file:// git URLs. Only tests set it; people
	// install from https.
	AllowFileURLs bool
	// Git is the git program (default "git").
	Git string
	// Timeout bounds a git fetch (default 2 minutes).
	Timeout time.Duration
}

// Validate checks the shape of a source without touching the network.
func Validate(s Source, o Options) error {
	s.Git, s.Path, s.Commit, s.Subdir = strings.TrimSpace(s.Git), strings.TrimSpace(s.Path), strings.TrimSpace(s.Commit), strings.TrimSpace(s.Subdir)
	switch {
	case s.Git != "" && s.Path != "":
		return fmt.Errorf("%w: give either a git repository or a folder, not both", ErrInvalid)
	case s.Git == "" && s.Path == "":
		return fmt.Errorf("%w: give a git repository with a commit, or a folder", ErrInvalid)
	}
	if s.Subdir != "" {
		clean := path.Clean(strings.ReplaceAll(s.Subdir, `\`, "/"))
		if strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") || strings.Contains(clean, ":") {
			return fmt.Errorf("%w: the sub-folder must stay inside the repository", ErrInvalid)
		}
	}
	if s.Path != "" {
		if s.Commit != "" {
			return fmt.Errorf("%w: a folder has no commit", ErrInvalid)
		}
		st, err := os.Stat(s.Path)
		if err != nil || !st.IsDir() {
			return fmt.Errorf("%w: %s is not a folder on this machine", ErrInvalid, s.Path)
		}
		return nil
	}
	if !commitRe.MatchString(s.Commit) {
		return fmt.Errorf("%w: give the full commit to pin, 40 or 64 characters (a branch or tag can change after you review it)", ErrUnpinned)
	}
	u, err := url.Parse(s.Git)
	if err != nil || u.Host == "" && u.Scheme != "file" {
		return fmt.Errorf("%w: the repository must be an https address", ErrInvalid)
	}
	if u.User != nil {
		return fmt.Errorf("%w: do not put a user name or token in the repository address", ErrInvalid)
	}
	switch u.Scheme {
	case "https":
	case "file":
		if !o.AllowFileURLs {
			return fmt.Errorf("%w: the repository must be an https address", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: the repository must be an https address", ErrInvalid)
	}
	return nil
}

// Fetch copies the source into dest (which must not exist yet) and returns
// the files it holds, relative and slash-separated, sorted. For git it
// checks that the checked-out commit is the pinned one and removes the .git
// folder, so nothing of the repository's configuration survives.
func Fetch(ctx context.Context, s Source, dest string, o Options) ([]string, error) {
	if err := Validate(s, o); err != nil {
		return nil, err
	}
	if _, err := os.Stat(dest); err == nil {
		return nil, fmt.Errorf("%w: %s already exists", ErrInvalid, dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return nil, fmt.Errorf("create folder: %w", err)
	}
	var root string
	cleanup := func() {}
	if s.Git != "" {
		tmp, err := os.MkdirTemp(filepath.Dir(dest), ".fetch-")
		if err != nil {
			return nil, fmt.Errorf("create temporary folder: %w", err)
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }
		if err := gitCheckout(ctx, s, tmp, o); err != nil {
			cleanup()
			return nil, err
		}
		root = tmp
	} else {
		root = s.Path
	}
	defer cleanup()
	if s.Subdir != "" {
		root = filepath.Join(root, filepath.FromSlash(path.Clean(strings.ReplaceAll(s.Subdir, `\`, "/"))))
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("%w: the sub-folder %s is not in the source", ErrInvalid, s.Subdir)
		}
	}
	files, err := copyTree(root, dest)
	if err != nil {
		_ = os.RemoveAll(dest)
		return nil, err
	}
	return files, nil
}

func gitCheckout(ctx context.Context, s Source, dir string, o Options) error {
	gitBin := o.Git
	if gitBin == "" {
		gitBin = "git"
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hooks := filepath.Join(dir, ".no-hooks")
	if err := os.MkdirAll(hooks, 0o700); err != nil {
		return err
	}
	work := filepath.Join(dir, "src")
	run := func(args ...string) (string, error) {
		base := []string{"-c", "core.hooksPath=" + hooks, "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
			"-c", "submodule.recurse=false", "-c", "core.symlinks=false", "-c", "advice.detachedHead=false"}
		if o.AllowFileURLs {
			base = append(base, "-c", "protocol.file.allow=always")
		}
		cmd := exec.CommandContext(ctx, gitBin, append(base, args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_ASKPASS=", "GCM_INTERACTIVE=never")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return strings.TrimSpace(out.String()), err
	}
	// A repository with SHA-256 can only be fetched into one of the same kind.
	format := "sha1"
	if len(s.Commit) == 64 {
		format = "sha256"
	}
	if out, err := run("init", "--quiet", "--object-format="+format, work); err != nil {
		return fmt.Errorf("prepare the download: %s", redact.String(firstLine(out, err)))
	}
	// A shallow fetch of the exact commit; servers that refuse fetching by
	// commit get a full fetch, then the commit is checked out.
	if _, err := run("-C", work, "fetch", "--quiet", "--depth", "1", "--no-tags", s.Git, s.Commit); err != nil {
		if out, err := run("-C", work, "fetch", "--quiet", "--no-tags", s.Git); err != nil {
			return fmt.Errorf("download %s: %s", redact.String(s.Git), redact.String(firstLine(out, err)))
		}
	}
	if out, err := run("-C", work, "checkout", "--quiet", "--detach", s.Commit); err != nil {
		return fmt.Errorf("the commit %s is not in %s: %s", s.Commit, redact.String(s.Git), redact.String(firstLine(out, err)))
	}
	head, err := run("-C", work, "rev-parse", "HEAD")
	if err != nil || head != s.Commit {
		return fmt.Errorf("%w: the download is at %q, not the pinned commit", ErrUnpinned, head)
	}
	if err := os.RemoveAll(filepath.Join(work, ".git")); err != nil {
		return fmt.Errorf("remove repository data: %w", err)
	}
	// Leave only the checked-out tree at dir.
	entries, err := os.ReadDir(work)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.Rename(filepath.Join(work, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	_ = os.Remove(work)
	return os.RemoveAll(hooks)
}

func firstLine(out string, err error) string {
	if out == "" {
		return err.Error()
	}
	if i := strings.IndexByte(out, '\n'); i > 0 {
		out = out[:i]
	}
	return out
}

// copyTree copies regular files from src to dest. Links, devices and the
// .git folder are skipped; size and count are capped.
func copyTree(src, dest string) ([]string, error) {
	var files []string
	var total int64
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dest, 0o700)
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".no-hooks" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dest, rel), 0o700)
		}
		if !d.Type().IsRegular() {
			return nil // symbolic links and devices are never copied
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if len(files) >= MaxFiles || total > MaxBytes {
			return fmt.Errorf("%w: keep it under %d files and %d MB", ErrTooLarge, MaxFiles, MaxBytes>>20)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(dest, rel), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// List returns the files under dir, relative and slash-separated, sorted.
func List(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}
