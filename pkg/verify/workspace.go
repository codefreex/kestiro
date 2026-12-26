// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
)

// Git runs git in dir without running anything from the project (see package
// safegit).
func Git(ctx context.Context, dir string, args ...string) (string, error) {
	return safegit.Text(ctx, dir, args...)
}

// GitBytes is Git without trimming the output.
func GitBytes(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return safegit.Output(ctx, dir, nil, args...)
}

// GitIdentity is the author of commits Kestiro makes.
var GitIdentity = []string{
	"GIT_AUTHOR_NAME=Kestiro", "GIT_AUTHOR_EMAIL=fix@kestiro.io",
	"GIT_COMMITTER_NAME=Kestiro", "GIT_COMMITTER_EMAIL=fix@kestiro.io",
}

// GitCommit commits everything in dir as Kestiro and returns the new SHA.
func GitCommit(ctx context.Context, dir, message string) (string, error) {
	if _, err := safegit.Output(ctx, dir, nil, "add", "-A"); err != nil {
		return "", err
	}
	if _, err := safegit.Output(ctx, dir, GitIdentity, "commit", "--no-verify", "--allow-empty", "-q", "-m", message); err != nil {
		return "", err
	}
	return Git(ctx, dir, "rev-parse", "HEAD")
}

// RepoInfo describes the Git state of a project folder.
type RepoInfo struct {
	IsGit    bool   `json:"is_git"`
	Top      string `json:"top,omitempty"`
	Head     string `json:"head,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Dirty    bool   `json:"dirty"`
	Remote   string `json:"remote,omitempty"`
	Prefix   string `json:"prefix,omitempty"` // project folder inside the repository, forward slashes
	Detached bool   `json:"detached,omitempty"`
}

// Inspect reads the Git state of root.
func Inspect(ctx context.Context, root, remote string) RepoInfo {
	var ri RepoInfo
	top, err := Git(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil || top == "" {
		return ri
	}
	ri.IsGit = true
	ri.Top = filepath.Clean(top)
	ri.Head, _ = Git(ctx, root, "rev-parse", "HEAD")
	if b, err := Git(ctx, root, "symbolic-ref", "--short", "-q", "HEAD"); err == nil && b != "" {
		ri.Branch = b
	} else {
		ri.Detached = true
	}
	if st, err := Git(ctx, root, "status", "--porcelain", "--untracked-files=no"); err == nil && st != "" {
		ri.Dirty = true
	}
	if remote == "" {
		remote = "origin"
	}
	ri.Remote, _ = Git(ctx, root, "remote", "get-url", remote)
	if p, err := Git(ctx, root, "rev-parse", "--show-prefix"); err == nil {
		ri.Prefix = strings.TrimSuffix(filepath.ToSlash(p), "/")
	}
	return ri
}

// Workspace is a throw-away copy of the project at a known state: a Git
// worktree of HEAD, plus the files Git does not know yet, when no known file
// was changed, otherwise a copy of the folder (so uncommitted changes are
// included). The user's folder is never written to.
type Workspace struct {
	// Dir is the project folder inside the workspace.
	Dir string
	// Commit is the HEAD the workspace starts from ("" without Git).
	Commit string
	// Dirty is true when the workspace includes uncommitted changes.
	Dirty bool
	// Worktree is true when Dir is a Git worktree that can be committed to.
	Worktree bool

	repoTop string
	wtRoot  string
	tmp     string
}

// NewWorkspace prepares a workspace under tmpRoot ("" = OS temp folder).
// With requireWorktree, a Git worktree is always made (uncommitted changes
// are left out) and a folder that is not a Git repository is an error.
func NewWorkspace(ctx context.Context, root, tmpRoot string, requireWorktree bool) (*Workspace, error) {
	sweepWorkspaces(tmpRoot)
	tmp, err := os.MkdirTemp(tmpRoot, workspacePrefix)
	if err != nil {
		return nil, fmt.Errorf("could not create a temporary folder for the isolated run: %w", err)
	}
	ri := Inspect(ctx, root, "")
	ws := &Workspace{tmp: tmp, Commit: ri.Head}
	if ri.IsGit && ri.Head != "" && (!ri.Dirty || requireWorktree) {
		wt := filepath.Join(tmp, "wt")
		if _, err := Git(ctx, root, "worktree", "add", "--detach", "-q", wt, ri.Head); err != nil {
			os.RemoveAll(tmp)
			return nil, err
		}
		ws.repoTop, ws.wtRoot, ws.Worktree = ri.Top, wt, true
		ws.Dir = filepath.Join(wt, filepath.FromSlash(ri.Prefix))
		if !requireWorktree {
			if err := ws.addNewFiles(ctx); err != nil {
				ws.Close()
				return nil, err
			}
		}
		return ws, nil
	}
	if requireWorktree {
		os.RemoveAll(tmp)
		return nil, errors.New("the project is not a Git repository with at least one commit")
	}
	ws.Dirty = ri.IsGit
	ws.Dir = filepath.Join(tmp, "copy")
	if err := CopyTree(root, ws.Dir); err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	return ws, nil
}

const workspacePrefix = "kestiro-ws-"

// deadAfter is the age at which a workspace cannot be in use any more.
const deadAfter = 24 * time.Hour

// sweepWorkspaces deletes the copies of a project that a killed Kestiro left
// behind. The next Close removes their worktree registration from the project.
func sweepWorkspaces(tmpRoot string) {
	if tmpRoot == "" {
		tmpRoot = os.TempDir()
	}
	list, err := os.ReadDir(tmpRoot)
	if err != nil {
		return
	}
	for _, e := range list {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), workspacePrefix) {
			continue
		}
		if st, err := e.Info(); err == nil && time.Since(st.ModTime()) > deadAfter {
			removeAll(filepath.Join(tmpRoot, e.Name()))
		}
	}
}

// maxNewFile is the size above which a file that Git does not know is left out
// of the copy: a data file or a disk image, not code.
const maxNewFile = 32 << 20

// addNewFiles copies the files that Git neither knows nor ignores into the
// worktree. A scan reads them too, so a flaw may well be in one of them. A file
// that cannot be read, because another program holds it for example, is left
// out; the file of the finding itself is not (see Need).
func (w *Workspace) addNewFiles(ctx context.Context) error {
	list, err := GitBytes(ctx, w.repoTop, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return err
	}
	for _, name := range strings.Split(string(list), "\x00") {
		if name == "" || strings.HasSuffix(name, "/") { // a repository inside this one
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		full := filepath.Join(w.repoTop, filepath.FromSlash(name))
		if st, err := os.Lstat(full); err != nil || !st.Mode().IsRegular() || st.Size() > maxNewFile {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		f.Close()
		if err := w.add(w.repoTop, w.wtRoot, name); err != nil {
			return err
		}
	}
	return nil
}

// Need makes sure that a file of the project is in the copy, also one that
// Git ignores. A file that is not in the project either is not an error.
func (w *Workspace) Need(root, rel string) error {
	if rel == "" {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(w.Dir, filepath.FromSlash(rel))); err == nil {
		return nil
	}
	return w.add(root, w.Dir, filepath.ToSlash(rel))
}

// add copies one regular file from the folder from to the same place in to.
func (w *Workspace) add(from, to, name string) error {
	src, err := SafeJoin(from, name)
	if err != nil {
		return nil // links and odd names are left out, as in CopyTree
	}
	if st, err := os.Lstat(src); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	dst, err := SafeJoin(to, name)
	if err != nil {
		return nil
	}
	if err := copyFile(src, dst); err != nil {
		return err
	}
	w.Dirty = true
	return nil
}

// Close removes the workspace (and its worktree registration).
func (w *Workspace) Close() {
	if w == nil {
		return
	}
	if w.wtRoot != "" {
		_, _ = Git(context.Background(), w.repoTop, "worktree", "remove", "--force", w.wtRoot)
		_, _ = Git(context.Background(), w.repoTop, "worktree", "prune")
	}
	removeAll(w.tmp)
}

func removeAll(dir string) {
	for i := 0; i < 3; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
	}
}

// CopyTree copies src to dst, skipping .git folders and symbolic links.
func CopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return copyFile(p, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, st.Mode().Perm()|0o600)
	if err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return out.Close()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// SafeRel checks that p is a clean relative path inside a project and not
// inside .git or .kestiro. It returns the forward-slash form.
func SafeRel(p string) (string, error) {
	p = strings.TrimSpace(filepath.ToSlash(p))
	if p == "" {
		return "", errors.New("empty path")
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':') {
		return "", fmt.Errorf("%q is not a path inside the project", p)
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return "", fmt.Errorf("%q is not a clean path inside the project", p)
		case strings.ContainsAny(seg, ":\\\x00"):
			// A colon names a drive or an alternate data stream on Windows, and
			// a backslash is a folder separator there.
			return "", fmt.Errorf("%q is not a clean path inside the project", p)
		case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
			// Windows drops trailing dots and spaces, so ".git." is ".git".
			return "", fmt.Errorf("%q is not a clean path inside the project", p)
		case strings.EqualFold(seg, ".git"), strings.EqualFold(seg, ".kestiro"):
			return "", fmt.Errorf("%q points into a folder Kestiro never changes", p)
		}
	}
	return p, nil
}

// SafeJoin checks rel with SafeRel and joins it to dir. It refuses when a
// part of the path that already exists is a symbolic link, a junction or
// another entry that is not a plain folder or file, so a link committed to
// a project can never send a read or a write outside dir.
func SafeJoin(dir, rel string) (string, error) {
	p, err := SafeRel(rel)
	if err != nil {
		return "", err
	}
	segs := strings.Split(p, "/")
	cur := dir
	for i, seg := range segs {
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			break // the rest does not exist yet
		}
		if err != nil {
			return "", fmt.Errorf("%q cannot be used: %v", p, err)
		}
		last := i == len(segs)-1
		switch {
		case st.Mode()&fs.ModeSymlink != 0:
			return "", fmt.Errorf("%q goes through a symbolic link; Kestiro never follows links in a project", p)
		case !last && !st.IsDir():
			return "", fmt.Errorf("%q goes through %s, which is not a folder", p, strings.Join(segs[:i+1], "/"))
		case last && !st.IsDir() && !st.Mode().IsRegular():
			return "", fmt.Errorf("%q is not a regular file", p)
		}
	}
	return filepath.Join(dir, filepath.FromSlash(p)), nil
}
